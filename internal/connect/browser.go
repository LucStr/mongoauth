package connect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zalando/go-keyring"
)

// ConnectMemoryOnly is the warning of a long-running connector whose keychain keeps nothing.
const ConnectMemoryOnly = "no unlocked keychain; token kept in memory only, you will log in again when mongoauth connect restarts"

// TokenStore keeps the refresh token between runs.
type TokenStore interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
}

// KeychainService is the OS keychain service the refresh tokens are kept under.
const KeychainService = "mongoauth"

// Keychain stores tokens in the OS keychain (macOS Keychain, Secret Service on Linux).
type Keychain struct{}

func (Keychain) Get(key string) (string, error) { return keyring.Get(KeychainService, key) }
func (Keychain) Set(key, value string) error    { return keyring.Set(KeychainService, key, value) }
func (Keychain) Delete(key string) error {
	if err := keyring.Delete(KeychainService, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}

// browserSource gets database tokens through a browser login and keeps them fresh with the refresh token.
type browserSource struct {
	env, key string
	cfg      TokenConfig
	details  string
	opts     Options
	log      *slog.Logger

	mu        sync.Mutex
	disc      *discovery
	access    string
	accessExp time.Time
	// saved is the refresh token Store holds as far as this process knows. unsaved is a newer one that
	// Store refused, so this is its only copy.
	saved, unsaved string
	storeWarned    bool
	// loggingIn is read without mu: a browser login holds mu for minutes.
	loggingIn atomic.Bool
}

// accessMargin is how long a cached access token must still be valid; serve checks it only at connect.
const accessMargin = 30 * time.Second

func newBrowserSource(env string, cfg TokenConfig, o Options) (*browserSource, error) {
	var details bytes.Buffer
	if err := json.Compact(&details, cfg.AuthorizationDetails); err != nil {
		return nil, fmt.Errorf("token.authorizationDetails: %w", err)
	}
	key := KeychainKey(env, cfg)
	cfg.Scope = cmp.Or(cfg.Scope, LoginScope)
	return &browserSource{env: env, key: key, cfg: cfg, details: details.String(), opts: o, log: o.Log.With("env", env)}, nil
}

// Login runs the browser login now. It never uses the stored token, which stays until the new one
// replaces it.
func (c *browserSource) Login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Only notes what is stored: should saving fail, the old login there must not count as a change.
	c.observe()
	return c.browserLogin(ctx)
}

// ErrLoginRequired is returned by TokenWithoutLogin when only a browser login could give a token.
var ErrLoginRequired = errors.New("not logged in")

// ErrLoginInProgress is returned by TokenWithoutLogin while a browser login is running.
var ErrLoginInProgress = errors.New("a browser login is running")

// Token returns a database token valid for at least accessMargin, refreshing or logging in as needed.
func (c *browserSource) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token(ctx, true)
}

// TokenWithoutLogin is Token without the browser login: it uses the cached or refreshed token only,
// and polls for mu so a Token that turns into a browser login while it waits sends it away at once.
func (c *browserSource) TokenWithoutLogin(ctx context.Context) (string, error) {
	for !c.mu.TryLock() {
		if c.loggingIn.Load() {
			return "", fmt.Errorf("%w; try again when it is done", ErrLoginInProgress)
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("the login to %s is still being refreshed; try again", c.env)
		case <-time.After(10 * time.Millisecond):
		}
	}
	type result struct {
		tok string
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer c.mu.Unlock()
		// A refresh that is cut off may lose the token the issuer just rotated to, so only the
		// waiting client gives up; oidcClient bounds each request.
		tok, err := c.token(context.WithoutCancel(ctx), false)
		done <- result{tok, err}
	}()
	select {
	case r := <-done:
		return r.tok, r.err
	case <-ctx.Done():
		return "", fmt.Errorf("the login to %s is still being refreshed; try again", c.env)
	}
}

// token needs c.mu held.
func (c *browserSource) token(ctx context.Context, interactive bool) (string, error) {
	// A second round follows when another process changed the stored token during a refresh.
	for range 3 {
		c.observe()
		if c.access != "" && time.Until(c.accessExp) > accessMargin {
			return c.access, nil
		}
		refreshToken := cmp.Or(c.unsaved, c.saved)
		if refreshToken == "" {
			break
		}
		if err := c.discover(ctx); err != nil {
			return "", err
		}
		tok, err := c.refresh(ctx, c.disc, refreshToken)
		if errors.Is(err, errInvalidGrant) {
			if c.observe() {
				continue
			}
			c.log.Info("the stored login is no longer valid", "error", err)
			break
		}
		if err != nil {
			return "", fmt.Errorf("the login to %s cannot be refreshed right now: %w", c.env, err)
		}
		if !c.observe() {
			c.keep(tok)
			return c.access, nil
		}
	}
	if !interactive {
		return "", fmt.Errorf("%w to %s; run mongoauth login %s", ErrLoginRequired, c.env, c.env)
	}
	if err := c.browserLogin(ctx); err != nil {
		return "", err
	}
	return c.access, nil
}

// observe reads Store, which decides: another process may have logged in again, refreshed or logged
// out. A change drops this process's tokens. A keychain that cannot be read says nothing.
func (c *browserSource) observe() (changed bool) {
	stored, err := c.opts.Store.Get(c.key)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) || stored == c.saved {
		return false
	}
	c.access, c.saved, c.unsaved = "", stored, ""
	return true
}

// keep takes tok over. When saving fails, saved stays what Store held, so that a change there is still seen.
func (c *browserSource) keep(tok *tokenResponse) {
	c.access, c.accessExp = tok.AccessToken, accessExpiry(tok, time.Now())
	if tok.RefreshToken == "" {
		return
	}
	if err := c.opts.Store.Set(c.key, tok.RefreshToken); err != nil {
		c.unsaved = tok.RefreshToken
		if !c.storeWarned {
			c.storeWarned = true
			c.log.Warn(cmp.Or(c.opts.MemoryOnlyWarning, ConnectMemoryOnly), "error", err)
		}
		return
	}
	c.saved, c.unsaved = tok.RefreshToken, ""
}

func (c *browserSource) browserLogin(ctx context.Context) error {
	if err := c.discover(ctx); err != nil {
		return err
	}
	c.loggingIn.Store(true)
	defer c.loggingIn.Store(false)
	tok, err := c.login(ctx, c.disc)
	if err != nil {
		return err
	}
	c.keep(tok)
	return nil
}

func (c *browserSource) discover(ctx context.Context) error {
	if c.disc != nil {
		return nil
	}
	d, err := discover(ctx, c.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("the issuer of %s cannot be reached right now: %w", c.env, err)
	}
	c.disc = d
	return nil
}

// unknownLifetime is assumed for an access token whose response and claims name no expiry.
const unknownLifetime = time.Minute

// accessExpiry is from expires_in, else from the access token's exp claim, else unknownLifetime from now.
func accessExpiry(tok *tokenResponse, now time.Time) time.Time {
	if tok.ExpiresIn > 0 {
		return now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	if exp, err := expiry(tok.AccessToken); err == nil && !exp.IsZero() {
		return exp
	}
	return now.Add(unknownLifetime)
}
