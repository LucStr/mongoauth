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
	// saved is the refresh token this process last read from or wrote to Store. unsaved is one Store
	// refused, and then the only copy.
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
	cfg.Scope = cmp.Or(cfg.Scope, LoginScope)
	return &browserSource{env: env, key: KeychainKey(env, cfg), cfg: cfg, details: details.String(), opts: o, log: o.Log.With("env", env)}, nil
}

// Login runs the browser login now, ignoring any stored refresh token, and keeps its tokens.
func (c *browserSource) Login(ctx context.Context) error {
	c.mu.Lock()
	c.access, c.saved, c.unsaved = "", "", ""
	c.mu.Unlock()
	// A store that cannot delete cannot keep the new token either; Set's failure is the one warning.
	_ = c.opts.Store.Delete(c.key)
	_, err := c.Token(ctx)
	return err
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
			return "", ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer c.mu.Unlock()
	return c.token(ctx, false)
}

// token needs c.mu held.
func (c *browserSource) token(ctx context.Context, interactive bool) (string, error) {
	refreshToken := c.unsaved
	if refreshToken == "" {
		// Store decides: another process may have logged in again, refreshed or logged out.
		stored, err := c.opts.Store.Get(c.key)
		if err == nil || errors.Is(err, keyring.ErrNotFound) {
			if stored != c.saved {
				c.access, c.saved = "", stored
			}
			refreshToken = stored
		}
	}
	if c.access != "" && time.Until(c.accessExp) > accessMargin {
		return c.access, nil
	}
	if c.disc == nil {
		d, err := discover(ctx, c.cfg.Issuer)
		if err != nil {
			return "", err
		}
		c.disc = d
	}
	var tok *tokenResponse
	var err error
	if refreshToken != "" {
		if tok, err = c.refresh(ctx, c.disc, refreshToken); err != nil {
			c.log.Info("refresh failed", "error", err, "browser_login", interactive)
		}
	}
	if tok == nil {
		if !interactive {
			return "", fmt.Errorf("%w to %s; run mongoauth login %s", ErrLoginRequired, c.env, c.env)
		}
		c.loggingIn.Store(true)
		tok, err = c.login(ctx, c.disc)
		c.loggingIn.Store(false)
		if err != nil {
			return "", err
		}
	}
	c.access = tok.AccessToken
	c.accessExp = accessExpiry(tok, time.Now())
	if tok.RefreshToken != "" {
		if err := c.opts.Store.Set(c.key, tok.RefreshToken); err != nil {
			c.saved, c.unsaved = "", tok.RefreshToken
			if !c.storeWarned {
				c.storeWarned = true
				c.log.Warn(cmp.Or(c.opts.MemoryOnlyWarning, ConnectMemoryOnly), "error", err)
			}
		} else {
			c.saved, c.unsaved = tok.RefreshToken, ""
		}
	}
	return c.access, nil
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
