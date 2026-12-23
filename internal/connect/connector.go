// Package connect is the connector: connect.yaml, database tokens from a browser login or a file, and
// the loopback listeners that forward MongoDB clients to a mongoauth serve.
package connect

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/wire"
)

// TokenSource hands out an environment's database tokens.
type TokenSource interface {
	// Token may open the browser to log in, so only commands a person runs call it.
	Token(ctx context.Context) (string, error)
	// TokenWithoutLogin never does; its error tells a client what to do instead.
	TokenWithoutLogin(ctx context.Context) (string, error)
	// Login logs in anew, whatever is stored.
	Login(ctx context.Context) error
}

// Env is one mongoauth deployment and where its tokens come from.
type Env struct {
	Name   string
	Server *url.URL
	TLS    *tls.Config
	Tokens TokenSource
	// Browser marks tokens that come from a browser login.
	Browser bool
}

// Options carry what browser logins need.
type Options struct {
	Store TokenStore
	// OpenBrowser opens the login URL; the URL is also logged in case it fails.
	OpenBrowser func(url string) error
	// CallbackPort is the loopback port of the login redirect; 0 picks a free one (RFC 8252).
	CallbackPort int
	Log          *slog.Logger
	// MemoryOnlyWarning is logged once when Store refuses the refresh token; empty is ConnectMemoryOnly.
	MemoryOnlyWarning string
}

// BuildEnvs builds the named environments of a config checked by File.Validate.
func BuildEnvs(f *File, names []string, o Options) ([]*Env, error) {
	var envs []*Env
	for _, name := range names {
		ec := f.Environments[name]
		roots, err := loadCA(cmp.Or(ec.ServerCA, f.ServerCA))
		if err != nil {
			return nil, fmt.Errorf("environment %s: %w", name, err)
		}
		u, err := url.Parse(strings.TrimSuffix(ec.Server, "/"))
		if err != nil {
			return nil, fmt.Errorf("environment %s: %w", name, err)
		}
		e := &Env{Name: name, Server: u, TLS: serverTLS(roots), Browser: ec.Token.File == ""}
		if t := ec.Token; t.File != "" {
			e.Tokens = &FileSource{Path: t.File, Field: t.Field, StatusFile: t.StatusFile}
		} else if e.Tokens, err = newBrowserSource(name, t, o); err != nil {
			return nil, fmt.Errorf("environment %s: %w", name, err)
		}
		envs = append(envs, e)
	}
	return envs, nil
}

func serverTLS(roots *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
}

func loadCA(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return pool, nil
}

// Connector serves local clients for a set of environments.
type Connector struct {
	envs []*Env
	log  *slog.Logger
}

const (
	// setupTimeout is the one budget from the client's first message to the answer: token, dial,
	// upgrade and login. It is below the 5 s that clients with the printed URIs wait, so they read why.
	setupTimeout = 4 * time.Second
	// handshakeTimeout bounds waiting for a client's first message.
	handshakeTimeout = 30 * time.Second
	maxFirstMessage  = 64 << 10
	maxFirstReply    = 1 << 20
)

func New(envs []*Env, log *slog.Logger) *Connector {
	return &Connector{envs: envs, log: log}
}

// Env returns the environment called name, or nil.
func (c *Connector) Env(name string) *Env {
	if i := slices.IndexFunc(c.envs, func(e *Env) bool { return e.Name == name }); i >= 0 {
		return c.envs[i]
	}
	return nil
}

// LogIn opens the browser for every browser login without a usable stored one. Clients' connections
// never do: a driver retries in the background, and each retry would open a window.
func (c *Connector) LogIn(ctx context.Context) {
	for _, e := range c.envs {
		if !e.Browser || ctx.Err() != nil {
			continue
		}
		if _, err := e.Tokens.Token(ctx); err != nil && ctx.Err() == nil {
			c.log.Warn("no token yet", "env", e.Name, "error", err)
		}
	}
}

// Run serves every listener until ctx ends or one fails, then cuts the open connections.
func (c *Connector) Run(ctx context.Context, listeners []Listener) error {
	if len(listeners) == 0 {
		return errors.New("no listeners; add one under listeners: in yaml")
	}
	var login sync.WaitGroup
	defer login.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var lns []net.Listener
	for _, l := range listeners {
		ln, err := net.Listen("tcp", l.Listen)
		if err != nil {
			for _, open := range lns {
				open.Close()
			}
			return err
		}
		lns = append(lns, ln)
	}
	errs := make(chan error, len(lns))
	for i, ln := range lns {
		l := listeners[i]
		c.log.Info("listening", "env", l.Env, "profile", l.Profile, "uri", l.URI())
		go func() { errs <- c.Serve(ctx, ln, c.Env(l.Env), l.Profile) }()
	}
	login.Go(func() { c.LogIn(ctx) })
	var err error
	for range lns {
		err = cmp.Or(err, <-errs)
		cancel()
	}
	return err
}

// Serve accepts clients on ln until ctx ends or accepting fails, then cuts every connection and
// returns once they are closed.
func (c *Connector) Serve(ctx context.Context, ln net.Listener, e *Env, profile string) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	defer ln.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Go(func() {
			defer conn.Close()
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			c.handle(ctx, conn, e, profile)
		})
	}
}

// handle reads the client's first message before it dials, so a bare TCP probe never reaches serve
// and every refusal can answer that message.
func (c *Connector) handle(ctx context.Context, conn net.Conn, e *Env, profile string) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	first, err := wire.ReadMessage(conn, maxFirstMessage)
	refuse := func(r wire.Refusal, msg string) {
		c.log.Warn("connection refused", "env", e.Name, "profile", profile, "reason", msg)
		if first != nil {
			first.Reject(conn, conn, r, msg)
		}
	}
	if err != nil {
		if !errors.Is(err, io.EOF) {
			refuse(wire.BadValue, "mongoauth connect: "+err.Error())
		}
		return
	}
	if _, ok := first.Hello(); !ok {
		refuse(wire.BadValue, "mongoauth connect: the first message must be hello")
		return
	}
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	tok, err := e.Tokens.TokenWithoutLogin(setup)
	if err != nil {
		// Only a login or a token file that a person must renew is a failed login; the rest passes by itself.
		code := wire.HostUnreachable
		if !e.Browser || errors.Is(err, ErrLoginRequired) {
			code = wire.AuthenticationFailed
		}
		refuse(code, "mongoauth connect: "+err.Error())
		return
	}
	up, br, err := e.open(setup, profile, tok)
	if err != nil {
		code := wire.HostUnreachable
		if he := (*httpError)(nil); errors.As(err, &he) {
			code = wire.ForStatus(he.status)
		} else {
			err = fmt.Errorf("mongoauth connect: cannot reach %s: %w", e.Server.Host, err)
		}
		refuse(code, err.Error())
		return
	}
	defer up.Close()
	defer context.AfterFunc(ctx, func() { up.Close() })()
	var reply []byte
	if _, err = up.Write(first.Raw); err == nil {
		reply, err = wire.ReadFrame(br, maxFirstReply)
	}
	if err != nil {
		refuse(wire.HostUnreachable, "mongoauth connect: "+e.Server.Host+" did not answer the login: "+err.Error())
		return
	}
	if _, err := conn.Write(reply); err != nil {
		return
	}
	_ = up.SetDeadline(time.Time{})
	_ = conn.SetDeadline(time.Time{})
	splice(conn, up, br)
}

// httpError is a refusal serve sent instead of the upgrade.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

// open upgrades a new connection to serve for profile; the reader holds what followed the answer.
// The connection keeps ctx's deadline, which the caller clears after the first answer.
func (e *Env) open(ctx context.Context, profile, tok string) (net.Conn, *bufio.Reader, error) {
	addr := e.Server.Host
	if e.Server.Port() == "" {
		addr = net.JoinHostPort(e.Server.Hostname(), "443")
	}
	conn, err := (&tls.Dialer{Config: e.TLS}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	u := *e.Server
	u.Path, u.RawQuery = api.ConnectPath, url.Values{api.ProfileParam: {profile}}.Encode()
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	req.Header = http.Header{"Authorization": {"Bearer " + tok}, "Connection": {"Upgrade"}, "Upgrade": {api.Protocol}, "User-Agent": {"mongoauth"}}
	br := bufio.NewReader(conn)
	resp, err := func() (*http.Response, error) {
		if err := req.Write(conn); err != nil {
			return nil, err
		}
		return http.ReadResponse(br, req)
	}()
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer conn.Close()
		return nil, nil, &httpError{resp.StatusCode, errorBody(resp)}
	}
	return conn, br, nil
}

// errorBody is serve's reason, or the status when something else answered.
func errorBody(resp *http.Response) string {
	var body api.Error
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body) != nil || body.Error == "" {
		return "mongoauth: the server answered " + resp.Status
	}
	return body.Error
}

// splice copies both ways until either side closes, then closes both.
func splice(client, up net.Conn, upR io.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, client)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upR)
		done <- struct{}{}
	}()
	<-done
	client.Close()
	up.Close()
	<-done
}
