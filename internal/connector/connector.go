// Package connector is `mongoauth connect`: it serves MongoDB clients on loopback addresses and
// forwards each connection to a mongoauth serve with that environment's token.
package connector

import (
	"bufio"
	"bytes"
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
	"github.com/LucStr/mongoauth/internal/connect"
	"github.com/LucStr/mongoauth/internal/wire"
)

// Env is one mongoauth deployment and where its tokens come from.
type Env struct {
	Name   string
	Server *url.URL
	TLS    *tls.Config
	Tokens connect.TokenSource
}

// Options carry what the environments' browser logins need.
type Options struct {
	Store        connect.TokenStore
	OpenBrowser  func(url string) error
	CallbackPort int
	Log          *slog.Logger
	// MemoryOnlyWarning replaces connect's warning when the keychain refuses a refresh token.
	MemoryOnlyWarning string
}

// BuildEnvs turns a config checked by connect.File.Validate into environments.
func BuildEnvs(f *connect.File, o Options) ([]*Env, error) {
	var envs []*Env
	for _, name := range f.EnvNames() {
		ec := f.Environments[name]
		roots, err := loadCA(cmp.Or(ec.ServerCA, f.ServerCA))
		if err != nil {
			return nil, fmt.Errorf("environment %s: %w", name, err)
		}
		u, err := url.Parse(strings.TrimSuffix(ec.Server, "/"))
		if err != nil {
			return nil, fmt.Errorf("environment %s: %w", name, err)
		}
		e := &Env{Name: name, Server: u, TLS: serverTLS(roots)}
		if t := ec.Token; t.File != "" {
			e.Tokens = &connect.FileSource{Path: t.File, Field: t.Field, StatusFile: t.StatusFile}
		} else {
			var details bytes.Buffer
			if err := json.Compact(&details, t.AuthorizationDetails); err != nil {
				return nil, fmt.Errorf("environment %s: token.authorizationDetails: %w", name, err)
			}
			e.Tokens = connect.New(connect.Options{
				Issuer: t.Issuer, ClientID: t.ClientID, Resource: t.Resource, Scope: cmp.Or(t.Scope, connect.LoginScope), AuthorizationDetails: details.String(),
				CallbackPort: o.CallbackPort, OpenBrowser: o.OpenBrowser, Store: o.Store, StoreKey: connect.KeychainKey(name, t), MemoryOnlyWarning: o.MemoryOnlyWarning,
			}, o.Log.With("env", name))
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
	// HandshakeTimeout bounds reading a client's first message; default 30 s.
	HandshakeTimeout time.Duration
}

const (
	dialTimeout      = 15 * time.Second
	handshakeTimeout = 30 * time.Second
	maxFirstMessage  = 64 << 10
)

func New(envs []*Env, log *slog.Logger) *Connector {
	return &Connector{envs: envs, log: log, HandshakeTimeout: handshakeTimeout}
}

// Env returns the environment called name, or nil.
func (c *Connector) Env(name string) *Env {
	if i := slices.IndexFunc(c.envs, func(e *Env) bool { return e.Name == name }); i >= 0 {
		return c.envs[i]
	}
	return nil
}

// passive hands out a token without ever opening a browser.
type passive interface {
	TokenWithoutLogin(context.Context) (string, error)
}

// token never starts a browser login: a driver retries in the background, and each retry would open
// a browser window. LogInMissing and `mongoauth login` do that instead.
func (e *Env) token(ctx context.Context) (string, error) {
	src, ok := e.Tokens.(passive)
	if !ok {
		return e.Tokens.Token(ctx)
	}
	tok, err := src.TokenWithoutLogin(ctx)
	switch {
	case errors.Is(err, connect.ErrLoginInProgress):
		return "", fmt.Errorf("logging in to %s in the browser; try again when that is done", e.Name)
	case errors.Is(err, connect.ErrLoginRequired):
		return "", fmt.Errorf("not logged in to %s; run mongoauth login %s", e.Name, e.Name)
	}
	return tok, err
}

// LogInMissing runs the browser login for every environment without a usable refresh token.
func (c *Connector) LogInMissing(ctx context.Context) {
	for _, e := range c.envs {
		src, ok := e.Tokens.(passive)
		if !ok || ctx.Err() != nil {
			continue
		}
		_, err := src.TokenWithoutLogin(ctx)
		if errors.Is(err, connect.ErrLoginInProgress) {
			continue
		}
		if errors.Is(err, connect.ErrLoginRequired) {
			c.log.Info("not logged in; logging in", "env", e.Name)
			_, err = e.Tokens.Token(ctx)
		}
		if err != nil && ctx.Err() == nil {
			c.log.Warn("could not log in; restart mongoauth connect, or with a working keychain run mongoauth login "+e.Name, "env", e.Name, "error", err)
		}
	}
}

// Run serves every listener until ctx ends or one fails, then cuts the open connections.
func (c *Connector) Run(ctx context.Context, listeners []connect.Listener) error {
	if len(listeners) == 0 {
		return errors.New("no listeners; add one under listeners: in connect.yaml")
	}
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
		c.log.Info("ready", "env", l.Env, "profile", l.Profile, "uri", l.URI())
		go func() { errs <- c.Serve(ctx, ln, c.Env(l.Env), l.Profile) }()
	}
	go c.LogInMissing(ctx)
	var err error
	for range lns {
		err = cmp.Or(err, <-errs)
		cancel()
	}
	return err
}

// Serve accepts clients on ln until ctx ends and returns once every connection is closed.
func (c *Connector) Serve(ctx context.Context, ln net.Listener, e *Env, profile string) error {
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	var wg sync.WaitGroup
	defer wg.Wait()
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
	_ = conn.SetDeadline(time.Now().Add(c.HandshakeTimeout))
	first, err := wire.ReadMessage(conn, maxFirstMessage)
	refuse := func(r wire.Refusal, msg string) {
		c.log.Warn("connection refused", "env", e.Name, "profile", profile, "reason", msg)
		if first != nil {
			c.refuse(conn, first.Refuse(r, msg))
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
	// The client may be gone long before a stalled issuer or serve answers.
	ctx, cancel := context.WithTimeout(ctx, c.HandshakeTimeout)
	defer cancel()
	tok, err := e.token(ctx)
	if err != nil {
		refuse(wire.AuthenticationFailed, "mongoauth connect: "+err.Error())
		return
	}
	up, br, err := e.open(ctx, profile, tok)
	if err != nil {
		code := wire.HostUnreachable
		if he := (*httpError)(nil); errors.As(err, &he) {
			code = he.refusal()
		} else {
			err = fmt.Errorf("mongoauth connect: cannot reach %s: %w", e.Server.Host, err)
		}
		refuse(code, err.Error())
		return
	}
	defer up.Close()
	if _, err := up.Write(first.Raw); err != nil {
		refuse(wire.HostUnreachable, "mongoauth connect: "+e.Server.Host+" closed the connection")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	splice(conn, up, br)
}

// httpError is a refusal serve sent instead of the upgrade.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func (e *httpError) refusal() wire.Refusal {
	switch e.status {
	case http.StatusUnauthorized:
		return wire.AuthenticationFailed
	case http.StatusForbidden:
		return wire.Unauthorized
	case http.StatusTooManyRequests:
		return wire.TooManyConnections
	case http.StatusBadRequest:
		return wire.BadValue
	}
	return wire.HostUnreachable
}

// open upgrades a new connection to serve for profile; the reader holds what followed the answer.
func (e *Env) open(ctx context.Context, profile, tok string) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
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
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer conn.Close()
		return nil, nil, &httpError{resp.StatusCode, errorBody(resp)}
	}
	_ = conn.SetDeadline(time.Time{})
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

// refuse answers the first message, half-closes and drains, so the client reads the reason instead
// of a reset.
func (c *Connector) refuse(conn net.Conn, msg []byte) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, conn)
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
