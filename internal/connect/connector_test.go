package connect

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/LucStr/mongoauth/internal/wire"
)

type staticToken string

func (s staticToken) Token(context.Context) (string, error)             { return string(s), nil }
func (s staticToken) TokenWithoutLogin(context.Context) (string, error) { return string(s), nil }
func (s staticToken) Login(context.Context) error                       { return nil }

// hello is a client's first message.
func hello(t *testing.T) []byte {
	t.Helper()
	r, w := net.Pipe()
	defer r.Close()
	go func() { _, _ = wire.Run(w, bson.D{{Key: "hello", Value: 1}}); w.Close() }()
	m, err := wire.ReadMessage(r, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	return m.Raw
}

// newEnv is an environment whose serve is handler.
func newEnv(t *testing.T, handler http.HandlerFunc) *Env {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return &Env{Name: "prod", Server: u, TLS: srv.Client().Transport.(*http.Transport).TLSClientConfig, Tokens: staticToken("t")}
}

// brokenListener accepts one connection and then fails.
type brokenListener struct {
	net.Listener
	accepted bool
	fail     chan struct{}
}

func (l *brokenListener) Accept() (net.Conn, error) {
	if l.accepted {
		<-l.fail
		return nil, errors.New("too many open files")
	}
	l.accepted = true
	return l.Listener.Accept()
}

// TestServeEnds: a failing Accept and a cancelled context both close the client's and serve's sockets
// of an open connection instead of waiting for it.
func TestServeEnds(t *testing.T) {
	for _, cancelled := range []bool{true, false} {
		upstream := make(chan net.Conn, 1)
		e := newEnv(t, func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: mongodb\r\n\r\n")
			upstream <- conn
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		broken := &brokenListener{Listener: ln, fail: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- New(nil, slog.New(slog.DiscardHandler)).Serve(ctx, broken, e, "read") }()
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, err := client.Write(hello(t)); err != nil {
			t.Fatal(err)
		}
		up := <-upstream
		defer up.Close()
		// The first whole answer ends the setup; until then the connection has a deadline.
		if _, err := up.Write(hello(t)); err != nil {
			t.Fatal(err)
		}
		if _, err := wire.ReadFrame(client, 1<<16); err != nil {
			t.Fatal(err)
		}
		if cancelled {
			cancel()
			time.AfterFunc(50*time.Millisecond, func() { close(broken.fail) })
		} else {
			close(broken.fail)
		}
		select {
		case err := <-done:
			if (err == nil) != cancelled {
				t.Errorf("cancelled %v: Serve returned %v", cancelled, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("cancelled %v: Serve still waits for the open connection", cancelled)
		}
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
			c.Close()
			t.Errorf("cancelled %v: the listener is still open", cancelled)
		}
		for name, c := range map[string]net.Conn{"client": client, "serve": up} {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.Copy(io.Discard, c); err != nil && strings.Contains(err.Error(), "timeout") {
				t.Errorf("cancelled %v: the %s socket is still open", cancelled, name)
			}
		}
	}
}

// TestTokenErrorCodes: only a login or a token file that a person must renew is a failed login; a
// driver reads the rest as a host that is not reachable now.
func TestTokenErrorCodes(t *testing.T) {
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusBadGateway) }))
	defer issuer.Close()
	browser := func(stored string) *browserSource { return newSource(t, issuer.URL, memStore{"k": stored}, nil) }
	loggingIn := browser("")
	loggingIn.mu.Lock()
	loggingIn.loggingIn.Store(true)
	for name, tt := range map[string]struct {
		e    *Env
		code int32
	}{
		"not logged in":    {&Env{Tokens: browser(""), Browser: true}, wire.AuthenticationFailed.Code},
		"no token file":    {&Env{Tokens: &FileSource{Path: "/missing"}}, wire.AuthenticationFailed.Code},
		"issuer down":      {&Env{Tokens: browser("stored"), Browser: true}, wire.HostUnreachable.Code},
		"login is running": {&Env{Tokens: loggingIn, Browser: true}, wire.HostUnreachable.Code},
	} {
		client, server := net.Pipe()
		go New(nil, slog.New(slog.DiscardHandler)).handle(context.Background(), server, tt.e, "read")
		if _, err := client.Write(hello(t)); err != nil {
			t.Fatal(err)
		}
		m, err := wire.ReadMessage(client, 1<<16)
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		if code := m.Doc.Lookup("code").Int32(); code != tt.code {
			t.Errorf("%s: code %d, want %d", name, code, tt.code)
		}
	}
}

// TestSilentServer: a serve that stalls before or after the upgrade is given up while clients still
// wait, and its client reads why.
func TestSilentServer(t *testing.T) {
	if setupTimeout >= 5*time.Second {
		t.Fatalf("setupTimeout %v is not below the 5 s of the printed URIs", setupTimeout)
	}
	for name, tt := range map[string]struct {
		upgrade bool
		reply   int // bytes of the first answer before the stall
		want    string
	}{"no answer": {false, 0, "cannot reach"}, "after 101": {true, 0, "did not answer the login"}, "within the answer": {true, 20, "did not answer the login"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			e := newEnv(t, func(w http.ResponseWriter, _ *http.Request) {
				if tt.upgrade {
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: mongodb\r\n\r\n")
					_, _ = conn.Write(hello(t)[:tt.reply])
				}
				<-release
			})
			// Before newEnv's own cleanup, which waits for the handler.
			t.Cleanup(func() { close(release) })
			client, server := net.Pipe()
			defer client.Close()
			go New(nil, slog.New(slog.DiscardHandler)).handle(context.Background(), server, e, "read")
			start := time.Now()
			if _, err := client.Write(hello(t)); err != nil {
				t.Fatal(err)
			}
			m, err := wire.ReadMessage(client, 1<<16)
			if err != nil {
				t.Fatal(err)
			}
			if msg, _ := m.Doc.Lookup("errmsg").StringValueOK(); !strings.Contains(msg, tt.want) || time.Since(start) > 5*time.Second {
				t.Errorf("%q after %v", msg, time.Since(start))
			}
		})
	}
}
