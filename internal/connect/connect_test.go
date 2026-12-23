package connect

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LucStr/mongoauth/internal/api"
)

func jwtExpiring(exp time.Time) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix())))
	return "eyJhbGciOiJSUzI1NiJ9." + payload + ".sig"
}

// TestFileSource walks one source through a token file that appears, expires and is fixed, without
// a restart: each row changes the files, then asks for a token.
func TestFileSource(t *testing.T) {
	dir := t.TempDir()
	tokenPath, statusPath := filepath.Join(dir, "token.json"), filepath.Join(dir, "status")
	fresh, stale := jwtExpiring(time.Now().Add(time.Hour)), jwtExpiring(time.Now().Add(-time.Minute))
	src := &FileSource{Path: tokenPath, Field: "access_token", StatusFile: statusPath}
	raw := &FileSource{Path: filepath.Join(dir, "raw.jwt")}
	tests := []struct {
		name          string
		src           *FileSource
		token, status *string // nil leaves the file as is; "" deletes it
		want, err     string
	}{
		{"missing, no status file", src, ptr(""), ptr(""), "", "token file " + tokenPath + " missing or expired"},
		{"missing, status explains", src, nil, ptr("connect your account in Settings\n"), "", "connect your account in Settings"},
		{"expired", src, ptr(`{"access_token":"` + stale + `"}`), ptr(""), "", "token file " + tokenPath + " missing or expired"},
		{"unparsable", src, ptr(`{"access_token":`), nil, "", "token file " + tokenPath + " missing or expired"},
		{"fixed, read again", src, ptr(`{"access_token":"` + fresh + `"}`), nil, fresh, ""},
		{"raw JWT file", raw, nil, nil, "", "token file " + raw.Path + " missing or expired"},
	}
	for _, tt := range tests {
		for path, content := range map[string]*string{tokenPath: tt.token, statusPath: tt.status} {
			switch {
			case content == nil:
			case *content == "":
				_ = os.Remove(path)
			default:
				if err := os.WriteFile(path, []byte(*content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		got, err := tt.src.Token(context.Background())
		if tt.err != "" {
			if err == nil || err.Error() != tt.err {
				t.Errorf("%s: err = %v, want %q", tt.name, err, tt.err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("%s: token %q, err %v", tt.name, got, err)
		}
	}
	if err := os.WriteFile(raw.Path, []byte(fresh+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := raw.Token(context.Background()); err != nil || got != fresh {
		t.Errorf("raw JWT: %q, %v", got, err)
	}
}

func ptr(s string) *string { return &s }

func TestValidate(t *testing.T) {
	details := []byte(`[{"type":"mongodb"}]`)
	tests := []struct {
		name   string
		mutate func(*File)
		err    string
	}{
		{"valid", func(*File) {}, ""},
		{"no environments", func(f *File) { f.Environments = nil }, "no environments"},
		{"env name with a slash", func(f *File) { f.Environments["a/b"] = f.Environments["prod"] }, `environment "a/b": name must be non-empty without '/'`},
		{"no server", func(f *File) { f.Environments["prod"].Server = "" }, `server "" must be an https:// URL`},
		{"plain http server", func(f *File) { f.Environments["prod"].Server = "http://m:8443" }, "must be an https:// URL"},
		{"server with a path", func(f *File) { f.Environments["prod"].Server = "https://m:8443/x" }, "without a path"},
		{"login and file", func(f *File) { f.Environments["prod"].Token.Login = "browser" }, "token has both login and file"},
		{"browser login without issuer", func(f *File) {
			f.Environments["prod"].Token = TokenConfig{Login: "browser", AuthorizationDetails: details}
		}, "needs issuer and clientId"},
		{"browser login without details", func(f *File) {
			f.Environments["prod"].Token = TokenConfig{Login: "browser", Issuer: "https://i", ClientID: "c"}
		}, "needs token.authorizationDetails"},
		{"no token source", func(f *File) { f.Environments["prod"].Token = TokenConfig{} }, "token needs login: browser or a file"},
		{"listener of an unknown env", func(f *File) { f.Listeners[0].Env = "x" }, `no environment "x"`},
		{"write listener", func(f *File) { f.Listeners[0].Profile = "write:orders" }, ""},
		{"listener without a profile", func(f *File) { f.Listeners[0].Profile = "" }, "must be read or write:<database>"},
		{"every interface", func(f *File) { f.Listeners[0].Listen = "0.0.0.0:27117" }, "must be a loopback host:port"},
		{"no host", func(f *File) { f.Listeners[0].Listen = ":27117" }, "must be a loopback host:port"},
		{"another host", func(f *File) { f.Listeners[0].Listen = "example.com:27117" }, "must be a loopback host:port"},
		{"one address twice", func(f *File) { f.Listeners = append(f.Listeners, f.Listeners[0]) }, "is used twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &File{Environments: map[string]*EnvConfig{"prod": {Server: "https://m:8443", Token: TokenConfig{File: "/t"}}},
				Listeners: []Listener{{Listen: "127.0.0.1:27117", Env: "prod", Profile: "read"}}}
			tt.mutate(f)
			err := f.Validate()
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Fatalf("err = %v, want %q", err, tt.err)
			}
		})
	}
	f, err := LoadFile("../../examples/connect.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Validate(); err != nil {
		t.Fatalf("example: %v", err)
	}
	if uri, want := f.Listeners[0].URI(), "mongodb://127.0.0.1:27117/?directConnection=true&maxPoolSize=10&serverSelectionTimeoutMS=5000"; uri != want {
		t.Errorf("URI %s, want %s", uri, want)
	}
	path := filepath.Join(t.TempDir(), "connect.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:27117\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("unknown key: %v", err)
	}
}

func TestAccessExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name string
		tok  tokenResponse
		want time.Time
	}{
		{"expires_in", tokenResponse{AccessToken: jwtExpiring(now.Add(time.Hour)), ExpiresIn: 300}, now.Add(5 * time.Minute)},
		{"exp claim", tokenResponse{AccessToken: jwtExpiring(now.Add(time.Hour))}, now.Add(time.Hour)},
		{"opaque token", tokenResponse{AccessToken: "opaque"}, now.Add(unknownLifetime)},
		{"JWT without exp", tokenResponse{AccessToken: "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + ".sig"}, now.Add(unknownLifetime)},
	}
	for _, tt := range tests {
		if got := accessExpiry(&tt.tok, now); !got.Equal(tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

type memStore map[string]string

func (m memStore) Get(k string) (string, error) { return m[k], nil }
func (m memStore) Set(k, v string) error        { m[k] = v; return nil }
func (m memStore) Delete(k string) error        { delete(m, k); return nil }

// TestTokenWithoutLogin: without a stored refresh token only Token opens the browser.
func TestTokenWithoutLogin(t *testing.T) {
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host)
		case "/token":
			_ = r.ParseForm()
			if r.PostForm.Get("refresh_token") != "good" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"access_token":%q}`, jwtExpiring(time.Now().Add(time.Hour)))
		}
	}))
	defer issuer.Close()
	for _, tt := range []struct {
		name, stored string
		wantErr      error
	}{
		{"no stored login", "", ErrLoginRequired},
		{"refresh refused", "revoked", ErrLoginRequired},
		{"refresh works", "good", nil},
	} {
		opened := 0
		c := New(Options{Issuer: issuer.URL, ClientID: "cli", CallbackPort: 0, Store: memStore{"k": tt.stored}, StoreKey: "k",
			OpenBrowser: func(string) error { opened++; return nil }}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		tok, err := c.TokenWithoutLogin(context.Background())
		if !errors.Is(err, tt.wantErr) || opened != 0 || (err == nil) != (tok != "") {
			t.Errorf("%s: token %q, err %v, browser opened %d times", tt.name, tok, err, opened)
		}
	}
	// A login in another process stores a new refresh token; memory still holds the revoked one.
	c := New(Options{Issuer: issuer.URL, ClientID: "cli", Store: memStore{"k": "good"}, StoreKey: "k"}, slog.New(slog.DiscardHandler))
	c.refreshed = "revoked"
	if tok, err := c.TokenWithoutLogin(context.Background()); err != nil || tok == "" {
		t.Errorf("newer stored login: %q, %v", tok, err)
	}
	// A refresh that fails and turns into a browser login while an HTTP request waits for the lock.
	refreshing := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			close(refreshing)
			time.Sleep(200 * time.Millisecond)
		}
		issuer.Config.Handler.ServeHTTP(w, r)
	}))
	defer slow.Close()
	ctx, cancel := context.WithCancel(context.Background())
	c = New(Options{Issuer: slow.URL, ClientID: "cli", CallbackPort: 0, Store: memStore{"k": "revoked"}, StoreKey: "k",
		OpenBrowser: func(string) error { return nil }}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	done := make(chan struct{})
	go func() { _, _ = c.Token(ctx); close(done) }()
	<-refreshing
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	if _, err := c.TokenWithoutLogin(waitCtx); !errors.Is(err, ErrLoginInProgress) {
		t.Errorf("waiting while a refresh turns into a browser login: err %v, want ErrLoginInProgress", err)
	}
	cancel()
	<-done
}

func TestAddEnv(t *testing.T) {
	d := api.Discovery{Issuer: "https://auth.example.com/", Audience: "https://mongodb.example.com", CLIClientID: "cli", DetailsType: "mongodb"}
	const server, details = "https://m.example.com:8443", `[{"actions":["read"],"identifier":"*","locations":["https://mongodb.example.com"],"type":"mongodb"}]`
	other := Listener{Listen: "127.0.0.1:27117", Env: "test", Profile: "read"}
	mine := Listener{Listen: "127.0.0.1:4000", Env: "prod", Profile: "read"}
	tests := []struct {
		name      string
		old       *EnvConfig
		listeners []Listener
		change    func(*api.Discovery)
		o         AddOptions
		listen    string
		err       string
	}{
		{"the first port that is free", nil, []Listener{other}, nil, AddOptions{CA: "ca.pem"}, "127.0.0.1:27118", ""},
		{"a chosen address", nil, []Listener{other}, nil, AddOptions{Listen: "127.0.0.1:5000"}, "127.0.0.1:5000", ""},
		{"a taken address", nil, []Listener{other}, nil, AddOptions{Listen: other.Listen}, "", "is used twice"},
		{"an open address", nil, nil, nil, AddOptions{Listen: "0.0.0.0:5000"}, "", "loopback"},
		{"same issuer keeps its address", &EnvConfig{Token: TokenConfig{Login: "browser", Issuer: d.Issuer}}, []Listener{other, mine}, nil, AddOptions{}, mine.Listen, ""},
		{"no cli client published", nil, nil, func(d *api.Discovery) { d.CLIClientID = "" }, AddOptions{}, "", "no cli_client_id"},
		{"token file kept", &EnvConfig{Token: TokenConfig{File: "/run/tok"}}, nil, nil, AddOptions{}, "", "reads its token from /run/tok"},
		{"issuer changed", &EnvConfig{Token: TokenConfig{Login: "browser", Issuer: "https://other.example.com/"}}, nil, nil, AddOptions{}, "", "pinned to issuer"},
		{"issuer changed, forced", &EnvConfig{Token: TokenConfig{Login: "browser", Issuer: "https://other.example.com/"}}, nil, nil, AddOptions{Force: true}, "127.0.0.1:27117", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &File{Listeners: tt.listeners, Environments: map[string]*EnvConfig{"test": {Server: server, Token: TokenConfig{File: "/t"}}}}
			if tt.old != nil {
				f.Environments["prod"] = tt.old
			}
			d := d
			if tt.change != nil {
				tt.change(&d)
			}
			err := AddEnv(f, "prod", server, &d, tt.o)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err %v, want %q", err, tt.err)
				}
				if f.Environments["prod"] != tt.old || len(f.Listeners) != len(tt.listeners) {
					t.Fatal("a refused add changed the file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "mongoauth", "connect.yaml")
			if err := f.Save(path); err != nil {
				t.Fatal(err)
			}
			got, err := LoadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := got.Validate(); err != nil {
				t.Fatal(err)
			}
			want := EnvConfig{Server: server, ServerCA: tt.o.CA, Token: TokenConfig{Login: "browser", Issuer: d.Issuer, ClientID: "cli", Resource: d.Audience, AuthorizationDetails: []byte(details)}}
			if !reflect.DeepEqual(*got.Environments["prod"], want) {
				t.Errorf("got %+v, want %+v", *got.Environments["prod"], want)
			}
			if !slices.Contains(got.Listeners, Listener{Listen: tt.listen, Env: "prod", Profile: "read"}) {
				t.Errorf("listeners %v, want one on %s", got.Listeners, tt.listen)
			}
			if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
				t.Errorf("mode %v", st.Mode())
			}
			got.RemoveEnv("prod")
			if len(got.Environments) != 1 || slices.ContainsFunc(got.Listeners, func(l Listener) bool { return l.Env == "prod" }) {
				t.Errorf("after remove: %+v", got)
			}
		})
	}
}
