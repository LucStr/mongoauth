package connect

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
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
	fresh, stale := jwtExpiring(time.Now().Add(time.Hour)), jwtExpiring(time.Date(2026, 3, 4, 14, 5, 59, 0, time.UTC))
	src := &FileSource{Path: tokenPath, Field: "access_token", StatusFile: statusPath}
	raw := &FileSource{Path: filepath.Join(dir, "raw.jwt")}
	tests := []struct {
		name          string
		src           *FileSource
		token, status *string // nil leaves the file as is; "" deletes it
		want, err     string
	}{
		{"missing, no status file", src, ptr(""), ptr(""), "", "the token file " + tokenPath + " does not exist"},
		{"missing, status explains", src, nil, ptr("connect your account in Settings\n"), "", "connect your account in Settings"},
		{"expired", src, ptr(`{"access_token":"` + stale + `"}`), ptr(""), "", "the token in " + tokenPath + " expired at 14:05 UTC on 2026-03-04; it is not renewed here, so start again with a new one"},
		{"expired, status explains", src, nil, ptr("reconnect in Settings"), "", "reconnect in Settings"},
		{"not a token", src, ptr(`{"access_token":"s3cret"}`), ptr(""), "", "the token file " + tokenPath + " holds no token"},
		{"unparsable", src, ptr(`{"access_token":`), nil, "", "the token file " + tokenPath + " has no access_token"},
		{"fixed, read again", src, ptr(`{"access_token":"` + fresh + `"}`), nil, fresh, ""},
		{"raw JWT file", raw, nil, nil, "", "the token file " + raw.Path + " does not exist"},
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
		{"MongoDB's own port", func(f *File) { f.Listeners[0].Listen = "127.0.0.1:27017" }, "must not use port 27017"},
		{"a name for this machine", func(f *File) { f.Listeners[0].Listen = "localhost:27117" }, "must be a loopback IP address"},
		{"any port", func(f *File) { f.Listeners[0].Listen = "127.0.0.1:0" }, "must be a loopback IP address"},
		{"IPv6", func(f *File) { f.Listeners[0].Listen = "[::1]:27117" }, ""},
		{"plain http issuer", func(f *File) {
			f.Environments["prod"].Token = TokenConfig{Login: "browser", Issuer: "http://auth.example.com", ClientID: "c", AuthorizationDetails: details}
		}, "token.issuer: http://auth.example.com must use https"},
		{"listener without a profile", func(f *File) { f.Listeners[0].Profile = "" }, "must be read or write:<database>"},
		{"every interface", func(f *File) { f.Listeners[0].Listen = "0.0.0.0:27117" }, "must be a loopback IP address"},
		{"no host", func(f *File) { f.Listeners[0].Listen = ":27117" }, "must be a loopback IP address"},
		{"another host", func(f *File) { f.Listeners[0].Listen = "example.com:27117" }, "must be a loopback IP address"},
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

// newSource is a browser login whose refresh token is in store under "k".
func newSource(t *testing.T, issuer string, store TokenStore, browser func(string) error) *browserSource {
	t.Helper()
	c, err := newBrowserSource("prod", TokenConfig{Issuer: issuer, ClientID: "cli", AuthorizationDetails: []byte("[]")},
		Options{Store: store, OpenBrowser: browser, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c.key = "k"
	return c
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
			fmt.Fprintf(w, `{"issuer":"http://%s","authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host, r.Host)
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
		c := newSource(t, issuer.URL, memStore{"k": tt.stored}, func(string) error { opened++; return nil })
		tok, err := c.TokenWithoutLogin(context.Background())
		if !errors.Is(err, tt.wantErr) || opened != 0 || (err == nil) != (tok != "") {
			t.Errorf("%s: token %q, err %v, browser opened %d times", tt.name, tok, err, opened)
		}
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
	c := newSource(t, slow.URL, memStore{"k": "revoked"}, func(string) error { return nil })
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

// TestStoreDecides: while connect runs, `ls`, `login` and `logout` run in processes of their own. Its
// next token comes from what they left in the keychain, and from memory only when saving failed.
func TestStoreDecides(t *testing.T) {
	n := 0
	var during func() // runs while the issuer answers a refresh
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			fmt.Fprintf(w, `{"issuer":"http://%s","authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host, r.Host)
			return
		}
		// Refresh tokens rotate: "<who>-<n>" gives an access token of who and "<who>-<n+1>".
		_ = r.ParseForm()
		who, _, ok := strings.Cut(r.PostForm.Get("refresh_token"), "-")
		if during != nil {
			during()
		}
		if !ok {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		n++
		fmt.Fprintf(w, `{"access_token":"access of %s %d","refresh_token":"%s-%d","expires_in":3600}`, who, n, who, n)
	}))
	defer issuer.Close()
	process := func(store TokenStore) *browserSource {
		return newSource(t, issuer.URL, store, nil)
	}
	get := func(c *browserSource) string {
		t.Helper()
		tok, err := c.TokenWithoutLogin(context.Background())
		if err != nil {
			return err.Error()
		}
		return tok
	}
	store := memStore{"k": "alice-0"}
	connect := process(store)
	first := get(connect)
	if first != "access of alice 1" || get(connect) != first {
		t.Fatalf("connect: %q, then %q; want one cached token", first, get(connect))
	}
	if ls := get(process(store)); ls != "access of alice 2" {
		t.Fatalf("ls: %q", ls)
	}
	if got := get(connect); !strings.HasPrefix(got, "access of alice") || store["k"] != "alice-3" {
		t.Errorf("after ls: %q, stored %s", got, store["k"])
	}
	store["k"] = "bob-0"
	if got := get(connect); !strings.HasPrefix(got, "access of bob") {
		t.Errorf("after a login as bob: %q", got)
	}
	delete(store, "k")
	if got := get(connect); got != "not logged in to prod; run mongoauth login prod" {
		t.Errorf("after logout: %q", got)
	}

	// Nothing can be saved: the only newer token is in memory, until the store changes after all.
	store = memStore{"k": "alice-0"}
	connect = process(&refusingStore{store})
	get(connect)
	connect.access = ""
	if got := get(connect); !strings.HasPrefix(got, "access of alice") || !strings.HasPrefix(connect.unsaved, "alice-") || store["k"] != "alice-0" {
		t.Errorf("a store that saves nothing: %q, in memory %q", got, connect.unsaved)
	}
	store["k"] = "bob-0"
	if got := get(connect); !strings.HasPrefix(got, "access of bob") {
		t.Errorf("a login as bob after a failed save: %q", got)
	}
	delete(store, "k")
	if got := get(connect); got != "not logged in to prod; run mongoauth login prod" {
		t.Errorf("a logout after a failed save: %q", got)
	}

	// Another process rotated the token between this one's read and its refresh.
	store = memStore{"k": "used up"}
	connect = process(store)
	during = func() { during = nil; store["k"] = "alice-0" }
	if got := get(connect); !strings.HasPrefix(got, "access of alice") {
		t.Errorf("a used-up token that was replaced meanwhile: %q", got)
	}

	// Another process logs in as bob, or logs out, while this one's refresh is on its way.
	for _, tt := range []struct{ left, want, stored string }{{"bob-0", "access of bob", "bob-"}, {"", "not logged in", ""}} {
		store = memStore{"k": "alice-0"}
		connect = process(store)
		during = func() {
			during = nil
			if store["k"] = tt.left; tt.left == "" {
				delete(store, "k")
			}
		}
		if got := get(connect); !strings.HasPrefix(got, tt.want) || !strings.HasPrefix(store["k"], tt.stored) || tt.stored == "" && store["k"] != "" {
			t.Errorf("a change to %q during a refresh: %q, stored %q", tt.left, got, store["k"])
		}
	}
}

type refusingStore struct{ memStore }

func (*refusingStore) Set(string, string) error { return errors.New("keychain locked") }

// TestRefreshFailures: only the issuer's word that a refresh token is no longer valid asks for a new
// login; anything else passes by itself, opens no browser and leaves the stored token alone.
func TestRefreshFailures(t *testing.T) {
	var answer atomic.Value // http.HandlerFunc; an aborted request orders nothing
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			answer.Load().(http.HandlerFunc)(w, r)
			return
		}
		fmt.Fprintf(w, `{"issuer":"http://%s","authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host, r.Host)
	}))
	defer issuer.Close()
	fail := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, body, status) }
	}
	tests := []struct {
		name   string
		answer http.HandlerFunc
		opens  bool
	}{
		{"invalid_grant", fail(400, `{"error":"invalid_grant"}`), true},
		{"another OAuth error", fail(400, `{"error":"temporarily_unavailable"}`), false},
		{"5xx", fail(503, "upstream down"), false},
		{"connection lost", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, false},
	}
	for _, tt := range tests {
		answer.Store(tt.answer)
		opened := 0
		store := memStore{"k": "stored"}
		c := newSource(t, issuer.URL, store, func(string) error { opened++; return nil })
		if _, err := c.TokenWithoutLogin(context.Background()); errors.Is(err, ErrLoginRequired) != tt.opens || !tt.opens && !strings.Contains(err.Error(), "the login to prod cannot be refreshed right now") {
			t.Errorf("%s, for a client: %v", tt.name, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, err := c.Token(ctx)
		cancel()
		if err == nil || (opened == 1) != tt.opens || store["k"] != "stored" {
			t.Errorf("%s, for a person: %v, browser opened %d times, stored %q", tt.name, err, opened, store["k"])
		}
	}
}

// TestLogin: a login ignores the stored token, even one that works, and an answer to another login
// is refused while this one waits on.
func TestLogin(t *testing.T) {
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			fmt.Fprintf(w, `{"access_token":"by %s","refresh_token":"new","expires_in":3600}`, r.PostForm.Get("grant_type"))
			return
		}
		fmt.Fprintf(w, `{"issuer":"http://%s","authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host, r.Host)
	}))
	defer issuer.Close()
	store := memStore{"k": "works"}
	foreign := make(chan int, 1)
	c := newSource(t, issuer.URL, store, func(authURL string) error {
		u, _ := url.Parse(authURL)
		back := u.Query().Get("redirect_uri") + "?code=c&state="
		go func() {
			for _, state := range []string{"foreign", u.Query().Get("state")} {
				resp, err := http.Get(back + url.QueryEscape(state))
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				if state == "foreign" {
					foreign <- resp.StatusCode
				}
			}
		}()
		return nil
	})
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status := <-foreign; status != http.StatusBadRequest {
		t.Errorf("a callback with a foreign state got %d", status)
	}
	if c.access != "by authorization_code" || store["k"] != "new" {
		t.Errorf("access %q, stored %q", c.access, store["k"])
	}

	// The new login cannot be saved while another person's is stored: the new one still counts.
	c = newSource(t, issuer.URL, &refusingStore{memStore{"k": "alice"}}, c.opts.OpenBrowser)
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-foreign
	if tok, err := c.Token(context.Background()); err != nil || tok != "by authorization_code" {
		t.Errorf("after a login that could not be saved: %q, %v", tok, err)
	}
}

// TestRefreshOutlivesClient: a client that gives up does not lose the token the issuer rotated to.
func TestRefreshOutlivesClient(t *testing.T) {
	release := make(chan struct{})
	var refreshes atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			<-release
			// As an issuer that rotates: the old token works once.
			if refreshes.Add(1); r.FormValue("refresh_token") != "old" || refreshes.Load() > 1 {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, `{"access_token":"access","refresh_token":"rotated","expires_in":3600}`)
			return
		}
		fmt.Fprintf(w, `{"issuer":"http://%s","authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host, r.Host)
	}))
	defer issuer.Close()
	store := memStore{"k": "old"}
	c := newSource(t, issuer.URL, store, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.TokenWithoutLogin(ctx); err == nil || !strings.Contains(err.Error(), "still being refreshed") {
		t.Errorf("the first client: %v", err)
	}
	close(release)
	if tok, err := c.TokenWithoutLogin(context.Background()); err != nil || tok != "access" || store["k"] != "rotated" {
		t.Errorf("the next client: %q, %v, stored %q", tok, err, store["k"])
	}
	if n := refreshes.Load(); n != 1 {
		t.Errorf("%d refreshes, want 1", n)
	}
}

// TestDiscover: the login code and the refresh token go only to https addresses of the issuer asked for.
func TestDiscover(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	doc := func(issuer, token string) string {
		return fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":"https://a.example.com/authorize","token_endpoint":%q}`, issuer, token)
	}
	for name, tt := range map[string]struct{ body, err string }{
		"valid":             {doc(srv.URL, "https://a.example.com/token"), ""},
		"another issuer":    {doc("https://evil.example.org", "https://a.example.com/token"), "calls itself"},
		"no issuer":         {doc("", "https://a.example.com/token"), "calls itself"},
		"plain token URL":   {doc(srv.URL, "http://a.example.com/token"), "token_endpoint: http://a.example.com must use https"},
		"missing token URL": {doc(srv.URL, ""), "token_endpoint"},
	} {
		body = tt.body
		if _, err := discover(context.Background(), srv.URL); (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: %v, want %q", name, err, tt.err)
		}
	}
}

// TestKeychainKey: a login is not shared with a config that asks for something else.
func TestKeychainKey(t *testing.T) {
	base := TokenConfig{Issuer: "https://i", ClientID: "c", Resource: "r", AuthorizationDetails: []byte(`[{"actions":["read"]}]`)}
	write, other := base, base
	write.AuthorizationDetails, other.Resource = []byte(`[{"actions":["write"]}]`), "other"
	keys := map[string]bool{KeychainKey("prod", base): true, KeychainKey("prod", write): true, KeychainKey("prod", other): true, KeychainKey("test", base): true}
	if len(keys) != 4 {
		t.Errorf("shared keys: %v", keys)
	}
	c, err := newBrowserSource("prod", base, Options{Log: slog.New(slog.DiscardHandler)})
	if err != nil || c.key != KeychainKey("prod", base) {
		t.Errorf("logout would look elsewhere than login: %v", err)
	}
}
