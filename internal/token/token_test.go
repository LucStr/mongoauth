package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/LucStr/mongoauth/internal/config"
)

// TestUnknownKeyRefetch: tokens signed by keys the issuer does not publish fetch the key set at
// most once per refetchEvery; a key the issuer adds is picked up at the next allowed fetch, and a
// failed fetch is retried after retryAfter, not after a whole window.
func TestUnknownKeyRefetch(t *testing.T) {
	known, _ := rsa.GenerateKey(rand.Reader, 2048)
	added, _ := rsa.GenerateKey(rand.Reader, 2048)
	third, _ := rsa.GenerateKey(rand.Reader, 2048)
	var failNext atomic.Bool
	var mu sync.Mutex
	published := []jose.JSONWebKey{{Key: &known.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}
	var fetches atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256", "HS256"}})
		case "/jwks":
			fetches.Add(1)
			if failNext.Swap(false) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: published})
		}
	}))
	defer srv.Close()
	sign := func(key *rsa.PrivateKey, kid string) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(map[string]any{"iss": srv.URL, "aud": "aud", "sub": "s", "email": "a@example.com",
			"client_id": "cli", "exp": time.Now().Add(time.Hour).Unix(), "authorization_details": []any{}}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud", UsernameClaim: "email", ClientIDClaim: "client_id", AllowedClients: []string{"cli"}})
	v.Start(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	age := func() {
		k := v.keys.Load()
		k.mu.Lock()
		k.fetchedAt = k.fetchedAt.Add(-refetchEvery - time.Second)
		k.mu.Unlock()
	}
	steps := []struct {
		name   string
		before func()
		token  string
		err    error
		want   int32 // fetches after the step
	}{
		{"known key", nil, sign(known, "k1"), nil, 1},
		{"unknown kid right after the first fetch", nil, sign(stranger, "nope"), ErrUnavailable, 1},
		{"unknown kid once the window passed", age, sign(stranger, "nope"), ErrDenied, 2},
		{"unknown kid again", nil, sign(stranger, "nope"), ErrUnavailable, 2},
		{"bad signature under a known kid", nil, sign(stranger, "k1"), ErrDenied, 2},
		{"rotated key before the window passed", func() {
			mu.Lock()
			published = append(published, jose.JSONWebKey{Key: &added.PublicKey, KeyID: "k2", Algorithm: "RS256", Use: "sig"})
			mu.Unlock()
		}, sign(added, "k2"), ErrUnavailable, 2},
		{"rotated key after it", age, sign(added, "k2"), nil, 3},
		{"rotation while the issuer fails", func() {
			mu.Lock()
			published = append(published, jose.JSONWebKey{Key: &third.PublicKey, KeyID: "k3", Algorithm: "RS256", Use: "sig"})
			mu.Unlock()
			failNext.Store(true)
			age()
		}, sign(third, "k3"), ErrUnavailable, 4},
		{"within the retry backoff", nil, sign(third, "k3"), ErrUnavailable, 4},
		{"after the retry backoff", func() {
			k := v.keys.Load()
			k.mu.Lock()
			k.failedAt = k.failedAt.Add(-retryAfter - 100*time.Millisecond)
			k.mu.Unlock()
		}, sign(third, "k3"), nil, 5},
	}
	for _, s := range steps {
		if s.before != nil {
			s.before()
		}
		for i := range 20 {
			// Only the call that fetched knows that an unknown key is unknown to the issuer too.
			if _, err := v.Verify(ctx, s.token); !errors.Is(err, s.err) && (i == 0 || !errors.Is(err, ErrUnavailable)) {
				t.Fatalf("%s: err %v, want %v", s.name, err, s.err)
			}
		}
		if got := fetches.Load(); got != s.want {
			t.Fatalf("%s: %d key-set fetches, want %d", s.name, got, s.want)
		}
	}
}

// TestKeySetWithoutKeys: an issuer that serves an empty set, or one with no usable key, does not
// take away the keys that work.
func TestKeySetWithoutKeys(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bodies := make(chan any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(<-bodies) }))
	defer srv.Close()
	set := &keySet{url: srv.URL, algs: []string{"RS256"}}
	bodies <- jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
	if _, err := set.fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]any{"empty": map[string]any{"keys": []any{}}, "encryption key only": map[string]any{"keys": []any{
		jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k2", Algorithm: "RSA-OAEP", Use: "enc"}}}, "no list": map[string]any{},
		"key for another algorithm": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k2", Algorithm: "PS512", Use: "sig"}}},
		"key of another type":       jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &ec.PublicKey, KeyID: "k2", Use: "sig"}}}} {
		set.failedAt = time.Time{}
		bodies <- body
		if _, err := set.fetch(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if !set.knows("k1") {
			t.Fatalf("%s: the working key is gone", name)
		}
	}
}

// TestDiscoveryTimeout: an issuer that accepts and never answers does not hold the first attempt forever.
func TestDiscoveryTimeout(t *testing.T) {
	previous := discoverTimeout
	discoverTimeout = 50 * time.Millisecond
	defer func() { discoverTimeout = previous }()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	if err := NewVerifier(config.OIDC{Issuer: srv.URL}).discover(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err %v, want a timeout", err)
	}
}

// TestFetchOutlivesRequest: a client that goes away while its token makes serve fetch the keys does
// not fail the fetch that other tokens wait for.
func TestFetchOutlivesRequest(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cancel()
		time.Sleep(50 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	}))
	defer srv.Close()
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	raw, _ := jwt.Signed(signer).Claims(map[string]any{}).Serialize()
	set := &keySet{url: srv.URL, algs: []string{"RS256"}, lifetime: context.Background()}
	if _, err := set.VerifySignature(ctx, raw); err != nil {
		t.Errorf("the fetch ended with its request: %v", err)
	}
	set = &keySet{url: srv.URL, algs: []string{"RS256"}, lifetime: ctx}
	if _, err := set.VerifySignature(context.Background(), raw); err == nil {
		t.Error("the fetch outlived serve")
	}
}

// TestRedirects: the issuer's documents are read only from the address that was checked.
func TestRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a redirect was followed") }))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer srv.Close()
	if err := NewVerifier(config.OIDC{Issuer: srv.URL}).discover(context.Background()); err == nil {
		t.Error("discovery accepted a redirect")
	}
	if _, err := (&keySet{url: srv.URL}).fetch(context.Background()); err == nil {
		t.Error("the key fetch accepted a redirect")
	}
}
