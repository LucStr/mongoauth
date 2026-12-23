package mongotest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	Audience = "https://mongodb.example.com"
	// User is the token default; Client is the default client_id and CLIClient the other allowed one.
	User      = "alice@example.com"
	Client    = "example-agent"
	CLIClient = "example-cli"
)

// Row is one authorization_details row for Audience.
func Row(identifier string, actions ...string) map[string]any {
	return map[string]any{"type": "mongodb", "locations": []string{Audience}, "identifier": identifier, "actions": append([]string{}, actions...)}
}

// Claims are a token's contents; the zero value is a valid token of User that reads everything.
type Claims struct {
	User, Client, Audience string
	// Groups nil leaves the claim out.
	Groups []string
	// Expiry defaults to 15 minutes from now.
	Expiry time.Time
	// Rows nil is read on *; NoRows leaves the claim out.
	Rows   []map[string]any
	NoRows bool
}

// Issuer is an OIDC issuer with one signing key.
type Issuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func NewIssuer() *Issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	is := &Issuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": is.srv.URL, "jwks_uri": is.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	is.srv = httptest.NewServer(mux)
	return is
}

func (is *Issuer) URL() string { return is.srv.URL }

func (is *Issuer) Close() { is.srv.Close() }

func (is *Issuer) Token(c Claims) string {
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	if c.Expiry.IsZero() {
		c.Expiry = time.Now().Add(15 * time.Minute)
	}
	if c.Rows == nil {
		c.Rows = []map[string]any{Row("*", "read")}
	}
	user := or(c.User, User)
	claims := map[string]any{"iss": is.srv.URL, "sub": "sub-" + user, "aud": or(c.Audience, Audience), "client_id": or(c.Client, Client),
		"exp": c.Expiry.Unix(), "iat": time.Now().Add(-time.Hour).Unix(), "email": user}
	if c.Groups != nil {
		claims["groups"] = c.Groups
	}
	if !c.NoRows {
		claims["authorization_details"] = c.Rows
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: is.key, KeyID: "k1"}}, nil)
	if err != nil {
		panic(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		panic(err)
	}
	return raw
}
