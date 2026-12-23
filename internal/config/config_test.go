package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const minimal = `tls: {certFile: a, keyFile: b}
oidc: {issuer: https://auth.example.com/, audience: https://mongodb.example.com, allowedClients: [example-agent]}
rbac: {dir: /rules}
instances: [{name: main, uri: "mongodb+srv://cluster.abc.example.com", credentialsFile: /missing}]
`

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDefaults pins the defaults a deployment relies on without setting them.
func TestDefaults(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Limits
	if c.Listen.HTTP != ":8443" || *c.Listen.Health != ":8080" || c.OIDC.DetailsType != "mongodb" || c.OIDC.UsernameClaim != "email" ||
		l.MaxConnectionsPerUser != 200 || time.Duration(l.MaxConnectionAge) != 12*time.Hour || time.Duration(l.PollInterval) != 5*time.Second ||
		time.Duration(l.PollTimeout) != 2*time.Second || time.Duration(l.MaxLag) != time.Minute || time.Duration(l.CheckInterval) != 10*time.Minute ||
		time.Duration(l.ProfileGrace) != 2*time.Minute || time.Duration(c.RBAC.ReloadInterval) != 10*time.Second {
		t.Errorf("defaults %+v", c)
	}
	if _, err := Load("../../examples/config.yaml"); err != nil {
		t.Fatalf("example: %v", err)
	}
	if off, err := Load(write(t, "listen: {health: \"\"}\n"+minimal)); err != nil || *off.Listen.Health != "" {
		t.Errorf("health cannot be switched off: %v", err)
	}
}

func TestValidate(t *testing.T) {
	uri := func(s string) string { return strings.Replace(minimal, "mongodb+srv://cluster.abc.example.com", s, 1) }
	tests := []struct {
		name, yaml, err string
	}{
		{"unknown key", minimal + "scopes: []\n", "unknown field"},
		{"no allowed client", strings.Replace(minimal, "[example-agent]", "[]", 1), "oidc.allowedClients"},
		{"an empty allowed client", strings.Replace(minimal, "[example-agent]", "[example-agent, '']", 1), "without empty entries"},
		{"plain http issuer", strings.Replace(minimal, "https://auth", "http://auth", 1), "oidc.issuer: http://auth.example.com must use https"},
		{"issuer on this machine", strings.Replace(minimal, "https://auth.example.com/", "http://127.0.0.1:8000", 1), ""},
		{"a key of chauth's that has no meaning here", strings.Replace(minimal, "allowedClients:", "requireDetailsClients: [a], allowedClients:", 1), "unknown field"},
		{"cli client that is not allowed", minimal + "cliClientId: other\n", "must be listed in oidc.allowedClients"},
		{"two instances", strings.Replace(minimal, "instances: [", "instances: [{name: b}, ", 1), "exactly one entry"},
		{"negative duration", minimal + "limits: {maxLag: -1s}\n", "limits.maxLag must be positive"},
		{"host list", uri("mongodb://a:27017,b:27017"), ""},
		{"host list with TLS spelled out", uri("mongodb://a:27017/?tls=true"), ""},
		{"no port", uri("mongodb://a,b:27017"), "list of host:port"},
		{"SRV with a port", uri("mongodb+srv://cluster.abc.example.com:27017"), "without a port"},
		{"SRV with two labels", uri("mongodb+srv://example.com"), "three labels"},
		{"options", uri("mongodb://a:1/?tls=false"), "TLS is always on"},
		{"another scheme", uri("https://a.b.example.com"), "must start with"},
		{"a password", uri("mongodb://me:s3cret@a:1"), "must hold no user or password"},
	}
	for _, tt := range tests {
		_, err := Load(write(t, tt.yaml))
		if (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: err %v, want %q", tt.name, err, tt.err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error repeats the password", tt.name)
		}
	}
}

func TestReadUpstream(t *testing.T) {
	tests := []struct {
		name, json, err string
	}{
		{"complete", `{"databases":["orders"],"users":{"read":{"username":"r","password":"s3cret"},"write:orders":{"username":"w","password":"s3cret"}}}`, ""},
		{"a missing login is that profile's problem", `{"databases":["orders"],"users":{"read":{"username":"r","password":"s3cret"}}}`, ""},
		{"no databases", `{"users":{}}`, "must list the databases"},
		{"twice", `{"databases":["orders","orders"]}`, "databases[1] is not a unique"},
		{"bad name", `{"databases":["a/b"]}`, "databases[0] is not a unique"},
		{"admin", `{"databases":["admin"]}`, "admin cannot be served"},
		{"not JSON", `s3cret`, "not the expected JSON"},
	}
	for _, tt := range tests {
		u, err := ReadUpstream(write(t, tt.json))
		if (err == nil) != (tt.err == "") || err != nil && (!strings.Contains(err.Error(), tt.err) || strings.Contains(err.Error(), "s3cret")) {
			t.Errorf("%s: err %v, want %q", tt.name, err, tt.err)
		}
		if err == nil && (!slices.Equal(u.Databases, []string{"orders"}) || u.Users["read"].Username != "r") {
			t.Errorf("%s: %v", tt.name, u.Databases)
		}
	}
}
