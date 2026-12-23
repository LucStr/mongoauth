package main

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/connect"
)

// TestEnvCommands: env add writes a valid browser environment from discovery, a re-add forgets the
// stored login of the old grant, and env remove drops the environment, its listener and its login.
func TestEnvCommands(t *testing.T) {
	serve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != api.DiscoveryPath {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"url":"https://m","issuer":"https://auth.example.com/","audience":"https://mongodb.example.com","details_type":"mongodb","cli_client_id":"cli","databases":["orders"]}`)
	}))
	defer serve.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serve.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "mongoauth", "connect.yaml")
	t.Chdir(dir)
	prev := keychain
	t.Cleanup(func() { keychain = prev })
	store := memStore{}
	keychain = store
	host := strings.TrimPrefix(serve.URL, "https://")
	key := connect.KeychainKey("prod", connect.TokenConfig{Issuer: "https://auth.example.com/", ClientID: "cli"})

	steps := []struct {
		args    []string
		err     string
		envs    int
		listen  string
		forgets bool
	}{
		{[]string{"add", "prod", host, "--ca", "ca.pem", "--no-login", "--config", cfg}, "", 1, "127.0.0.1:27117", false},
		{[]string{"add", "prod", host, "--listen", "127.0.0.1:4000", "--ca", ca, "--no-login", "--config", cfg}, "", 1, "127.0.0.1:4000", true},
		{[]string{"add", "bad/name", host, "--ca", ca, "--no-login", "--config", cfg}, "must be non-empty without '/'", 1, "127.0.0.1:4000", false},
		{[]string{"list", "--config", cfg}, "", 1, "127.0.0.1:4000", false},
		{[]string{"remove", "test", "--config", cfg}, "environments: prod", 1, "127.0.0.1:4000", false},
		{[]string{"remove", "prod", "--config", cfg}, "", 0, "", true},
	}
	for _, s := range steps {
		store[key] = "refresh"
		err := envCmd(s.args)
		if (err == nil) != (s.err == "") || err != nil && !strings.Contains(err.Error(), s.err) {
			t.Fatalf("%v: err %v, want %q", s.args, err, s.err)
		}
		f, err := connect.LoadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Environments) != s.envs {
			t.Fatalf("%v: %d environments, want %d", s.args, len(f.Environments), s.envs)
		}
		if _, stored := store[key]; stored == s.forgets {
			t.Errorf("%v: stored login kept %v", s.args, stored)
		}
		if s.envs == 1 {
			if err := f.Validate(); err != nil {
				t.Fatalf("%v: %v", s.args, err)
			}
			if e := f.Environments["prod"]; e.Server != serve.URL || e.ServerCA != ca || len(f.Listeners) != 1 || f.Listeners[0].Listen != s.listen {
				t.Errorf("%v: %+v", s.args, e)
			}
		}
	}
}

type memStore map[string]string

func (m memStore) Get(k string) (string, error) { return m[k], nil }
func (m memStore) Set(k, v string) error        { m[k] = v; return nil }
func (m memStore) Delete(k string) error        { delete(m, k); return nil }
