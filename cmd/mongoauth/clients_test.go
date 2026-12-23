package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LucStr/mongoauth/internal/mongotest"
)

const clientsDir = "../../internal/mongotest/clients"

// tool returns path, or skips the test when it is not installed; CI sets MONGOAUTH_TEST_CLIENTS so
// that a missing client fails there.
func tool(t *testing.T, path, hint string) string {
	t.Helper()
	if found, err := exec.LookPath(path); err == nil {
		abs, err := filepath.Abs(found)
		if err != nil {
			t.Fatal(err)
		}
		return abs
	}
	if os.Getenv("MONGOAUTH_TEST_CLIENTS") != "" {
		t.Fatalf("%s is missing: %s", path, hint)
	}
	t.Skipf("%s is missing: %s", path, hint)
	return ""
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = clientsDir
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// TestClients drives mongosh, PyMongo and the Node driver through connect and serve, and checks
// that each shows the reason of a refusal.
func TestClients(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	tok := shared.Issuer.Token(mongotest.Claims{Rows: everything()})
	uris := p.startConnect(t,
		listener{profile: "read", token: tok},
		listener{profile: "write:orders", token: tok},
		listener{profile: "write:orders", token: shared.Issuer.Token(mongotest.Claims{})},
		listener{profile: "read", status: "reconnect your account in Settings\n"},
		listener{profile: "read", token: shared.Issuer.Token(mongotest.Claims{User: "carol@example.com"})})
	const (
		read = iota
		write
		readOnlyToken
		noToken
		noBinding
	)
	script := map[string]string{
		"read":        `print(db.getSiblingDB("orders").items.find().toArray().length)`,
		"write":       `print(db.getSiblingDB("orders").mongosh.insertOne({by: "mongosh"}).acknowledged ? "acknowledged" : "lost")`,
		"transaction": `const s = db.getMongo().startSession(); s.withTransaction(() => { const c = s.getDatabase("orders").mongosh_tx; c.insertOne({n: 1}); c.insertOne({n: 2}) }); print("committed")`,
		"refused":     `print("not refused")`,
	}
	clients := []struct {
		name string
		run  func(t *testing.T, uri, action string) string
	}{
		{"mongosh", func(_ *testing.T, uri, action string) string {
			out, _ := shared.Mongosh(ctx, uri, script[action])
			return strings.TrimSpace(out)
		}},
		{"pymongo", func(t *testing.T, uri, action string) string {
			python := tool(t, clientsDir+"/.venv/bin/python", "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt")
			out, _ := run(ctx, python, "client.py", uri, action)
			return out
		}},
		{"node", func(t *testing.T, uri, action string) string {
			node := tool(t, "node", "install Node.js")
			if _, err := os.Stat(clientsDir + "/node_modules/mongodb"); err != nil {
				tool(t, "node_modules/mongodb", "npm ci")
			}
			out, _ := run(ctx, node, "client.mjs", uri, action)
			return out
		}},
	}
	tests := []struct {
		name, action string
		uri          int
		want         string
	}{
		{"read", "read", read, "3000"},
		{"write", "write", write, "acknowledged"},
		{"transaction", "transaction", write, "committed"},
		{"write on the read profile", "write", read, "not authorized on orders"},
		{"token without the write row", "refused", readOnlyToken, "mongoauth: no access to write:orders for alice@example.com: the token's authorization_details do not grant it"},
		{"no token", "refused", noToken, "mongoauth connect: reconnect your account in Settings"},
		{"no binding", "refused", noBinding, "mongoauth: no access to read for carol@example.com: no binding grants it. Ask the data team."},
	}
	for _, c := range clients {
		for _, tt := range tests {
			t.Run(c.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				if got := c.run(t, uris[tt.uri], tt.action); !strings.Contains(got, tt.want) {
					t.Errorf("got %q, want it to contain %q", got, tt.want)
				}
			})
		}
	}
}
