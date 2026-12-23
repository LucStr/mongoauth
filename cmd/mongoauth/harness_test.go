package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/connect"
	"github.com/LucStr/mongoauth/internal/mongotest"
	"github.com/LucStr/mongoauth/internal/proxy"
)

var shared *mongotest.Env

func TestMain(m *testing.M) {
	os.Exit(func() int {
		flag.Parse()
		// The default provider would later replay every stopped server's gauges into TestGauges.
		otel.SetMeterProvider(noop.NewMeterProvider())
		if testing.Short() {
			return m.Run()
		}
		dir, err := os.MkdirTemp("", "mongoauth")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		e, stop, err := mongotest.Start(dir)
		defer stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		shared = e
		return m.Run()
	}())
}

// rules: writers may write everything, readers read it, alice and bob are both writers.
const rules = `apiVersion: mongoauth.dev/v1alpha1
kind: MongoRole
metadata: {name: read}
spec: {rows: [{identifier: "*", actions: [read]}]}
---
apiVersion: mongoauth.dev/v1alpha1
kind: MongoRole
metadata: {name: write}
spec: {rows: [{identifier: "*", actions: [write]}]}
---
apiVersion: mongoauth.dev/v1alpha1
kind: MongoRoleBinding
metadata: {name: readers}
spec: {roleRef: {kind: MongoRole, name: read}, subjects: [{kind: Group, name: readers}]}
---
apiVersion: mongoauth.dev/v1alpha1
kind: MongoRoleBinding
metadata: {name: writers}
spec: {roleRef: {kind: MongoRole, name: write}, subjects: [{kind: User, name: alice@example.com}, {kind: User, name: bob@example.com}]}
`

// everything is a run token's rows: read all, write each served database.
func everything() []map[string]any {
	return []map[string]any{mongotest.Row("*", "read"), mongotest.Row("orders/*", "write"), mongotest.Row("catalog/*", "write")}
}

// auditLog collects serve's JSON log.
type auditLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *auditLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *auditLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// lines are the records with message msg.
func (l *auditLog) lines(msg string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(l.String(), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["msg"] == msg {
			out = append(out, rec)
		}
	}
	return out
}

// proxyUnderTest is a running serve.
type proxyUnderTest struct {
	addr, health string
	dir          string
	log          *auditLog
	stop         func() error
}

// startServe runs serve with fast timings and waits until it is ready unless change returns false.
func startServe(t *testing.T, change func(*config.Config, *proxy.Timing) (wait bool)) *proxyUnderTest {
	t.Helper()
	if shared == nil {
		t.Skip("needs Docker; skipped with -short")
	}
	p := &proxyUnderTest{dir: t.TempDir(), log: &auditLog{}, addr: freeAddr(t), health: freeAddr(t)}
	if err := os.Mkdir(filepath.Join(p.dir, "rbac"), 0o755); err != nil {
		t.Fatal(err)
	}
	p.write(t, "rbac/rules.yaml", rules)
	if err := shared.Credentials(filepath.Join(p.dir, "main.json"), nil); err != nil {
		t.Fatal(err)
	}
	path := p.write(t, "config.yaml", fmt.Sprintf(`listen: {http: %q, health: %q}
accessHelp: Ask the data team.
cliClientId: %s
tls: {certFile: %s, keyFile: %s}
oidc: {issuer: %s, audience: %s, allowedClients: [%s, %s]}
rbac: {dir: %s, reloadInterval: 200ms}
instances:
  - name: main
    uri: mongodb://%s
    caFile: %s
    credentialsFile: %s
`, p.addr, p.health, mongotest.CLIClient, shared.CertFile, shared.KeyFile, shared.Issuer.URL(), mongotest.Audience, mongotest.Client, mongotest.CLIClient,
		filepath.Join(p.dir, "rbac"), strings.Join(shared.Members, ","), shared.CertFile, filepath.Join(p.dir, "main.json")))
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	timing := proxy.DefaultTiming
	timing.PollInterval, timing.PollTimeout = 300*time.Millisecond, time.Second
	timing.CheckInterval, timing.CheckRetry = time.Second, 200*time.Millisecond
	wait := change == nil || change(cfg, &timing)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runServe(ctx, cfg, timing, slog.New(slog.NewJSONHandler(p.log, nil))) }()
	var once sync.Once
	var stopErr error
	p.stop = func() error {
		once.Do(func() { cancel(); stopErr = <-done })
		return stopErr
	}
	t.Cleanup(func() {
		if err := p.stop(); err != nil {
			t.Errorf("serve: %v", err)
		}
		if t.Failed() {
			t.Logf("serve log:\n%s", p.log)
		}
	})
	if wait {
		waitFor(t, 30*time.Second, "serve to be ready", func() bool { return p.readyz() == http.StatusOK })
	}
	return p
}

func (p *proxyUnderTest) write(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (p *proxyUnderTest) readyz() int {
	resp, err := http.Get("http://" + p.health + "/readyz")
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// get requests path from serve with tok and decodes the answer.
func (p *proxyUnderTest) get(t *testing.T, path, tok string, v any) (status int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://localhost:"+port(p.addr)+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", api.Protocol)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: shared.ClientTLS(), DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	return resp.StatusCode
}

// startConnect runs a connector to p with one listener per profile and token, and returns their URIs.
func (p *proxyUnderTest) startConnect(t *testing.T, listeners ...listener) []string {
	t.Helper()
	f := &connect.File{ServerCA: shared.CertFile, Environments: map[string]*connect.EnvConfig{}}
	dir := t.TempDir()
	var uris []string
	for i, l := range listeners {
		name := "env" + strconv.Itoa(i)
		tokenFile := filepath.Join(dir, name+".json")
		if l.token != "" {
			if err := os.WriteFile(tokenFile, []byte(`{"access_token":"`+l.token+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if l.status != "" {
			if err := os.WriteFile(filepath.Join(dir, name+".status"), []byte(l.status), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		server := l.server
		if server == "" {
			server = "https://localhost:" + port(p.addr)
		}
		f.Environments[name] = &connect.EnvConfig{Server: server, Token: connect.TokenConfig{File: tokenFile, Field: "access_token", StatusFile: filepath.Join(dir, name+".status")}}
		f.Listeners = append(f.Listeners, connect.Listener{Listen: freeAddr(t), Env: name, Profile: l.profile})
		uris = append(uris, f.Listeners[i].URI())
	}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runConnect(ctx, f, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("connect: %v", err)
		}
	})
	waitFor(t, 5*time.Second, "the connector to listen", func() bool {
		return !slices.ContainsFunc(f.Listeners, func(l connect.Listener) bool { return !dials(l.Listen) })
	})
	return uris
}

type listener struct{ profile, token, status, server string }

func client(t *testing.T, uri string, opts ...*options.ClientOptions) *mongo.Client {
	t.Helper()
	c, err := mongo.Connect(append([]*options.ClientOptions{options.Client().ApplyURI(uri)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.Disconnect(ctx)
	})
	return c
}

// node is the member a client's connection reaches, and whether that member is primary.
func node(ctx context.Context, c *mongo.Client) (me string, primary bool, err error) {
	var hello struct {
		Me      string
		Primary bool `bson:"isWritablePrimary"`
	}
	err = c.Database("admin").RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&hello)
	return hello.Me, hello.Primary, err
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}
