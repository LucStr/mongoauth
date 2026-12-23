package main

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/mongotest"
	"github.com/LucStr/mongoauth/internal/proxy"
)

// profiles are the profiles a run token may open now, asked one database at a time.
func (p *proxyUnderTest) profiles(t *testing.T) string {
	t.Helper()
	var open []string
	for profile, row := range map[string]map[string]any{"read": mongotest.Row("*", "read"),
		"write:catalog": mongotest.Row("catalog/*", "write"), "write:orders": mongotest.Row("orders/*", "write")} {
		var body json.RawMessage
		tok := shared.Issuer.Token(mongotest.Claims{Rows: []map[string]any{row}})
		status := p.get(t, api.AccessPath, tok, &body)
		if status == http.StatusOK && string(body) == `{"profiles":["`+profile+`"]}` {
			open = append(open, profile)
		} else if status != http.StatusServiceUnavailable && string(body) != `{"profiles":[]}` {
			t.Errorf("%s: %d %s", profile, status, body)
		}
	}
	slices.Sort(open)
	return strings.Join(open, " ")
}

// TestReadiness: a bad login keeps a new process unready; after the grace it serves without that
// profile, opens it once the login is right, and never turns ready while no profile works.
func TestReadiness(t *testing.T) {
	if shared == nil {
		t.Skip("needs Docker; skipped with -short")
	}
	ctx := testContext(t)
	admin := func(t *testing.T, cmds ...bson.D) {
		t.Helper()
		for _, cmd := range cmds {
			if err := shared.Admin(ctx, cmd); err != nil {
				t.Fatal(err)
			}
		}
		if err := shared.Synced(ctx); err != nil {
			t.Fatal(err)
		}
	}
	password := func(pwd string) bson.D {
		return bson.D{{Key: "updateUser", Value: "mongoauth-write-orders"}, {Key: "pwd", Value: pwd}, {Key: "mechanisms", Value: bson.A{"SCRAM-SHA-256"}}}
	}
	roles := func(user string, roles ...any) bson.D {
		return bson.D{{Key: "updateUser", Value: user}, {Key: "roles", Value: bson.A(roles)}}
	}
	on := func(role, db string) bson.D { return bson.D{{Key: "role", Value: role}, {Key: "db", Value: db}} }
	reader := []any{on("read", "catalog"), on("read", "orders")}
	actions := func(list ...string) bson.D {
		return bson.D{{Key: "updateRole", Value: "mongoauthWrite-orders"}, {Key: "privileges", Value: bson.A{bson.D{
			{Key: "resource", Value: bson.D{{Key: "db", Value: "orders"}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: list}}}}}
	}
	exact := []string{"find", "insert", "update", "remove", "listCollections", "listIndexes"}
	const all, noReader, noWriter = "read write:catalog write:orders", "write:catalog write:orders", "read write:catalog"
	tests := []struct {
		name       string
		break_     bson.D
		fix        bson.D
		open, says string
	}{
		{"wrong password", password("another"), password("example-write-orders-password"), noWriter, "saslContinue failed with MongoDB error code 18"},
		{"reader with one more role", roles("mongoauth-read", append(slices.Clone(reader), on("clusterMonitor", "admin"))...), roles("mongoauth-read", reader...), noReader, "too much: clusterMonitor on admin"},
		{"writer with one more action", actions(append(slices.Clone(exact), "dropCollection")...), actions(exact...), noWriter, "too much: dropCollection"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			admin(t, tt.break_)
			fixed := false
			defer func() {
				if !fixed {
					admin(t, tt.fix)
				}
			}()
			const grace = 4 * time.Second
			start := time.Now()
			p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool { tm.ProfileGrace = grace; return false })
			waitFor(t, 3*time.Second, "the good profiles", func() bool { return dials(p.addr) && p.profiles(t) == tt.open })
			if code := p.readyz(); code != http.StatusServiceUnavailable || time.Since(start) >= grace {
				t.Fatalf("readyz %d after %v, want 503 within the grace", code, time.Since(start))
			}
			waitFor(t, 2*grace, "readiness after the grace", func() bool { return p.readyz() == http.StatusOK })
			if got := p.profiles(t); got != tt.open {
				t.Errorf("open profiles %q, want %q", got, tt.open)
			}
			if !strings.Contains(p.log.String(), tt.says) {
				t.Errorf("the log does not say %q", tt.says)
			}
			admin(t, tt.fix)
			fixed = true
			waitFor(t, 10*time.Second, "the fixed profile to open", func() bool { return p.profiles(t) == all })
		})
	}
	t.Run("no profile works", func(t *testing.T) {
		p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool {
			tm.ProfileGrace = time.Second
			if err := shared.Credentials(c.Instances[0].CredentialsFile, func(users map[string]map[string]string) {
				for name, u := range users {
					if u["password"] = "wrong"; name == "read" {
						delete(users, name)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			return false
		})
		time.Sleep(3 * time.Second)
		if code := p.readyz(); code != http.StatusServiceUnavailable {
			t.Errorf("readyz %d, want 503", code)
		}
	})
	t.Run("a profile breaks while serving", func(t *testing.T) {
		p := startServe(t, nil)
		tok := shared.Issuer.Token(mongotest.Claims{Rows: everything()})
		open := map[string]*rawClient{}
		for _, profile := range []string{"write:orders", "read"} {
			c, _, _ := dialServe(t, p, profile, tok)
			_, _ = c.Write(opMsg(1, bson.D{{Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}}))
			if _, err := c.answer(1); err != nil {
				t.Fatal(err)
			}
			open[profile] = c
		}
		stuckClient(t, p, "write:orders", tok)
		admin(t, password("another"))
		defer admin(t, password("example-write-orders-password"))
		waitFor(t, 10*time.Second, "the profile to be refused", func() bool { return p.profiles(t) == noWriter })
		var refused api.Error
		if status := p.get(t, api.ConnectPath+"?profile=write:orders", shared.Issuer.Token(mongotest.Claims{Rows: everything()}), &refused); status != http.StatusServiceUnavailable || !strings.Contains(refused.Error, "has not passed its check") {
			t.Errorf("%d %q", status, refused.Error)
		}
		if _, err := open["write:orders"].answer(2); err == nil || strings.Contains(err.Error(), "timeout") {
			t.Errorf("the failed profile's open connection: %v, want it cut", err)
		}
		// Both, although the second one's client takes no bytes and serve is stuck writing to it.
		waitFor(t, 2*time.Second, "both connections to be logged as cut by the check", func() bool {
			n := 0
			for _, d := range p.log.lines("disconnect") {
				if d["profile"] == "write:orders" && d["reason"] == "the profile failed its check" {
					n++
				}
			}
			return n == 2
		})
		_, _ = open["read"].Write(opMsg(3, bson.D{{Key: "ping", Value: 1}, {Key: "$db", Value: "admin"}}))
		if _, err := open["read"].answer(3); err != nil {
			t.Errorf("another profile's connection: %v", err)
		}
		if strings.Contains(p.log.String(), "Authentication failed") {
			t.Error("the server's error text is in the log")
		}
		if code := p.readyz(); code != http.StatusOK {
			t.Errorf("readyz %d, want a running process to stay ready", code)
		}
	})
}

// TestTemporaryRefusals: clients take 400, 401, 403 and 404 as final, so a state of serve that passes by
// itself is a 503.
func TestTemporaryRefusals(t *testing.T) {
	tests := []struct {
		name   string
		change func(*config.Config)
		reason string
		logged string // the cause, for the operator
	}{
		{"keys not loaded", func(c *config.Config) { c.OIDC.Issuer = "http://" + freeAddr(t) }, "signing keys are not available", "oidc issuer not ready"},
		{"rules not loaded", func(c *config.Config) { c.RBAC.Dir = "/nonexistent" }, "access rules are not loaded", "/nonexistent"},
		{"profile not checked", func(c *config.Config) { c.Instances[0].URI = "mongodb://" + freeAddr(t) }, "profile read is not available", "connection refused"},
		{"member not trusted", func(c *config.Config) {
			other, _, err := mongotest.WriteCert(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			c.Instances[0].CAFile = other
		}, "profile read is not available", "x509: certificate signed by unknown authority"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool { tt.change(c); return false })
			waitFor(t, 5*time.Second, "serve to listen", func() bool { return dials(p.addr) })
			time.Sleep(500 * time.Millisecond)
			for _, path := range []string{api.AccessPath, api.ConnectPath + "?profile=read"} {
				var refused api.Error
				if status := p.get(t, path, shared.Issuer.Token(mongotest.Claims{}), &refused); status != http.StatusServiceUnavailable || !strings.Contains(refused.Error, tt.reason) {
					t.Errorf("%s: %d %q, want 503 %q", path, status, refused.Error, tt.reason)
				}
			}
			if code := p.readyz(); code != http.StatusServiceUnavailable {
				t.Errorf("readyz %d, want 503", code)
			}
			if !strings.Contains(p.log.String(), tt.logged) {
				t.Errorf("the log does not say %q", tt.logged)
			}
		})
	}
}

// TestRules: a revoked binding stops new connections, a rejected change keeps the old rules, and a
// rule for a database that is not served is rejected here though lint cannot see it.
func TestRules(t *testing.T) {
	p := startServe(t, nil)
	unserved := "---\napiVersion: mongoauth.dev/v1alpha1\nkind: MongoRole\nmetadata: {name: hidden}\nspec: {rows: [{identifier: hidden/*, actions: [write]}]}\n"
	path := p.write(t, "rbac/rules.yaml", rules+unserved)
	if code := lint([]string{path[:strings.LastIndex(path, "/")]}); code != 0 {
		t.Errorf("lint: %d", code)
	}
	waitFor(t, 5*time.Second, "the rejection", func() bool {
		return strings.Contains(p.log.String(), "row hidden/* names a database that is not served")
	})
	if got := p.profiles(t); got != "read write:catalog write:orders" {
		t.Errorf("after a rejected change: %q", got)
	}
	p.write(t, "rbac/rules.yaml", strings.Replace(rules, "alice@example.com", "zoe@example.com", 1))
	waitFor(t, 5*time.Second, "the revoke", func() bool { return p.profiles(t) == "" })
}

// TestGauges: alerts read these names and also alert when a gauge stops arriving, so each is there
// in every collection, from the start and with its healthy value.
func TestGauges(t *testing.T) {
	previous := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	defer otel.SetMeterProvider(previous)
	collect := func() map[string]int64 {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		out := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				g, ok := m.Data.(metricdata.Gauge[int64])
				if !ok {
					t.Errorf("%s is a %T, not a gauge", m.Name, m.Data)
				}
				for _, dp := range g.DataPoints {
					name := m.Name
					if v, ok := dp.Attributes.Value("mongoauth.profile"); ok {
						name += " " + v.AsString()
					}
					out[name] = dp.Value
				}
			}
		}
		return out
	}
	p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool {
		c.Instances[0].URI = "mongodb://" + freeAddr(t) // nothing listens there
		return false
	})
	unhealthy := map[string]int64{"mongoauth.rbac.rejected": 0, "mongoauth.secondary.healthy": 0,
		"mongoauth.profile.ok read": 0, "mongoauth.profile.ok write:catalog": 0, "mongoauth.profile.ok write:orders": 0}
	waitFor(t, 5*time.Second, "the rules", func() bool { return len(p.log.lines("access rules loaded")) > 0 })
	var refused api.Error
	if status := p.get(t, api.AccessPath, shared.Issuer.Token(mongotest.Claims{}), &refused); status != http.StatusServiceUnavailable || refused.Error == "" {
		t.Errorf("access without a member: %d %q, want 503", status, refused.Error)
	}
	if got := collect(); !maps.Equal(got, unhealthy) {
		t.Errorf("before anything works: %v, want %v", got, unhealthy)
	}
	if err := p.stop(); err != nil {
		t.Fatal(err)
	}

	reader = sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	p = startServe(t, nil)
	healthy := map[string]int64{"mongoauth.rbac.rejected": 0, "mongoauth.secondary.healthy": 1,
		"mongoauth.profile.ok read": 1, "mongoauth.profile.ok write:catalog": 1, "mongoauth.profile.ok write:orders": 1}
	for i := range 3 {
		if got := collect(); !maps.Equal(got, healthy) {
			t.Errorf("collection %d while nothing changes: %v, want %v", i+1, got, healthy)
		}
	}
	p.write(t, "rbac/rules.yaml", "nonsense")
	waitFor(t, 5*time.Second, "the rejected gauge", func() bool { return collect()["mongoauth.rbac.rejected"] == 1 })
}

// stuckClient opens a connection, asks for more than the sockets' buffers hold and reads none of it.
func stuckClient(t *testing.T, p *proxyUnderTest, profile, tok string) {
	t.Helper()
	c, status, body := dialServe(t, p, profile, tok)
	if c == nil {
		t.Fatal(status, body)
	}
	_, _ = c.Write(opMsg(1, bson.D{{Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}}))
	if _, err := c.answer(1); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		_, _ = c.Write(opMsg(uint32(i+2), bson.D{{Key: "find", Value: "items"}, {Key: "batchSize", Value: mongotest.Documents},
			{Key: "$db", Value: "orders"}, {Key: "$readPreference", Value: bson.D{{Key: "mode", Value: "primaryPreferred"}}}}))
	}
	time.Sleep(500 * time.Millisecond)
}

// TestShutdown: serve ends quickly with upgraded connections open, in use, before their first
// message, and with a client that takes no bytes.
func TestShutdown(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	tok := shared.Issuer.Token(mongotest.Claims{})
	uri := p.startConnect(t, listener{profile: "read", token: tok})[0]
	c := client(t, uri)
	cur, err := c.Database("orders").Collection("items").Find(ctx, bson.D{})
	if err != nil || !cur.Next(ctx) {
		t.Fatal(err)
	}
	silent, _, _ := dialServe(t, p, "read", tok)
	stuckClient(t, p, "read", tok)
	start := time.Now()
	if err := p.stop(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("shutdown took %v", took)
	}
	_ = silent.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("the silent connection is still open: %v", err)
	}
	// serve has returned, so every record is written.
	// More than a megabyte sent: the stuck client was served documents, not small refusals.
	if !slices.ContainsFunc(p.log.lines("disconnect"), func(d map[string]any) bool {
		return d["reason"] == "shutdown" && d["bytes_out"].(float64) > 1<<20
	}) {
		t.Error("no connection that was blocked in a write was logged as cut by the shutdown")
	}
}
