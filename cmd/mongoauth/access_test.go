package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/mongotest"
	"github.com/LucStr/mongoauth/internal/proxy"
)

// TestDecisions: what each token may open, by profile list and by the answer of /v1/connect.
func TestDecisions(t *testing.T) {
	p := startServe(t, nil)
	row := mongotest.Row
	carol := "carol@example.com" // named by no binding
	tests := []struct {
		name     string
		claims   mongotest.Claims
		profiles []string // nil: /v1/access refuses the token itself
		connect  string
		status   int
		reason   string
	}{
		{"read", mongotest.Claims{}, []string{"read"}, "read", 101, ""},
		{"a run token", mongotest.Claims{Rows: everything()}, []string{"read", "write:catalog", "write:orders"}, "write:orders", 101, ""},
		{"write everywhere reads too", mongotest.Claims{Rows: []map[string]any{row("*", "write")}}, []string{"read", "write:catalog", "write:orders"}, "read", 101, ""},
		{"only one database", mongotest.Claims{Rows: []map[string]any{row("orders/*", "write")}}, []string{"write:orders"}, "read", 403, "the token's authorization_details do not grant it"},
		{"another database", mongotest.Claims{Rows: []map[string]any{row("orders/*", "write")}}, []string{"write:orders"}, "write:catalog", 403, "do not grant it"},
		{"a collection", mongotest.Claims{Rows: []map[string]any{row("orders/items", "write")}}, []string{}, "write:orders", 403, "orders/items [read,append,modify,remove]: mongoauth can enforce only"},
		{"one verb", mongotest.Claims{Rows: []map[string]any{row("orders/*", "append")}}, []string{}, "write:orders", 403, "orders/* [append]: mongoauth can enforce only"},
		{"reading one database", mongotest.Claims{Rows: []map[string]any{row("orders/*", "read")}}, []string{}, "read", 403, "orders/* [read]: mongoauth can enforce only"},
		{"a more specific row takes reading away", mongotest.Claims{Rows: []map[string]any{row("*", "read"), row("orders/secret")}}, []string{}, "read", 403, "orders/secret []: mongoauth can enforce only"},
		{"a more specific row takes writing away", mongotest.Claims{Rows: []map[string]any{row("*", "read"), row("orders/*", "write"), row("orders/items", "read")}}, []string{"read"}, "write:orders", 403, "orders/items"},
		{"empty details", mongotest.Claims{Rows: []map[string]any{}}, []string{}, "read", 403, "do not grant it"},
		{"no details", mongotest.Claims{NoRows: true}, nil, "read", 401, "it has no authorization_details claim"},

		{"no binding, no groups claim", mongotest.Claims{User: carol}, []string{}, "read", 403, "no access to read for carol@example.com: no binding grants it. Ask the data team."},
		{"no binding, empty groups claim", mongotest.Claims{User: carol, Groups: []string{}}, []string{}, "read", 403, "no binding grants it"},
		{"no binding, foreign group", mongotest.Claims{User: carol, Groups: []string{"guests"}}, []string{}, "read", 403, "no binding grants it"},
		{"a group binding", mongotest.Claims{User: carol, Groups: []string{"readers"}}, []string{"read"}, "read", 101, ""},
		{"a reader's write token", mongotest.Claims{User: carol, Groups: []string{"readers"}, Rows: everything()}, []string{"read"}, "write:orders", 403, "no binding grants it"},

		{"expired", mongotest.Claims{Expiry: time.Now().Add(-time.Minute)}, nil, "read", 401, "token expired"},
		{"another audience", mongotest.Claims{Audience: "https://other.example.com"}, nil, "read", 401, "wrong audience"},
		{"another client", mongotest.Claims{Client: "stranger"}, nil, "read", 401, "client \"stranger\" is not allowed"},
		{"a location that is not ours", mongotest.Claims{Rows: []map[string]any{{"type": "mongodb", "locations": []string{"https://other.example.com"}, "identifier": "*", "actions": []string{"read"}}}}, nil, "read", 401, "wrong location"},
		{"rows of another type only", mongotest.Claims{Rows: []map[string]any{{"type": "postgres", "locations": []string{"x"}, "identifier": "*", "actions": []string{"write"}}}}, []string{}, "read", 403, "do not grant it"},

		{"a database that is not served", mongotest.Claims{Rows: []map[string]any{row("*", "write")}}, []string{"read", "write:catalog", "write:orders"}, "write:" + mongotest.Hidden, 400, "database hidden is not served; served are catalog, orders"},
		{"a bad profile", mongotest.Claims{}, []string{"read"}, "write", 400, `profile "write" must be read or write:<database>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok := shared.Issuer.Token(tt.claims)
			var raw json.RawMessage
			status := p.get(t, api.AccessPath, tok, &raw)
			if tt.profiles == nil {
				if status != http.StatusUnauthorized {
					t.Errorf("access: %d, want 401", status)
				}
			} else {
				want, _ := json.Marshal(map[string]any{"profiles": tt.profiles})
				if status != http.StatusOK || string(raw) != string(want) {
					t.Errorf("access: %d %s, want %s", status, raw, want)
				}
			}
			path := api.ConnectPath + "?profile=" + url.QueryEscape(tt.connect)
			if tt.status == http.StatusSwitchingProtocols {
				if status := p.get(t, path, tok, nil); status != tt.status {
					t.Errorf("connect: %d, want %d", status, tt.status)
				}
				return
			}
			var refused api.Error
			if status := p.get(t, path, tok, &refused); status != tt.status || !strings.HasPrefix(refused.Error, "mongoauth: ") || !strings.Contains(refused.Error, tt.reason) {
				t.Errorf("connect: %d %q, want %d %q", status, refused.Error, tt.status, tt.reason)
			}
		})
	}
	var refused api.Error
	if status := p.get(t, api.ConnectPath+"?profile=read", "", &refused); status != http.StatusUnauthorized {
		t.Errorf("no token: %d %s", status, refused.Error)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://localhost:"+port(p.addr)+api.ConnectPath+"?profile=read", nil)
	req.Header.Set("Authorization", "Bearer "+shared.Issuer.Token(mongotest.Claims{}))
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: shared.ClientTLS()}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired || resp.Header.Get("Upgrade") != api.Protocol {
		t.Errorf("without the upgrade headers: %d, Upgrade %q", resp.StatusCode, resp.Header.Get("Upgrade"))
	}
	if status := p.get(t, "/metrics", "", &refused); status != http.StatusNotFound || refused.Error == "" {
		t.Errorf("unknown path: %d %q", status, refused.Error)
	}
	if status := p.get(t, "/ping", "", nil); status != http.StatusOK {
		t.Errorf("ping: %d", status)
	}
	var d map[string]any
	p.get(t, api.DiscoveryPath, "", &d)
	want := map[string]any{"url": "https://localhost:" + port(p.addr), "issuer": shared.Issuer.URL(), "audience": mongotest.Audience, "details_type": "mongodb",
		"cli_client_id": mongotest.CLIClient, "databases": []any{"catalog", "orders"}, "access_help": "Ask the data team."}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("discovery %v, want %v", d, want)
	}
}

// TestProfilesReachOnlyTheirDatabase tries to read and write every database through every profile.
func TestProfilesReachOnlyTheirDatabase(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	tok := shared.Issuer.Token(mongotest.Claims{Rows: everything()})
	profiles := []string{"read", "write:catalog", "write:orders"}
	var listeners []listener
	for _, profile := range profiles {
		listeners = append(listeners, listener{profile: profile, token: tok})
	}
	uris := p.startConnect(t, listeners...)
	for i, profile := range profiles {
		c := client(t, uris[i])
		for _, db := range []string{"catalog", "orders", mongotest.Hidden, "admin"} {
			coll := "items"
			if db == "admin" {
				coll = "system.users"
			}
			err := c.Database(db).Collection(coll).FindOne(ctx, bson.D{}).Err()
			mayRead := profile == "read" && slices.Contains(mongotest.Databases, db) || profile == "write:"+db
			if (err == nil) != mayRead || err != nil && !strings.Contains(err.Error(), "not authorized") {
				t.Errorf("%s reads %s: %v, want allowed %v", profile, db, err, mayRead)
			}
			_, err = c.Database(db).Collection("written").InsertOne(ctx, bson.D{})
			if mayWrite := profile == "write:"+db; (err == nil) != mayWrite || err != nil && !strings.Contains(err.Error(), "not authorized") {
				t.Errorf("%s writes %s: %v, want allowed %v", profile, db, err, mayWrite)
			}
		}
		if i > 0 {
			db := c.Database(strings.TrimPrefix(profile, "write:"))
			for _, cmd := range []bson.D{{{Key: "drop", Value: "written"}}, {{Key: "createIndexes", Value: "written"}, {Key: "indexes", Value: bson.A{bson.D{{Key: "key", Value: bson.D{{Key: "a", Value: 1}}}, {Key: "name", Value: "a"}}}}}} {
				if err := db.RunCommand(ctx, cmd).Err(); err == nil || !strings.Contains(err.Error(), "not authorized") {
					t.Errorf("%s runs %s: %v, want not authorized", profile, cmd[0].Key, err)
				}
			}
		}
	}
}

// TestTwoHolders: two people on one profile are told apart in mongod's own view and in the audit
// log, each has a connection limit of their own, and no secret is logged.
func TestTwoHolders(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool { c.Limits.MaxConnectionsPerUser = 8; return true })
	tokens := []string{shared.Issuer.Token(mongotest.Claims{User: "alice@example.com"}), shared.Issuer.Token(mongotest.Claims{User: "bob@example.com"})}
	uris := p.startConnect(t, listener{profile: "read", token: tokens[0]}, listener{profile: "read", token: tokens[1]})
	for i, uri := range uris {
		c := client(t, uri, options.Client().SetAppName("report"+string(rune('1'+i))))
		if err := c.Database("orders").Collection("items").FindOne(ctx, bson.D{}).Err(); err != nil {
			t.Fatal(err)
		}
		at, _, err := node(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		direct, err := shared.Direct(at)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = direct.Disconnect(context.Background()) }()
		want := []string{"alice@example.com/report1", "bob@example.com/report2"}[i]
		cur, err := direct.Database("admin").Aggregate(ctx, bson.A{
			bson.D{{Key: "$currentOp", Value: bson.D{{Key: "allUsers", Value: true}, {Key: "idleConnections", Value: true}}}},
			bson.D{{Key: "$match", Value: bson.D{{Key: "appName", Value: want}, {Key: "effectiveUsers.user", Value: "mongoauth-read"}}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var ops []struct {
			ConnectionID int64 `bson:"connectionId"`
		}
		if err := cur.All(ctx, &ops); err != nil || len(ops) == 0 {
			t.Fatalf("mongod shows no connection of %s: %v", want, err)
		}
		user, _, _ := strings.Cut(want, "/")
		if !slices.ContainsFunc(p.log.lines("connect"), func(l map[string]any) bool {
			return l["user"] == user && l["profile"] == "read" && l["node"] == at && l["decision"] == "allow" &&
				slices.ContainsFunc(ops, func(op struct {
					ConnectionID int64 `bson:"connectionId"`
				}) bool {
					return float64(op.ConnectionID) == l["upstream_connection_id"]
				})
		}) {
			t.Errorf("no connect line names %s with mongod's connection id", user)
		}
	}
	// alice's limit counts upgraded connections and leaves bob alone.
	var open []*rawClient
	var refused int
	for range 10 {
		c, status, _ := dialServe(t, p, "read", tokens[0])
		if status == http.StatusTooManyRequests {
			refused++
			continue
		}
		open = append(open, c)
	}
	if refused == 0 {
		t.Error("alice opened more connections than her limit")
	}
	if _, status, _ := dialServe(t, p, "read", tokens[1]); status != http.StatusSwitchingProtocols {
		t.Errorf("bob got %d while alice was at her limit", status)
	}
	for _, c := range open {
		c.Close()
	}
	waitFor(t, 5*time.Second, "alice's closed connections to be released", func() bool {
		c, status, _ := dialServe(t, p, "read", tokens[0])
		if c != nil {
			c.Close()
		}
		return status == http.StatusSwitchingProtocols
	})
	if err := p.stop(); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{tokens[0], tokens[1], "example-read-password", "example-write-orders-password", "biws", "items"} {
		if strings.Contains(p.log.String(), secret) {
			t.Errorf("the log contains %.20q", secret)
		}
	}
	for _, d := range p.log.lines("disconnect") {
		if d["user"] == "" || d["node"] == "" || d["reason"] == "" || d["bytes_out"] == nil || d["duration_ms"] == nil {
			t.Errorf("incomplete disconnect line %v", d)
		}
	}
}
