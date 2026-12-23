package upstream

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/rbac"
	"github.com/LucStr/mongoauth/internal/topology"
	"github.com/LucStr/mongoauth/internal/wire"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		seeds   config.Seeds
		records []*net.SRV
		lookup  error
		want    []string
		err     string
	}{
		{"private endpoint: one host, several ports", config.Seeds{SRV: "cluster-pl-0.abc.example.com"},
			[]*net.SRV{{Target: "pl-0-region.abc.example.com.", Port: 1024}, {Target: "PL-0-region.abc.example.com.", Port: 1025}},
			nil, []string{"pl-0-region.abc.example.com:1024", "pl-0-region.abc.example.com:1025"}, ""},
		{"a target outside the domain", config.Seeds{SRV: "cluster.abc.example.com"}, []*net.SRV{{Target: "evil.example.org.", Port: 1}}, nil, nil, "outside abc.example.com"},
		{"a look-alike domain", config.Seeds{SRV: "cluster.abc.example.com"}, []*net.SRV{{Target: "notabc.example.com.", Port: 1}}, nil, nil, "outside abc.example.com"},
		{"no record", config.Seeds{SRV: "cluster.abc.example.com"}, nil, nil, nil, "no SRV record"},
		{"lookup failure", config.Seeds{SRV: "cluster.abc.example.com"}, nil, errors.New("timeout"), nil, "timeout"},
		{"a fixed list", config.Seeds{Hosts: []string{"a:1", "b:2"}}, nil, errors.New("not looked up"), []string{"a:1", "b:2"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Resolver{Seeds: tt.seeds, LookupSRV: func(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
				if service != "mongodb" || proto != "tcp" || name != tt.seeds.SRV+"." {
					t.Errorf("looked up %s %s %s", service, proto, name)
				}
				return "", tt.records, tt.lookup
			}}
			got, err := r.Resolve(context.Background())
			if !slices.Equal(got, tt.want) || (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%v, %v; want %v, %q", got, err, tt.want, tt.err)
			}
		})
	}
}

func TestObserve(t *testing.T) {
	set := bson.E{Key: "setName", Value: "rs0"}
	tests := []struct {
		name  string
		hello bson.D
		want  topology.Role
	}{
		{"primary", bson.D{set, {Key: "isWritablePrimary", Value: true}, {Key: "secondary", Value: false}}, topology.Primary},
		{"secondary", bson.D{set, {Key: "isWritablePrimary", Value: false}, {Key: "secondary", Value: true}}, topology.Secondary},
		{"recovering", bson.D{set, {Key: "isWritablePrimary", Value: false}, {Key: "secondary", Value: false}}, topology.Other},
		{"mongos", bson.D{{Key: "isWritablePrimary", Value: true}, {Key: "msg", Value: "isdbgrid"}}, topology.Other},
	}
	for _, tt := range tests {
		raw, _ := bson.Marshal(tt.hello)
		if got := Observe(raw).Role; got != tt.want {
			t.Errorf("%s: %s", tt.name, got)
		}
	}
}

// TestCompareAccess: entries of one resource add up, anything beyond or below the profile is named.
func TestCompareAccess(t *testing.T) {
	on := func(db, coll string, actions ...string) bson.D {
		return bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: db}, {Key: "collection", Value: coll}}}, {Key: "actions", Value: actions}}
	}
	role := func(name, db string) bson.D { return bson.D{{Key: "role", Value: name}, {Key: "db", Value: db}} }
	reply := func(roles, privileges bson.A) bson.Raw {
		b, err := bson.Marshal(bson.D{{Key: "authInfo", Value: bson.D{{Key: "authenticatedUsers", Value: bson.A{bson.D{{Key: "user", Value: "u"}}}},
			{Key: "authenticatedUserRoles", Value: roles}, {Key: "authenticatedUserPrivileges", Value: privileges}}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := rbac.Write("orders")
	tests := []struct {
		name              string
		profile           rbac.Profile
		roles, privileges bson.A
		err               string
	}{
		{"one entry", write, nil, bson.A{on("orders", "", WriteActions...)}, ""},
		{"an entry per action", write, nil, bson.A{on("orders", "", WriteActions[:2]...), on("orders", "", WriteActions[2:]...), on("orders", "", "find")}, ""},
		{"one more action", write, nil, bson.A{on("orders", "", WriteActions...), on("orders", "", "dropCollection")}, "too much: dropCollection"},
		{"one action less", write, nil, bson.A{on("orders", "", WriteActions[1:]...)}, "missing: find"},
		{"nothing", write, nil, nil, "missing: find, insert, listCollections"},
		{"another database", write, nil, bson.A{on("orders", "", WriteActions...), on("catalog", "", "find")}, "more than database orders"},
		{"a collection of it", write, nil, bson.A{on("orders", "", WriteActions...), on("orders", "items", "find")}, "more than database orders"},
		{"every database", write, nil, bson.A{on("", "", WriteActions...)}, "more than database orders"},
		{"the cluster", write, nil, bson.A{on("orders", "", WriteActions...), bson.D{{Key: "resource", Value: bson.D{{Key: "cluster", Value: true}}}, {Key: "actions", Value: bson.A{"inprog"}}}}, "more than database orders"},
		{"reader", rbac.Read, bson.A{role("read", "orders"), role("read", "catalog")}, nil, ""},
		{"reader that may write", rbac.Read, bson.A{role("read", "orders"), role("read", "catalog"), role("readWrite", "catalog")}, nil, "too much: readWrite on catalog"},
		{"reader without a database", rbac.Read, bson.A{role("read", "catalog")}, nil, "missing: read on orders"},
		{"reader of a database more", rbac.Read, bson.A{role("read", "orders"), role("read", "catalog"), role("read", "hidden")}, nil, "too much: read on hidden"},
	}
	for _, tt := range tests {
		err := compareAccess(reply(tt.roles, tt.privileges), tt.profile, []string{"catalog", "orders"})
		if (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.err)
		}
	}
}

// TestRejected: only an authentication or authorization error counts against a profile. Atlas needs no
// code of its own: a dedicated 9.0 cluster answered a login as an unknown user with 18.
func TestRejected(t *testing.T) {
	for code, want := range map[int32]bool{13: true, 18: true, 334: true, 1: false, 50: false, 91: false, 189: false, 10107: false, 13436: false} {
		if got := errors.Is(rejected(&wire.CommandError{Command: "saslStart", Code: code}), ErrRejected); got != want {
			t.Errorf("code %d counts: %v", code, got)
		}
	}
	if errors.Is(rejected(io.ErrUnexpectedEOF), ErrRejected) {
		t.Error("a lost connection counts")
	}
}
