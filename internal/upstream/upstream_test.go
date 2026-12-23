package upstream

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/topology"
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
