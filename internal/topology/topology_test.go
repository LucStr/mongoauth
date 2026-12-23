package topology

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

const a, b, c = "db:1024", "db:1025", "db:1026" // members may share one host

var t0 = time.Unix(1_700_000_000, 0)

func primary(election string) Observation {
	return Observation{Role: Primary, LastWrite: t0, ElectionID: election}
}

func secondary(lag time.Duration) Observation {
	return Observation{Role: Secondary, LastWrite: t0.Add(-lag)}
}

// TestSelection walks a topology through rounds of answers. The clock is years ahead of every
// lastWrite, so lag measured against it would refuse each member.
func TestSelection(t *testing.T) {
	type seen = map[string]Observation
	type round struct {
		seen              seen
		members           []string // nil keeps a, b, c
		writes, reads     string   // the selected members after the round
		cutWrite, cutRead string   // why the connections opened before the round were cut, "" when kept
	}
	ok := seen{a: primary("1"), b: secondary(0), c: secondary(0)}
	first := round{seen: ok, writes: a, reads: b}
	tests := []struct {
		name   string
		rounds []round
	}{
		{"the pin stays while its member is healthy", []round{first,
			{seen: seen{a: primary("1"), b: secondary(59 * time.Second), c: secondary(0)}, writes: a, reads: b}}},
		{"first healthy by port, not by text", []round{
			{members: []string{"db:9", "db:10"}, seen: seen{"db:9": secondary(0), "db:10": secondary(0)}, reads: "db:9"}}},
		{"a lagging member is not chosen", []round{
			{seen: seen{a: primary("1"), b: secondary(time.Minute), c: secondary(0)}, writes: a, reads: c}}},
		{"two bad polls keep the pin, a good one resets", []round{first,
			{seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: b},
			{seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: b},
			first,
			{seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: b}}},
		{"three bad polls move the pin, and it does not come back", []round{first,
			{seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: b},
			{seen: seen{a: primary("1"), b: secondary(time.Hour), c: secondary(0)}, writes: a, reads: b},
			{seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: c, cutRead: "lagging or not answering"},
			{seen: ok, writes: a, reads: c}}},
		{"no healthy secondary refuses reads", []round{first,
			{seen: seen{a: primary("1")}, writes: a, reads: b}, {seen: seen{a: primary("1")}, writes: a, reads: b},
			{seen: seen{a: primary("1")}, writes: a, cutRead: "lagging or not answering"},
			{seen: ok, writes: a, reads: b}}},
		{"a pinned member that became primary is left at once", []round{first,
			{seen: seen{a: secondary(0), b: primary("2"), c: secondary(0)}, writes: b, reads: a, cutWrite: "no longer primary", cutRead: "no longer secondary"}}},
		{"a pinned member that is recovering is left at once", []round{first,
			{seen: seen{a: primary("1"), b: {Role: Other}, c: secondary(0)}, writes: a, reads: c, cutRead: "no longer secondary"}}},
		{"a silent primary keeps its connections until another is seen, but gets no new ones after three polls", []round{first,
			{seen: seen{b: secondary(0), c: secondary(0)}, writes: a, reads: b}, {seen: seen{b: secondary(0), c: secondary(0)}, writes: a, reads: b},
			{seen: seen{b: secondary(0), c: secondary(0)}, reads: b}, {seen: ok, writes: a, reads: b},
			{seen: seen{b: secondary(0), c: secondary(0)}, writes: a, reads: b}, {seen: seen{b: secondary(0), c: secondary(0)}, writes: a, reads: b},
			{seen: seen{b: secondary(0), c: secondary(0)}, reads: b},
			{seen: seen{b: secondary(0), c: primary("2")}, writes: c, reads: b, cutWrite: "another node became primary"}}},
		{"a primary that stepped down leaves none", []round{first,
			{seen: seen{a: secondary(0), b: secondary(0), c: secondary(0)}, reads: b, cutWrite: "no longer primary"}}},
		{"of two primaries the later election wins", []round{first,
			{seen: seen{a: primary("1"), b: secondary(0), c: primary("2")}, writes: c, reads: b, cutWrite: "another node became primary"},
			{seen: seen{a: primary("1"), b: secondary(0), c: primary("2")}, writes: c, reads: b}}},
		{"a replaced primary never gets writes back", []round{first,
			{seen: seen{a: primary("1"), b: secondary(0), c: primary("2")}, writes: c, reads: b, cutWrite: "another node became primary"},
			{seen: seen{a: primary("1"), b: secondary(0)}, writes: c, reads: b},
			{seen: seen{a: primary("1"), b: secondary(0), c: secondary(0)}, reads: b, cutWrite: "no longer primary"},
			{seen: seen{a: primary("1"), b: secondary(0)}, reads: b},
			{seen: seen{a: primary("3"), b: secondary(0), c: secondary(0)}, writes: a, reads: b}}},
		{"a pinned member that left the list counts as not answering", []round{first,
			{members: []string{a, c}, seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: b},
			{members: []string{a, c}, seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: b},
			{members: []string{a, c}, seen: seen{a: primary("1"), c: secondary(0)}, writes: a, reads: c, cutRead: "lagging or not answering"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			top := New(Options{Log: slog.New(slog.DiscardHandler)})
			cut, open := map[Role]string{}, map[Role]bool{}
			for i, r := range tt.rounds {
				// One connection per role stays open from round to round until it is cut.
				clear(cut)
				for _, role := range []Role{Primary, Secondary} {
					if addr, err := top.Select(role); err == nil && !open[role] {
						open[role] = true
						if _, err := top.Join(role, addr, func(reason string) { cut[role], open[role] = reason, false }); err != nil {
							t.Fatal(err)
						}
					}
				}
				members := r.members
				if members == nil {
					members = []string{a, b, c}
				}
				top.apply(members, r.seen)
				writes, _ := top.Select(Primary)
				reads, _ := top.Select(Secondary)
				if writes != r.writes || reads != r.reads {
					t.Fatalf("round %d: writes on %q, reads on %q; want %q, %q", i+1, writes, reads, r.writes, r.reads)
				}
				for role, want := range map[Role]string{Primary: r.cutWrite, Secondary: r.cutRead} {
					if got := cut[role]; (got == "") != (want == "") || !strings.Contains(got, want) {
						t.Fatalf("round %d: %s connection cut %q, want %q", i+1, role, got, want)
					}
				}
			}
		})
	}
}

// TestJoin: a connection made to a member that was replaced meanwhile is refused, and one that left
// is not cut.
func TestJoin(t *testing.T) {
	top := New(Options{Log: slog.New(slog.DiscardHandler)})
	if _, err := top.Select(Secondary); !errors.Is(err, ErrNoSecondary) {
		t.Errorf("before the first round: %v", err)
	}
	members := []string{a, b, c}
	top.apply(members, map[string]Observation{a: primary("1"), b: secondary(0), c: secondary(0)})
	leave, err := top.Join(Secondary, b, func(string) { t.Error("cut after leaving") })
	if err != nil {
		t.Fatal(err)
	}
	leave()
	top.apply(members, map[string]Observation{a: primary("1"), b: {Role: Other}, c: secondary(0)})
	if _, err := top.Join(Secondary, b, nil); !errors.Is(err, ErrMoved) {
		t.Errorf("join to the old member: %v", err)
	}
	if _, err := top.Join(Primary, c, nil); !errors.Is(err, ErrMoved) {
		t.Errorf("join to a secondary for writes: %v", err)
	}
}

// TestRun: a failing lookup keeps the last list, and a member that hangs delays a round by Timeout only.
func TestRun(t *testing.T) {
	var log bytes.Buffer
	lookups := make(chan int, 100)
	n := 0
	top := New(Options{Interval: 5 * time.Millisecond, Timeout: 20 * time.Millisecond, Log: slog.New(slog.NewTextHandler(&log, nil)),
		Retain: func([]string) {},
		Resolve: func(context.Context) ([]string, error) {
			n++
			select {
			case lookups <- n:
			default:
			}
			if n > 1 {
				return nil, fmt.Errorf("no such host")
			}
			return []string{c, b, a, b}, nil
		},
		Poll: func(ctx context.Context, addr string) (Observation, error) {
			switch addr {
			case a:
				return primary("1"), nil
			case b:
				<-ctx.Done()
				return Observation{}, ctx.Err()
			}
			return secondary(0), nil
		}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { top.Run(ctx); close(done) }()
	for i := range lookups {
		if i == 5 {
			break
		}
	}
	reads, err := top.Select(Secondary)
	cancel()
	<-done
	if n := strings.Count(log.String(), "node does not answer"); n != 1 || !strings.Contains(log.String(), "node="+b+" error=\"context deadline exceeded\"") {
		t.Errorf("the cause of the hanging member is logged %d times, want once:\n%s", n, log.String())
	}
	if err != nil || reads != c || !slices.Equal(top.members, []string{a, b, c}) {
		t.Errorf("reads on %q, err %v, members %v", reads, err, top.members)
	}
}
