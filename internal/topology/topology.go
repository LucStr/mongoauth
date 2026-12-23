// Package topology decides which member serves reads and which serves writes, and cuts the
// connections of a member that stops doing so.
package topology

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
)

type Role int

const (
	// Other is any state that serves neither: starting up, recovering, an arbiter, not a member.
	Other Role = iota
	Primary
	Secondary
)

func (r Role) String() string { return [...]string{"other", "primary", "secondary"}[r] }

// Observation is one member's answer to a poll.
type Observation struct {
	Role      Role
	LastWrite time.Time
	// ElectionID orders primaries: after a partition the older one still calls itself primary for a while.
	ElectionID string
}

type Options struct {
	Resolve func(ctx context.Context) ([]string, error)
	Poll    func(ctx context.Context, addr string) (Observation, error)
	// Retain is called after a round's polls with the members to poll next.
	Retain   func(members []string)
	Interval time.Duration
	// Timeout bounds each poll, and each lookup of the member list.
	Timeout time.Duration
	Log     *slog.Logger
}

// maxBad consecutive bad polls move the read pin, and stop offering a primary that does not answer.
const maxBad = 3

// maxLag is how far a secondary may be behind the newest member and still be read.
const maxLag = time.Minute

// Topology holds the current primary, the one pinned secondary and the connections to both.
type Topology struct {
	o Options
	// failed are the last round's poll errors; only Run touches them.
	failed map[string]error

	mu       sync.Mutex
	members  []string
	role     map[string]Role
	selected map[Role]string
	// election is the highest election id seen. A primary with a lower one was replaced, even when its
	// successor is not answering now.
	election string
	// silent counts the rounds in a row in which the primary did not answer.
	silent int
	// bad counts the bad polls in a row of the pinned secondary.
	bad   int
	links map[*link]bool
}

type link struct {
	role Role
	cut  func(reason string)
}

func New(o Options) *Topology {
	return &Topology{o: o, role: map[string]Role{}, selected: map[Role]string{}, links: map[*link]bool{}}
}

// Run polls every Interval until ctx ends.
func (t *Topology) Run(ctx context.Context) {
	tick := time.NewTicker(t.o.Interval)
	defer tick.Stop()
	t.resolve(ctx)
	for {
		t.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// round polls the known members while the list for the next round is looked up. Both are bounded by
// Timeout, so a slow lookup adds nothing to the time a role change takes to be seen.
func (t *Topology) round(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { t.resolve(ctx) })
	t.mu.Lock()
	members := t.members
	t.mu.Unlock()
	var mu sync.Mutex
	seen, failed := map[string]Observation{}, map[string]error{}
	for _, addr := range members {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, t.o.Timeout)
			defer cancel()
			o, err := t.o.Poll(ctx, addr)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed[addr] = err
				return
			}
			seen[addr] = o
		})
	}
	wg.Wait()
	if ctx.Err() == nil {
		// The cause of an unusable member is only here, so it is logged once when a member starts failing.
		for addr, err := range failed {
			if t.failed[addr] == nil {
				t.o.Log.Warn("node does not answer", "node", addr, "error", err)
			}
		}
		t.failed = failed
		t.apply(members, seen)
		t.mu.Lock()
		members = t.members
		t.mu.Unlock()
		t.o.Retain(members)
	}
}

// resolve keeps the last list when the lookup fails.
func (t *Topology) resolve(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, t.o.Timeout)
	defer cancel()
	members, err := t.o.Resolve(ctx)
	if err != nil {
		t.o.Log.Warn("member list not refreshed", "error", err)
		return
	}
	members = slices.Clone(members)
	slices.SortFunc(members, compareAddr)
	t.mu.Lock()
	t.members = slices.Compact(members)
	t.mu.Unlock()
}

// compareAddr orders by host, then by port as a number: members may share one host.
func compareAddr(a, b string) int {
	ah, ap, _ := net.SplitHostPort(a)
	bh, bp, _ := net.SplitHostPort(b)
	an, _ := strconv.Atoi(ap)
	bn, _ := strconv.Atoi(bp)
	return cmp.Or(cmp.Compare(ah, bh), cmp.Compare(an, bn))
}

// apply takes one round's answers; a member that is missing from seen did not answer.
func (t *Topology) apply(members []string, seen map[string]Observation) {
	t.mu.Lock()
	var cuts []func()
	defer func() {
		t.mu.Unlock()
		for _, cut := range cuts {
			cut()
		}
	}()
	// Lag is measured against the newest member, never this machine's clock.
	var newest time.Time
	for _, o := range seen {
		if o.LastWrite.After(newest) {
			newest = o.LastWrite
		}
	}
	readable := func(addr string) bool {
		o, ok := seen[addr]
		return ok && o.Role == Secondary && !o.LastWrite.IsZero() && newest.Sub(o.LastWrite) < maxLag
	}
	// The selected members are judged even after they left the list.
	known := map[string]bool{t.selected[Primary]: true, t.selected[Secondary]: true}
	delete(known, "")
	for _, addr := range members {
		known[addr] = true
	}
	maps.DeleteFunc(t.role, func(addr string, _ Role) bool { return !known[addr] })
	for addr := range known {
		if o, ok := seen[addr]; ok {
			if old, before := t.role[addr]; !before || old != o.Role {
				t.o.Log.Info("node role", "node", addr, "role", o.Role.String())
			}
			t.role[addr] = o.Role
		}
	}

	for _, o := range seen {
		if o.Role == Primary {
			t.election = max(t.election, o.ElectionID)
		}
	}
	current := func(addr string) bool {
		o, ok := seen[addr]
		return ok && o.Role == Primary && o.ElectionID == t.election
	}
	primary := t.selected[Primary]
	if o, ok := seen[primary]; ok && o.Role != Primary {
		cuts = append(cuts, t.move(Primary, "", "node is no longer primary")...)
		primary = ""
	}
	for _, addr := range members {
		if current(addr) && !current(primary) {
			primary = addr
		}
	}
	if primary != t.selected[Primary] {
		cuts = append(cuts, t.move(Primary, primary, "another node became primary")...)
	}

	t.silent++
	if _, ok := seen[primary]; ok {
		t.silent = 0
	}

	pin := t.selected[Secondary]
	t.bad++
	if readable(pin) {
		t.bad = 0
	}
	o, answered := seen[pin]
	reason := ""
	switch {
	case pin == "":
		reason = "no node was selected"
	case answered && o.Role != Secondary:
		reason = "node is no longer secondary"
	case t.bad >= maxBad:
		reason = "node is lagging or not answering"
	}
	if reason != "" {
		next := ""
		if i := slices.IndexFunc(members, readable); i >= 0 {
			next = members[i]
		}
		t.bad = 0
		cuts = append(cuts, t.move(Secondary, next, reason)...)
	}
}

// move selects addr for role and takes every connection to the old member out of the active set;
// the caller runs the returned cuts without t.mu.
func (t *Topology) move(role Role, addr, reason string) (cuts []func()) {
	old := t.selected[role]
	if old == addr {
		return nil
	}
	t.selected[role] = addr
	for l := range t.links {
		if l.role == role {
			delete(t.links, l)
			cuts = append(cuts, func() { l.cut(reason) })
		}
	}
	t.o.Log.Info("node selected", "for", role.String(), "node", addr, "previous", old, "reason", reason, "connections_cut", len(cuts))
	return cuts
}

// Reasons a connection cannot be made now; their text is shown to the client.
var (
	ErrNoPrimary   = errors.New("no primary is known; try again in a few seconds")
	ErrNoSecondary = errors.New("no healthy secondary to read from; try again in a few seconds")
	// ErrMoved means the member was replaced while the connection was being made.
	ErrMoved = errors.New("the node changed while connecting; try again")
)

// Select is the member that serves role now, Primary or Secondary.
func (t *Topology) Select(role Role) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.offered(role)
}

// offered needs t.mu held. A silent primary keeps its open connections but gets no new ones.
func (t *Topology) offered(role Role) (string, error) {
	addr := t.selected[role]
	switch {
	case role == Primary && (addr == "" || t.silent >= maxBad):
		return "", ErrNoPrimary
	case addr == "":
		return "", ErrNoSecondary
	}
	return addr, nil
}

// Join adds a connection to addr to the active set if addr still serves role. cut is called at most
// once, when that ends; it must not block. leave takes the connection out.
func (t *Topology) Join(role Role, addr string, cut func(reason string)) (leave func(), err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now, err := t.offered(role); err != nil {
		return nil, err
	} else if now != addr {
		return nil, ErrMoved
	}
	l := &link{role: role, cut: cut}
	t.links[l] = true
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		delete(t.links, l)
	}, nil
}
