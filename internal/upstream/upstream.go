// Package upstream speaks to MongoDB members as mongoauth itself: finding them, polling them,
// logging in as a profile's user and checking what that user may do.
package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xdg-go/scram"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/rbac"
	"github.com/LucStr/mongoauth/internal/topology"
	"github.com/LucStr/mongoauth/internal/wire"
)

// Resolver finds a deployment's members as host:port.
type Resolver struct {
	Seeds config.Seeds
	// LookupSRV is net.DefaultResolver.LookupSRV unless a test replaces it.
	LookupSRV func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

func (r *Resolver) Resolve(ctx context.Context) ([]string, error) {
	if r.Seeds.SRV == "" {
		return r.Seeds.Hosts, nil
	}
	lookup := r.LookupSRV
	if lookup == nil {
		lookup = net.DefaultResolver.LookupSRV
	}
	// The final dot keeps a resolver's search domains out of the lookup.
	_, records, err := lookup(ctx, "mongodb", "tcp", strings.TrimSuffix(r.Seeds.SRV, ".")+".")
	if err != nil {
		return nil, err
	}
	_, parent, _ := strings.Cut(strings.ToLower(strings.TrimSuffix(r.Seeds.SRV, ".")), ".")
	var out []string
	for _, rec := range records {
		host := strings.ToLower(strings.TrimSuffix(rec.Target, "."))
		if !strings.HasSuffix(host, "."+parent) {
			return nil, fmt.Errorf("SRV record of %s names %s, outside %s", r.Seeds.SRV, host, parent)
		}
		out = append(out, net.JoinHostPort(host, strconv.Itoa(int(rec.Port))))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no SRV record for %s", r.Seeds.SRV)
	}
	return out, nil
}

// Dial opens a TLS connection to addr whose deadline is ctx's.
func Dial(ctx context.Context, addr string, base *tls.Config) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	cfg := base.Clone()
	cfg.ServerName = host
	conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	return conn, nil
}

// Observe reads a member's state from its hello answer.
func Observe(hello bson.Raw) topology.Observation {
	o := topology.Observation{Role: topology.Other}
	if v, _ := hello.Lookup("isWritablePrimary").BooleanOK(); v {
		o.Role = topology.Primary
	} else if v, _ := hello.Lookup("secondary").BooleanOK(); v {
		o.Role = topology.Secondary
	}
	// A mongos calls itself a writable primary but has no set name.
	if _, ok := hello.Lookup("setName").StringValueOK(); !ok {
		o.Role = topology.Other
	}
	if ms, ok := hello.Lookup("lastWrite", "lastWriteDate").DateTimeOK(); ok {
		o.LastWrite = time.UnixMilli(ms)
	}
	if id, ok := hello.Lookup("electionId").ObjectIDOK(); ok {
		o.ElectionID = id.Hex()
	}
	return o
}

// ErrRejected marks an answer that proves a profile's login or rights wrong. Every other failure is
// about the member or the way to it.
var ErrRejected = errors.New("rejected")

func rejected(err error) error {
	if ce := (*wire.CommandError)(nil); errors.As(err, &ce) && ce.Denied() {
		return fmt.Errorf("%w: %w", ErrRejected, err)
	}
	return err
}

// Prober polls members, each over one connection it keeps open.
type Prober struct {
	TLS   *tls.Config
	mu    sync.Mutex
	conns map[string]net.Conn
}

// Poll returns addr's state. A kept connection that fails is replaced once within ctx.
func (p *Prober) Poll(ctx context.Context, addr string) (topology.Observation, error) {
	p.mu.Lock()
	conn := p.conns[addr]
	delete(p.conns, addr)
	p.mu.Unlock()
	if conn != nil {
		if d, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(d)
		}
		if o, err := p.ask(ctx, addr, conn, bson.D{{Key: "hello", Value: 1}}); err == nil {
			return o, nil
		}
	}
	conn, err := Dial(ctx, addr, p.TLS)
	if err != nil {
		return topology.Observation{}, err
	}
	return p.ask(ctx, addr, conn, wire.UpstreamHello("mongoauth", nil))
}

// ask sends hello on conn and keeps conn for the next poll, or closes it when that fails or ctx ends.
func (p *Prober) ask(ctx context.Context, addr string, conn net.Conn, hello bson.D) (topology.Observation, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	reply, err := wire.Run(conn, hello)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return topology.Observation{}, err
	}
	p.keep(addr, conn)
	return Observe(reply), nil
}

func (p *Prober) keep(addr string, conn net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil {
		p.conns = map[string]net.Conn{}
	}
	p.conns[addr] = conn
}

// Retain closes the kept connections to members that are not in addrs.
func (p *Prober) Retain(addrs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, c := range p.conns {
		if !slices.Contains(addrs, addr) {
			c.Close()
			delete(p.conns, addr)
		}
	}
}

// Close closes the kept connections; call it after the last Poll returned.
func (p *Prober) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

// Login is one profile's user. It keeps the derived keys, so only its first login pays for them.
type Login struct{ client *scram.Client }

func NewLogin(c config.Credentials) (*Login, error) {
	if c.Username == "" || c.Password == "" {
		return nil, errors.New("the credentials file has no username and password for it")
	}
	client, err := scram.SHA256.NewClient(c.Username, c.Password, "")
	if err != nil {
		return nil, errors.New("the username or password has characters SCRAM does not allow")
	}
	return &Login{client.WithMinIterations(4096)}, nil
}

// Authenticate logs conn in with SCRAM-SHA-256 and checks the server's signature.
func (l *Login) Authenticate(conn net.Conn) error {
	conv := l.client.NewConversation()
	out, err := conv.Step("")
	if err != nil {
		return errors.New("SCRAM could not start")
	}
	cmd := bson.D{{Key: "saslStart", Value: 1}, {Key: "mechanism", Value: "SCRAM-SHA-256"},
		{Key: "payload", Value: []byte(out)}, {Key: "options", Value: bson.D{{Key: "skipEmptyExchange", Value: true}}}}
	for range 4 {
		reply, err := wire.Run(conn, cmd)
		if err != nil {
			return rejected(err)
		}
		_, payload, ok := reply.Lookup("payload").BinaryOK()
		if !ok {
			return errors.New("SCRAM answer without a payload")
		}
		if !conv.Done() {
			if out, err = conv.Step(string(payload)); err != nil {
				return fmt.Errorf("%w: the server's SCRAM answer is not valid for this password", ErrRejected)
			}
		}
		if done, _ := reply.Lookup("done").BooleanOK(); done {
			if !conv.Valid() {
				return fmt.Errorf("%w: the server did not prove that it knows the password", ErrRejected)
			}
			return nil
		}
		cmd = bson.D{{Key: "saslContinue", Value: 1}, {Key: "conversationId", Value: reply.Lookup("conversationId")}, {Key: "payload", Value: []byte(out)}}
	}
	return errors.New("SCRAM did not finish")
}

// WriteActions are what a write:<db> user holds on its database, no more and no less.
var WriteActions = []string{"find", "insert", "listCollections", "listIndexes", "remove", "update"}

type dbRole struct {
	Role string `bson:"role"`
	DB   string `bson:"db"`
}

// CheckAccess compares what the logged-in user holds with what profile p must hold: for Read the
// built-in read role on each of databases, for write:<db> exactly WriteActions on db.
func CheckAccess(conn net.Conn, p rbac.Profile, databases []string) error {
	reply, err := wire.Run(conn, bson.D{{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: true}})
	if err != nil {
		return rejected(err)
	}
	if err := compareAccess(reply, p, databases); err != nil {
		return fmt.Errorf("%w: %w", ErrRejected, err)
	}
	return nil
}

func compareAccess(reply bson.Raw, p rbac.Profile, databases []string) error {
	var status struct {
		AuthInfo struct {
			Users      []bson.Raw `bson:"authenticatedUsers"`
			Roles      []dbRole   `bson:"authenticatedUserRoles"`
			Privileges []struct {
				Resource bson.Raw `bson:"resource"`
				Actions  []string `bson:"actions"`
			} `bson:"authenticatedUserPrivileges"`
		} `bson:"authInfo"`
	}
	if err := bson.Unmarshal(reply, &status); err != nil {
		return errors.New("unreadable connectionStatus answer")
	}
	info := status.AuthInfo
	if len(info.Users) != 1 {
		return fmt.Errorf("connectionStatus names %d users, want 1", len(info.Users))
	}
	db, write := p.Database()
	if !write {
		var got, want []string
		for _, r := range info.Roles {
			got = append(got, r.Role+" on "+r.DB)
		}
		for _, d := range databases {
			want = append(want, "read on "+d)
		}
		if extra, missing := diff(got, want); len(extra)+len(missing) > 0 {
			return fmt.Errorf("the user's roles are not read on every served database and nothing else%s", describe(extra, missing))
		}
		return nil
	}
	// Entries for one resource add up; any other resource is too much.
	var actions []string
	for _, priv := range info.Privileges {
		els, err := priv.Resource.Elements()
		rdb, okDB := priv.Resource.Lookup("db").StringValueOK()
		coll, okColl := priv.Resource.Lookup("collection").StringValueOK()
		if err != nil || len(els) != 2 || !okDB || !okColl || rdb != db || coll != "" {
			return fmt.Errorf("the user holds privileges on more than database %s as a whole", db)
		}
		actions = append(actions, priv.Actions...)
	}
	if extra, missing := diff(actions, WriteActions); len(extra)+len(missing) > 0 {
		return fmt.Errorf("the user's actions on %s are not the expected ones%s", db, describe(extra, missing))
	}
	return nil
}

// diff compares two sets.
func diff(got, want []string) (extra, missing []string) {
	for _, g := range got {
		if !slices.Contains(want, g) {
			extra = append(extra, g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			missing = append(missing, w)
		}
	}
	return extra, missing
}

func describe(extra, missing []string) string {
	s := ""
	for _, p := range []struct {
		what string
		list []string
	}{{"too much", extra}, {"missing", missing}} {
		if len(p.list) > 0 {
			slices.Sort(p.list)
			s += "; " + p.what + ": " + strings.Join(slices.Compact(p.list), ", ")
		}
	}
	return s
}
