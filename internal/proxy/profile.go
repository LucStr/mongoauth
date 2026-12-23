package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/LucStr/mongoauth/internal/rbac"
	"github.com/LucStr/mongoauth/internal/topology"
	"github.com/LucStr/mongoauth/internal/upstream"
	"github.com/LucStr/mongoauth/internal/wire"
)

// profile is one upstream user and whether its last check passed.
type profile struct {
	name     rbac.Profile
	role     topology.Role
	login    *upstream.Login
	loginErr error

	mu  sync.Mutex
	ok  bool
	err error
}

func newProfile(name rbac.Profile, creds *upstream.Login, err error) *profile {
	p := &profile{name: name, role: topology.Secondary, login: creds, loginErr: err, err: errors.New("not checked yet")}
	if _, write := name.Database(); write {
		p.role = topology.Primary
	}
	return p
}

func (p *profile) state() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ok, p.err
}

func (p *profile) set(ok bool, err error) (changed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed = p.ok != ok
	p.ok, p.err = ok, err
	return changed
}

// upstreamConn is a logged-in connection to a member.
type upstreamConn struct {
	net.Conn
	node  string
	hello bson.Raw
	id    int64
}

// open connects to the member serving p, checks its role in its own hello answer and logs in.
func (s *Server) open(ctx context.Context, p *profile, hello bson.D) (*upstreamConn, error) {
	if p.loginErr != nil {
		return nil, p.loginErr
	}
	node, err := s.topo.Select(p.role)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.cfg.Limits.UpstreamTimeout))
	defer cancel()
	conn, err := upstream.Dial(ctx, node, s.upTLS)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", node, err)
	}
	// Closing the socket is what ends a login in progress when serve stops.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, err := s.handshake(conn, node, p, hello)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%s: %w", node, err)
	}
	return c, nil
}

func (s *Server) handshake(conn net.Conn, node string, p *profile, cmd bson.D) (*upstreamConn, error) {
	hello, err := wire.Run(conn, cmd)
	if err != nil {
		return nil, fmt.Errorf("hello: %w", err)
	}
	if o := upstream.Observe(hello); o.Role != p.role {
		return nil, fmt.Errorf("%w (it is %s, not %s)", topology.ErrMoved, o.Role, p.role)
	}
	if err := p.login.Authenticate(conn); err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	id, _ := hello.Lookup("connectionId").AsInt64OK()
	return &upstreamConn{Conn: conn, node: node, hello: hello, id: id}, nil
}

// check logs in as p's user and compares what it holds with what the profile promises.
func (s *Server) check(ctx context.Context, p *profile) error {
	c, err := s.open(ctx, p, wire.UpstreamHello("mongoauth", nil))
	if err != nil {
		return err
	}
	defer c.Close()
	return upstream.CheckAccess(c, p.name, s.databases)
}

const (
	// failuresToRefuse consecutive failed checks close a profile that worked.
	failuresToRefuse = 3
	// retryGrowth caps the wait between failing checks at this many times checkRetry.
	retryGrowth = 10
)

// watch checks p until ctx ends: closed until the first pass, then closed only after
// failuresToRefuse failures in a row; one pass opens it again.
func (s *Server) watch(ctx context.Context, p *profile) {
	first := time.Duration(s.cfg.Limits.CheckRetry)
	fails, retry := 0, first
	for {
		err := s.check(ctx, p)
		if ctx.Err() != nil {
			return
		}
		next := time.Duration(s.cfg.Limits.CheckInterval)
		if err == nil {
			fails, retry = 0, first
			if p.set(true, nil) {
				s.log.Info("profile open", "profile", string(p.name))
			}
		} else {
			fails++
			wasOK, before := p.state()
			if ok := wasOK && fails < failuresToRefuse; !ok {
				p.set(false, err)
				if wasOK || before == nil || before.Error() != err.Error() {
					s.log.Error("profile refused", "profile", string(p.name), "error", err, "failures", fails)
				}
				next, retry = retry, min(2*retry, retryGrowth*first)
			} else {
				next = first
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}
