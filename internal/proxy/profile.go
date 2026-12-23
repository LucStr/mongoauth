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
	// cuts are the open connections, each with what ends it.
	cuts map[*func(string)]bool
}

func newProfile(name rbac.Profile, creds *upstream.Login, err error) *profile {
	p := &profile{name: name, role: topology.Secondary, login: creds, loginErr: err, err: errors.New("not checked yet"), cuts: map[*func(string)]bool{}}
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

// set records a check. Closing an open profile cuts its connections.
func (p *profile) set(ok bool, err error) (changed bool) {
	p.mu.Lock()
	changed = p.ok != ok
	p.ok, p.err = ok, err
	var cuts []func(string)
	if !ok {
		for cut := range p.cuts {
			cuts = append(cuts, *cut)
		}
		clear(p.cuts)
	}
	p.mu.Unlock()
	for _, cut := range cuts {
		cut("the profile failed its check")
	}
	return changed
}

var errProfileClosed = errors.New("the profile was closed while connecting")

// join adds a connection under the lock that closes p, so none slips past a failed check.
func (p *profile) join(cut func(reason string)) (leave func(), err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ok {
		return nil, errProfileClosed
	}
	p.cuts[&cut] = true
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.cuts, &cut)
	}, nil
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
	node, err := s.topo.Select(p.role)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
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
	defer context.AfterFunc(ctx, func() { c.Close() })()
	return upstream.CheckAccess(c, p.name, s.databases)
}

const (
	// upstreamTimeout bounds dialing a member and logging in, below the connector's budget of 4 s, so
	// that the client reads serve's reason.
	upstreamTimeout = 3 * time.Second
	// failuresToRefuse consecutive failed checks close a profile that worked.
	failuresToRefuse = 3
	// retryGrowth caps the wait between failing checks at this many times checkRetry.
	retryGrowth = 10
)

// watch checks p until ctx ends: closed until the first pass, then closed only after
// failuresToRefuse rejections in a row; one pass opens it again. A member that cannot be reached or
// changes role proves nothing about p, so an open profile then stays open and is checked again soon.
func (s *Server) watch(ctx context.Context, p *profile) {
	if p.loginErr != nil {
		p.set(false, p.loginErr)
		s.log.Error("profile refused", "profile", string(p.name), "error", p.loginErr)
		return
	}
	first := s.timing.CheckRetry
	fails, retry := 0, first
	for {
		err := s.check(ctx, p)
		if ctx.Err() != nil {
			return
		}
		next := s.timing.CheckInterval
		if err == nil {
			fails, retry = 0, first
			if p.set(true, nil) {
				s.log.Info("profile open", "profile", string(p.name))
			}
		} else {
			if errors.Is(err, upstream.ErrRejected) {
				fails++
			}
			wasOK, before := p.state()
			if ok := wasOK && fails < failuresToRefuse; !ok {
				p.set(false, err)
				switch {
				case !wasOK && before.Error() == err.Error():
				case errors.Is(err, upstream.ErrRejected):
					s.log.Error("profile refused", "profile", string(p.name), "error", err, "failures", fails)
				default:
					s.log.Warn("profile not checked", "profile", string(p.name), "error", err)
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
