package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/LucStr/pgauth/pkg/rar"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/rbac"
	"github.com/LucStr/mongoauth/internal/token"
	"github.com/LucStr/mongoauth/internal/topology"
	"github.com/LucStr/mongoauth/internal/wire"
)

// grant is a verified token and the rows its holder's bindings give.
type grant struct {
	token.Claims
	bound    []rar.Row
	bindings []string
}

// decide returns the profile named by the request if the token's holder may open it now.
func (s *Server) decide(name string, g *grant) (*profile, *failure) {
	want, err := rbac.ParseProfile(name)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "%v", err)
	}
	p := s.profiles[want]
	if p == nil {
		db, _ := want.Database()
		return nil, refuse(http.StatusBadRequest, "database %s is not served; served are %s", db, strings.Join(s.databases, ", "))
	}
	switch err := rbac.Allows(want, g.bound, g.Details); {
	case errors.Is(err, rbac.ErrNoBinding):
		return nil, refuse(http.StatusForbidden, "%s", strings.TrimSpace("no access to "+name+" for "+g.Username+": "+err.Error()+". "+s.accessHelp()))
	case err != nil:
		return nil, refuse(http.StatusForbidden, "no access to %s for %s: %v", name, g.Username, err)
	}
	if f := s.available(p); f != nil {
		return nil, f
	}
	return p, nil
}

// connect answers GET /v1/connect: refusals are HTTP answers until the upgrade, and MongoDB answers
// to the client's first message after it.
func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	ctx, finish, a := s.begin(r.Context())
	fail := func(f *failure) {
		finish(f.decision(), f.msg)
		s.fail(w, f)
	}
	g, f := s.authenticate(r)
	if g != nil {
		a.grant = g
	}
	if f != nil {
		fail(f)
		return
	}
	a.profile = r.URL.Query().Get(api.ProfileParam)
	p, f := s.decide(a.profile, g)
	if f != nil {
		fail(f)
		return
	}
	if !hasToken(r.Header, "Connection", "upgrade") || !hasToken(r.Header, "Upgrade", api.Protocol) {
		w.Header().Set("Upgrade", api.Protocol)
		fail(refuse(http.StatusUpgradeRequired, "this path needs Connection: Upgrade and Upgrade: %s", api.Protocol))
		return
	}
	if !s.admit(g.Subject) {
		fail(refuse(http.StatusTooManyRequests, "too many connections for %s (limit %d)", g.Username, s.cfg.Limits.MaxConnectionsPerUser))
		return
	}
	defer s.release(g.Subject)
	// Counted before the hijack: from then on http.Server.Shutdown no longer waits for this handler.
	if !s.enter() {
		fail(refuse(http.StatusServiceUnavailable, "serve is stopping; try again"))
		return
	}
	defer s.wg.Done()
	admitted(r.Context())
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		fail(refuse(http.StatusInternalServerError, "this connection cannot be upgraded"))
		return
	}
	defer conn.Close()
	// Once hijacked, net/http neither closes nor counts the connection: Stop ends it through s.ctx.
	defer context.AfterFunc(s.ctx, func() { conn.Close() })()
	s.serve(context.WithoutCancel(ctx), conn, buf.Reader, p, g, a, finish)
}

const upgraded = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + api.Protocol + "\r\n\r\n"

// serve answers the client's hello with the member's and copies bytes until one side ends or is cut.
func (s *Server) serve(ctx context.Context, conn net.Conn, br *bufio.Reader, p *profile, g *grant, a *attempt, finish func(decision, reason string)) {
	start := time.Now()
	end := s.expiry(p, g, start)
	within := func(d time.Duration) time.Time { return earlier(time.Now().Add(d), end.at) }
	_ = conn.SetDeadline(within(time.Duration(s.cfg.Limits.HandshakeTimeout)))
	if _, err := io.WriteString(conn, upgraded); err != nil {
		finish("error", "client closed before the upgrade")
		return
	}
	first, err := wire.ReadMessage(br, s.cfg.Limits.PreAuthMaxBytes)
	fail := func(f *failure, reason string) {
		finish(f.decision(), reason)
		if first != nil {
			first.Reject(conn, br, wire.ForStatus(f.status), f.msg)
		}
	}
	if err != nil {
		fail(refuse(http.StatusBadRequest, "%v", err), "first message: "+err.Error())
		return
	}
	if _, ok := first.Hello(); !ok {
		f := refuse(http.StatusBadRequest, "the first message must be hello")
		fail(f, f.msg)
		return
	}
	upCtx, cancel := context.WithDeadline(ctx, end.at)
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	up, err := s.open(upCtx, p, wire.UpstreamHello(g.Username, first.Doc))
	if up != nil {
		defer up.Close()
		a.node, a.upstreamID = up.node, up.id
	}
	// Commands sent along with the hello wait in br; none may follow an expired token upstream.
	if !time.Now().Before(end.at) {
		fail(refuse(http.StatusUnauthorized, "%s during the login", end.reason), end.reason+" during the login")
		return
	}
	if err != nil {
		// The reason may name members and upstream state, so only the ones meant for clients are shown.
		shown := errors.New("the upstream connection failed; try again")
		for _, e := range []error{topology.ErrMoved, topology.ErrNoPrimary, topology.ErrNoSecondary} {
			if errors.Is(err, e) {
				shown = e
			}
		}
		fail(refuse(http.StatusServiceUnavailable, "%v", shown), err.Error())
		return
	}
	_ = up.SetDeadline(end.at)
	// The profile and the topology may both cut; the first reason counts. Closing the raw sockets ends
	// all I/O at once, never blocks on a peer, and no later deadline can undo it.
	cuts := make(chan string, 1)
	cut := func(reason string) {
		select {
		case cuts <- reason:
		default:
		}
		conn.(*tls.Conn).NetConn().Close()
		up.Conn.(*tls.Conn).NetConn().Close()
	}
	leaveProfile, err := p.join(cut)
	if err != nil {
		fail(refuse(http.StatusServiceUnavailable, "%v", err), err.Error())
		return
	}
	defer leaveProfile()
	leaveNode, err := s.topo.Join(p.role, up.node, cut)
	if err != nil {
		fail(refuse(http.StatusServiceUnavailable, "%v", err), err.Error())
		return
	}
	defer leaveNode()
	reply, err := first.ClientReply(up.hello)
	if err != nil {
		fail(refuse(http.StatusServiceUnavailable, "the upstream answered with an unreadable hello"), err.Error())
		return
	}
	_ = conn.SetDeadline(within(time.Duration(s.cfg.Limits.HandshakeTimeout)))
	if _, err := conn.Write(reply); err != nil {
		reason := "client closed during the login"
		select {
		case reason = <-cuts:
		default:
		}
		finish("error", reason)
		return
	}
	// The sockets themselves end at the cutoff, so no byte is copied after it however late a timer runs.
	_ = conn.SetDeadline(end.at)
	finish("allow", "")
	in, out, reason := s.splice(conn, br, up, end, cuts)
	s.log.InfoContext(ctx, "disconnect", "sub", g.Subject, "user", g.Username, "profile", a.profile, "node", a.node, "upstream_connection_id", a.upstreamID,
		"reason", reason, "duration_ms", time.Since(start).Milliseconds(), "bytes_in", in, "bytes_out", out)
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

type expiry struct {
	at     time.Time
	reason string
}

// expiry is when a connection opened at start is cut: a write connection also ends with its token.
func (s *Server) expiry(p *profile, g *grant, start time.Time) expiry {
	e := expiry{start.Add(time.Duration(s.cfg.Limits.MaxConnectionAge)), "maxConnectionAge"}
	if p.role == topology.Primary && g.Expiry.Before(e.at) {
		return expiry{g.Expiry, "token expired"}
	}
	return e
}

// splice copies both ways until a side closes, end comes, the connection is cut or serve stops, then
// closes both sockets: mongod ends a running read when its client's socket closes.
func (s *Server) splice(client net.Conn, clientR io.Reader, up net.Conn, end expiry, cuts <-chan string) (in, out int64, reason string) {
	done := make(chan string, 2)
	go func() {
		in, _ = io.Copy(up, clientR)
		done <- "client closed"
	}()
	go func() {
		out, _ = io.Copy(client, up)
		done <- "upstream closed"
	}()
	timer := time.NewTimer(time.Until(end.at))
	defer timer.Stop()
	pending := 2
	select {
	case reason = <-done:
		pending--
		// A cut and the sockets' own deadline end the copies too.
		select {
		case reason = <-cuts:
		default:
			if !time.Now().Before(end.at) {
				reason = end.reason
			}
		}
	case <-timer.C:
		reason = end.reason
	case reason = <-cuts:
	case <-s.ctx.Done():
		reason = "shutdown"
	}
	client.Close()
	up.Close()
	for ; pending > 0; pending-- {
		<-done
	}
	return in, out, reason
}
