package proxy

import (
	"bufio"
	"context"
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
	bound []rar.Row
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
	if ok, _ := p.state(); !ok {
		return nil, refuse(http.StatusServiceUnavailable, "profile %s is not available: its upstream login does not pass its check", name)
	}
	if _, err := s.topo.Select(p.role); err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "%v", err)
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
	g, f := s.authenticate(r, a)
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
	s.wg.Add(1)
	defer s.wg.Done()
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
	_ = conn.SetDeadline(start.Add(time.Duration(s.cfg.Limits.HandshakeTimeout)))
	if _, err := io.WriteString(conn, upgraded); err != nil {
		finish("error", "client closed before the upgrade")
		return
	}
	first, err := wire.ReadMessage(br, s.cfg.Limits.PreAuthMaxBytes)
	fail := func(f *failure, reason string) {
		finish(f.decision(), reason)
		if first != nil {
			refuseMessage(conn, br, first.Refuse(f.refusal(), f.msg))
		}
	}
	if err != nil {
		f := refuse(http.StatusBadRequest, "%v", err)
		fail(f, "first message: "+err.Error())
		return
	}
	if _, ok := first.Hello(); !ok {
		f := refuse(http.StatusBadRequest, "the first message must be hello")
		fail(f, f.msg)
		return
	}
	upCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	up, err := s.open(upCtx, p, wire.UpstreamHello(g.Username, first.Doc))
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
	defer up.Close()
	a.node, a.upstreamID = up.node, up.id
	cut := make(chan string, 1)
	leave, err := s.topo.Join(p.role, up.node, func(reason string) { cut <- reason })
	if err != nil {
		fail(refuse(http.StatusServiceUnavailable, "%v", err), err.Error())
		return
	}
	defer leave()
	reply, err := first.ClientReply(up.hello)
	if err != nil {
		fail(refuse(http.StatusServiceUnavailable, "the upstream answered with an unreadable hello"), err.Error())
		return
	}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(s.cfg.Limits.HandshakeTimeout)))
	if _, err := conn.Write(reply); err != nil {
		finish("error", "client closed during the login")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	finish("allow", "")
	in, out, reason := s.splice(conn, br, up, s.expiry(p, g, start), cut)
	s.log.InfoContext(ctx, "disconnect", "sub", a.sub, "user", a.user, "profile", a.profile, "node", a.node, "upstream_connection_id", a.upstreamID,
		"reason", reason, "duration_ms", time.Since(start).Milliseconds(), "bytes_in", in, "bytes_out", out)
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

// splice copies both ways until a side closes, end comes, the member is cut or serve stops, then
// closes both sockets: mongod ends a running read when its client's socket closes.
func (s *Server) splice(client net.Conn, clientR io.Reader, up net.Conn, end expiry, cut <-chan string) (in, out int64, reason string) {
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
	case <-timer.C:
		reason = end.reason
	case reason = <-cut:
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

// refuseMessage sends msg and reads until the client closes, so the answer is not lost to a reset
// from unread input.
func refuseMessage(conn net.Conn, r io.Reader, msg []byte) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(msg); err != nil {
		return
	}
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
}
