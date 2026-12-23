package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
)

// limiter counts every accepted connection, upgraded ones included, and those that are not admitted yet.
type limiter struct {
	max, maxPreAuth, maxPreAuthPerIP int

	mu             sync.Mutex
	total, preAuth int
	perIP          map[string]int
}

// limitedListener closes a connection over a limit at once instead of leaving it in the queue.
type limitedListener struct {
	net.Listener
	l *limiter
}

func (ll limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := ll.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if c := ll.l.take(conn); c != nil {
			return c, nil
		}
		conn.Close()
	}
}

func (l *limiter) take(conn net.Conn) *countedConn {
	ip := conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.max || l.preAuth >= l.maxPreAuth || l.maxPreAuthPerIP > 0 && l.perIP[ip] >= l.maxPreAuthPerIP {
		return nil
	}
	l.total++
	l.preAuth++
	l.perIP[ip]++
	return &countedConn{Conn: conn, l: l, ip: ip}
}

type countedConn struct {
	net.Conn
	l         *limiter
	ip        string
	pre, done sync.Once
}

// admitted frees the connection's pre-auth slot. Only an admitted connection may: a holder could
// otherwise fill every slot with requests that are refused or never finished.
func (c *countedConn) admitted() {
	c.pre.Do(func() {
		c.l.mu.Lock()
		defer c.l.mu.Unlock()
		c.l.preAuth--
		if c.l.perIP[c.ip]--; c.l.perIP[c.ip] <= 0 {
			delete(c.l.perIP, c.ip)
		}
	})
}

func (c *countedConn) Close() error {
	c.admitted()
	c.done.Do(func() {
		c.l.mu.Lock()
		defer c.l.mu.Unlock()
		c.l.total--
	})
	return c.Conn.Close()
}

type connKey struct{}

// connContext lets a handler reach its countedConn below TLS.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	return context.WithValue(ctx, connKey{}, c)
}

func admitted(ctx context.Context) {
	if c, ok := ctx.Value(connKey{}).(*countedConn); ok {
		c.admitted()
	}
}
