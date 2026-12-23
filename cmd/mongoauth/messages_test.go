package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/mongotest"
	"github.com/LucStr/mongoauth/internal/proxy"
)

// rawClient speaks MongoDB's framing by hand, to send what no driver sends.
type rawClient struct {
	net.Conn
	r *bufio.Reader
}

// dialServe upgrades a connection to serve; the client is nil unless status is 101.
func dialServe(t *testing.T, p *proxyUnderTest, profile, tok string) (c *rawClient, status int, body string) {
	t.Helper()
	conn, err := tls.Dial("tcp", p.addr, shared.ClientTLS())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req, _ := http.NewRequest(http.MethodGet, "https://localhost"+api.ConnectPath+"?profile="+profile, nil)
	req.Header = http.Header{"Authorization": {"Bearer " + tok}, "Connection": {"Upgrade"}, "Upgrade": {api.Protocol}}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		conn.Close()
		return nil, resp.StatusCode, string(b)
	}
	t.Cleanup(func() { conn.Close() })
	return &rawClient{conn, r}, resp.StatusCode, ""
}

func opMsg(id uint32, cmd bson.D) []byte {
	doc, err := bson.Marshal(cmd)
	if err != nil {
		panic(err)
	}
	b := binary.LittleEndian.AppendUint32(nil, uint32(21+len(doc)))
	b = binary.LittleEndian.AppendUint32(b, id)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 2013)
	return append(append(b, 0, 0, 0, 0, 0), doc...)
}

// answer reads one OP_MSG and checks that it answers request id.
func (c *rawClient) answer(id uint32) (bson.Raw, error) {
	var h [21]byte
	if _, err := io.ReadFull(c.r, h[:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(h[8:]) != id || binary.LittleEndian.Uint32(h[12:]) != 2013 {
		return nil, errors.New("not the answer to this request")
	}
	doc := make(bson.Raw, binary.LittleEndian.Uint32(h[0:])-21)
	_, err := io.ReadFull(c.r, doc)
	return doc, err
}

// TestFirstMessage sends bad first messages to serve and to the connector: a readable one is
// answered with the reason, anything else closes the connection, and serve keeps working.
func TestFirstMessage(t *testing.T) {
	p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool {
		c.Limits.HandshakeTimeout = config.Duration(2 * time.Second)
		return true
	})
	tok := shared.Issuer.Token(mongotest.Claims{})
	uri := p.startConnect(t, listener{profile: "read", token: tok})[0]
	local := strings.Split(strings.TrimPrefix(uri, "mongodb://"), "/")[0]
	hello := opMsg(7, bson.D{{Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}})
	oversized := append([]byte{}, hello...)
	binary.LittleEndian.PutUint32(oversized, 48<<20)
	broken := append([]byte{}, hello...)
	broken[25] = 0x7f
	tests := []struct {
		name  string
		first []byte
		want  string // "" means closed without an answer
	}{
		{"hello", hello, "ok"},
		{"another command", opMsg(7, bson.D{{Key: "ping", Value: 1}, {Key: "$db", Value: "admin"}}), "the first message must be hello"},
		{"oversized", oversized, "too large"},
		{"broken document", broken, "not a MongoDB command message"},
		{"HTTP", []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"), ""},
		{"cut short", hello[:20], ""},
	}
	for _, via := range []string{"serve", "connect"} {
		for _, tt := range tests {
			t.Run(via+"/"+tt.name, func(t *testing.T) {
				var c *rawClient
				if via == "serve" {
					c, _, _ = dialServe(t, p, "read", tok)
				} else {
					conn, err := net.Dial("tcp", local)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					c = &rawClient{conn, bufio.NewReader(conn)}
					if tt.name == "cut short" {
						_, _ = conn.Write(tt.first)
						_ = conn.(*net.TCPConn).CloseWrite()
						tt.first = nil
					}
				}
				_ = c.SetDeadline(time.Now().Add(8 * time.Second))
				_, _ = c.Write(tt.first)
				doc, err := c.answer(7)
				if tt.want == "" {
					if err == nil || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "i/o timeout") {
						t.Fatalf("answer %v, err %v; want the connection closed", doc, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				ok, _ := doc.Lookup("ok").AsFloat64OK()
				msg, _ := doc.Lookup("errmsg").StringValueOK()
				if (ok == 1) != (tt.want == "ok") || tt.want != "ok" && !strings.Contains(msg, tt.want) {
					t.Errorf("answer %v, want %q", doc, tt.want)
				}
			})
		}
	}
}

// TestProbe: a TCP connection that sends nothing to the connector never reaches serve.
func TestProbe(t *testing.T) {
	p := startServe(t, nil)
	uri := p.startConnect(t, listener{profile: "read", token: shared.Issuer.Token(mongotest.Claims{})})[0]
	for range 5 {
		if !dials(strings.Split(strings.TrimPrefix(uri, "mongodb://"), "/")[0]) {
			t.Fatal("connector does not listen")
		}
	}
	time.Sleep(300 * time.Millisecond)
	if lines := p.log.lines("connect"); len(lines) > 0 {
		t.Errorf("probes reached serve: %v", lines)
	}
}

// TestMetadataLimits: metadata over mongod's limits is shortened instead of failing the login.
func TestMetadataLimits(t *testing.T) {
	p := startServe(t, nil)
	long := strings.Repeat("ü", 600)
	user := strings.Repeat("a", 90) + "@example.com"
	tok := shared.Issuer.Token(mongotest.Claims{User: user, Groups: []string{"readers"}})
	for name, metadata := range map[string]any{
		"everything too long": bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: long}}}, {Key: "driver", Value: bson.D{{Key: "name", Value: long}, {Key: "version", Value: long}}},
			{Key: "os", Value: bson.D{{Key: "type", Value: long}, {Key: "name", Value: long}}}, {Key: "platform", Value: long}},
		"no driver and os": bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: "x"}}}},
		"not a document":   "nonsense",
	} {
		t.Run(name, func(t *testing.T) {
			c, status, body := dialServe(t, p, "read", tok)
			if c == nil {
				t.Fatal(status, body)
			}
			_, _ = c.Write(opMsg(1, bson.D{{Key: "ismaster", Value: 1}, {Key: "helloOk", Value: true}, {Key: "client", Value: metadata}, {Key: "$db", Value: "admin"}}))
			doc, err := c.answer(1)
			if err != nil {
				t.Fatal(err)
			}
			if primary, ok := doc.Lookup("ismaster").BooleanOK(); !ok || primary || !doc.Lookup("helloOk").Boolean() {
				t.Fatalf("hello answer %v", doc)
			}
			_, _ = c.Write(opMsg(2, bson.D{{Key: "ping", Value: 1}, {Key: "$db", Value: "admin"}}))
			if doc, err := c.answer(2); err != nil || doc.Lookup("ok").AsFloat64() != 1 {
				t.Errorf("ping: %v %v", doc, err)
			}
		})
	}
}

// TestConnectionLimits: connections without a token are closed at the pre-auth limit and after the
// handshake timeout, upgraded ones no longer count as pre-auth but do count in total, and HTTP/2 is
// never negotiated.
func TestConnectionLimits(t *testing.T) {
	p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool {
		c.Limits.MaxPreAuthConnections, c.Limits.MaxConnections = 3, 5
		c.Limits.HandshakeTimeout = config.Duration(2 * time.Second)
		return true
	})
	tok := shared.Issuer.Token(mongotest.Claims{})
	idle := func() (closed bool) {
		conn, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = conn.Read(make([]byte, 1))
		return err != nil && !strings.Contains(err.Error(), "timeout")
	}
	for i := range 4 {
		if closed := idle(); closed != (i == 3) {
			t.Errorf("connection %d without a token closed: %v", i+1, closed)
		}
	}
	time.Sleep(2 * time.Second)
	// A verified token alone frees no slot, and a request whose body never comes ends with its answer.
	for i := range 6 {
		if i == 3 {
			time.Sleep(time.Second) // net/http lingers 500 ms after an answer that left a body unread
		}
		conn, err := tls.Dial("tcp", p.addr, shared.ClientTLS())
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(conn, "GET "+api.AccessPath+" HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer "+tok+"\r\nContent-Length: 100000\r\n\r\n")
		if b, err := io.ReadAll(conn); !strings.Contains(string(b), `{"profiles":["read"]}`) || err != nil && strings.Contains(err.Error(), "timeout") {
			t.Errorf("request %d with an unsent body: %v, %q", i+1, err, b)
		}
	}
	time.Sleep(time.Second)
	var held []net.Conn
	for range 4 {
		conn, err := tls.Dial("tcp", p.addr, shared.ClientTLS())
		if err != nil {
			break
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET "+api.AccessPath+" HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer "+tok+"\r\n")
		held = append(held, conn)
	}
	if len(held) != 3 {
		t.Errorf("%d unfinished requests with a token were held, want the pre-auth limit of 3", len(held))
	}
	for _, conn := range held {
		conn.Close()
	}
	time.Sleep(200 * time.Millisecond)
	conf := shared.ClientTLS()
	conf.NextProtos = []string{"h2", "http/1.1"}
	h2, err := tls.Dial("tcp", p.addr, conf)
	if err != nil {
		t.Fatalf("after the handshake timeout: %v", err)
	}
	if got := h2.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Errorf("negotiated %q", got)
	}
	h2.Close()
	for i := range 5 {
		c, status, body := dialServe(t, p, "read", tok)
		if c == nil {
			t.Fatalf("upgrade %d: %d %s", i+1, status, body)
		}
		_, _ = c.Write(opMsg(1, bson.D{{Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}}))
		if _, err := c.answer(1); err != nil {
			t.Fatal(err)
		}
	}
	if !idle() {
		t.Error("a sixth connection was accepted while five upgraded ones were open")
	}
}
