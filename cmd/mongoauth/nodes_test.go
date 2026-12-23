package main

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/mongotest"
	"github.com/LucStr/mongoauth/internal/proxy"
)

// readSlowly runs 24 cursors over one pool, pausing between batches so that their getMores land on
// other connections than the one that opened them, and returns how many failed.
func readSlowly(ctx context.Context, c *mongo.Client) (failed int, first error) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			err := func() error {
				cur, err := c.Database("orders").Collection("items").Find(ctx, bson.D{}, options.Find().SetBatchSize(500))
				if err != nil {
					return err
				}
				defer cur.Close(context.WithoutCancel(ctx))
				n := 0
				for cur.Next(ctx) {
					if n++; n%500 == 0 {
						time.Sleep(50 * time.Millisecond)
					}
				}
				if err := cur.Err(); err != nil {
					return err
				}
				if n != mongotest.Documents {
					return errors.New("cursor ended early")
				}
				return nil
			}()
			if err != nil {
				mu.Lock()
				defer mu.Unlock()
				failed++
				first = err
			}
		})
	}
	wg.Wait()
	return failed, first
}

// TestSlowCursors: every connection of a pool reaches one member, so no cursor is lost.
func TestSlowCursors(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	uri := p.startConnect(t, listener{profile: "read", token: shared.Issuer.Token(mongotest.Claims{})})[0]
	if failed, err := readSlowly(ctx, client(t, uri)); failed > 0 {
		t.Errorf("%d of 24 cursors failed: %v", failed, err)
	}
	nodes := map[any]int{}
	for _, l := range p.log.lines("connect") {
		nodes[l["node"]]++
	}
	total := 0
	for _, n := range nodes {
		total += n
	}
	if len(nodes) != 1 || total < 5 {
		t.Errorf("connections per node %v, want a pool on one node", nodes)
	}
}

// TestElectedPin: when the pinned secondary is elected primary, its read connections are cut and
// reads move, writes move to it, and no profile counts as failed because nodes changed roles.
func TestElectedPin(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	tok := shared.Issuer.Token(mongotest.Claims{Rows: everything()})
	uris := p.startConnect(t, listener{profile: "write:orders", token: tok}, listener{profile: "read", token: tok})
	writer, reader := client(t, uris[0]), client(t, uris[1])
	insert := func() error {
		_, err := writer.Database("orders").Collection("stepdown").InsertOne(ctx, bson.D{})
		return err
	}
	if err := insert(); err != nil {
		t.Fatal(err)
	}
	pinned, _, err := node(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := shared.Direct(pinned)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = direct.Disconnect(context.Background()) }()
	waitFor(t, 30*time.Second, "the pinned secondary to be elected", func() bool {
		_ = direct.Database("admin").RunCommand(ctx, bson.D{{Key: "replSetStepUp", Value: 1}}).Err()
		_, isPrimary, err := node(ctx, direct)
		return err == nil && isPrimary
	})
	waitFor(t, 30*time.Second, "writes on the new primary", func() bool {
		at, isPrimary, err := node(ctx, writer)
		return err == nil && isPrimary && at == pinned && insert() == nil
	})
	waitFor(t, 10*time.Second, "reads on another secondary", func() bool {
		at, isPrimary, err := node(ctx, reader)
		return err == nil && !isPrimary && at != pinned
	})
	if failed, err := readSlowly(ctx, reader); failed > 0 {
		t.Errorf("%d cursors failed after the election: %v", failed, err)
	}
	waitFor(t, 2*time.Second, "a read connection to be logged as cut because the pinned node was elected", func() bool {
		return slices.ContainsFunc(p.log.lines("disconnect"), func(d map[string]any) bool {
			return d["profile"] == "read" && d["node"] == pinned && d["reason"] == "node is no longer secondary"
		})
	})
	if lines := p.log.lines("profile refused"); len(lines) > 0 {
		t.Errorf("a role change counted as a failed check: %v", lines)
	}
}

// TestFrozenSecondary: a pinned member that stops answering loses its connections after three polls
// and reads move to the other secondary.
func TestFrozenSecondary(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	uri := p.startConnect(t, listener{profile: "read", token: shared.Issuer.Token(mongotest.Claims{})})[0]
	c := client(t, uri, options.Client().SetTimeout(3*time.Second))
	pinned, _, err := node(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := shared.Signal(ctx, pinned, "STOP"); err != nil {
		t.Fatal(err)
	}
	var thawed atomic.Bool
	thaw := func() {
		if !thawed.Swap(true) {
			if err := shared.Signal(context.Background(), pinned, "CONT"); err != nil {
				t.Error(err)
			}
		}
	}
	defer thaw()
	var moved string
	waitFor(t, 30*time.Second, "reads on the other secondary", func() bool {
		at, isPrimary, err := node(ctx, c)
		moved = at
		return err == nil && !isPrimary && at != pinned
	})
	waitFor(t, 2*time.Second, "a connection to the frozen member to be logged as cut", func() bool {
		return slices.ContainsFunc(p.log.lines("disconnect"), func(d map[string]any) bool {
			return d["node"] == pinned && d["reason"] == "node is lagging or not answering"
		})
	})
	if lines := p.log.lines("profile refused"); len(lines) > 0 {
		t.Errorf("a member that does not answer counted as a failed check: %v", lines)
	}
	thaw()
	if err := shared.Synced(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if at, _, err := node(ctx, c); err != nil || at != moved {
		t.Errorf("reads on %s, err %v; the pin must stay on %s when the first member is back", at, err, moved)
	}
}

// TestExpiry: a write connection ends with its token while a read the same token opened goes on.
func TestExpiry(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	exp := time.Now().Add(12 * time.Second)
	tok := shared.Issuer.Token(mongotest.Claims{Rows: everything(), Expiry: exp})
	uris := p.startConnect(t, listener{profile: "write:orders", token: tok}, listener{profile: "read", token: tok})
	noRetry := options.Client().SetRetryReads(false)
	writer, reader := client(t, uris[0], noRetry), client(t, uris[1], noRetry)
	open := func(c *mongo.Client) *mongo.Cursor {
		cur, err := c.Database("orders").Collection("items").Find(ctx, bson.D{}, options.Find().SetBatchSize(100))
		if err != nil || !cur.Next(ctx) {
			t.Fatalf("find: %v", err)
		}
		return cur
	}
	w, r := open(writer), open(reader)
	time.Sleep(time.Until(exp) + time.Second)
	drain := func(cur *mongo.Cursor) error {
		for cur.Next(ctx) {
		}
		return cur.Err()
	}
	if err := drain(r); err != nil {
		t.Errorf("the open read ended with its token: %v", err)
	}
	if err := drain(w); err == nil {
		t.Error("the write connection outlived its token")
	}
	var reasons []string
	for _, d := range p.log.lines("disconnect") {
		if d["profile"] == "write:orders" {
			reasons = append(reasons, d["reason"].(string))
		}
	}
	if !slices.Contains(reasons, "token expired") {
		t.Errorf("write connections ended with %v, want token expired", reasons)
	}
}

// TestMaxConnectionAge: a read ends at the age limit, however long its token is valid.
func TestMaxConnectionAge(t *testing.T) {
	p := startServe(t, func(c *config.Config, _ *proxy.Timing) bool {
		c.Limits.MaxConnectionAge = config.Duration(time.Second)
		return true
	})
	c, _, _ := dialServe(t, p, "read", shared.Issuer.Token(mongotest.Claims{}))
	start := time.Now()
	_, _ = c.Write(opMsg(1, bson.D{{Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}}))
	if _, err := c.answer(1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.answer(2); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("cut after %v: %v", time.Since(start), err)
	}
	waitFor(t, 2*time.Second, "the reason in the log", func() bool {
		return slices.ContainsFunc(p.log.lines("disconnect"), func(d map[string]any) bool { return d["reason"] == "maxConnectionAge" })
	})
}

// slowMember forwards to a member; while delay is set, each chunk of the member's answers waits, and
// while it is negative, only the connections that are already open work.
func slowMember(t *testing.T, member string, delay *atomic.Int64) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if delay.Load() < 0 {
					return
				}
				up, err := net.Dial("tcp", member)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, conn); up.Close() }()
				buf := make([]byte, 32<<10)
				for {
					n, err := up.Read(buf)
					if err != nil {
						return
					}
					time.Sleep(time.Duration(max(0, delay.Load())))
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return "localhost:" + port(ln.Addr().String())
}

// TestFailedRechecks: when new logins fail for a reason that is not the profile's, such as a member's
// expired certificate, an open profile stays open and the cause is logged once, not every second.
func TestFailedRechecks(t *testing.T) {
	var delay atomic.Int64
	p := startServe(t, func(c *config.Config, _ *proxy.Timing) bool {
		var members []string
		for _, m := range shared.Members {
			members = append(members, slowMember(t, m, &delay))
		}
		c.Instances[0].URI = "mongodb://" + strings.Join(members, ",")
		return true
	})
	// Before the first pass a check may have failed too, while no member was known yet.
	count := func() (n int) {
		for _, l := range p.log.lines("profile check failed") {
			if l["profile"] == "read" {
				n++
			}
		}
		return n
	}
	before := count()
	delay.Store(-1)
	waitFor(t, 5*time.Second, "the failed check in the log", func() bool { return count() > before })
	time.Sleep(2 * time.Second)
	if n := count() - before; n != 1 || len(p.log.lines("profile refused")) > 0 {
		t.Errorf("logged %d times, refused %v", n, p.log.lines("profile refused"))
	}
	var a api.Access
	if status := p.get(t, api.AccessPath, shared.Issuer.Token(mongotest.Claims{}), &a); status != 200 || len(a.Profiles) != 1 {
		t.Errorf("access %d %v, want the profile still open", status, a.Profiles)
	}
}

// TestExpiryDuringLogin: a token that expires while serve logs in opens nothing, and a write the
// client sent along with its hello never reaches MongoDB.
func TestExpiryDuringLogin(t *testing.T) {
	ctx := testContext(t)
	var delay atomic.Int64
	p := startServe(t, func(c *config.Config, tm *proxy.Timing) bool {
		var members []string
		for _, m := range shared.Members {
			members = append(members, slowMember(t, m, &delay))
		}
		c.Instances[0].URI = "mongodb://" + strings.Join(members, ",")
		tm.PollTimeout = 10 * time.Second
		return true
	})
	attempt := func(marker string, expires time.Duration) (bson.Raw, error) {
		c, status, body := dialServe(t, p, "write:orders", shared.Issuer.Token(mongotest.Claims{Rows: everything(), Expiry: time.Now().Add(expires)}))
		if c == nil {
			t.Fatal(status, body)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		_, _ = c.Write(append(opMsg(1, bson.D{{Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}}),
			opMsg(2, bson.D{{Key: "insert", Value: "buffered"}, {Key: "documents", Value: bson.A{bson.D{{Key: "_id", Value: marker}}}}, {Key: "$db", Value: "orders"}})...))
		doc, err := c.answer(1)
		if err == nil && doc.Lookup("ok").AsFloat64() == 1 {
			_, err = c.answer(2)
		}
		return doc, err
	}
	written := func(marker string) bool {
		n, err := shared.Root.Database("orders").Collection("buffered").CountDocuments(ctx, bson.D{{Key: "_id", Value: marker}})
		if err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	if doc, err := attempt("in time", time.Minute); err != nil || !written("in time") {
		t.Fatalf("with a fresh token the buffered write must work, or this test proves nothing: %v %v", doc, err)
	}
	delay.Store(int64(800 * time.Millisecond))
	doc, err := attempt("too late", 2*time.Second)
	delay.Store(0)
	if err != nil || doc.Lookup("ok").AsFloat64() != 0 || !strings.Contains(doc.Lookup("errmsg").StringValue(), "token expired during the login") {
		t.Errorf("answer %v, err %v, want a refusal with the reason", doc, err)
	}
	time.Sleep(2 * time.Second)
	if written("too late") {
		t.Error("the write reached MongoDB after its token expired")
	}
	if !slices.ContainsFunc(p.log.lines("connect"), func(l map[string]any) bool { return l["reason"] == "token expired during the login" }) {
		t.Error("the log does not say that the token expired during the login")
	}
}
