package main

import (
	"context"
	"crypto/tls"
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

	"github.com/LucStr/mongoauth/internal/mongotest"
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

// TestSlowCursors: with every connection of a pool on one pinned secondary no cursor is lost. The
// control sends each connection to another member and must lose some, or the test proves nothing.
func TestSlowCursors(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	uri := p.startConnect(t, listener{profile: "read", token: shared.Issuer.Token(mongotest.Claims{})})[0]
	if failed, err := readSlowly(ctx, client(t, uri)); failed > 0 {
		t.Errorf("%d of 24 cursors failed on the pinned secondary: %v", failed, err)
	}

	primary, err := shared.Primary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondaries := slices.DeleteFunc(slices.Clone(shared.Members), func(m string) bool { return m == primary })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for i := 0; ; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				up, err := tls.Dial("tcp", secondaries[i%2], shared.ClientTLS())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, conn); up.Close() }()
				_, _ = io.Copy(conn, up)
			}()
		}
	}()
	control := client(t, "mongodb://mongoauth-read:example-read-password@"+ln.Addr().String()+"/?directConnection=true&maxPoolSize=10")
	if failed, _ := readSlowly(ctx, control); failed == 0 {
		t.Error("control: no cursor failed with connections spread over two secondaries")
	}
}

// TestStepDown: a write connection never outlives its member's primary role, writes come back on
// the new primary, and reads are never served by a primary for longer than a poll takes to see it.
func TestStepDown(t *testing.T) {
	ctx := testContext(t)
	p := startServe(t, nil)
	uris := p.startConnect(t, listener{profile: "write:orders", token: shared.Issuer.Token(mongotest.Claims{Rows: everything()})},
		listener{profile: "read", token: shared.Issuer.Token(mongotest.Claims{Rows: everything()})})
	writer, reader := client(t, uris[0]), client(t, uris[1])
	insert := func() error {
		_, err := writer.Database("orders").Collection("stepdown").InsertOne(ctx, bson.D{})
		return err
	}
	// Twice, so that the pinned secondary becomes primary at least once with three members and two moves.
	for range 2 {
		if err := insert(); err != nil {
			t.Fatal(err)
		}
		old, isPrimary, err := node(ctx, writer)
		if err != nil || !isPrimary {
			t.Fatalf("writer on %s, primary %v, err %v", old, isPrimary, err)
		}
		_ = shared.Admin(ctx, bson.D{{Key: "replSetStepDown", Value: 20}, {Key: "secondaryCatchUpPeriodSecs", Value: 5}, {Key: "force", Value: true}})
		waitFor(t, 30*time.Second, "writes on the new primary", func() bool {
			at, isPrimary, err := node(ctx, writer)
			return err == nil && isPrimary && at != old && insert() == nil
		})
		waitFor(t, 10*time.Second, "reads on a secondary", func() bool {
			_, isPrimary, err := node(ctx, reader)
			return err == nil && !isPrimary
		})
		for range 20 {
			if at, isPrimary, err := node(ctx, reader); err == nil && isPrimary {
				t.Fatalf("read served by the primary %s", at)
			}
		}
		if failed, err := readSlowly(ctx, reader); failed > 0 {
			t.Fatalf("%d cursors failed after the step-down: %v", failed, err)
		}
		// The old primary may not stand for election again before its 20 s are over.
		_ = shared.Admin(ctx, bson.D{{Key: "ping", Value: 1}})
	}
	cut := 0
	for _, d := range p.log.lines("disconnect") {
		if strings.Contains(d["reason"].(string), "node is no longer primary") || d["reason"] == "another node became primary" || d["reason"] == "upstream closed" {
			cut++
		}
	}
	if cut == 0 {
		t.Error("no connection was cut by a step-down")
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
	if !slices.ContainsFunc(p.log.lines("disconnect"), func(d map[string]any) bool {
		return d["node"] == pinned && d["reason"] == "node is lagging or not answering"
	}) {
		t.Error("no connection to the frozen member was cut")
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

// TestExpiry: a write connection ends with its token while a read the same token opened goes on;
// maxConnectionAge is what ends a read.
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
