package main

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/LucStr/mongoauth/internal/mongotest"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	p, err := mongotest.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func dials(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}
