package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func marshal(t *testing.T, v any) bson.Raw {
	t.Helper()
	b, err := bson.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func msg(id, flags uint32, doc bson.Raw, tail ...byte) []byte {
	body := binary.LittleEndian.AppendUint32(nil, flags)
	b := frame(0, opMsg, append(append(append(body, 0), doc...), tail...))
	binary.LittleEndian.PutUint32(b[4:], id)
	return b
}

func query(id uint32, ns string, doc bson.Raw) []byte {
	body := append(make([]byte, 4), ns+"\x00"...)
	b := frame(0, opQuery, append(append(body, make([]byte, 8)...), doc...))
	binary.LittleEndian.PutUint32(b[4:], id)
	return b
}

func TestReadMessage(t *testing.T) {
	hello := marshal(t, bson.D{{Key: "hello", Value: 1}, {Key: "helloOk", Value: true}})
	legacy := marshal(t, bson.D{{Key: "ismaster", Value: 1}})
	ping := marshal(t, bson.D{{Key: "ping", Value: 1}})
	broken := append(bson.Raw{}, hello...)
	broken[4] = 0x7f
	resize := func(b []byte, n uint32) []byte {
		b = bytes.Clone(b)
		binary.LittleEndian.PutUint32(b, n)
		return b
	}
	tests := []struct {
		name       string
		in         []byte
		hello      string
		err        error
		answerable bool
	}{
		{"OP_MSG hello", msg(7, 0, hello), "hello", nil, true},
		{"OP_MSG with a checksum and exhaustAllowed", msg(7, 1|1<<16, hello, 1, 2, 3, 4), "hello", nil, true},
		{"OP_QUERY ismaster", query(7, "admin.$cmd", legacy), "ismaster", nil, true},
		{"another command", msg(7, 0, ping), "", nil, true},
		{"moreToCome", msg(7, 2, hello), "", ErrMalformed, true},
		{"unknown required flag", msg(7, 4, hello), "", ErrMalformed, true},
		{"trailing section", msg(7, 0, hello, 1, 0), "", ErrMalformed, true},
		{"broken document", msg(7, 0, broken), "", ErrMalformed, true},
		{"empty body", frame(0, opMsg, nil), "", ErrMalformed, true},
		{"OP_QUERY on a collection", query(7, "core.items", legacy), "", ErrMalformed, true},
		{"OP_QUERY without a document", query(7, "admin.$cmd", nil), "", ErrMalformed, true},
		{"too large", resize(msg(7, 0, hello), 1<<30), "", ErrTooLarge, true},
		{"negative length", resize(msg(7, 0, hello), 1<<31+5), "", ErrMalformed, false},
		{"HTTP", []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"), "", ErrMalformed, false},
		{"cut short", msg(7, 0, hello)[:30], "", io.ErrUnexpectedEOF, false},
		{"nothing", nil, "", io.EOF, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ReadMessage(bytes.NewReader(tt.in), 1<<16)
			if !errors.Is(err, tt.err) || (m != nil) != tt.answerable {
				t.Fatalf("message %v, err %v; want answerable %v, err %v", m, err, tt.answerable, tt.err)
			}
			if err != nil {
				return
			}
			if name, ok := m.Hello(); name != tt.hello || ok != (tt.hello != "") || m.RequestID != 7 || !bytes.Equal(m.Raw, tt.in) {
				t.Errorf("hello %q %v, request %d", name, ok, m.RequestID)
			}
		})
	}
}

// TestClientReply: the answer uses the client's framing, request id and spelling.
func TestClientReply(t *testing.T) {
	up := marshal(t, bson.D{{Key: "isWritablePrimary", Value: false}, {Key: "secondary", Value: true}, {Key: "ok", Value: 1.0}})
	tests := []struct {
		name            string
		first           []byte
		opcode          uint32
		docAt           int
		primary, absent string
		helloOk         bool
	}{
		{"hello", msg(9, 0, marshal(t, bson.D{{Key: "hello", Value: 1}})), opMsg, 21, "isWritablePrimary", "ismaster", false},
		{"legacy OP_QUERY", query(9, "admin.$cmd", marshal(t, bson.D{{Key: "ismaster", Value: 1}, {Key: "helloOk", Value: true}})), opReply, 36, "ismaster", "isWritablePrimary", true},
		{"camel case OP_MSG", msg(9, 0, marshal(t, bson.D{{Key: "isMaster", Value: 1}, {Key: "helloOk", Value: true}})), opMsg, 21, "ismaster", "isWritablePrimary", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ReadMessage(bytes.NewReader(tt.first), 1<<16)
			if err != nil {
				t.Fatal(err)
			}
			b, err := m.ClientReply(up)
			if err != nil {
				t.Fatal(err)
			}
			for name, b := range map[string][]byte{"reply": b, "refusal": m.Refuse(Unauthorized, "no")} {
				if binary.LittleEndian.Uint32(b) != uint32(len(b)) || binary.LittleEndian.Uint32(b[8:]) != 9 || binary.LittleEndian.Uint32(b[12:]) != tt.opcode {
					t.Fatalf("%s: header % x", name, b[:16])
				}
			}
			doc := bson.Raw(b[tt.docAt:])
			if err := doc.Validate(); err != nil {
				t.Fatal(err)
			}
			if v, ok := doc.Lookup(tt.primary).BooleanOK(); !ok || v {
				t.Errorf("%s = %v %v", tt.primary, v, ok)
			}
			if _, err := doc.LookupErr(tt.absent); err == nil {
				t.Errorf("%s is set", tt.absent)
			}
			if _, err := doc.LookupErr("helloOk"); (err == nil) != tt.helloOk {
				t.Errorf("helloOk present: %v", err == nil)
			}
		})
	}
}

func TestMetadata(t *testing.T) {
	long := strings.Repeat("ü", 400)
	driver := bson.D{{Key: "name", Value: "PyMongo"}, {Key: "version", Value: "4.1"}}
	os := bson.D{{Key: "type", Value: "Linux"}, {Key: "name", Value: "Linux"}, {Key: "version", Value: "6.1"}}
	tests := []struct {
		name, user string
		client     any
		app        string // "" checks only the limits and the user
		kept, gone [][]string
	}{
		{"complete", "alice@example.com", bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: "etl"}}}, {Key: "driver", Value: driver}, {Key: "os", Value: os}, {Key: "platform", Value: "CPython"}},
			"alice@example.com/etl", [][]string{{"os", "version"}, {"platform"}}, nil},
		{"no client document", "alice@example.com", nil, "alice@example.com/", [][]string{{"driver", "version"}, {"os", "type"}}, nil},
		{"wrong types", "alice@example.com", bson.D{{Key: "application", Value: 1}, {Key: "driver", Value: "x"}, {Key: "os", Value: bson.D{{Key: "type", Value: 5}}}, {Key: "env", Value: 3}},
			"alice@example.com/", [][]string{{"driver", "name"}, {"os", "type"}}, [][]string{{"env"}}},
		{"long application name", "alice@example.com", bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: long}}}, {Key: "driver", Value: driver}, {Key: "os", Value: os}},
			"", [][]string{{"os", "version"}}, nil},
		{"long platform, and env, which is not passed on", "alice@example.com", bson.D{{Key: "driver", Value: driver}, {Key: "os", Value: os}, {Key: "platform", Value: long}, {Key: "env", Value: bson.D{{Key: "x", Value: "forged\n"}}}},
			"alice@example.com/", [][]string{{"os", "version"}}, [][]string{{"platform"}, {"env"}}},
		{"everything long", strings.Repeat("a", 200) + "@example.com", bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: long}}},
			{Key: "driver", Value: bson.D{{Key: "name", Value: long}, {Key: "version", Value: long}}}, {Key: "os", Value: bson.D{{Key: "type", Value: long}, {Key: "name", Value: long}}}},
			strings.Repeat("a", 128), [][]string{{"driver", "name"}, {"driver", "version"}, {"os", "type"}}, [][]string{{"os", "name"}}},
		{"control characters", "ali\nce\x00@example.com", bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: "e\ntl\x00"}}}}, "alice@example.com/etl", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hello := bson.D{{Key: "hello", Value: 1}}
			if tt.client != nil {
				hello = append(hello, bson.E{Key: "client", Value: tt.client})
			}
			doc := marshal(t, metadata(tt.user, marshal(t, hello)))
			app := doc.Lookup("application", "name").StringValue()
			if len(doc) > maxMetadata || len(app) > maxAppName || !utf8.ValidString(app) {
				t.Fatalf("%d bytes, application name %d bytes", len(doc), len(app))
			}
			if tt.app != "" && app != tt.app || tt.app == "" && !strings.HasPrefix(app, tt.user+"/ü") {
				t.Errorf("application name %q", app)
			}
			for _, p := range tt.kept {
				if _, err := doc.LookupErr(p...); err != nil {
					t.Errorf("%v is missing", p)
				}
			}
			for _, p := range tt.gone {
				if _, err := doc.LookupErr(p...); err == nil {
					t.Errorf("%v was kept", p)
				}
			}
		})
	}
}

// TestUpstreamHello: only the compression list is passed on, none of the flags that would make
// mongod stream answers or log someone in.
func TestUpstreamHello(t *testing.T) {
	client := marshal(t, bson.D{{Key: "ismaster", Value: 1}, {Key: "compression", Value: bson.A{"zstd", "snappy"}}, {Key: "maxAwaitTimeMS", Value: 10000},
		{Key: "topologyVersion", Value: bson.D{}}, {Key: "speculativeAuthenticate", Value: bson.D{{Key: "saslStart", Value: 1}}}, {Key: "saslSupportedMechs", Value: "admin.x"}})
	doc := marshal(t, UpstreamHello("alice@example.com", client))
	els, _ := doc.Elements()
	var keys []string
	for _, el := range els {
		keys = append(keys, el.Key())
	}
	if got := strings.Join(keys, " "); got != "hello client compression" {
		t.Fatalf("keys %s", got)
	}
	if a, _ := doc.Lookup("compression").Array().Values(); len(a) != 2 || a[0].StringValue() != "zstd" {
		t.Errorf("compression %v", a)
	}
}
