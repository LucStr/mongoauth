package wire

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// mongod refuses a hello whose client metadata exceeds these.
const (
	maxAppName  = 128
	maxMetadata = 512
)

// UpstreamHello is mongoauth's own hello for user: the client's metadata with user in front of its
// application name and the client's compression list; nothing else of the client's command is passed on.
func UpstreamHello(user string, client bson.Raw) bson.D {
	cmd := bson.D{{Key: "hello", Value: 1}, {Key: "client", Value: metadata(user, client)}}
	if v, err := client.LookupErr("compression"); err == nil && v.Type == bson.TypeArray {
		cmd = append(cmd, bson.E{Key: "compression", Value: v})
	}
	return cmd
}

// ClientReply turns the upstream's hello answer into the answer to the client's m: the legacy
// spellings expect ismaster, and helloOk tells a driver that asked that it may switch to hello.
func (m *Message) ClientReply(upstream bson.Raw) ([]byte, error) {
	els, err := upstream.Elements()
	if err != nil {
		return nil, err
	}
	name, _ := m.Hello()
	var out bson.D
	for _, el := range els {
		key := el.Key()
		if key == "helloOk" {
			continue
		}
		if key == "isWritablePrimary" && name != "hello" {
			key = "ismaster"
		}
		out = append(out, bson.E{Key: key, Value: el.Value()})
	}
	if m.Flag("helloOk") {
		out = append(bson.D{{Key: "helloOk", Value: true}}, out...)
	}
	doc, err := bson.Marshal(out)
	if err != nil {
		return nil, err
	}
	return m.Reply(doc), nil
}

// metadata builds the client document of hello: "<user>/<application>", then the client's driver,
// os, platform and env as far as they fit; mongod requires driver.name, driver.version and os.type.
func metadata(user string, hello bson.Raw) bson.D {
	str := func(path ...string) string {
		v, err := hello.LookupErr(append([]string{"client"}, path...)...)
		if err != nil {
			return ""
		}
		s, _ := v.StringValueOK()
		return printable(strings.ToValidUTF8(s, ""))
	}
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	app := truncate(printable(user)+"/"+str("application", "name"), maxAppName)
	driverName, driverVersion := or(str("driver", "name"), "mongoauth"), or(str("driver", "version"), "unknown")
	osType := or(str("os", "type"), "unknown")
	optional := []struct{ doc, key string }{{"os", "name"}, {"os", "architecture"}, {"os", "version"}, {"", "platform"}, {"", "env"}}
	for keep := len(optional); ; {
		osDoc := bson.D{{Key: "type", Value: osType}}
		var tail bson.D
		for _, o := range optional[:keep] {
			switch {
			case o.doc == "os":
				if s := str("os", o.key); s != "" {
					osDoc = append(osDoc, bson.E{Key: o.key, Value: s})
				}
			case o.key == "platform":
				if s := str("platform"); s != "" {
					tail = append(tail, bson.E{Key: "platform", Value: s})
				}
			default:
				if v, err := hello.LookupErr("client", o.key); err == nil && v.Type == bson.TypeEmbeddedDocument {
					tail = append(tail, bson.E{Key: o.key, Value: v})
				}
			}
		}
		doc := append(bson.D{
			{Key: "application", Value: bson.D{{Key: "name", Value: app}}},
			{Key: "driver", Value: bson.D{{Key: "name", Value: driverName}, {Key: "version", Value: driverVersion}}},
			{Key: "os", Value: osDoc},
		}, tail...)
		if b, err := bson.Marshal(doc); err == nil && len(b) <= maxMetadata {
			return doc
		}
		if keep > 0 {
			keep--
			continue
		}
		driverName, driverVersion, osType = truncate(driverName, 64), truncate(driverVersion, 64), truncate(osType, 64)
	}
}

// printable drops control characters, which would let a name forge lines in mongod's log.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
}

// truncate shortens s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
