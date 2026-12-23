// Package wire reads and writes the few MongoDB messages mongoauth handles itself: the client's
// first hello, the answer to it, and the commands of the upstream login.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

const (
	opReply = 1
	opQuery = 2004
	opMsg   = 2013

	headerLen = 16

	flagChecksum = 1 << 0
	// requiredFlags are the OP_MSG flag bits a receiver must understand or refuse.
	requiredFlags = 0xffff
)

var (
	ErrMalformed = errors.New("not a MongoDB command message")
	ErrTooLarge  = errors.New("the first message is too large")
)

// Message is one command as a client sent it.
type Message struct {
	RequestID int32
	Doc       bson.Raw
	// Raw is the whole message, to forward it unchanged.
	Raw    []byte
	opcode int32
}

// ReadFrame reads one whole message of any kind of at most max bytes; with ErrTooLarge it returns the
// header alone.
func ReadFrame(r io.Reader, max int) ([]byte, error) {
	b := make([]byte, headerLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	n := int64(int32(binary.LittleEndian.Uint32(b)))
	switch {
	case n < headerLen:
		return nil, ErrMalformed
	case n > int64(max):
		return b, ErrTooLarge
	}
	b = append(b, make([]byte, n-headerLen)...)
	if _, err := io.ReadFull(r, b[headerLen:]); err != nil {
		return nil, err
	}
	return b, nil
}

// ReadMessage reads one OP_MSG or OP_QUERY command of at most max bytes. When only the body is bad
// it returns the message without Doc next to the error, so the caller can still answer it.
func ReadMessage(r io.Reader, max int) (*Message, error) {
	b, err := ReadFrame(r, max)
	if b == nil {
		return nil, err
	}
	m := &Message{RequestID: int32(binary.LittleEndian.Uint32(b[4:])), opcode: int32(binary.LittleEndian.Uint32(b[12:]))}
	if m.opcode != opMsg && m.opcode != opQuery {
		return nil, ErrMalformed
	}
	if err != nil {
		return m, err
	}
	m.Raw = b
	if m.opcode == opMsg {
		m.Doc, err = msgBody(m.Raw[headerLen:])
	} else {
		m.Doc, err = queryBody(m.Raw[headerLen:])
	}
	return m, err
}

// msgBody is the one document of an OP_MSG without document sequences, which no login command has.
func msgBody(b []byte) (bson.Raw, error) {
	if len(b) < 5 {
		return nil, ErrMalformed
	}
	flags := binary.LittleEndian.Uint32(b)
	if flags&requiredFlags&^flagChecksum != 0 || b[4] != 0 {
		return nil, ErrMalformed
	}
	b = b[5:]
	if flags&flagChecksum != 0 {
		if len(b) < 4 {
			return nil, ErrMalformed
		}
		b = b[:len(b)-4]
	}
	doc, rest, err := document(b)
	if err != nil || len(rest) != 0 {
		return nil, ErrMalformed
	}
	return doc, nil
}

func queryBody(b []byte) (bson.Raw, error) {
	if len(b) < 4 {
		return nil, ErrMalformed
	}
	ns, rest, ok := strings.Cut(string(b[4:]), "\x00")
	if !ok || !strings.HasSuffix(ns, ".$cmd") || len(rest) < 8 {
		return nil, ErrMalformed
	}
	doc, _, err := document(b[4+len(ns)+1+8:])
	return doc, err
}

func document(b []byte) (doc bson.Raw, rest []byte, err error) {
	if len(b) < 5 {
		return nil, nil, ErrMalformed
	}
	n := int64(int32(binary.LittleEndian.Uint32(b)))
	if n < 5 || n > int64(len(b)) {
		return nil, nil, ErrMalformed
	}
	doc = bson.Raw(b[:n])
	if doc.Validate() != nil {
		return nil, nil, ErrMalformed
	}
	return doc, b[n:], nil
}

// Hello returns the hello command's name as the client spelled it: hello, isMaster or ismaster.
func (m *Message) Hello() (string, bool) {
	el, err := m.Doc.IndexErr(0)
	if err != nil {
		return "", false
	}
	switch name := el.Key(); name {
	case "hello", "isMaster", "ismaster":
		return name, true
	}
	return "", false
}

// Flag reports whether the command sets key to true.
func (m *Message) Flag(key string) bool {
	v, err := m.Doc.LookupErr(key)
	if err != nil {
		return false
	}
	b, ok := v.BooleanOK()
	return ok && b
}

// Reply frames doc as the answer to m, in m's own framing.
func (m *Message) Reply(doc bson.Raw) []byte {
	if m.opcode == opMsg {
		return frame(m.RequestID, opMsg, append(make([]byte, 5), doc...))
	}
	body := make([]byte, 20, 20+len(doc))
	binary.LittleEndian.PutUint32(body[0:], 8) // AwaitCapable, as every mongod sets it
	binary.LittleEndian.PutUint32(body[16:], 1)
	return frame(m.RequestID, opReply, append(body, doc...))
}

// Refusal is a server error code with its name, as drivers print them.
type Refusal struct {
	Code int32
	Name string
}

// None of these codes may be one drivers treat as "not primary" or "shutting down": they retry those.
var (
	BadValue             = Refusal{2, "BadValue"}
	HostUnreachable      = Refusal{6, "HostUnreachable"}
	Unauthorized         = Refusal{13, "Unauthorized"}
	AuthenticationFailed = Refusal{18, "AuthenticationFailed"}
	TooManyConnections   = Refusal{365, "TemporarilyUnavailable"}
)

// ForStatus is the refusal that stands for an HTTP status serve answers before the upgrade.
func ForStatus(status int) Refusal {
	switch status {
	case http.StatusBadRequest:
		return BadValue
	case http.StatusUnauthorized:
		return AuthenticationFailed
	case http.StatusForbidden:
		return Unauthorized
	case http.StatusTooManyRequests:
		return TooManyConnections
	}
	return HostUnreachable
}

// Reject answers m on conn with a refusal and reads r until the client closes, so that the answer
// is not lost to a reset from unread input.
func (m *Message) Reject(conn net.Conn, r io.Reader, refusal Refusal, msg string) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(m.Refuse(refusal, msg)); err != nil {
		return
	}
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
}

// Refuse frames an ok: 0 answer to m.
func (m *Message) Refuse(r Refusal, msg string) []byte {
	doc, err := bson.Marshal(bson.D{{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: msg}, {Key: "code", Value: r.Code}, {Key: "codeName", Value: r.Name}})
	if err != nil {
		panic(err)
	}
	return m.Reply(doc)
}

var requestID atomic.Int32

func frame(responseTo, opcode int32, body []byte) []byte {
	b := make([]byte, headerLen, headerLen+len(body))
	binary.LittleEndian.PutUint32(b[0:], uint32(headerLen+len(body)))
	binary.LittleEndian.PutUint32(b[4:], uint32(requestID.Add(1)))
	binary.LittleEndian.PutUint32(b[8:], uint32(responseTo))
	binary.LittleEndian.PutUint32(b[12:], uint32(opcode))
	return append(b, body...)
}

// CommandError is an ok: 0 answer from MongoDB. The server's text is left out on purpose: it can
// repeat parts of the command, which must not reach a log.
type CommandError struct {
	Command string
	Code    int32
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("%s failed with MongoDB error code %d", e.Command, e.Code)
}

// Denied reports whether MongoDB refused the login or the right to run the command; 334 is a user
// without a SCRAM-SHA-256 password.
func (e *CommandError) Denied() bool {
	return e.Code == Unauthorized.Code || e.Code == AuthenticationFailed.Code || e.Code == 334
}

// maxReply bounds an answer to one of mongoauth's own commands.
const maxReply = 4 << 20

// Run sends cmd to the admin database as OP_MSG and returns its answer; ok: 0 is a *CommandError.
func Run(rw io.ReadWriter, cmd bson.D) (bson.Raw, error) {
	doc, err := bson.Marshal(append(cmd, bson.E{Key: "$db", Value: "admin"}))
	if err != nil {
		return nil, err
	}
	req := frame(0, opMsg, append(make([]byte, 5), doc...))
	if _, err := rw.Write(req); err != nil {
		return nil, err
	}
	m, err := ReadMessage(rw, maxReply)
	if err != nil {
		return nil, err
	}
	if m.opcode != opMsg || binary.LittleEndian.Uint32(m.Raw[8:]) != binary.LittleEndian.Uint32(req[4:]) {
		return nil, ErrMalformed
	}
	ok, _ := m.Doc.Lookup("ok").AsFloat64OK()
	if ok != 1 {
		code, _ := m.Doc.Lookup("code").AsInt64OK()
		return nil, &CommandError{cmd[0].Key, int32(code)}
	}
	return m.Doc, nil
}
