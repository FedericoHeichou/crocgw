// Package gwproto defines the wire formats shared by crocgw components:
//
//   - the CGI handler (HTTP in front, Unix domain socket behind),
//   - the daemon (Unix domain socket in front, embedded croc server behind),
//   - the client sidecar (which speaks only the HTTP side).
//
// The UDS frame protocol is deliberately tiny: one request frame per HTTP
// request, one response frame back. No connection state lives here; all relay
// state lives in the daemon keyed by session id.
//
// Request  frame: [op uint8][sidLen uint16 LE][bodyLen uint32 LE][sid bytes...][body bytes...]
// Response frame: [status uint8][bodyLen uint32 LE][body bytes...]
package gwproto

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Ops carried in a request frame.
const (
	OpOpen  byte = 1 // body: JSON(OpenBody). Attach a new virtual connection for sid on the given logical port.
	OpPush  byte = 2 // body: raw client->relay bytes for an existing session.
	OpPoll  byte = 3 // body: JSON(PollBody). Long-poll for relay->client bytes.
	OpClose byte = 4 // body: empty. Destroy the session.
	OpPing  byte = 5 // body: empty. Liveness probe; daemon answers "pong".
)

// Statuses carried in a response frame.
const (
	StatusOK     byte = 0
	StatusErr    byte = 1 // body: human-readable error message
	StatusClosed byte = 2 // session unknown or destroyed; body: empty
)

// MaxSIDLen bounds the session identifier carried in UDS frames. The HTTP API
// enforces the same bound, so oversized sids are rejected before framing.
const MaxSIDLen = 128

// OpenBody is the JSON body of OpOpen.
type OpenBody struct {
	Port string `json:"port"` // logical relay port identifier (numeric string)
	IP   string `json:"ip"`   // original client IP from trusted REMOTE_ADDR metadata
}

// PollBody is the JSON body of OpPoll.
type PollBody struct {
	WaitMS   int64 `json:"waitMs"`   // how long the daemon may hold the poll
	MaxBytes int   `json:"maxBytes"` // maximum bytes returned per poll
}

var (
	ErrShortFrame = errors.New("gwproto: truncated frame")
	ErrBadOp      = errors.New("gwproto: unknown op")
	ErrBadStatus  = errors.New("gwproto: unknown status")
)

// EncodeRequest builds a request frame. Callers must validate len(sid) <=
// MaxSIDLen; if it is larger the sid is truncated so the frame stays well-formed.
func EncodeRequest(op byte, sid string, body []byte) []byte {
	if len(sid) > MaxSIDLen {
		sid = sid[:MaxSIDLen]
	}
	buf := make([]byte, 7+len(sid)+len(body))
	buf[0] = op
	binary.LittleEndian.PutUint16(buf[1:3], uint16(len(sid)))
	binary.LittleEndian.PutUint32(buf[3:7], uint32(len(body)))
	copy(buf[7:], sid)
	copy(buf[7+len(sid):], body)
	return buf
}

// HeaderLen is the size of the fixed request frame header.
const HeaderLen = 7

// DecodeRequest parses a request frame. body aliases the input frame.
func DecodeRequest(frame []byte) (op byte, sid string, body []byte, err error) {
	if len(frame) < HeaderLen {
		return 0, "", nil, ErrShortFrame
	}
	op = frame[0]
	sidLen := int(binary.LittleEndian.Uint16(frame[1:3]))
	bodyLen := int(binary.LittleEndian.Uint32(frame[3:7]))
	if len(frame) < HeaderLen+sidLen+bodyLen {
		return 0, "", nil, ErrShortFrame
	}
	switch op {
	case OpOpen, OpPush, OpPoll, OpClose, OpPing:
	default:
		return 0, "", nil, fmt.Errorf("%w: %d", ErrBadOp, op)
	}
	return op, string(frame[HeaderLen : HeaderLen+sidLen]), frame[HeaderLen+sidLen:], nil
}

// EncodeResponse builds a response frame.
func EncodeResponse(status byte, body []byte) []byte {
	buf := make([]byte, 5+len(body))
	buf[0] = status
	binary.LittleEndian.PutUint32(buf[1:5], uint32(len(body)))
	copy(buf[5:], body)
	return buf
}

// DecodeResponse parses a response frame. body aliases the input frame.
func DecodeResponse(frame []byte) (status byte, body []byte, err error) {
	if len(frame) < 5 {
		return 0, nil, ErrShortFrame
	}
	status = frame[0]
	n := binary.LittleEndian.Uint32(frame[1:5])
	if uint64(len(frame)-5) < uint64(n) {
		return 0, nil, ErrShortFrame
	}
	switch status {
	case StatusOK, StatusErr, StatusClosed:
	default:
		return 0, nil, fmt.Errorf("%w: %d", ErrBadStatus, status)
	}
	return status, frame[5 : 5+int(n)], nil
}
