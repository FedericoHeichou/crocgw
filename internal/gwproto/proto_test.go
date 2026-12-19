package gwproto

import (
	"bytes"
	"testing"
)

func TestRequestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		op   byte
		sid  string
		body []byte
	}{
		{OpPing, "", nil},
		{OpOpen, "abc123", []byte(`{"port":"9009","ip":"203.0.113.7"}`)},
		{OpPush, "sid_x.y-z", bytes.Repeat([]byte("x"), 70000)},
		{OpPoll, "s", []byte(`{"waitMs":25000,"maxBytes":65536}`)},
		{OpClose, strings_repeat("a", MaxSIDLen), nil},
	} {
		frame := EncodeRequest(tc.op, tc.sid, tc.body)
		op, sid, body, err := DecodeRequest(frame)
		if err != nil {
			t.Fatalf("op %d: decode: %v", tc.op, err)
		}
		if op != tc.op || sid != tc.sid || !bytes.Equal(body, tc.body) {
			t.Fatalf("op %d: round trip mismatch: op=%d sid=%q bodylen=%d", tc.op, op, sid, len(body))
		}
	}
}

func strings_repeat(s string, n int) string {
	out := make([]byte, 0, n*len(s))
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

func TestResponseRoundTrip(t *testing.T) {
	frame := EncodeResponse(StatusOK, []byte("pong"))
	status, body, err := DecodeResponse(frame)
	if err != nil || status != StatusOK || string(body) != "pong" {
		t.Fatalf("round trip: status=%d body=%q err=%v", status, body, err)
	}
	empty := EncodeResponse(StatusClosed, nil)
	status, body, err = DecodeResponse(empty)
	if err != nil || status != StatusClosed || len(body) != 0 {
		t.Fatalf("closed round trip: status=%d body=%q err=%v", status, body, err)
	}
}

func TestDecodeRejectsShortFrames(t *testing.T) {
	if _, _, _, err := DecodeRequest([]byte{OpPing}); err == nil {
		t.Fatal("expected error for short request")
	}
	if _, _, err := DecodeResponse([]byte{StatusOK, 0, 0}); err == nil {
		t.Fatal("expected error for short response")
	}
	// sid length exceeding the frame
	bad := EncodeRequest(OpPush, "abc", []byte("xy"))
	bad[1] = 200 // corrupt sidLen
	if _, _, _, err := DecodeRequest(bad); err == nil {
		t.Fatal("expected error for inconsistent sid length")
	}
}

func TestDecodeRejectsUnknownOpAndStatus(t *testing.T) {
	frame := EncodeRequest(99, "s", nil)
	if _, _, _, err := DecodeRequest(frame); err == nil {
		t.Fatal("expected error for unknown op")
	}
	badResp := EncodeResponse(77, nil)
	if _, _, err := DecodeResponse(badResp); err == nil {
		t.Fatal("expected error for unknown status")
	}
}
