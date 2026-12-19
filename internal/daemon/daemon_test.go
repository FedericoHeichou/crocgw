package daemon

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestByteQueuePushCopiesInput(t *testing.T) {
	q := newByteQueue(1024)
	buf := []byte("original payload")
	if err := q.push(buf, time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Callers commonly reuse write buffers immediately after push (io.Copy
	// does exactly this); queued data must not alias them.
	for i := range buf {
		buf[i] = 0xFF
	}
	got, _ := q.tryTake(len(buf))
	if string(got) != "original payload" {
		t.Fatalf("queue aliased the caller's buffer: got %q", got)
	}
}

func TestByteQueueFIFO(t *testing.T) {
	q := newByteQueue(1024)
	if err := q.push([]byte("hello "), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := q.push([]byte("world"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	data, closedEmpty := q.tryTake(20)
	if closedEmpty || string(data) != "hello world" {
		t.Fatalf("got %q closed=%v", data, closedEmpty)
	}
	// Partial take across chunk boundary.
	if err := q.push([]byte("abcdef"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	data, _ = q.tryTake(3)
	if string(data) != "abc" {
		t.Fatalf("partial take got %q", data)
	}
	data, _ = q.tryTake(10)
	if string(data) != "def" {
		t.Fatalf("rest got %q", data)
	}
	if _, closedEmpty := q.tryTake(4); closedEmpty {
		t.Fatal("queue not closed yet")
	}
}

func TestByteQueueBackpressure(t *testing.T) {
	q := newByteQueue(10)
	if err := q.push(make([]byte, 10), time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Full: push with a deadline must time out.
	done := make(chan error, 1)
	go func() { done <- q.push(make([]byte, 5), time.Now().Add(100*time.Millisecond)) }()
	select {
	case err := <-done:
		if !errors.Is(err, errQueueTimeout) {
			t.Fatalf("expected timeout, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("push did not time out")
	}
	// Drain unblocks a waiting producer.
	blocked := make(chan error, 1)
	go func() { blocked <- q.push([]byte("ok"), time.Time{}) }()
	time.Sleep(50 * time.Millisecond)
	q.tryTake(10)
	select {
	case err := <-blocked:
		if err != nil {
			t.Fatalf("producer failed after drain: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("producer not unblocked by drain")
	}
}

func TestByteQueueClose(t *testing.T) {
	q := newByteQueue(10)
	q.close()
	if err := q.push([]byte("x"), time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed, got %v", err)
	}
	if _, closedEmpty := q.tryTake(4); !closedEmpty {
		t.Fatal("expected closedEmpty after close+drain")
	}
	// Close wakes blocked producers.
	q2 := newByteQueue(4)
	if err := q2.push([]byte("full"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	blocked := make(chan error, 1)
	go func() { blocked <- q2.push([]byte("more"), time.Time{}) }()
	time.Sleep(50 * time.Millisecond)
	q2.close() // frees nothing but closes: producer must see net.ErrClosed
	select {
	case err := <-blocked:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed for blocked producer, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not wake blocked producer")
	}
}

func TestVirtualConnReadWrite(t *testing.T) {
	closed := make(chan struct{})
	c := newVirtualConn("sid1", "9009", "203.0.113.7", 4096, 4096, func() { close(closed) })

	payload := []byte("the quick brown fox jumps over the lazy dog")
	// Client->relay direction: CGI pushes feed the inbox; the server reads.
	if err := c.pushClientBytes(payload, 5*time.Second); err != nil {
		t.Fatalf("pushClientBytes: %v", err)
	}
	buf := make([]byte, len(payload))
	n, err := io.ReadFull(c, buf)
	if err != nil || n != len(payload) || !bytesEqual(buf, payload) {
		t.Fatalf("read round trip: n=%d err=%v", n, err)
	}

	// Relay->client direction: server writes feed the outbox; CGI polls.
	go func() {
		if _, err := c.Write([]byte("reply bytes")); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	got, closedEmpty, err := c.pollRelayBytes(64, 5*time.Second)
	if err != nil || closedEmpty || string(got) != "reply bytes" {
		t.Fatalf("poll round trip: got %q closed=%v err=%v", got, closedEmpty, err)
	}

	// RemoteAddr carries the client IP with a synthetic port.
	if got := c.RemoteAddr().String(); got != "203.0.113.7:0" {
		t.Fatalf("RemoteAddr = %q", got)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("onClose not fired")
	}
	// Reads after close+drain give EOF; writes after close fail.
	if _, err := c.Read(buf); err != io.EOF {
		t.Fatalf("expected EOF after close, got %v", err)
	}
	if _, err := c.Write(payload); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed, got %v", err)
	}
}

func TestVirtualConnReadDeadline(t *testing.T) {
	c := newVirtualConn("sid2", "9009", "198.51.100.4", 1024, 1024, nil)
	if err := c.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := c.Read(make([]byte, 16))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("error must implement net.Error with Timeout(): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("read blocked too long: %v", elapsed)
	}

	// Changing the deadline while a read is blocked wakes it.
	c2 := newVirtualConn("sid3", "9009", "198.51.100.4", 1024, 1024, nil)
	go func() {
		time.Sleep(100 * time.Millisecond)
		c2.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	}()
	start = time.Now()
	_, err = c2.Read(make([]byte, 16))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline error after dynamic change, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deadline change did not wake reader: %v", elapsed)
	}
}

func TestVirtualConnWriteBackpressure(t *testing.T) {
	c := newVirtualConn("sid4", "9009", "198.51.100.4", 1024, 64, nil) // tiny outbox
	if _, err := c.Write(make([]byte, 64)); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := c.SetWriteDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := c.Write(make([]byte, 32)) // outbox full: must block then time out
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected timeout on full outbox, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("write blocked too long: %v", elapsed)
	}
}

func TestVirtualConnCloseWakesBlocked(t *testing.T) {
	// Blocked reader wakes with EOF on close.
	c := newVirtualConn("sid5", "9009", "198.51.100.4", 1024, 1024, nil)
	readErr := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 8)); readErr <- err }()
	time.Sleep(50 * time.Millisecond)
	c.Close()
	select {
	case err := <-readErr:
		if err != io.EOF {
			t.Fatalf("blocked reader: expected EOF, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not wake reader")
	}

	// Blocked writer wakes with net.ErrClosed on close.
	c2 := newVirtualConn("sid6", "9009", "198.51.100.4", 1024, 8, nil)
	if _, err := c2.Write(make([]byte, 8)); err != nil { // fill outbox
		t.Fatal(err)
	}
	writeErr := make(chan error, 1)
	go func() { _, err := c2.Write([]byte("more")); writeErr <- err }()
	time.Sleep(50 * time.Millisecond)
	c2.Close()
	select {
	case err := <-writeErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked writer: expected net.ErrClosed, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not wake writer")
	}
}

func TestVirtualListener(t *testing.T) {
	l := newVirtualListener("9009")
	c1 := newVirtualConn("a", "9009", "1.2.3.4", 64, 64, nil)
	if err := l.push(c1); err != nil {
		t.Fatal(err)
	}
	acc, err := l.Accept()
	if err != nil || acc != net.Conn(c1) {
		t.Fatalf("accept: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil { // idempotent
		t.Fatal(err)
	}
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after close, got %v", err)
	}
	if err := l.push(c1); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("push after close: expected net.ErrClosed, got %v", err)
	}
	// Accept unblocks when Close happens concurrently.
	l2 := newVirtualListener("9010")
	accErr := make(chan error, 1)
	go func() { _, err := l2.Accept(); accErr <- err }()
	time.Sleep(50 * time.Millisecond)
	l2.Close()
	select {
	case err := <-accErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not unblock Accept")
	}
}

func TestConfigNormalize(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SocketPath = "/tmp/x.sock"
	cfg.Password = "pw"
	cfg.Ports = []string{"9009", "9010", "9011"}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.MaxRoomsOpen != DefaultMaxRoomsOpen || cfg.SourceJoinLimit != DefaultSourceJoinLimit {
		t.Fatal("defaults not applied")
	}

	bad := []struct {
		name string
		mut  func(*Config)
	}{
		{"no ports", func(c *Config) { c.Ports = []string{"9009"} }},
		{"dup ports", func(c *Config) { c.Ports = []string{"9009", "9009"} }},
		{"non-numeric port", func(c *Config) { c.Ports = []string{"9009", "abc"} }},
		{"no password", func(c *Config) { c.Password = "" }},
		{"no socket", func(c *Config) { c.SocketPath = "" }},
		{"bad log level", func(c *Config) { c.LogLevel = "loud" }},
	}
	for _, tc := range bad {
		c := DefaultConfig()
		c.SocketPath = "/tmp/x.sock"
		c.Password = "pw"
		c.Ports = []string{"9009", "9010"}
		tc.mut(&c)
		if err := c.normalize(); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
