package daemon

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// deadlineError implements net.Error with Timeout()=true and unwraps to
// os.ErrDeadlineExceeded, matching the semantics real sockets have. The croc
// comm layer and handshake code rely on net.Error timeout detection.
type deadlineError struct{}

func (deadlineError) Error() string   { return "i/o timeout" }
func (deadlineError) Timeout() bool   { return true }
func (deadlineError) Temporary() bool { return true }
func (deadlineError) Unwrap() error   { return os.ErrDeadlineExceeded }

var errDeadline deadlineError = deadlineError{}

type fakeAddr struct{ network, addr string }

func (a fakeAddr) Network() string { return a.network }
func (a fakeAddr) String() string  { return a.addr }

// virtualConn emulates one net.Conn for the embedded croc server. Bytes the
// client sends (via CGI pushes) land in inbox and are read by the server;
// bytes the server writes land in outbox and are polled by the CGI.
//
// Functional requirements honoured here:
//   - RemoteAddr carries the original client IP from trusted REMOTE_ADDR
//     metadata, because upstream binds fast-admission capabilities and rate
//     limits to canonicalSource(RemoteAddr) and echoes it in the handshake
//     banner. The port component is synthetic (":0").
//   - Read/Write honour real deadlines (net.Error timeout), because the comm
//     layer sets read/write deadlines around framed reads.
//   - Write applies backpressure once outbox reaches its cap, so a receiver
//     that stops polling slows the sender instead of growing memory forever.
//   - Close wakes every blocked reader/writer and fires onClose so the daemon
//     deregisters the session (polls then report StatusClosed).
type virtualConn struct {
	sid    string
	port   string
	remote fakeAddr
	local  fakeAddr

	inbox  *byteQueue // client -> relay (server reads)
	outbox *byteQueue // relay -> client (server writes)

	closeOnce sync.Once
	closed    chan struct{}
	change    chan struct{} // signalled on deadline changes and close

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time

	onClose func() // session deregistration callback (may be nil)
}

func newVirtualConn(sid, port, ip string, inboundCap, outboundCap int, onClose func()) *virtualConn {
	return &virtualConn{
		sid:     sid,
		port:    port,
		remote:  fakeAddr{"croc-gw", net.JoinHostPort(ip, "0")},
		local:   fakeAddr{"croc-gw", port},
		inbox:   newByteQueue(inboundCap),
		outbox:  newByteQueue(outboundCap),
		closed:  make(chan struct{}),
		change:  make(chan struct{}, 1),
		onClose: onClose,
	}
}

func (c *virtualConn) Sid() string  { return c.sid }
func (c *virtualConn) Port() string { return c.port }

func (c *virtualConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// Read implements io.Reader with deadline support. It returns io.EOF once the
// connection is closed and drained, and a net.Error timeout when readDeadline
// passes with no data.
func (c *virtualConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		data, closedEmpty := c.inbox.tryTake(len(p))
		if len(data) > 0 {
			return copy(p, data), nil
		}
		if closedEmpty {
			return 0, io.EOF
		}

		c.mu.Lock()
		dl := c.readDeadline
		c.mu.Unlock()
		var timerC <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			remaining := time.Until(dl)
			if remaining <= 0 {
				return 0, errDeadline
			}
			timer = time.NewTimer(remaining)
			timerC = timer.C
		}

		select {
		case <-c.inbox.State():
		case <-c.change:
		case <-timerC:
			// Re-check once in case data arrived concurrently with the timeout.
			data, closedEmpty := c.inbox.tryTake(len(p))
			switch {
			case len(data) > 0:
				return copy(p, data), nil
			case closedEmpty:
				return 0, io.EOF
			default:
				return 0, errDeadline
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Write implements io.Writer with backpressure and deadline support. It blocks
// while outbox is full, failing with a net.Error timeout at writeDeadline or
// net.ErrClosed once the connection closes.
func (c *virtualConn) Write(p []byte) (int, error) {
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	c.mu.Lock()
	dl := c.writeDeadline
	c.mu.Unlock()
	if err := c.outbox.push(p, dl); err != nil {
		if errors.Is(err, errQueueTimeout) {
			return 0, errDeadline
		}
		return 0, err
	}
	return len(p), nil
}

// pushClientBytes delivers bytes the client sent (CGI OpPush) into inbox,
// bounded by timeout regardless of any deadline the server set. It is used by
// the UDS handler, which must not block HTTP requests indefinitely.
func (c *virtualConn) pushClientBytes(b []byte, timeout time.Duration) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	if err := c.inbox.push(b, time.Now().Add(timeout)); err != nil {
		if errors.Is(err, errQueueTimeout) {
			return errDeadline
		}
		return err
	}
	return nil
}

// pollRelayBytes drains up to max bytes from outbox, holding until data
// arrives or wait passes. It reports closedEmpty=true when the session is
// gone (so polls translate into HTTP 410 and the client sidecar can tear the
// TCP connection down), or errQueueTimeout when nothing arrived in time.
func (c *virtualConn) pollRelayBytes(max int, wait time.Duration) (data []byte, closedEmpty bool, err error) {
	deadline := time.Now().Add(wait)
	for {
		data, closedEmpty = c.outbox.tryTake(max)
		if len(data) > 0 {
			return data, false, nil
		}
		if closedEmpty {
			return nil, true, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, false, errQueueTimeout
		}
		timer := time.NewTimer(remaining)
		select {
		case <-c.outbox.State():
			timer.Stop()
		case <-c.change:
			timer.Stop()
		case <-timer.C:
			// Re-check once before reporting timeout.
			data, closedEmpty := c.outbox.tryTake(max)
			switch {
			case len(data) > 0:
				return data, false, nil
			case closedEmpty:
				return nil, true, nil
			default:
				return nil, false, errQueueTimeout
			}
		}
	}
}

// SetDeadline sets both read and write deadlines. A zero time clears them.
func (c *virtualConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *virtualConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	notifyChan(c.change)
	return nil
}

func (c *virtualConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	notifyChan(c.change)
	return nil
}

// Close is idempotent: it wakes blocked readers/writers and closes both queues.
// onClose then informs the daemon, which marks the session relay-closed while
// any buffered outbox bytes remain drainable by polls (TCP half-close semantics).
func (c *virtualConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.inbox.close()
		c.outbox.close()
		notifyChan(c.change)
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}

func (c *virtualConn) LocalAddr() net.Addr  { return c.local }
func (c *virtualConn) RemoteAddr() net.Addr { return c.remote }

func notifyChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// virtualListener is an in-memory net.Listener fed by CGI OpOpen requests.
// The embedded croc server accepts virtual connections from it exactly as it
// would accept TCP connections; no socket ever exists.
type virtualListener struct {
	port   string
	accept chan net.Conn // buffered pending connections
	done   chan struct{}
	once   sync.Once
}

func newVirtualListener(port string) *virtualListener {
	return &virtualListener{
		port:   port,
		accept: make(chan net.Conn, 128),
		done:   make(chan struct{}),
	}
}

// Accept implements net.Listener. It returns net.ErrClosed once the listener
// is closed, which makes tcp.RunWithListener return cleanly (upstream ignores
// net.ErrClosed via its Ignore helper).
func (l *virtualListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// push hands a freshly opened virtual connection to the accept loop without
// blocking. It fails if the listener is closed or its backlog is full; the
// caller then tears the session down and reports an error to the CGI.
func (l *virtualListener) push(c net.Conn) error {
	select {
	case <-l.done:
		return net.ErrClosed
	default:
	}
	select {
	case l.accept <- c:
		return nil
	default:
		return errors.New("daemon: listener backlog full")
	}
}

// Close is idempotent and unblocks Accept.
func (l *virtualListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *virtualListener) Addr() net.Addr { return fakeAddr{"croc-gw", l.port} }
