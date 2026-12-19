package daemon

import (
	"errors"
	"net"
	"sync"
	"time"
)

// errQueueTimeout is an internal sentinel meaning "a wait deadline passed with
// no progress". virtualConn translates it into a net.Error timeout, which is
// what the croc comm layer and handshake code expect from real sockets.
var errQueueTimeout = errors.New("daemon: queue wait timed out")

// byteQueue is a bounded FIFO of byte chunks used to emulate one direction of
// a virtual connection. A producer blocks while the queue is full (backpressure)
// or until its deadline passes; a consumer takes whatever is available without
// blocking, or observes that the producer side closed and drained.
//
// The state channel is signalled (buffered, cap 1) on every state transition:
// data pushed, space freed by a take, or close. Waiters re-check state under
// the mutex after every wake, so no wakeup can be lost even when a signal
// races with a state check. One producer and one consumer per queue is assumed
// (the croc tcp package reads and writes each connection from a single
// goroutine at a time); the mutex keeps the structure safe regardless.
type byteQueue struct {
	mu     sync.Mutex
	chunks [][]byte
	length int
	cap    int
	state  chan struct{}
	closed bool
}

func newByteQueue(capacity int) *byteQueue {
	if capacity < 0 {
		capacity = 0
	}
	return &byteQueue{
		cap:   capacity,
		state: make(chan struct{}, 1),
	}
}

// State returns the channel signalled on every state transition.
func (q *byteQueue) State() <-chan struct{} { return q.state }

// Len reports the buffered byte count (for stats/logging only).
func (q *byteQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.length
}

func notify(q *byteQueue) {
	select {
	case q.state <- struct{}{}:
	default: // a stale signal is fine; waiters re-check state under the mutex
	}
}

// push appends a copy of b, blocking while the queue is full. It returns
// net.ErrClosed if the consumer side has closed, or errQueueTimeout if deadline
// (zero = none) passes while waiting for space. The slice is copied because
// callers routinely reuse their write buffers (e.g. io.Copy's internal buffer)
// immediately after Write returns; storing the caller's slice would corrupt
// queued data.
func (q *byteQueue) push(b []byte, deadline time.Time) error {
	if len(b) == 0 {
		return nil
	}
	q.mu.Lock()
	for q.length+len(b) > q.cap && !q.closed {
		q.mu.Unlock()
		if err := q.wait(deadline); err != nil {
			return err
		}
		q.mu.Lock()
	}
	if q.closed {
		q.mu.Unlock()
		return net.ErrClosed
	}
	chunk := make([]byte, len(b))
	copy(chunk, b)
	q.chunks = append(q.chunks, chunk)
	q.length += len(b)
	notify(q)
	q.mu.Unlock()
	return nil
}

// tryTake removes up to max bytes from the front without blocking. It reports
// closedEmpty=true when the producer side has closed and the queue is drained.
func (q *byteQueue) tryTake(max int) (data []byte, closedEmpty bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.length > 0 {
		data = q.takeLocked(max)
		notify(q) // freed space may unblock producers
		return data, false
	}
	if q.closed {
		return nil, true
	}
	return nil, false
}

// takeLocked removes up to max bytes; caller holds q.mu. The returned slice is
// a fresh copy, so it never aliases chunk storage that later appends could
// overwrite.
func (q *byteQueue) takeLocked(max int) []byte {
	out := make([]byte, 0, min(max, q.length))
	for len(out) < max && len(q.chunks) > 0 {
		c := q.chunks[0]
		if n := min(max-len(out), len(c)); n == len(c) {
			out = append(out, c...)
			q.chunks = q.chunks[1:]
		} else {
			out = append(out, c[:n]...)
			q.chunks[0] = c[n:]
		}
	}
	q.length -= len(out)
	if q.length == 0 {
		q.chunks = nil
	}
	return out
}

// close marks the producer side closed. Blocked and future pushes fail with
// net.ErrClosed; consumers observe closedEmpty once drained. Idempotent.
func (q *byteQueue) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	notify(q)
	q.mu.Unlock()
}

// wait blocks until the state channel fires or deadline passes (zero = forever).
func (q *byteQueue) wait(deadline time.Time) error {
	if deadline.IsZero() {
		<-q.state
		return nil
	}
	d := time.Until(deadline)
	if d <= 0 {
		return errQueueTimeout
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-q.state:
		return nil
	case <-timer.C:
		return errQueueTimeout
	}
}
