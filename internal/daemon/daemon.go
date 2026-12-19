// Package daemon runs the persistent crocgw process: one embedded croc TCP
// server per logical relay port (ports[0] is the control port, the rest are
// data ports advertised in its banner), all sharing one fast-admission
// capability set, exactly like upstream `croc relay`. Instead of binding TCP
// sockets it accepts virtual connections from CGI requests arriving over a
// Unix domain socket, so the hosting server never opens a TCP listener.
package daemon

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/schollz/croc/v11/src/tcp"

	"crocgw/internal/gwproto"
)

// Upstream defaults mirrored from croc's src/tcp/defaults.go and the relay
// command flags, so tuning behaves like `croc relay`.
const (
	DefaultMaxRoomsOpen                  = 128
	DefaultMaxPendingHandshakes          = 64
	DefaultMaxPendingHandshakesPerSource = 32
	DefaultFirstMessageTimeout           = time.Minute
	DefaultHandshakeTimeout              = 5 * time.Minute
	DefaultSourceJoinLimit               = 30
	DefaultRoomJoinLimit                 = 30
	DefaultJoinLimitWindow               = time.Minute
	DefaultRoomCleanupInterval           = 10 * time.Minute
	DefaultRoomTTL                       = 3 * time.Hour
	DefaultLogLevel                      = "info"

	// DefaultInboundLimit / DefaultOutboundLimit bound the bytes buffered per
	// virtual connection in each direction. Croc file transfers chunk at well
	// under these sizes; the limits exist to keep a stalled peer from growing
	// daemon memory without bound.
	DefaultInboundLimit  = 16 << 20 // 16 MiB
	DefaultOutboundLimit = 16 << 20 // 16 MiB

	maxUDSRequestSize = 32 << 20 // hard cap on one request frame over the UDS
	udsReadTimeout    = 30 * time.Second
	pushTimeout       = 10 * time.Second
	maxPollWait       = 120 * time.Second
	maxPollBytes      = 8 << 20

	// validLogLevels matches croc's src/tcp availableLogLevels.
)

var validLogLevels = map[string]bool{"trace": true, "debug": true, "info": true, "warn": true, "error": true}

// Config configures a Daemon. Zero fields are filled with upstream defaults
// by normalize; Ports[0] is the control port and Ports[1:] the data ports.
type Config struct {
	SocketPath string
	Password   string
	Ports      []string
	LogLevel   string

	MaxRoomsOpen                  int
	MaxPendingHandshakes          int
	MaxPendingHandshakesPerSource int
	FirstMessageTimeout           time.Duration
	HandshakeTimeout              time.Duration
	SourceJoinLimit               int
	RoomJoinLimit                 int
	JoinLimitWindow               time.Duration
	RoomCleanupInterval           time.Duration
	RoomTTL                       time.Duration

	InboundLimit  int // bytes buffered client->relay per session
	OutboundLimit int // bytes buffered relay->client per session
}

// DefaultConfig returns the upstream-default configuration values.
func DefaultConfig() Config {
	return Config{
		LogLevel:                      DefaultLogLevel,
		MaxRoomsOpen:                  DefaultMaxRoomsOpen,
		MaxPendingHandshakes:          DefaultMaxPendingHandshakes,
		MaxPendingHandshakesPerSource: DefaultMaxPendingHandshakesPerSource,
		FirstMessageTimeout:           DefaultFirstMessageTimeout,
		HandshakeTimeout:              DefaultHandshakeTimeout,
		SourceJoinLimit:               DefaultSourceJoinLimit,
		RoomJoinLimit:                 DefaultRoomJoinLimit,
		JoinLimitWindow:               DefaultJoinLimitWindow,
		RoomCleanupInterval:           DefaultRoomCleanupInterval,
		RoomTTL:                       DefaultRoomTTL,
		InboundLimit:                  DefaultInboundLimit,
		OutboundLimit:                 DefaultOutboundLimit,
	}
}

func (c *Config) normalize() error {
	if c.SocketPath == "" {
		return errors.New("daemon: socket path required")
	}
	if c.Password == "" {
		return errors.New("daemon: password required")
	}
	if len(c.Ports) < 2 {
		return errors.New("daemon: relay requires at least two ports (control + data)")
	}
	seen := map[string]bool{}
	for _, p := range c.Ports {
		if p == "" {
			return errors.New("daemon: empty port")
		}
		if _, err := strconv.Atoi(p); err != nil {
			return fmt.Errorf("daemon: port %q must be numeric", p)
		}
		if seen[p] {
			return fmt.Errorf("daemon: duplicate port %q", p)
		}
		seen[p] = true
	}
	if c.LogLevel == "" {
		c.LogLevel = DefaultLogLevel
	}
	if !validLogLevels[c.LogLevel] {
		return fmt.Errorf("daemon: invalid log level %q (want one of trace, debug, info, warn, error)", c.LogLevel)
	}
	def := DefaultConfig()
	if c.MaxRoomsOpen == 0 {
		c.MaxRoomsOpen = def.MaxRoomsOpen
	}
	if c.MaxPendingHandshakes == 0 {
		c.MaxPendingHandshakes = def.MaxPendingHandshakes
	}
	if c.MaxPendingHandshakesPerSource == 0 {
		c.MaxPendingHandshakesPerSource = def.MaxPendingHandshakesPerSource
	}
	if c.FirstMessageTimeout == 0 {
		c.FirstMessageTimeout = def.FirstMessageTimeout
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = def.HandshakeTimeout
	}
	if c.SourceJoinLimit == 0 {
		c.SourceJoinLimit = def.SourceJoinLimit
	}
	if c.RoomJoinLimit == 0 {
		c.RoomJoinLimit = def.RoomJoinLimit
	}
	if c.JoinLimitWindow == 0 {
		c.JoinLimitWindow = def.JoinLimitWindow
	}
	if c.RoomCleanupInterval == 0 {
		c.RoomCleanupInterval = def.RoomCleanupInterval
	}
	if c.RoomTTL == 0 {
		c.RoomTTL = def.RoomTTL
	}
	if c.InboundLimit <= 0 {
		c.InboundLimit = def.InboundLimit
	}
	if c.OutboundLimit <= 0 {
		c.OutboundLimit = def.OutboundLimit
	}
	return nil
}

type session struct {
	sid       string
	port      string
	ip        string
	vconn     *virtualConn
	createdAt time.Time

	// relayClosed/closedAt are set (under Daemon.mu) when the relay side closes
	// the virtual connection. The session stays registered so buffered reply
	// bytes remain drainable by polls — mirroring TCP, where FIN does not
	// discard data already sitting in the socket buffer (upstream closes
	// connections right after its final frame, e.g. "pong" or "bad password").
	// Removal happens on a terminal poll (drained + closed), an explicit client
	// CLOSE, or the stale-session reaper.
	relayClosed bool
	closedAt    time.Time
}

// SessionInfo describes one live relay connection, for the CGI status op and
// operational introspection.
type SessionInfo struct {
	SID        string    `json:"sid"`
	Port       string    `json:"port"`
	RemoteAddr string    `json:"remoteAddr"`
	CreatedAt  time.Time `json:"createdAt"`
}

// Daemon is a configured crocgw relay gateway. New validates the config; Run
// serves until its context is cancelled.
type Daemon struct {
	cfg Config
	cap *tcp.RelayCapabilitySet

	mu        sync.Mutex
	sessions  map[string]*session
	listeners map[string]*virtualListener
}

// New validates cfg and prepares shared relay state. It does not bind or
// listen; call Run to serve.
func New(cfg Config) (*Daemon, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	capSet, err := tcp.NewRelayCapabilitySet(min(len(cfg.Ports)-1, 8))
	if err != nil {
		return nil, fmt.Errorf("daemon: capability set: %w", err)
	}
	return &Daemon{
		cfg:       cfg,
		cap:       capSet,
		sessions:  make(map[string]*session),
		listeners: make(map[string]*virtualListener),
	}, nil
}

// Run serves all logical ports and the UDS endpoint until ctx is cancelled.
// It returns after a clean shutdown; only unexpected errors are returned.
func Run(ctx context.Context, cfg Config) error {
	d, err := New(cfg)
	if err != nil {
		return err
	}
	return d.Run(ctx)
}

func (d *Daemon) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	errCh := make(chan error, len(d.cfg.Ports))
	var wg sync.WaitGroup
	for i, port := range d.cfg.Ports {
		vl := newVirtualListener(port)
		d.mu.Lock()
		d.listeners[port] = vl
		d.mu.Unlock()
		wg.Add(1)
		go func(port string, control bool, vl *virtualListener) {
			defer wg.Done()
			errCh <- d.runPort(runCtx, port, control, vl)
		}(port, i == 0, vl)
	}

	udsErr := make(chan error, 1)
	go func() { udsErr <- d.serveUDS(runCtx) }()
	go d.reapStaleSessions(runCtx)

	select {
	case err := <-udsErr:
		// The UDS endpoint died (e.g. path unusable): tear everything down.
		d.shutdownListeners()
		d.closeAllSessions()
		wg.Wait()
		return fmt.Errorf("daemon: uds server: %w", err)
	case <-ctx.Done():
		d.shutdownListeners()
		d.closeAllSessions()
		wg.Wait()
	}

	var firstErr error
	for i := 0; i < len(d.cfg.Ports); i++ {
		if err := <-errCh; err != nil && !isShutdownErr(err) && firstErr == nil {
			firstErr = err
		}
	}
	select {
	case err := <-udsErr:
		if err != nil && !isShutdownErr(err) && firstErr == nil {
			firstErr = err
		}
	default:
	}
	os.Remove(d.cfg.SocketPath)
	log.Printf("crocgw daemon: stopped")
	return firstErr
}

func isShutdownErr(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled)
}

// runPort starts one embedded croc server on a virtual listener.
//
// The tcp package's option type (serverOptsFunc) is unexported, so options
// cannot be collected into a slice; the control and data call sites below must
// therefore list them explicitly. The option set mirrors upstream `croc relay`:
// one shared capability set across all ports, the control port advertising the
// comma-joined data ports as its banner.
func (d *Daemon) runPort(ctx context.Context, port string, control bool, vl *virtualListener) error {
	cfg := d.cfg
	log.Printf("crocgw daemon: serving logical port %s (%s)", port, map[bool]string{true: "control", false: "data"}[control])
	if control {
		return tcp.RunWithListener(vl, cfg.Password,
			tcp.WithCtx(ctx),
			tcp.WithBanner(strings.Join(cfg.Ports[1:], ",")),
			tcp.WithLogLevel(cfg.LogLevel),
			tcp.WithMaxRoomsOpen(cfg.MaxRoomsOpen),
			tcp.WithMaxPendingHandshakes(cfg.MaxPendingHandshakes),
			tcp.WithMaxPendingHandshakesPerSource(cfg.MaxPendingHandshakesPerSource),
			tcp.WithFirstMessageTimeout(cfg.FirstMessageTimeout),
			tcp.WithHandshakeTimeout(cfg.HandshakeTimeout),
			tcp.WithAdmissionLimits(cfg.SourceJoinLimit, cfg.RoomJoinLimit, cfg.JoinLimitWindow),
			tcp.WithFastAdmission(d.cap),
			tcp.WithRoomCleanupInterval(cfg.RoomCleanupInterval),
			tcp.WithRoomTTL(cfg.RoomTTL),
		)
	}
	return tcp.RunWithListener(vl, cfg.Password,
		tcp.WithCtx(ctx),
		tcp.WithLogLevel(cfg.LogLevel),
		tcp.WithMaxRoomsOpen(cfg.MaxRoomsOpen),
		tcp.WithMaxPendingHandshakes(cfg.MaxPendingHandshakes),
		tcp.WithMaxPendingHandshakesPerSource(cfg.MaxPendingHandshakesPerSource),
		tcp.WithFirstMessageTimeout(cfg.FirstMessageTimeout),
		tcp.WithHandshakeTimeout(cfg.HandshakeTimeout),
		tcp.WithAdmissionLimits(cfg.SourceJoinLimit, cfg.RoomJoinLimit, cfg.JoinLimitWindow),
		tcp.WithFastAdmission(d.cap),
		tcp.WithRoomCleanupInterval(cfg.RoomCleanupInterval),
		tcp.WithRoomTTL(cfg.RoomTTL),
	)
}

func (d *Daemon) shutdownListeners() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, vl := range d.listeners {
		vl.Close() // idempotent; unblocks Accept with net.ErrClosed
	}
}

func (d *Daemon) closeAllSessions() {
	d.mu.Lock()
	sessions := make([]*session, 0, len(d.sessions))
	for _, s := range d.sessions {
		sessions = append(sessions, s)
	}
	d.mu.Unlock()
	for _, s := range sessions {
		_ = s.vconn.Close() // fires onClose; the registry dies with the daemon
	}
}

// Sessions snapshots live relay connections, oldest first.
func (d *Daemon) Sessions() []SessionInfo {
	d.mu.Lock()
	out := make([]SessionInfo, 0, len(d.sessions))
	for _, s := range d.sessions {
		out = append(out, SessionInfo{
			SID:        s.sid,
			Port:       s.port,
			RemoteAddr: s.vconn.RemoteAddr().String(),
			CreatedAt:  s.createdAt,
		})
	}
	d.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (d *Daemon) lookup(sid string) (*session, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.sessions[sid]
	return s, ok
}

func (d *Daemon) deregister(sid string) {
	d.mu.Lock()
	delete(d.sessions, sid)
	d.mu.Unlock()
}

// reapStaleSessions periodically drops sessions whose relay side closed long
// ago and were never drained or explicitly closed. A live client converges
// within one poll cycle (buffered data, then 410), so this only ever reclaims
// abandoned state — e.g. a sidecar that died before its best-effort CLOSE
// request landed. The grace period is RoomTTL; memory per stale session is
// bounded by the outbox limit.
func (d *Daemon) reapStaleSessions(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.RoomCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.mu.Lock()
			reaped := 0
			for sid, s := range d.sessions {
				if s.relayClosed && time.Since(s.closedAt) > d.cfg.RoomTTL {
					delete(d.sessions, sid)
					reaped++
				}
			}
			d.mu.Unlock()
			if reaped > 0 {
				log.Printf("crocgw daemon: reaped %d stale relay-closed session(s)", reaped)
			}
		}
	}
}

// serveUDS accepts CGI requests on the Unix domain socket until ctx is done.
func (d *Daemon) serveUDS(ctx context.Context) error {
	if err := os.Remove(d.cfg.SocketPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	l, err := net.Listen("unix", d.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", d.cfg.SocketPath, err)
	}
	defer l.Close()
	if err := os.Chmod(d.cfg.SocketPath, 0o600); err != nil {
		log.Printf("crocgw daemon: warning: chmod socket: %v", err)
	}
	go func() {
		<-ctx.Done()
		l.Close() // unblock Accept with net.ErrClosed
	}()
	log.Printf("crocgw daemon: serving UDS %s", d.cfg.SocketPath)

	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		go d.handleUDSConn(conn)
	}
}

func (d *Daemon) handleUDSConn(conn net.Conn) {
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(udsReadTimeout)); err != nil {
		return
	}
	header := make([]byte, gwproto.HeaderLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	sidLen := int(binary.LittleEndian.Uint16(header[1:3]))
	bodyLen := int(binary.LittleEndian.Uint32(header[3:7]))
	if sidLen > gwproto.MaxSIDLen || bodyLen > maxUDSRequestSize {
		return
	}
	frame := make([]byte, gwproto.HeaderLen+sidLen+bodyLen)
	copy(frame, header)
	if _, err := io.ReadFull(conn, frame[gwproto.HeaderLen:]); err != nil {
		return
	}
	op, sid, body, err := gwproto.DecodeRequest(frame)
	if err != nil {
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte(err.Error()))
		return
	}

	switch op {
	case gwproto.OpPoll:
		var poll gwproto.PollBody
		if err := json.Unmarshal(body, &poll); err != nil {
			d.writeUDSResponse(conn, gwproto.StatusErr, []byte("bad poll body"))
			return
		}
		wait := time.Duration(poll.WaitMS) * time.Millisecond
		if wait <= 0 {
			wait = time.Millisecond
		}
		if wait > maxPollWait {
			wait = maxPollWait
		}
		maxBytes := poll.MaxBytes
		if maxBytes <= 0 || maxBytes > maxPollBytes {
			maxBytes = maxPollBytes
		}
		// The response may be held for the whole wait window.
		if err := conn.SetWriteDeadline(time.Now().Add(wait + 30*time.Second)); err != nil {
			return
		}
		d.handlePoll(conn, sid, wait, maxBytes)
	default:
		if err := conn.SetWriteDeadline(time.Now().Add(udsReadTimeout)); err != nil {
			return
		}
		d.dispatch(conn, op, sid, body)
	}
}

func (d *Daemon) dispatch(conn net.Conn, op byte, sid string, body []byte) {
	debugUDS := os.Getenv("CROC_GW_DAEMON_DEBUG") != ""
	switch op {
	case gwproto.OpOpen:
		var open gwproto.OpenBody
		if err := json.Unmarshal(body, &open); err != nil {
			d.writeUDSResponse(conn, gwproto.StatusErr, []byte("bad open body"))
			return
		}
		if debugUDS {
			log.Printf("crocgw daemon[dbg]: OPEN sid=%s port=%s ip=%s", sid, open.Port, open.IP)
		}
		d.handleOpen(conn, sid, open)
	case gwproto.OpPush:
		s, ok := d.lookup(sid)
		if !ok {
			if debugUDS {
				log.Printf("crocgw daemon[dbg]: PUSH closed sid=%s len=%d", sid, len(body))
			}
			d.writeUDSResponse(conn, gwproto.StatusClosed, nil)
			return
		}
		if err := s.vconn.pushClientBytes(body, pushTimeout); err != nil {
			if errors.Is(err, net.ErrClosed) {
				// Relay side is gone: mirror write-after-FIN so the client stops
				// sending instead of getting a generic error.
				d.writeUDSResponse(conn, gwproto.StatusClosed, nil)
			} else {
				log.Printf("crocgw daemon: PUSH failed sid=%s len=%d err=%v", sid, len(body), err)
				d.writeUDSResponse(conn, gwproto.StatusErr, []byte("push failed: "+err.Error()))
			}
			return
		}
		if debugUDS && len(body) > 0 {
			log.Printf("crocgw daemon[dbg]: PUSH sid=%s len=%d", sid, len(body))
		}
		d.writeUDSResponse(conn, gwproto.StatusOK, nil)
	case gwproto.OpClose:
		if debugUDS {
			log.Printf("crocgw daemon[dbg]: CLOSE sid=%s", sid)
		}
		if s, ok := d.lookup(sid); ok {
			_ = s.vconn.Close() // idempotent; fires onClose (marks relay-closed)
			d.deregister(sid)   // the client is done: drop the session outright
		}
		d.writeUDSResponse(conn, gwproto.StatusOK, nil)
	case gwproto.OpPing:
		d.writeUDSResponse(conn, gwproto.StatusOK, []byte("pong"))
	default:
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte("unsupported op"))
	}
}

func (d *Daemon) handleOpen(conn net.Conn, sid string, open gwproto.OpenBody) {
	if sid == "" || len(sid) > gwproto.MaxSIDLen {
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte("invalid session id"))
		return
	}
	if net.ParseIP(open.IP) == nil {
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte("invalid client ip"))
		return
	}
	d.mu.Lock()
	if _, exists := d.sessions[sid]; exists {
		d.mu.Unlock()
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte("session already exists"))
		return
	}
	vl, ok := d.listeners[open.Port]
	d.mu.Unlock()
	if !ok {
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte(fmt.Sprintf("unknown logical port %q", open.Port)))
		return
	}

	var vconn *virtualConn
	vconn = newVirtualConn(sid, open.Port, open.IP, d.cfg.InboundLimit, d.cfg.OutboundLimit, func() {
		// Mark relay-closed instead of deregistering: buffered replies must stay
		// drainable by polls (TCP half-close semantics). Terminal removal happens
		// on a drained poll, an explicit CLOSE, or the reaper.
		d.mu.Lock()
		if s, ok := d.sessions[sid]; ok && !s.relayClosed {
			s.relayClosed = true
			s.closedAt = time.Now()
		}
		d.mu.Unlock()
	})
	d.mu.Lock()
	d.sessions[sid] = &session{sid: sid, port: open.Port, ip: open.IP, vconn: vconn, createdAt: time.Now()}
	d.mu.Unlock()
	if err := vl.push(vconn); err != nil {
		_ = vconn.Close() // fires onClose (marks relay-closed)
		d.deregister(sid) // nothing to drain: drop the session outright
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte("cannot attach connection: "+err.Error()))
		return
	}
	d.writeUDSResponse(conn, gwproto.StatusOK, nil)
}

func (d *Daemon) handlePoll(conn net.Conn, sid string, wait time.Duration, maxBytes int) {
	debugUDS := os.Getenv("CROC_GW_DAEMON_DEBUG") != ""
	s, ok := d.lookup(sid)
	if !ok {
		if debugUDS {
			log.Printf("crocgw daemon[dbg]: POLL closed sid=%s", sid)
		}
		d.writeUDSResponse(conn, gwproto.StatusClosed, nil)
		return
	}
	data, closedEmpty, err := s.vconn.pollRelayBytes(maxBytes, wait)
	switch {
	case closedEmpty:
		d.deregister(sid) // terminal state: drained and closed, EOF-equivalent
		if debugUDS {
			log.Printf("crocgw daemon[dbg]: POLL drained-closed sid=%s", sid)
		}
		d.writeUDSResponse(conn, gwproto.StatusClosed, nil)
	case err != nil && errors.Is(err, errQueueTimeout):
		if debugUDS {
			log.Printf("crocgw daemon[dbg]: POLL timeout-empty sid=%s wait=%v", sid, wait)
		}
		d.writeUDSResponse(conn, gwproto.StatusOK, nil) // long-poll expired with no data
	case err != nil:
		log.Printf("crocgw daemon: POLL failed sid=%s err=%v", sid, err)
		d.writeUDSResponse(conn, gwproto.StatusErr, []byte("poll failed: "+err.Error()))
	default:
		if debugUDS {
			log.Printf("crocgw daemon[dbg]: POLL data sid=%s len=%d", sid, len(data))
		}
		d.writeUDSResponse(conn, gwproto.StatusOK, data)
	}
}

func (d *Daemon) writeUDSResponse(conn net.Conn, status byte, body []byte) {
	if _, err := conn.Write(gwproto.EncodeResponse(status, body)); err != nil {
		log.Printf("crocgw daemon: warning: write response: %v", err)
	}
}
