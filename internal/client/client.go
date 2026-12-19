// Package client implements the sidecar that adapts a stock croc CLI to the
// crocgw gateway. It is the client-side transport adaptation assessed in the
// README: it listens on plain TCP ports on the *user's own machine* (never on
// the hosting server), accepts the connections the unmodified croc CLI dials,
// and bridges each one to an HTTPS long-poll session at the CGI endpoint.
//
// The bridge is byte-transparent: Croc's password, room names, PAKE handshake
// and file data all flow inside the tunneled bytes, so the sidecar needs no
// protocol knowledge and the CLI binary needs no modification. Each accepted
// TCP connection maps to exactly one gateway session (a unique sid); multiple
// concurrent connections multiplex across the logical ports advertised by the
// relay's control banner, preserving Croc's parallel-transfer semantics.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	DefaultListenAddr = "127.0.0.1"
	DefaultSendChunk  = 64 * 1024 // upload request size; keep under host proxy body limits
	DefaultPollWait   = 25 * time.Second
	maxResponseBytes  = 8 << 20
)

// errSessionClosed marks HTTP 410 from the gateway: the relay session is gone.
var errSessionClosed = errors.New("client: session closed")

// Options configures the Sidecar.
type Options struct {
	GatewayURL   string        // e.g. https://host/cgi-bin/crocgw.cgi
	Ports        []string      // logical relay ports to expose locally (control + data)
	ListenAddr   string        // default 127.0.0.1; the sidecar is client-side only
	Token        string        // shared gateway token, if configured
	TokenInQuery bool          // send the token as ?token= instead of Authorization header
	PollWait     time.Duration // long-poll hold time; keep below proxy read timeouts
	SendChunk    int           // max bytes per upload request
	HTTPClient   *http.Client  // defaults to &http.Client{} (per-request deadlines)
}

func (o *Options) normalize() error {
	if o.GatewayURL == "" {
		return errors.New("client: gateway URL required")
	}
	u, err := url.Parse(o.GatewayURL)
	if err != nil {
		return fmt.Errorf("client: gateway URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("client: gateway URL must be http(s), got %q", u.Scheme)
	}
	if len(o.Ports) == 0 {
		return errors.New("client: at least one port required")
	}
	seen := map[string]bool{}
	for _, p := range o.Ports {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return fmt.Errorf("client: invalid port %q", p)
		}
		if seen[p] {
			return fmt.Errorf("client: duplicate port %q", p)
		}
		seen[p] = true
	}
	if o.ListenAddr == "" {
		o.ListenAddr = DefaultListenAddr
	}
	if o.SendChunk <= 0 {
		o.SendChunk = DefaultSendChunk
	}
	if o.SendChunk > 8<<20 {
		return errors.New("client: send chunk too large (max 8 MiB)")
	}
	if o.PollWait <= 0 {
		o.PollWait = DefaultPollWait
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{}
	}
	return nil
}

// Sidecar bridges local TCP ports to gateway sessions.
type Sidecar struct {
	opts    Options
	baseURL *url.URL
	client  *http.Client

	mu     sync.Mutex
	opened map[string]int64 // per-port session opens (stats/ops)

	bridgeMu  sync.Mutex
	bridges   map[string]func() // sid -> bridge shutdown func
	stopping  bool              // set before draining bridges
	bridgesWG sync.WaitGroup
}

// New validates options and prepares the sidecar. Call Run to serve.
func New(opts Options) (*Sidecar, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	u, _ := url.Parse(opts.GatewayURL)
	return &Sidecar{
		opts:    opts,
		baseURL: u,
		client:  opts.HTTPClient,
		opened:  make(map[string]int64),
		bridges: make(map[string]func()),
	}, nil
}

func (s *Sidecar) addBridge(sid string, shutdown func()) {
	s.bridgeMu.Lock()
	s.bridges[sid] = shutdown
	s.bridgeMu.Unlock()
}

func (s *Sidecar) removeBridge(sid string) {
	s.bridgeMu.Lock()
	delete(s.bridges, sid)
	s.bridgeMu.Unlock()
}

// stopBridges tears down every live bridge so held long polls and uploads end
// promptly instead of outliving the listener. Idempotent in effect: each
// bridge's shutdown is once-guarded.
func (s *Sidecar) stopBridges() {
	s.bridgeMu.Lock()
	s.stopping = true
	fns := make([]func(), 0, len(s.bridges))
	for _, fn := range s.bridges {
		fns = append(fns, fn)
	}
	s.bridges = make(map[string]func())
	s.bridgeMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

func (s *Sidecar) isStopping() bool {
	s.bridgeMu.Lock()
	defer s.bridgeMu.Unlock()
	return s.stopping
}

// Stats returns per-port counts of sessions opened so far. Tests and operators
// use it to observe multiplexing across logical ports.
func (s *Sidecar) Stats() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int64, len(s.opened))
	for k, v := range s.opened {
		out[k] = v
	}
	return out
}

// Run listens on every configured port and serves until ctx is cancelled.
// Bind failures are returned immediately; later accept failures tear down the
// whole sidecar so the croc CLI sees clean connection errors instead of hangs.
func (s *Sidecar) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	type entry struct {
		ln   net.Listener
		port string
	}
	var entries []entry
	for _, port := range s.opts.Ports {
		ln, err := net.Listen("tcp", net.JoinHostPort(s.opts.ListenAddr, port))
		if err != nil {
			for _, e := range entries {
				e.ln.Close()
			}
			return fmt.Errorf("client: listen on port %s: %w", port, err)
		}
		entries = append(entries, entry{ln: ln, port: port})
	}
	defer func() {
		for _, e := range entries {
			e.ln.Close()
		}
	}()

	errCh := make(chan error, len(entries))
	var wg sync.WaitGroup
	for _, e := range entries {
		wg.Add(1)
		go func(e entry) {
			defer wg.Done()
			errCh <- s.acceptLoop(e.ln, e.port)
		}(e)
	}

	select {
	case <-ctx.Done():
		for _, e := range entries {
			e.ln.Close() // unblock Accept with net.ErrClosed
		}
		s.stopBridges()
		s.bridgesWG.Wait()
		return nil
	case err := <-errCh:
		for _, e := range entries {
			e.ln.Close()
		}
		s.stopBridges()
		s.bridgesWG.Wait()
		return err
	}
}

func (s *Sidecar) acceptLoop(ln net.Listener, port string) error {
	log.Printf("crocgw client: listening on %s port %s", ln.Addr().String(), port)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("client: accept on port %s: %w", port, err)
		}
		go s.bridge(conn, port)
	}
}

// bridge runs one TCP connection as one gateway session. It ends when either
// direction fails (including the croc CLI closing its side); shutdown then
// closes the TCP connection and best-effort destroys the gateway session.
// The shutdown func is registered with the sidecar so Run can tear the bridge
// down promptly instead of waiting out held long polls.
func (s *Sidecar) bridge(conn net.Conn, port string) {
	s.bridgesWG.Add(1)
	defer s.bridgesWG.Done()

	sid := newSID()
	done := make(chan struct{})
	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			if os.Getenv("CROC_GW_CLIENT_DEBUG") != "" {
				log.Printf("crocgw client[dbg]: shutdown sid=%s port=%s", sid, port)
			}
			conn.Close() // unblocks the upload reader and download writer
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, err := s.request(ctx, "close", sid, nil, nil, 3*time.Second)
			cancel()
			if err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("crocgw client: close session %s: %v", sid, err)
			}
			close(done)
		})
	}
	s.addBridge(sid, shutdown)
	defer s.removeBridge(sid)

	if s.isStopping() {
		conn.Close()
		return
	}

	if _, err := s.request(context.Background(), "open", sid, url.Values{"port": {port}}, nil, 10*time.Second); err != nil {
		log.Printf("crocgw client: open session on port %s failed: %v", port, err)
		conn.Close()
		return
	}
	if os.Getenv("CROC_GW_CLIENT_DEBUG") != "" {
		log.Printf("crocgw client[dbg]: opened sid=%s port=%s", sid, port)
	}
	select {
	case <-done:
		// Shutdown raced with session establishment; clean up the new session.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = s.request(ctx, "close", sid, nil, nil, 3*time.Second)
		cancel()
		return
	default:
	}
	s.mu.Lock()
	s.opened[port]++
	s.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.upload(conn, sid, done)
		shutdown()
	}()
	go func() {
		defer wg.Done()
		s.download(conn, sid, done)
		shutdown()
	}()
	wg.Wait()
}

// upload forwards bytes read from the TCP connection to the gateway in chunks.
func (s *Sidecar) upload(conn net.Conn, sid string, done <-chan struct{}) {
	buf := make([]byte, s.opts.SendChunk)
	for {
		select {
		case <-done:
			return
		default:
		}
		n, err := conn.Read(buf)
		if n > 0 {
			if _, serr := s.request(context.Background(), "send", sid, nil, buf[:n], 30*time.Second); serr != nil {
				log.Printf("crocgw client: send on %s failed: %v", sid, serr)
				return
			}
		}
		if err != nil {
			// EOF or reset: the croc side finished or broke; tear down the session.
			if os.Getenv("CROC_GW_CLIENT_DEBUG") != "" {
				log.Printf("crocgw client[dbg]: upload end sid=%s err=%v", sid, err)
			}
			return
		}
	}
}

// download long-polls the gateway and writes whatever arrives to the TCP conn.
func (s *Sidecar) download(conn net.Conn, sid string, done <-chan struct{}) {
	waitMS := strconv.FormatInt(s.opts.PollWait.Milliseconds(), 10)
	for {
		select {
		case <-done:
			return
		default:
		}
		body, err := s.request(context.Background(), "recv", sid, url.Values{"wait": {waitMS}}, nil, s.opts.PollWait+15*time.Second)
		if err != nil {
			if !errors.Is(err, errSessionClosed) {
				log.Printf("crocgw client: recv on %s failed: %v", sid, err)
			}
			if os.Getenv("CROC_GW_CLIENT_DEBUG") != "" {
				log.Printf("crocgw client[dbg]: download end sid=%s err=%v closed=%v", sid, err, errors.Is(err, errSessionClosed))
			}
			return
		}
		if len(body) == 0 {
			continue // long poll expired with no data
		}
		if _, werr := conn.Write(body); werr != nil {
			if os.Getenv("CROC_GW_CLIENT_DEBUG") != "" {
				log.Printf("crocgw client[dbg]: download write fail sid=%s err=%v", sid, werr)
			}
			return
		}
	}
}

// request performs one gateway HTTP call. op determines the method: open,
// send and close are POST; recv is GET. Non-2xx responses become errors; 410
// becomes errSessionClosed.
func (s *Sidecar) request(ctx context.Context, op, sid string, query url.Values, body []byte, timeout time.Duration) ([]byte, error) {
	q := url.Values{}
	q.Set("op", op)
	if sid != "" {
		q.Set("sid", sid)
	}
	for k, vs := range query {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := http.MethodGet
	switch op {
	case "open", "send", "close":
		method = http.MethodPost
	}
	u := *s.baseURL
	u.RawQuery = q.Encode()

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		// Gateway ops are not idempotent: prevent the HTTP transport from
		// auto-retrying a replayable upload body on a reused connection, which
		// would duplicate bytes into the relay stream.
		req.GetBody = nil
	}
	if s.opts.Token != "" {
		if s.opts.TokenInQuery {
			req.URL.RawQuery += "&token=" + url.QueryEscape(s.opts.Token)
		} else {
			req.Header.Set("Authorization", "Bearer "+s.opts.Token)
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusGone:
		return nil, errSessionClosed
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return data, nil
	default:
		msg := string(data)
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("client: gateway %s: %s", resp.Status, msg)
	}
}

func newSID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unrecoverable in practice; fall back to a
		// timestamp-shaped id so the session still works.
		return fmt.Sprintf("sid-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
