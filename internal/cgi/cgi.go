// Package cgi implements the stateless half of crocgw: an HTTP handler that
// web servers invoke as a CGI script, translating each request into one Unix
// domain socket round trip against the daemon. It keeps no state of its own;
// all relay state lives in the daemon, keyed by session id.
//
// HTTP API (all on one script path, query-parameter dispatched so no web
// server configuration changes are needed):
//
//	GET  ?op=ping                 -> 200 "pong"            liveness
//	POST ?op=open&sid=S&port=P    -> 200 {"ok":true}      attach session on logical port P
//	POST ?op=send&sid=S           -> 204                  upload body bytes to the session
//	GET  ?op=recv&sid=S&wait=MS   -> 200 <bytes>          long poll; empty body = nothing yet
//	POST ?op=close&sid=S          -> 204                  destroy the session
//
// The original client IP is taken from r.RemoteAddr, which in CGI mode is the
// web server's REMOTE_ADDR (the trusted metadata the daemon binds rate limits
// and fast-admission capabilities to). X-Forwarded-For is deliberately NOT
// consulted: trusting it would let clients spoof their source. See README for
// the Nginx-fronting caveat.
package cgi

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"crocgw/internal/gwproto"
)

const (
	DefaultPollWait      = 25 * time.Second // keep below typical proxy read timeouts
	DefaultPollWaitMax   = 60 * time.Second
	DefaultSendBodyLimit = 16 << 20 // 16 MiB per upload request
	DefaultPollBytesMax  = 4 << 20  // 4 MiB per long-poll response
	DefaultDialTimeout   = 5 * time.Second
)

// Options configures the handler. Zero fields get sensible defaults.
type Options struct {
	SocketPath      string        // daemon UDS path (env CROC_GW_SOCKET in CGI mode)
	Token           string        // shared secret; if set, required via Authorization: Bearer or ?token=
	PollWaitDefault time.Duration // default long-poll hold
	PollWaitMax     time.Duration // upper bound on client-supplied wait
	SendBodyLimit   int64         // max bytes accepted per send request
	PollBytesMax    int           // max bytes returned per recv
	DialTimeout     time.Duration // UDS dial timeout
}

func (o *Options) normalize() {
	if o.PollWaitDefault <= 0 {
		o.PollWaitDefault = DefaultPollWait
	}
	if o.PollWaitMax <= 0 {
		o.PollWaitMax = DefaultPollWaitMax
	}
	if o.SendBodyLimit <= 0 {
		o.SendBodyLimit = DefaultSendBodyLimit
	}
	if o.PollBytesMax <= 0 {
		o.PollBytesMax = DefaultPollBytesMax
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = DefaultDialTimeout
	}
}

// Handle returns the gateway HTTP handler.
func Handle(opts Options) http.HandlerFunc {
	opts.normalize()
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if opts.Token != "" && !authorized(r, q, opts.Token) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch q.Get("op") {
		case "ping":
			handlePing(opts, w)
		case "open":
			handleOpen(opts, w, r, q)
		case "send":
			handleSend(opts, w, r, q)
		case "recv":
			handleRecv(opts, w, r, q)
		case "close":
			handleClose(opts, w, q)
		default:
			writeJSONError(w, http.StatusBadRequest, "unknown or missing op")
		}
	}
}

func authorized(r *http.Request, q url.Values, token string) bool {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return subtle.ConstantTimeCompare([]byte(h[len("Bearer "):]), []byte(token)) == 1
	}
	return subtle.ConstantTimeCompare([]byte(q.Get("token")), []byte(token)) == 1
}

// clientIP extracts the trusted client IP from the request's RemoteAddr. In
// CGI mode RemoteAddr is fed from REMOTE_ADDR (bare IP or ip:port). If the web
// server sits behind a proxy that does not preserve the peer address, this
// degrades to the proxy's address — documented limitation, never spoofable
// via headers here.
func clientIP(r *http.Request) string {
	addr := r.RemoteAddr
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func validSID(sid string) bool {
	if sid == "" || len(sid) > gwproto.MaxSIDLen {
		return false
	}
	for i := 0; i < len(sid); i++ {
		c := sid[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func validPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

func handlePing(opts Options, w http.ResponseWriter) {
	status, body, err := opts.roundTrip(gwproto.OpPing, "", nil, 5*time.Second)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if status != gwproto.StatusOK {
		writeJSONError(w, http.StatusBadGateway, "daemon ping failed")
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	writeBody(w, http.StatusOK, body)
}

func handleOpen(opts Options, w http.ResponseWriter, r *http.Request, q url.Values) {
	sid := q.Get("sid")
	port := q.Get("port")
	if !validSID(sid) {
		writeJSONError(w, http.StatusBadRequest, "invalid sid")
		return
	}
	if !validPort(port) {
		writeJSONError(w, http.StatusBadRequest, "invalid port")
		return
	}
	ip := clientIP(r)
	if ip == "" || net.ParseIP(ip) == nil {
		writeJSONError(w, http.StatusBadRequest, "missing or invalid REMOTE_ADDR")
		return
	}
	body, err := json.Marshal(gwproto.OpenBody{Port: port, IP: ip})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal")
		return
	}
	status, resp, err := opts.roundTrip(gwproto.OpOpen, sid, body, 10*time.Second)
	switch {
	case err != nil:
		writeDaemonError(w, err)
	case status == gwproto.StatusOK:
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true", "sid": sid, "port": port})
	case status == gwproto.StatusErr:
		writeJSONError(w, http.StatusBadGateway, string(resp))
	default:
		writeJSONError(w, http.StatusBadGateway, "unexpected daemon response")
	}
}

func handleSend(opts Options, w http.ResponseWriter, r *http.Request, q url.Values) {
	sid := q.Get("sid")
	if !validSID(sid) {
		writeJSONError(w, http.StatusBadRequest, "invalid sid")
		return
	}
	if r.ContentLength > opts.SendBodyLimit {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, opts.SendBodyLimit+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if int64(len(body)) > opts.SendBodyLimit {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	status, resp, err := opts.roundTrip(gwproto.OpPush, sid, body, 30*time.Second)
	switch {
	case err != nil:
		writeDaemonError(w, err)
	case status == gwproto.StatusOK:
		w.WriteHeader(http.StatusNoContent)
	case status == gwproto.StatusClosed:
		writeJSONError(w, http.StatusGone, "session closed")
	default:
		writeJSONError(w, http.StatusBadGateway, string(resp))
	}
}

func handleRecv(opts Options, w http.ResponseWriter, r *http.Request, q url.Values) {
	sid := q.Get("sid")
	if !validSID(sid) {
		writeJSONError(w, http.StatusBadRequest, "invalid sid")
		return
	}
	wait := opts.PollWaitDefault
	if ws := q.Get("wait"); ws != "" {
		ms, err := strconv.ParseInt(ws, 10, 64)
		if err != nil || ms < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid wait")
			return
		}
		wait = time.Duration(ms) * time.Millisecond
	}
	if wait > opts.PollWaitMax {
		wait = opts.PollWaitMax
	}
	body, err := json.Marshal(gwproto.PollBody{WaitMS: wait.Milliseconds(), MaxBytes: opts.PollBytesMax})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal")
		return
	}
	status, resp, err := opts.roundTrip(gwproto.OpPoll, sid, body, wait+15*time.Second)
	switch {
	case err != nil:
		writeDaemonError(w, err)
	case status == gwproto.StatusOK:
		// 200 with a possibly empty body: "nothing yet, poll again".
		w.Header().Set("Content-Type", "application/octet-stream")
		writeBody(w, http.StatusOK, resp)
	case status == gwproto.StatusClosed:
		writeJSONError(w, http.StatusGone, "session closed")
	default:
		writeJSONError(w, http.StatusBadGateway, string(resp))
	}
}

func handleClose(opts Options, w http.ResponseWriter, q url.Values) {
	sid := q.Get("sid")
	if !validSID(sid) {
		writeJSONError(w, http.StatusBadRequest, "invalid sid")
		return
	}
	status, _, err := opts.roundTrip(gwproto.OpClose, sid, nil, 10*time.Second)
	if err != nil {
		writeDaemonError(w, err)
		return
	}
	if status != gwproto.StatusOK {
		writeJSONError(w, http.StatusBadGateway, "close failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// roundTrip performs one UDS request/response exchange with the daemon.
func (o Options) roundTrip(op byte, sid string, body []byte, timeout time.Duration) (status byte, resp []byte, err error) {
	conn, err := net.DialTimeout("unix", o.SocketPath, o.DialTimeout)
	if err != nil {
		return 0, nil, fmt.Errorf("daemon unavailable: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, nil, err
	}
	if _, err := conn.Write(gwproto.EncodeRequest(op, sid, body)); err != nil {
		return 0, nil, fmt.Errorf("daemon write: %w", err)
	}
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, fmt.Errorf("daemon read: %w", err)
	}
	bodyLen := binary.LittleEndian.Uint32(header[1:5])
	if bodyLen > uint32(o.PollBytesMax)+64*1024 {
		return 0, nil, errors.New("daemon response too large")
	}
	resp = make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := io.ReadFull(conn, resp); err != nil {
			return 0, nil, fmt.Errorf("daemon read body: %w", err)
		}
	}
	status, resp, err = gwproto.DecodeResponse(append(header, resp...))
	if err != nil {
		return 0, nil, fmt.Errorf("daemon response: %w", err)
	}
	return status, resp, nil
}

func writeDaemonError(w http.ResponseWriter, err error) {
	code := http.StatusBadGateway
	if strings.Contains(err.Error(), "daemon unavailable") {
		code = http.StatusServiceUnavailable
	}
	writeJSONError(w, code, err.Error())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	body, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	writeBody(w, code, body)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeBody(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}

// RunCGI is the CGI entry point: it synthesizes an http.Request from the CGI
// environment (REQUEST_METHOD, QUERY_STRING, REMOTE_ADDR, CONTENT_LENGTH,
// HTTP_AUTHORIZATION), runs the handler, and writes the response to stdout.
// It always exits 0; errors are conveyed via HTTP status codes.
func RunCGI(socketPath, token string) {
	handler := Handle(Options{SocketPath: socketPath, Token: token})

	method := os.Getenv("REQUEST_METHOD")
	if method == "" {
		method = http.MethodGet
	}
	var contentLength int64
	if s := os.Getenv("CONTENT_LENGTH"); s != "" {
		contentLength, _ = strconv.ParseInt(s, 10, 64)
		if contentLength < 0 {
			contentLength = 0
		}
	}
	r := &http.Request{
		Method:        method,
		URL:           &url.URL{Path: "/", RawQuery: os.Getenv("QUERY_STRING")},
		RemoteAddr:    os.Getenv("REMOTE_ADDR"),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{},
		Body:          io.NopCloser(io.LimitReader(os.Stdin, contentLength)),
		ContentLength: contentLength,
	}
	if auth := os.Getenv("HTTP_AUTHORIZATION"); auth != "" {
		r.Header.Set("Authorization", auth)
	}

	w := &cgiWriter{w: os.Stdout, header: make(http.Header)}
	handler(w, r)
}

// cgiWriter writes a CGI response (status line + headers + blank line + body)
// to an io.Writer as the handler produces it.
type cgiWriter struct {
	w           io.Writer
	header      http.Header
	status      int
	wroteHeader bool
}

func (cw *cgiWriter) Header() http.Header { return cw.header }

func (cw *cgiWriter) WriteHeader(code int) {
	if cw.wroteHeader {
		return
	}
	cw.wroteHeader = true
	cw.status = code
	fmt.Fprintf(cw.w, "Status: %d %s\r\n", code, http.StatusText(code))
	for k, vals := range cw.header {
		for _, v := range vals {
			fmt.Fprintf(cw.w, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprint(cw.w, "\r\n")
}

func (cw *cgiWriter) Write(p []byte) (int, error) {
	if !cw.wroteHeader {
		cw.WriteHeader(http.StatusOK)
	}
	return cw.w.Write(p)
}
