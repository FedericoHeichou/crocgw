// Integration tests for crocgw: they spin up the complete gateway stack in
// process (daemon over an in-memory listener + UDS, CGI handler over HTTP,
// client sidecar over localhost TCP) and drive it with a stock croc CLI built
// from the pinned upstream module, plus the upstream tcp client helpers.
//
// Note on REMOTE_ADDR: requests from the sidecar reach the test CGI server
// over loopback, so the gateway sees 127.0.0.1 as the source. Tests that need
// a controlled public IP invoke the handler directly with a synthetic
// r.RemoteAddr (exactly what the web server's REMOTE_ADDR env provides in
// production) and assert the daemon binds rate limits/capabilities to it.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/croc"
	"github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/pakekey"
	"github.com/schollz/croc/v11/src/tcp"

	"crocgw/internal/cgi"
	"crocgw/internal/client"
	"crocgw/internal/daemon"
)

var (
	crocBin   string // stock croc CLI built from the pinned upstream module
	crocgwBin string // our gateway binary (for CGI-mode smoke tests)
	buildDir  string
)

func TestMain(m *testing.M) {
	code := func() int {
		var err error
		buildDir, err = os.MkdirTemp("", "crocgw-int")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		goBin := goBinary()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()

		crocBin = filepath.Join(buildDir, "croc")
		if err := buildCLI(ctx, goBin, crocBin, "github.com/schollz/croc/v11"); err != nil {
			fmt.Fprintf(os.Stderr, "build stock croc CLI: %v\n", err)
			return 1
		}
		crocgwBin = filepath.Join(buildDir, "crocgw")
		if err := buildCLI(ctx, goBin, crocgwBin, "."); err != nil {
			fmt.Fprintf(os.Stderr, "build crocgw: %v\n", err)
			return 1
		}
		return m.Run()
	}()
	os.RemoveAll(buildDir)
	os.Exit(code)
}

func goBinary() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "/usr/local/go/bin/go"
}

func buildCLI(ctx context.Context, goBin, out, pkg string) error {
	cmd := exec.CommandContext(ctx, goBin, "build", "-o", out, pkg)
	cmd.Env = os.Environ()
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// testStack is a complete in-process gateway: daemon + CGI + client sidecar.
type testStack struct {
	t         *testing.T
	daemon    *daemon.Daemon
	udsPath   string
	ports     []string // logical ports; ports[0] is control
	control   string
	dataPorts []string
	cgiURL    string
	adapter   *client.Sidecar
}

func newStack(t *testing.T, numPorts int, tune func(daemon.Config) daemon.Config) *testStack {
	t.Helper()
	ports := pickFreePorts(t, numPorts)
	udsPath := filepath.Join(t.TempDir(), "gw.sock")

	cfg := daemon.DefaultConfig()
	cfg.SocketPath = udsPath
	cfg.Password = models.DEFAULT_PASSPHRASE
	cfg.Ports = ports
	cfg.LogLevel = "error" // keep test output clean
	if lvl := os.Getenv("CROC_GW_TEST_LOGLEVEL"); lvl != "" {
		cfg.LogLevel = lvl
	}
	if tune != nil {
		cfg = tune(cfg)
	}

	d, err := daemon.New(cfg)
	if err != nil {
		t.Fatalf("daemon config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- d.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool {
		conn, err := net.DialTimeout("unix", udsPath, time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, "daemon UDS "+udsPath)

	// Register cleanups in reverse teardown order (LIFO): adapter first, then
	// CGI server, then daemon.
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-daemonDone:
			if err != nil {
				t.Errorf("daemon run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("daemon did not stop within 10s")
		}
	})

	srv := httptest.NewServer(cgi.Handle(cgi.Options{SocketPath: udsPath}))
	t.Cleanup(srv.Close)

	adapterCtx, adapterCancel := context.WithCancel(context.Background())
	sidecar, err := client.New(client.Options{
		GatewayURL: srv.URL,
		Ports:      ports,
		ListenAddr: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("sidecar config: %v", err)
	}
	adapterDone := make(chan error, 1)
	go func() { adapterDone <- sidecar.Run(adapterCtx) }()
	for _, p := range ports {
		port := p
		waitFor(t, 5*time.Second, func() bool {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second)
			if err != nil {
				return false
			}
			conn.Close()
			return true
		}, "adapter listening on "+port)
	}
	t.Cleanup(func() {
		adapterCancel()
		select {
		case err := <-adapterDone:
			if err != nil {
				t.Errorf("sidecar run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("sidecar did not stop within 5s")
		}
	})

	stack := &testStack{t: t, daemon: d, udsPath: udsPath, ports: ports, cgiURL: srv.URL, adapter: sidecar}
	stack.control = ports[0]
	stack.dataPorts = ports[1:]
	return stack
}

func pickFreePorts(t *testing.T, n int) []string {
	t.Helper()
	var ports []string
	var listeners []net.Listener
	defer func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}()
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("pick free port: %v", err)
		}
		listeners = append(listeners, ln)
		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatalf("split addr: %v", err)
		}
		ports = append(ports, port)
	}
	return ports
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestPingPong verifies the liveness path: a "ping" first frame through the
// sidecar/CGI/daemon chain gets upstream's "pong" reply (MeasureServerLatency
// is croc's own client helper for exactly this).
func TestPingPong(t *testing.T) {
	stack := newStack(t, 2, nil)
	_, err := tcp.MeasureServerLatency("127.0.0.1:"+stack.control, 10*time.Second)
	if err != nil {
		t.Fatalf("ping through gateway: %v", err)
	}
}

// TestBufferedReplySurvivesRelayClose is the regression test for a CI race-mode
// failure: upstream closes the connection immediately after its final frame
// (tcp.go serve(): "got ping" -> connection.Close()). Real TCP keeps bytes
// already buffered readable after FIN, so the peer still receives them; the
// gateway must behave the same. Previously the session was deregistered the
// instant the virtual connection closed, so a poll racing the close lost the
// reply (the client saw EOF instead of pong) — deterministic under -race on CI.
func TestBufferedReplySurvivesRelayClose(t *testing.T) {
	stack := newStack(t, 2, nil)
	h := cgi.Handle(cgi.Options{SocketPath: stack.udsPath})
	const sid = "draincheck"

	// comm framing (src/comm): MAGIC "croc" + uint32-LE length + payload.
	framed := func(payload string) []byte {
		out := append([]byte("croc"), byte(len(payload)), 0, 0, 0)
		return append(out, []byte(payload)...)
	}

	do := func(method, target string, body []byte) (int, []byte) {
		r := httptest.NewRequest(method, target, bytes.NewReader(body))
		r.RemoteAddr = "203.0.113.77:54321"
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code, w.Body.Bytes()
	}

	if code, _ := do("GET", "/?op=open&sid="+sid+"&port="+stack.control, nil); code != http.StatusOK {
		t.Fatalf("open: status %d", code)
	}
	if code, _ := do("POST", "/?op=send&sid="+sid, framed("ping")); code != http.StatusNoContent {
		t.Fatalf("send ping: status %d", code)
	}
	// Upstream replies "pong" and closes the virtual connection; let that
	// exchange finish so the poll below races nothing but the close itself.
	time.Sleep(750 * time.Millisecond)

	if code, body := do("GET", "/?op=recv&sid="+sid+"&wait=2000", nil); code != http.StatusOK || !bytes.Equal(body, framed("pong")) {
		t.Fatalf("buffered pong lost after relay close: status %d body %q", code, body)
	}
	if code, _ := do("GET", "/?op=recv&sid="+sid+"&wait=1000", nil); code != http.StatusGone {
		t.Fatalf("expected drained terminal state (410), got %d", code)
	}
	for _, s := range stack.daemon.Sessions() {
		if s.SID == sid {
			t.Fatal("session still registered after drained close")
		}
	}
}

// TestRemoteAddrPreservation verifies the trusted-REMOTE_ADDR chain:
//  1. The CGI handler takes r.RemoteAddr (in production: REMOTE_ADDR) and the
//     daemon binds the virtual connection's RemoteAddr to it — the address
//     upstream uses for rate limiting, fast-admission source binding, and the
//     handshake banner.
//  2. A stock croc client connecting through the full chain receives exactly
//     that address (and the control banner advertising data ports).
func TestRemoteAddrPreservation(t *testing.T) {
	stack := newStack(t, 3, nil)

	// (1) Handler invoked with synthetic trusted metadata, as Apache/Nginx CGI
	// would provide it.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/?op=open&sid=addrcheck&port="+stack.control, nil)
	r.RemoteAddr = "203.0.113.77:54321"
	cgi.Handle(cgi.Options{SocketPath: stack.udsPath})(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("open with fake REMOTE_ADDR: status %d body %s", w.Code, w.Body.String())
	}
	var found string
	for _, s := range stack.daemon.Sessions() {
		if s.SID == "addrcheck" {
			found = s.RemoteAddr
		}
	}
	if found != "203.0.113.77:0" {
		t.Fatalf("daemon did not preserve client IP: got %q", found)
	}
	// Clean the session up through the same handler.
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("POST", "/?op=close&sid=addrcheck", nil)
	r2.RemoteAddr = "203.0.113.77:54321"
	cgi.Handle(cgi.Options{SocketPath: stack.udsPath})(w2, r2)
	if w2.Code != http.StatusNoContent {
		t.Fatalf("close: status %d", w2.Code)
	}

	// (2) Full chain with croc's own client: banner must advertise the data
	// ports (control-port semantics), and ipaddr must be what the CGI saw.
	comm, banner, ipaddr, err := tcp.ConnectToTCPServer("127.0.0.1:"+stack.control, models.DEFAULT_PASSPHRASE, "addr-room", 15*time.Second)
	if err != nil {
		t.Fatalf("connect through chain: %v", err)
	}
	defer comm.Close()
	if want := strings.Join(stack.dataPorts, ","); banner != want {
		t.Fatalf("control banner = %q, want %q", banner, want)
	}
	if ipaddr != "127.0.0.1:0" {
		t.Fatalf("ipaddr = %q, want the CGI-observed REMOTE_ADDR with synthetic port", ipaddr)
	}
}

// TestBadPassword verifies native Croc authentication is preserved end to end.
func TestBadPassword(t *testing.T) {
	stack := newStack(t, 2, nil)
	_, _, _, err := tcp.ConnectToTCPServer("127.0.0.1:"+stack.control, "wrong-password", "auth-room", 15*time.Second)
	if err == nil {
		t.Fatal("expected rejection with wrong password")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "password") {
		t.Fatalf("unexpected error for bad password: %v", err)
	}
}

// TestRoomPairingViaLibrary verifies room semantics and byte transparency with
// croc's own client code: two connections pairing in one room exchange framed
// messages in both directions, including the raw keepalive behavior implicitly
// exercised while waiting for the peer.
func TestRoomPairingViaLibrary(t *testing.T) {
	stack := newStack(t, 3, nil)
	addr := "127.0.0.1:" + stack.control

	c1, _, _, err := tcp.ConnectToTCPServer(addr, models.DEFAULT_PASSPHRASE, "pair-room", 20*time.Second)
	if err != nil {
		t.Fatalf("first connection: %v", err)
	}
	defer c1.Close()
	c2, _, _, err := tcp.ConnectToTCPServer(addr, models.DEFAULT_PASSPHRASE, "pair-room", 20*time.Second)
	if err != nil {
		t.Fatalf("second connection: %v", err)
	}
	defer c2.Close()

	if err := c1.Send([]byte("hello from sender")); err != nil {
		t.Fatalf("send: %v", err)
	}
	got, err := c2.ReceiveWithDeadline(time.Now().Add(20 * time.Second))
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if string(got) != "hello from sender" {
		t.Fatalf("received %q", got)
	}
	if err := c2.Send([]byte("hello from receiver")); err != nil {
		t.Fatalf("reverse send: %v", err)
	}
	// The waiting (first) peer receives upstream's framed []byte{1} relay
	// keepalives until the second peer joins — identical behavior on a real TCP
	// relay (waitForPeer sends one immediately after admission). Drain them,
	// the way croc's own client does, before expecting the piped reply.
	deadline := time.Now().Add(20 * time.Second)
	for {
		got, err = c1.ReceiveWithDeadline(deadline)
		if err != nil {
			t.Fatalf("reverse receive: %v", err)
		}
		if !(len(got) == 1 && got[0] == 1) {
			break
		}
	}
	if string(got) != "hello from receiver" {
		t.Fatalf("reverse received %q", got)
	}
}

// runFileTransfer runs one complete file transfer: in-process croc receiver +
// stock CLI sender against relayAddr, verifying received content byte-for-byte.
// Shared by the gateway E2E test and the upstream-relay baseline.
func runFileTransfer(t *testing.T, relayAddr, secret string, content []byte, fileName string) {
	t.Helper()
	srcDir := t.TempDir()
	filePath := filepath.Join(srcDir, fileName)
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	destDir := t.TempDir()
	t.Chdir(destDir) // receiver writes into the working directory

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	receiver, err := croc.NewCtx(ctx, croc.Options{
		SharedSecret:  secret,
		RelayAddress:  relayAddr,
		RelayPassword: models.DEFAULT_PASSPHRASE,
		DisableLocal:  true,
		NoPrompt:      true,
		Curve:         pakekey.DefaultCurve,
	})
	if err != nil {
		t.Fatalf("receiver setup: %v", err)
	}
	if os.Getenv("CROC_GW_TEST_LOGLEVEL") == "debug" {
		// croc's init() and option handling reset the global logger level;
		// force debug back on so transfer-loop diagnostics stay visible.
		logger.SetLevel("debug")
	}

	cmd := exec.CommandContext(ctx, crocBin,
		"--relay", relayAddr,
		"--ignore-stdin", "--disable-clipboard", "--no-update-check",
		"send", "--no-local", "--transport", "relay", filePath)
	if os.Getenv("CROC_GW_TEST_LOGLEVEL") == "debug" {
		cmd.Args = append(cmd.Args[:1], append([]string{"--debug"}, cmd.Args[1:]...)...)
	}
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(),
		"CROC_SECRET="+secret,
		"CROC_PASS="+models.DEFAULT_PASSPHRASE,
		"CROC_CONFIG_DIR="+t.TempDir(),
		"SOCKS5_PROXY=", "HTTP_PROXY=", "NO_COLOR=1")
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sender: %v", err)
	}

	receiveErr := make(chan error, 1)
	go func() { receiveErr <- receiver.Receive() }()
	select {
	case err := <-receiveErr:
		if err != nil {
			t.Fatalf("receive failed: %v\nsender output:\n%s", err, output.String())
		}
	case <-time.After(80 * time.Second):
		t.Fatalf("receive timed out\nsender output:\n%s", output.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("sender failed: %v\nsender output:\n%s", err, output.String())
	}

	received, err := os.ReadFile(filepath.Join(destDir, fileName))
	if err != nil {
		t.Fatalf("read received file: %v", err)
	}
	if !bytes.Equal(received, content) {
		// Characterize the corruption: first divergence offset, differing-byte
		// count, zero-byte census, and whether the received data appears at any
		// small offset of the expected content.
		first := -1
		diffs := 0
		zeros := 0
		for i := 0; i < min(len(received), len(content)); i++ {
			if received[i] != content[i] {
				if first < 0 {
					first = i
				}
				diffs++
			}
			if received[i] == 0 {
				zeros++
			}
		}
		t.Errorf("received file forensics: len=%d firstDivergence=%d differingBytes=%d zeroBytesInReceived=%d",
			len(received), first, diffs, zeros)
		for _, off := range []int{0, 1, 64, 512, 4096, 65536} {
			if off < len(content) && bytes.HasPrefix(received, content[off:off+min(256, len(content)-off)]) {
				t.Errorf("received file matches expected content at offset +%d (first 256 bytes)", off)
			}
		}
		t.Fatalf("received content differs from sent content")
	}
}

// TestUpstreamRelayBaseline runs the identical transfer flow against real TCP
// relays built with upstream's own tcp.RunWithListener (the pattern upstream's
// tests use). It validates the harness itself, independent of crocgw: if this
// passes while the gateway E2E fails, the difference is in the gateway path.
func TestUpstreamRelayBaseline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dataLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		dataLn.Close()
		t.Fatal(err)
	}
	_, dataPort, err := net.SplitHostPort(dataLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 2)
	go func() {
		done <- tcp.RunWithListener(dataLn, models.DEFAULT_PASSPHRASE,
			tcp.WithCtx(ctx), tcp.WithLogLevel("error"))
	}()
	go func() {
		done <- tcp.RunWithListener(ctlLn, models.DEFAULT_PASSPHRASE,
			tcp.WithCtx(ctx), tcp.WithBanner(dataPort), tcp.WithLogLevel("error"))
	}()
	t.Cleanup(func() {
		cancel()
		for i := 0; i < 2; i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("baseline relay: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("baseline relay did not stop")
			}
		}
	})

	content := make([]byte, 4<<20)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	runFileTransfer(t, ctlLn.Addr().String(), "baseline-secret", content, "payload.bin")
}

// TestBaselineWithFastAdmission runs the same transfer against real TCP relays
// that share one capability set exactly like upstream's `croc relay` command.
// It isolates the fast-admission mechanism from the crocgw transport segment:
// the plain baseline above never exercises capability tokens.
func TestBaselineWithFastAdmission(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	capSet, err := tcp.NewRelayCapabilitySet(1) // one advertised data stream
	if err != nil {
		t.Fatal(err)
	}
	dataLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		dataLn.Close()
		t.Fatal(err)
	}
	_, dataPort, err := net.SplitHostPort(dataLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 2)
	go func() {
		done <- tcp.RunWithListener(dataLn, models.DEFAULT_PASSPHRASE,
			tcp.WithCtx(ctx), tcp.WithLogLevel("error"), tcp.WithFastAdmission(capSet))
	}()
	go func() {
		done <- tcp.RunWithListener(ctlLn, models.DEFAULT_PASSPHRASE,
			tcp.WithCtx(ctx), tcp.WithBanner(dataPort), tcp.WithLogLevel("error"),
			tcp.WithFastAdmission(capSet))
	}()
	t.Cleanup(func() {
		cancel()
		for i := 0; i < 2; i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("baseline relay: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("baseline relay did not stop")
			}
		}
	})

	content := make([]byte, 1<<20)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	// Let both servers apply their options (capability registration) before
	// clients connect, so the fast-admission path is exercised deterministically.
	time.Sleep(250 * time.Millisecond)
	runFileTransfer(t, ctlLn.Addr().String(), "baseline-fastcap", content, "payload.bin")
}

// TestFileTransferE2E runs a complete transfer through the crocgw stack with
// the stock croc CLI as the sender and an in-process croc client as the
// receiver, then verifies content integrity and that the transfer multiplexed
// across multiple logical ports.
func TestFileTransferE2E(t *testing.T) {
	stack := newStack(t, 4, nil) // control + 3 data ports

	content := make([]byte, 4<<20)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	runFileTransfer(t, "127.0.0.1:"+stack.control, "gateway-e2e-file", content, "payload.bin")

	// Multiplexing: the eager data-channel setup must have used more than one
	// logical port (control plus at least one data port).
	stats := stack.adapter.Stats()
	distinct := 0
	for _, n := range stats {
		if n > 0 {
			distinct++
		}
	}
	if distinct < 2 {
		t.Fatalf("expected multiplexing across >=2 ports, got stats %v", stats)
	}
}

// TestTextTransferE2E covers croc's text mode through the gateway.
func TestTextTransferE2E(t *testing.T) {
	stack := newStack(t, 3, nil)
	secret := "gateway-e2e-text"

	destDir := t.TempDir()
	t.Chdir(destDir)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	receiver, err := croc.NewCtx(ctx, croc.Options{
		SharedSecret:  secret,
		RelayAddress:  "127.0.0.1:" + stack.control,
		RelayPassword: models.DEFAULT_PASSPHRASE,
		DisableLocal:  true,
		NoPrompt:      true,
		Curve:         pakekey.DefaultCurve,
	})
	if err != nil {
		t.Fatalf("receiver setup: %v", err)
	}

	cmd := exec.CommandContext(ctx, crocBin,
		"--relay", "127.0.0.1:"+stack.control,
		"--ignore-stdin", "--disable-clipboard", "--no-update-check",
		"send", "--no-local", "--transport", "relay", "--text", "hello from the crocgw gateway")
	cmd.Env = append(os.Environ(),
		"CROC_SECRET="+secret,
		"CROC_PASS="+models.DEFAULT_PASSPHRASE,
		"CROC_CONFIG_DIR="+t.TempDir(),
		"SOCKS5_PROXY=", "HTTP_PROXY=", "NO_COLOR=1")
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sender: %v", err)
	}

	receiveErr := make(chan error, 1)
	go func() { receiveErr <- receiver.Receive() }()
	select {
	case err := <-receiveErr:
		if err != nil {
			t.Fatalf("receive failed: %v\nsender output:\n%s", err, output.String())
		}
	case <-time.After(50 * time.Second):
		t.Fatalf("receive timed out\nsender output:\n%s", output.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("sender failed: %v\nsender output:\n%s", err, output.String())
	}
	if !receiver.Options.SendingText {
		t.Fatal("receiver did not recognize text transfer")
	}
}

// runConcurrentSides runs two independent transfers (different secrets, 1 MiB
// each) against controlAddr concurrently, with all four endpoints as stock
// croc CLI subprocesses: concurrent senders and receivers sharing one relay
// endpoint. Receivers are separate processes rather than in-process clients —
// two croc.Client instances in one process interfere with each other's
// transfer state (verified against real TCP relays), and CLI subprocesses are
// also what real deployments use.
func runConcurrentSides(t *testing.T, controlAddr string) {
	t.Helper()
	srcDir := t.TempDir()
	destDir := t.TempDir()

	type side struct {
		secret string
		name   string
		data   []byte
	}
	// Secrets must differ in their first four characters: upstream's
	// codephrase.Parse derives the relay room from a coarse prefix selector
	// (secret[:4] for legacy-format codes), and two rooms' worth of peers is
	// the hard cap — same-prefix secrets would collide into one room.
	sides := []side{
		{"alpha-transfer", "a.bin", bytes.Repeat([]byte("A"), 1<<20)},
		{"beta-transfer", "b.bin", bytes.Repeat([]byte("B"), 1<<20)},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	type proc struct {
		cmd    *exec.Cmd
		output *bytes.Buffer
		label  string
	}
	procs := make([]proc, 0, 2*len(sides))
	for _, s := range sides {
		filePath := filepath.Join(srcDir, s.name)
		if err := os.WriteFile(filePath, s.data, 0o600); err != nil {
			t.Fatal(err)
		}
		baseArgs := []string{
			"--relay", controlAddr,
			// --yes sets NoPrompt so file-accept prompts auto-agree; without it
			// croc's receiver prompts "Accept ...? (Y/n)" and non-interactive
			// runs refuse the files.
			"--yes", "--ignore-stdin", "--disable-clipboard", "--no-update-check",
		}
		sendCmd := exec.CommandContext(ctx, crocBin,
			append(append([]string{}, baseArgs...), "send", "--no-local", "--transport", "relay", filePath)...)
		sendCmd.Dir = srcDir
		sendCmd.Env = append(os.Environ(),
			"CROC_SECRET="+s.secret,
			"CROC_PASS="+models.DEFAULT_PASSPHRASE,
			"CROC_CONFIG_DIR="+t.TempDir(),
			"SOCKS5_PROXY=", "HTTP_PROXY=", "NO_COLOR=1")

		recvCmd := exec.CommandContext(ctx, crocBin,
			append(append([]string{}, baseArgs...), "receive")...)
		recvCmd.Dir = destDir // received files land here
		recvCmd.Env = append(os.Environ(),
			"CROC_SECRET="+s.secret,
			"CROC_PASS="+models.DEFAULT_PASSPHRASE,
			"CROC_CONFIG_DIR="+t.TempDir(),
			"SOCKS5_PROXY=", "HTTP_PROXY=", "NO_COLOR=1")

		for _, p := range []struct {
			cmd   *exec.Cmd
			label string
		}{{sendCmd, "sender " + s.name}, {recvCmd, "receiver " + s.name}} {
			var out bytes.Buffer
			p.cmd.Stdout, p.cmd.Stderr = &out, &out
			procs = append(procs, proc{cmd: p.cmd, output: &out, label: p.label})
		}
	}

	for _, p := range procs {
		if err := p.cmd.Start(); err != nil {
			t.Fatalf("start %s: %v", p.label, err)
		}
	}
	for _, p := range procs {
		if err := p.cmd.Wait(); err != nil {
			t.Errorf("%s failed: %v\noutput:\n%s", p.label, err, p.output.String())
		}
	}
	for _, s := range sides {
		received, err := os.ReadFile(filepath.Join(destDir, s.name))
		if err != nil {
			t.Errorf("read received %s: %v", s.name, err)
			continue
		}
		if !bytes.Equal(received, s.data) {
			t.Errorf("received %s differs (%d vs %d bytes)", s.name, len(received), len(s.data))
		}
	}
}

// TestConcurrentTransfers runs two independent transfers concurrently through
// the same gateway stack: concurrent senders and receivers with isolated relay
// state.
func TestConcurrentTransfers(t *testing.T) {
	stack := newStack(t, 4, nil)
	runConcurrentSides(t, "127.0.0.1:"+stack.control)
}

// TestConcurrentBaseline runs the identical concurrent pattern against real TCP
// relays. It distinguishes gateway concurrency bugs from interference between
// two in-process croc clients sharing one test process.
func TestConcurrentBaseline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dataLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		dataLn.Close()
		t.Fatal(err)
	}
	_, dataPort, err := net.SplitHostPort(dataLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() {
		done <- tcp.RunWithListener(dataLn, models.DEFAULT_PASSPHRASE,
			tcp.WithCtx(ctx), tcp.WithLogLevel("error"))
	}()
	go func() {
		done <- tcp.RunWithListener(ctlLn, models.DEFAULT_PASSPHRASE,
			tcp.WithCtx(ctx), tcp.WithBanner(dataPort), tcp.WithLogLevel("error"))
	}()
	t.Cleanup(func() {
		cancel()
		for i := 0; i < 2; i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("baseline relay: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("baseline relay did not stop")
			}
		}
	})
	time.Sleep(250 * time.Millisecond)
	runConcurrentSides(t, ctlLn.Addr().String())
}

// TestRateLimiting verifies upstream's admission rate limiting is preserved:
// with SourceJoinLimit=2, the third room join from the same source is refused.
func TestRateLimiting(t *testing.T) {
	stack := newStack(t, 3, func(c daemon.Config) daemon.Config {
		c.SourceJoinLimit = 2
		return c
	})
	addr := "127.0.0.1:" + stack.control

	for i := 0; i < 2; i++ {
		comm, _, _, err := tcp.ConnectToTCPServer(addr, models.DEFAULT_PASSPHRASE, fmt.Sprintf("ratelimit-room-%d", i), 15*time.Second)
		if err != nil {
			t.Fatalf("join %d should be allowed: %v", i, err)
		}
		comm.Close()
	}
	_, _, _, err := tcp.ConnectToTCPServer(addr, models.DEFAULT_PASSPHRASE, "ratelimit-room-2", 15*time.Second)
	if !errors.Is(err, tcp.ErrAdmissionLimited) {
		t.Fatalf("third join should be rate limited, got: %v", err)
	}
}

// TestSessionClosePropagation verifies that when the client-side TCP connection
// dies, the gateway session is destroyed and subsequent polls report it gone
// (HTTP 410), so adapters can tear down cleanly instead of hanging.
func TestSessionClosePropagation(t *testing.T) {
	stack := newStack(t, 2, nil)

	conn, err := net.Dial("tcp", "127.0.0.1:"+stack.control)
	if err != nil {
		t.Fatal(err)
	}
	var sid string
	waitFor(t, 5*time.Second, func() bool {
		for _, s := range stack.daemon.Sessions() {
			if s.Port == stack.control {
				sid = s.SID
				return true
			}
		}
		return false
	}, "session to appear after TCP dial")

	conn.Close() // abrupt client-side death -> adapter CLOSEs the session

	waitFor(t, 5*time.Second, func() bool {
		for _, s := range stack.daemon.Sessions() {
			if s.SID == sid {
				return false
			}
		}
		return true
	}, "session deregistration after client disconnect")

	resp, err := http.Get(stack.cgiURL + "?op=recv&sid=" + sid + "&wait=100")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("poll on destroyed session: status %d, want 410", resp.StatusCode)
	}
}

// TestLongPollBehavior verifies the long-poll contract: a recv with no data
// holds for the requested wait, returns 200 with an empty body, and repeated
// polls are stateless.
func TestLongPollBehavior(t *testing.T) {
	stack := newStack(t, 2, nil)

	conn, err := net.Dial("tcp", "127.0.0.1:"+stack.control)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var sid string
	waitFor(t, 5*time.Second, func() bool {
		for _, s := range stack.daemon.Sessions() {
			if s.Port == stack.control {
				sid = s.SID
				return true
			}
		}
		return false
	}, "session to appear")

	start := time.Now()
	resp, err := http.Get(stack.cgiURL + "?op=recv&sid=" + sid + "&wait=400")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Fatalf("poll: status %d body %q", resp.StatusCode, body)
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("poll returned too quickly (%v): not holding for wait", elapsed)
	}

	// Second poll: stateless, same contract.
	resp2, err := http.Get(stack.cgiURL + "?op=recv&sid=" + sid + "&wait=100")
	if err != nil {
		t.Fatal(err)
	}
	body2, err := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusOK || len(body2) != 0 {
		t.Fatalf("second poll: status %d body %q", resp2.StatusCode, body2)
	}
}

// TestHTTPSTransport exercises the real application transport end to end: the
// adapter talks HTTPS (verified certificates) to the CGI endpoint, which is
// what production deployments use behind TLS termination.
func TestHTTPSTransport(t *testing.T) {
	ports := pickFreePorts(t, 2)
	udsPath := filepath.Join(t.TempDir(), "gw-tls.sock")

	cfg := daemon.DefaultConfig()
	cfg.SocketPath = udsPath
	cfg.Password = models.DEFAULT_PASSPHRASE
	cfg.Ports = ports
	cfg.LogLevel = "error"
	d, err := daemon.New(cfg)
	if err != nil {
		t.Fatalf("daemon config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- d.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool {
		conn, err := net.DialTimeout("unix", udsPath, time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, "daemon UDS")

	srv := httptest.NewTLSServer(cgi.Handle(cgi.Options{SocketPath: udsPath}))
	defer srv.Close()

	adapterCtx, adapterCancel := context.WithCancel(context.Background())
	sidecar, err := client.New(client.Options{
		GatewayURL: srv.URL, // https://127.0.0.1:<port>
		Ports:      ports,
		ListenAddr: "127.0.0.1",
		HTTPClient: srv.Client(), // trusts the httptest certificate
	})
	if err != nil {
		t.Fatalf("sidecar config: %v", err)
	}
	adapterDone := make(chan error, 1)
	go func() { adapterDone <- sidecar.Run(adapterCtx) }()
	waitFor(t, 5*time.Second, func() bool {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+ports[0], time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, "adapter listening")

	defer func() {
		adapterCancel()
		select {
		case err := <-adapterDone:
			if err != nil {
				t.Errorf("sidecar run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("sidecar did not stop")
		}
		cancel()
		select {
		case err := <-daemonDone:
			if err != nil {
				t.Errorf("daemon run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("daemon did not stop")
		}
	}()

	// Ping over the HTTPS stack using croc's own client helper.
	if _, err := tcp.MeasureServerLatency("127.0.0.1:"+ports[0], 10*time.Second); err != nil {
		t.Fatalf("ping over HTTPS stack: %v", err)
	}
}

// TestPairingLatencyProbe measures per-phase latency of the raw room-pairing
// exchange through the gateway stack, repeated across iterations, to surface
// intermittent delivery stalls (e.g. a wake-up missed so delivery waits for
// the long-poll hold to expire). Diagnostic companion to
// TestRoomPairingViaLibrary.
func TestPairingLatencyProbe(t *testing.T) {
	stack := newStack(t, 2, nil)
	addr := "127.0.0.1:" + stack.control

	for i := 0; i < 5; i++ {
		room := fmt.Sprintf("probe-room-%d", i)
		t0 := time.Now()
		c1, _, _, err := tcp.ConnectToTCPServer(addr, models.DEFAULT_PASSPHRASE, room, 30*time.Second)
		if err != nil {
			t.Fatalf("iter %d: first connection: %v", i, err)
		}
		t1 := time.Now()
		c2, _, _, err := tcp.ConnectToTCPServer(addr, models.DEFAULT_PASSPHRASE, room, 30*time.Second)
		if err != nil {
			t.Fatalf("iter %d: second connection: %v", i, err)
		}
		t2 := time.Now()

		if err := c1.Send([]byte("one-to-two")); err != nil {
			t.Fatalf("iter %d: send: %v", i, err)
		}
		got, err := c2.ReceiveWithDeadline(time.Now().Add(30 * time.Second))
		t3 := time.Now()
		if err != nil {
			t.Fatalf("iter %d: receive: %v", i, err)
		}
		if string(got) != "one-to-two" {
			t.Fatalf("iter %d: got %q", i, got)
		}

		if err := c2.Send([]byte("two-to-one")); err != nil {
			t.Fatalf("iter %d: reverse send: %v", i, err)
		}
		var reply []byte
		deadline := time.Now().Add(30 * time.Second)
		for {
			reply, err = c1.ReceiveWithDeadline(deadline)
			if err != nil {
				t.Fatalf("iter %d: reverse receive: %v", i, err)
			}
			if !(len(reply) == 1 && reply[0] == 1) {
				break
			}
		}
		t4 := time.Now()
		if string(reply) != "two-to-one" {
			t.Fatalf("iter %d: reverse got %q", i, reply)
		}
		c1.Close()
		c2.Close()
		t.Logf("iter %d: c1connect=%v c2connect=%v fwd=%v rev(incl keepalive drain)=%v",
			i, t1.Sub(t0), t2.Sub(t1), t3.Sub(t2), t4.Sub(t3))
	}
}

// TestCGITokenAuth verifies the optional shared-token gate (constant-time
// compare, header or query parameter).
func TestCGITokenAuth(t *testing.T) {
	stack := newStack(t, 2, nil)
	srv := httptest.NewServer(cgi.Handle(cgi.Options{SocketPath: stack.udsPath, Token: "secret-token"}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "?op=ping")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: status %d, want 401", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "?op=ping&token=secret-token")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "pong" {
		t.Fatalf("query token: status %d body %q", resp.StatusCode, body)
	}

	req, _ := http.NewRequest("GET", srv.URL+"?op=ping", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "pong" {
		t.Fatalf("bearer token: status %d body %q", resp.StatusCode, body)
	}

	resp, err = http.Get(srv.URL + "?op=ping&token=wrong")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d, want 401", resp.StatusCode)
	}
}

// TestCGIBinSmoke runs the actual crocgw binary in CGI mode with a CGI
// environment and checks the stdout wire format (status line + headers + body).
func TestCGIBinSmoke(t *testing.T) {
	stack := newStack(t, 2, nil)

	run := func(query string) string {
		cmd := exec.Command(crocgwBin, "cgi")
		cmd.Env = append(os.Environ(),
			"REQUEST_METHOD=GET",
			"QUERY_STRING="+query,
			"REMOTE_ADDR=203.0.113.99",
			"CROC_GW_SOCKET="+stack.udsPath)
		cmd.Stdin = strings.NewReader("")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("cgi run (%s): %v", query, err)
		}
		return string(out)
	}

	out := run("op=ping")
	if !strings.Contains(out, "Status: 200") || !strings.Contains(out, "pong") {
		t.Fatalf("cgi ping output:\n%s", out)
	}
	out = run("op=bogus")
	if !strings.Contains(out, "Status: 400") {
		t.Fatalf("cgi bogus op output:\n%s", out)
	}
}
