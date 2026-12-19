// crocgw is a minimal Croc relay gateway for shared Linux hosting where no
// TCP listeners may be bound by the web server processes. One binary, three
// modes:
//
//	crocgw daemon  - persistently embeds the upstream croc relay servers over
//	                in-memory listeners and serves CGI requests via a Unix
//	                domain socket. No TCP sockets are ever opened.
//	crocgw cgi     - stateless HTTP handler invoked by Nginx/Apache as a CGI
//	                script; forwards each request to the daemon over the UDS.
//	crocgw client  - client-side sidecar (runs on the user's machine, NOT the
//	                hosting server) that exposes the logical relay ports as
//	                localhost TCP endpoints bridged to HTTPS long-poll sessions,
//	                so an unmodified croc CLI can use the gateway.
//
// See README.md for architecture, deployment prerequisites, compatibility
// limitations and the client-transport adaptation assessment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"crocgw/internal/cgi"
	"crocgw/internal/client"
	"crocgw/internal/daemon"
)

const usage = `crocgw - minimal Croc relay gateway

Usage:
  crocgw daemon  [flags]   run the persistent relay daemon (no TCP listeners)
  crocgw cgi     [flags]   run as a CGI script (reads/writes CGI env + stdio)
  crocgw client  [flags]   run the client-side transport sidecar

Run "crocgw <mode> -h" for mode-specific flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "daemon":
		err = runDaemon(os.Args[2:])
	case "cgi":
		err = runCGI(os.Args[2:])
	case "client":
		err = runClient(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "crocgw:", err)
		}
		os.Exit(1)
	}
}

// defaultSocketPath is /tmp/croc-gw-<uid>.sock: predictable, per-user, and
// overridable via CROC_GW_SOCKET. Chmod 0600 keeps it owner-only.
func defaultSocketPath() string {
	return filepath.Join("/tmp", fmt.Sprintf("croc-gw-%d.sock", os.Getuid()))
}

func parsePorts(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	socket := fs.String("socket", envOr("CROC_GW_SOCKET", defaultSocketPath()), "Unix domain socket path for CGI requests")
	password := fs.String("password", "", "relay password (required; shared by all ports, like upstream croc relay)")
	ports := fs.String("ports", "", "comma-separated logical ports; first is control, rest are data ports advertised in its banner (required, >=2)")
	logLevel := fs.String("log-level", daemon.DefaultLogLevel, "log level: trace, debug, info, warn, error")
	maxRoomsOpen := fs.Int("max-rooms-open", daemon.DefaultMaxRoomsOpen, "maximum rooms waiting for a peer")
	maxPending := fs.Int("max-pending-handshakes", daemon.DefaultMaxPendingHandshakes, "maximum concurrent handshakes")
	pendingPerSource := fs.Int("pending-per-source", daemon.DefaultMaxPendingHandshakesPerSource, "maximum concurrent handshakes per source IP")
	firstMessageTimeout := fs.Duration("first-message-timeout", daemon.DefaultFirstMessageTimeout, "timeout for the first handshake message")
	handshakeTimeout := fs.Duration("handshake-timeout", daemon.DefaultHandshakeTimeout, "overall handshake timeout")
	sourceJoinLimit := fs.Int("source-join-limit", daemon.DefaultSourceJoinLimit, "room joins allowed per source IP per window (rate limiting)")
	roomJoinLimit := fs.Int("room-join-limit", daemon.DefaultRoomJoinLimit, "room joins allowed per room per window")
	joinWindow := fs.Duration("join-window", daemon.DefaultJoinLimitWindow, "rate-limit window")
	cleanupInterval := fs.Duration("cleanup-interval", daemon.DefaultRoomCleanupInterval, "room cleanup interval")
	roomTTL := fs.Duration("room-ttl", daemon.DefaultRoomTTL, "room time-to-live")
	inboundLimit := fs.Int("inbound-limit", daemon.DefaultInboundLimit, "bytes buffered client->relay per session")
	outboundLimit := fs.Int("outbound-limit", daemon.DefaultOutboundLimit, "bytes buffered relay->client per session")
	_ = fs.Parse(args)

	if *password == "" {
		return errors.New("daemon: -password is required")
	}
	portList := parsePorts(*ports)
	if len(portList) < 2 {
		return errors.New("daemon: -ports must list at least two ports (control + data)")
	}

	cfg := daemon.Config{
		SocketPath:                    *socket,
		Password:                      *password,
		Ports:                         portList,
		LogLevel:                      *logLevel,
		MaxRoomsOpen:                  *maxRoomsOpen,
		MaxPendingHandshakes:          *maxPending,
		MaxPendingHandshakesPerSource: *pendingPerSource,
		FirstMessageTimeout:           *firstMessageTimeout,
		HandshakeTimeout:              *handshakeTimeout,
		SourceJoinLimit:               *sourceJoinLimit,
		RoomJoinLimit:                 *roomJoinLimit,
		JoinLimitWindow:               *joinWindow,
		RoomCleanupInterval:           *cleanupInterval,
		RoomTTL:                       *roomTTL,
		InboundLimit:                  *inboundLimit,
		OutboundLimit:                 *outboundLimit,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return daemon.Run(ctx, cfg)
}

func runCGI(args []string) error {
	fs := flag.NewFlagSet("cgi", flag.ExitOnError)
	socket := fs.String("socket", envOr("CROC_GW_SOCKET", defaultSocketPath()), "Unix domain socket path of the daemon")
	token := fs.String("token", os.Getenv("CROC_GW_TOKEN"), "shared token required from callers (optional)")
	_ = fs.Parse(args)
	cgi.RunCGI(*socket, *token)
	return nil
}

func runClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	gateway := fs.String("gateway", os.Getenv("CROC_GW_URL"), "CGI endpoint URL, e.g. https://host/cgi-bin/crocgw.cgi (required)")
	ports := fs.String("ports", "", "comma-separated logical relay ports to expose locally (required; same list as the daemon's -ports)")
	listen := fs.String("listen", client.DefaultListenAddr, "local address to listen on (client-side machine only)")
	token := fs.String("token", os.Getenv("CROC_GW_TOKEN"), "shared gateway token, if configured")
	tokenQuery := fs.Bool("token-query", false, "send the token as a query parameter instead of an Authorization header")
	pollWait := fs.Duration("poll-wait", client.DefaultPollWait, "long-poll hold time; keep below hosting proxy read timeouts")
	sendChunk := fs.Int("send-chunk", client.DefaultSendChunk, "max bytes per upload request; keep below hosting proxy body limits")
	_ = fs.Parse(args)

	portList := parsePorts(*ports)
	if len(portList) == 0 {
		return errors.New("client: -ports is required")
	}
	sidecar, err := client.New(client.Options{
		GatewayURL:   *gateway,
		Ports:        portList,
		ListenAddr:   *listen,
		Token:        *token,
		TokenInQuery: *tokenQuery,
		PollWait:     *pollWait,
		SendChunk:    *sendChunk,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return sidecar.Run(ctx)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
