# crocgw — a minimal Croc relay gateway for shared Linux hosting

`crocgw` lets an authorized user run a [Croc](https://github.com/schollz/croc)
file-relay on shared Linux hosting (Nginx/Apache, CGI enabled, no root, no TCP
listeners allowed for the user's processes) **without modifying Croc, without
WebSockets, without mod_proxy/FastCGI/PHP, and without croc-web**.

One Go binary, two server-side execution modes on the hosting account, plus an
optional client-side mode:

| Mode | Where it runs | Role |
|------|---------------|------|
| `crocgw daemon` | hosting server (persistent) | embeds the upstream Croc relay servers over **in-memory listeners**; serves requests over a **Unix domain socket**; holds all relay state in memory |
| `crocgw cgi` | hosting server (per HTTP request, invoked by Nginx/Apache as CGI) | **stateless** HTTP handler; one UDS round trip per request; HTTPS is the application transport |
| `crocgw client` | **the user's own machine** (never the hosting server) | transport sidecar: exposes the logical relay ports as localhost TCP endpoints bridged to HTTPS long-poll sessions, so an **unmodified `croc` CLI** works against the gateway |

Constraints honored: no TCP listeners on the hosting server (the daemon binds
only a Unix socket; logical relay "ports" are pure identifiers), no web server
configuration changes (one CGI script path, query-parameter dispatch), no
mod_proxy, no PHP, no FastCGI, no WebSockets, no croc-web, no permanent file
storage of transferred data (everything is in memory, bounded per session).


## TL;DR

```text
client machine (sidecar) ──HTTPS long polling──▶ crocgw.cgi ──UDS──▶ daemon (embedded croc relay, in-memory)
```

**Server side (once):**

Give `crocgw.cgi` a random name, set the two secrets at its top, and upload it into your CGI-enabled directory:

```sh
cp crocgw.cgi zt4x8q.cgi          # any name; keep the extension your host executes as CGI
RELAY_PW=$(openssl rand -hex 24)  # relay password  (croc --pass / CROC_PASS)
GW_TOKEN=$(openssl rand -hex 24)  # gateway token   (protects the CGI endpoint + restart)
sed -i "s/LONG-RELAY-PASSWORD/$RELAY_PW/; s/CROC-GATEWAY-TOKEN/$GW_TOKEN/" zt4x8q.cgi
```

The script expects the binary one directory above it (`BIN=../crocgw` — adjust
for your layout) and auto-starts the daemon on first request (ports
9009–9012 are hardcoded inside but the daemon does not really bind to them as TCP listeners).

Be sure to block the binary from being downloaded — in the `.htaccess` of the directory that serves it:

```apache
<Files "crocgw">
    Require all denied
</Files>
```

**Client side (every machine that sends/receives):** copy the `crocgw` binary and
`crocgw_start_client.sh` there, then put the envs in `~/.bashrc` (same values as
step 1, on every machine):

```bash
export CROC_GATEWAY='https://your-domain/zt4x8q.cgi'
export CROC_GATEWAY_TOKEN='<GW_TOKEN from step 1>'
export CROC_PASS='<RELAY_PW from step 1>'    # stock croc reads CROC_PASS natively
export CROC_RELAY='127.0.0.1:9009'           # stock croc reads CROC_RELAY natively (== --relay)
```

**Client A (sender):**
```bash
./crocgw_start_client.sh &        # sidecar: listens on 127.0.0.1:9009-9012
croc send ./somefile
```

**Client B (receiver):**
```bash
./crocgw_start_client.sh &
croc receive
```

## Architecture

```
 user machine                          hosting server (shared account)
 ─────────────                          ─────────────────────────────────
 stock croc CLI                         Nginx/Apache (HTTPS termination)
      │ dials 127.0.0.1:<ports>              │ CGI invocation
      ▼                                      ▼
 crocgw client  ──── HTTPS long polling ─▶ crocgw cgi  (stateless)
 (localhost TCP listeners,                │ Unix domain socket
  byte-transparent bridge)                ▼
                                    crocgw daemon (persistent)
                                      ├── virtual listener "port 9009" (control)
                                      │     └── tcp.RunWithListener  [embedded upstream Croc]
                                      ├── virtual listener "port 9010" (data 0)
                                      ├── virtual listener "port 9011" (data 1)
                                      └── shared RelayCapabilitySet, session registry
```

* **Daemon.** For each logical port it runs upstream's `tcp.RunWithListener`
  against a custom in-memory `net.Listener`. CGI `open` requests hand
  `virtualConn`s (full `net.Conn` emulation with real deadline semantics) to
  those listeners. The control port advertises the comma-joined data ports as
  its banner, and all ports share one `tcp.RelayCapabilitySet` via
  `tcp.WithFastAdmission` — exactly mirroring upstream's `croc relay` command.
  After admission the relay is byte-transparent (upstream pipes the two paired
  connections), so Croc's PAKE handshake, encryption, rooms and parallel
  transfers behave identically to a real TCP relay. The in-memory queues copy
  every pushed chunk into queue-owned storage — callers such as `io.Copy`
  reuse their write buffers immediately after `Write` returns — and honor
  real deadline semantics (`net.Error` timeouts), which the embedded Croc
  code depends on. Sessions whose relay side closed stay drainable until
  empty, mirroring TCP half-close, so buffered final frames (`pong`,
  `bad password`) are never lost to a racing poll; abandoned ones are reaped.
* **CGI.** Stateless per request. HTTP API on a single script path:
  `?op=open&sid=&port=`, `?op=send&sid=` (POST body = bytes),
  `?op=recv&sid=&wait=<ms>` (long poll; empty 200 body = "nothing yet"),
  `?op=close&sid=`, `?op=ping`. Optional shared token via
  `Authorization: Bearer` or `?token=` (constant-time compare).
* **Client sidecar.** See the assessment below.

### Preserved Croc semantics

| Upstream feature | How crocgw preserves it |
|---|---|
| Native authentication (PAKE + relay password) | untouched — runs inside the byte-transparent tunnel |
| Original client IP | CGI takes the web server's trusted `REMOTE_ADDR`; the daemon binds it to each virtual connection's `RemoteAddr`, which upstream uses for rate limiting, fast-admission source binding and the handshake banner |
| Rate limiting (admission limits) | upstream `tcp.WithAdmissionLimits` + join limits, configured per daemon; keyed by the preserved client IP |
| Logical relay ports | ports are identifiers mapped to virtual listeners; control banner advertises data ports exactly like `croc relay` |
| Fast admission (capability tokens) | one shared `RelayCapabilitySet` across all ports, registered per port like upstream |
| Concurrent senders/receivers, multiple connections per transfer | each TCP connection of the CLI becomes its own gateway session/room; croc opens control + up to 8 data channels eagerly, all supported |
| Protocol semantics (rooms, pairing, keepalives, TTLs) | upstream code paths run unmodified; room keepalive bytes and deadlines pass through the emulation transparently |

## Dependency pin and upstream analysis

* Upstream analyzed at commit **`90a6b2d62c9e7060d4e4697c12d3d11ebc4b2244`**
  (2026-12-18, after tag v11.7.4).
* `go.mod` pins the module to that commit:
  `github.com/schollz/croc/v11 v11.7.5-0.20261218180330-90a6b2d62c9e`.
* **No upstream modifications.** Everything builds on exported APIs:
  `tcp.RunWithListener`, `tcp.WithBanner/WithCtx/WithAdmissionLimits/
  WithFastAdmission/...`, `tcp.NewRelayCapabilitySet`, and the croc client
  library used by tests. The only workaround for an unexported type
  (`serverOptsFunc`) is listing options explicitly at the two
  `RunWithListener` call sites (control vs. data ports).

Key upstream facts the design relies on (all verified in source):

* `croc relay` runs one server per port; ports[0] is control with
  `WithBanner(join(ports[1:], ","))`; one capability set shared by all ports
  (`required = maxStreams+1` registrations before tokens can be issued).
* Handshake: unencrypted first frame is `ping`/`pong`, a fast-admission
  request, or PAKE initiator bytes; then encrypted password/room; banner reply
  `banner|||RemoteAddr[|||capability]`; admission reply `ok` / `rate limited`.
* After pairing, the relay is a raw byte pipe; all Croc encryption happens
  between the peers.
* `canonicalSource(RemoteAddr)` keys admission limits and capability binding —
  hence preserving `REMOTE_ADDR` is functional, not cosmetic. The emulated
  connections report `<client-ip>:0` (synthetic port) in string form, which
  upstream parses correctly.
* `RunWithListener` takes ownership of the listener, honors context
  cancellation (`WithCtx`), and ignores `net.ErrClosed` on shutdown.

## Client-side transport adaptation (assessment)

**Requirement:** keep the stock `croc` CLI working while the hosting server
cannot accept TCP listeners and the transport must be HTTPS long polling.

The adaptation **cannot live server-side**: Croc clients dial
`relay-host:<port>` as raw TCP; nothing on the hosting side can receive those
connections without a listener or a proxy (both excluded). Therefore the
adaptation must run on the **client machine**, translating between local TCP
and HTTPS requests. Three options were assessed:

1. **Transparent sidecar (implemented — `crocgw client`).** Listens on
   localhost TCP ports on the user's machine; each accepted connection opens a
   gateway session (`?op=open&sid=...&port=<logical port>`) and bridges bytes
   in both directions (chunked uploads, long-poll downloads). It is
   **byte-transparent**: password, rooms, PAKE and file data all flow inside
   the tunnel, so the sidecar needs zero protocol knowledge and the CLI needs
   zero modification. Users point Croc at `127.0.0.1` (e.g. `--relay
   127.0.0.1:9009` or the `CROC_RELAY` env) exactly as they would point it at
   any relay. The sidecar's localhost listener is client-side and does not
   touch the hosting server, so the no-TCP-listener constraint is preserved.
2. **SOCKS5 proxy env (`SOCKS5_PROXY`) + SOCKS→HTTPS tunnel.** Croc honors
   `SOCKS5_PROXY`/`HTTP_PROXY` in its comm layer. A local SOCKS5 proxy could be
   bridged to HTTPS instead of raw TCP. Rejected as more moving parts for the
   same effect (the sidecar already is that bridge, minus SOCKS framing), and
   proxy env handling interacts with Croc's local-discovery fallbacks.
3. **Patching upstream Croc** to speak HTTPS natively. Rejected: modifies
   upstream, splits the codebase, and every CLI update would need rebasing.

**Verdict:** the sidecar is the minimal compatible adaptation. Deployment cost
for users: run `crocgw client -gateway https://... -ports 9009,9010,9011`
alongside their normal `croc send/receive` invocations (or wire it into a
shell alias). No Croc flags beyond the relay address need to change.

## Deployment prerequisites (shared hosting)

1. **CGI enabled in the deploy directory** (most shared hosts allow per-directory
   CGI via `.htaccess` `Options +ExecCGI` or an equivalent provider switch —
   this is a hosting-panel feature, not a web server config change you must make;
   if your host forbids CGI entirely, nothing here works).
2. **Upload two artifacts:** the `crocgw` binary and a tiny CGI entry script, e.g.:
   ```sh
   #!/bin/sh
   exec /home/USER/crocgw cgi
   ```
   placed in the CGI-enabled directory (mode 0755). One path serves all ops via
   query parameters — no rewrite rules, no vhost changes.
3. **Run the daemon persistently.** The daemon is a single user-space process
   binding only a Unix socket. Persistence options depend on the provider:
   `systemd --user` units (where available), the panel's "persistent process"
   feature, or a cron `@reboot` + periodic watchdog that pings the UDS
   (`crocgw cgi` with `?op=ping` returns 503 when the daemon is down) and
   restarts it. **Verify this is allowed by your host's AUP** — some shared
   hosts prohibit long-running daemons outright.
4. **UID alignment for the socket.** The socket defaults to
   `/tmp/croc-gw-<uid>.sock` (0600). The CGI process must be able to connect:
   run the daemon as the same UID the web server uses for CGI (per-vhost user),
   or set `CROC_GW_SOCKET` to a path in a directory both share and adjust
   permissions accordingly.
5. **HTTPS termination** happens at Nginx/Apache as usual; crocgw itself never
   touches TLS.
6. **Proxy sizing (defaults are chosen to fit stock limits):**
   * upload chunks default to 64 KiB — under Nginx's default
     `client_max_body_size 1m`; keep `-send-chunk` ≤ your host's limit.
   * long polls hold ≤ 25 s by default (`-poll-wait`) — under typical 60 s
     proxy read timeouts. Do not raise it above your proxy's timeout.
7. **REMOTE_ADDR caveat (important when Nginx fronts Apache):** crocgw trusts
   only the peer address the web server reports (`REMOTE_ADDR`) and deliberately
   ignores `X-Forwarded-For` (header-spoofing would let clients forge their
   source and defeat rate limiting / capability binding). If a front proxy
   forwards requests to Apache without preserving the peer address, every client
   appears as the proxy's IP: transfers still work, but per-source rate limits
   aggregate all users into one bucket (coarse), and fast-admission tokens lose
   per-user source binding (tokens are still issued only after successful
   password authentication). Prefer exposing Apache directly to the internet,
   or accept the degradation consciously.

### Policy compliance checklist

* [ ] No TCP listeners bound by any crocgw process on the hosting server
      (verified by design: daemon binds a Unix socket only; CGI is request-driven).
* [ ] No web server configuration changes required beyond enabling CGI in your
      own directory (a standard shared-hosting feature).
* [ ] No mod_proxy / FastCGI / PHP / WebSockets / croc-web used.
* [ ] No permanent storage of transferred files (in-memory, bounded queues;
      session state vanishes on restart).
* [ ] Persistent-process usage permitted by the hosting provider's AUP.
* [ ] Resource usage within account limits (defaults mirror upstream relay
      limits: 128 rooms, 64 concurrent handshakes, 16 MiB buffers per session).

## Usage

### All-in-one deployment (recommended): `crocgw.cgi` + `crocgw_start_client.sh`

The two helper scripts in this repo implement the whole flow without manual
daemon management (quick version in the TL;DR above):

* **`crocgw.cgi`** — all-in-one CGI entry script. Edit the two secrets at its top
  (`RELAY_PASSWORD`, `CROC_GATEWAY_TOKEN`), upload it under a random name into
  your CGI-enabled directory, and it handles everything else:
  * auto-starts the daemon on first request if none is running (`nohup`; PID and
    lock files under `/tmp/run/crocgw`, `umask 077` → owner-only),
  * expects the binary one directory above the script (`BIN=../crocgw`) — adjust
    if your layout differs,
  * hardcodes the port list `9009,9010,9011,9012` (must match
    `crocgw_start_client.sh`),
  * maintenance endpoint: `GET ?restart&token=<gateway token>` stops and restarts
    the daemon (in-memory sessions drop; Croc clients retry automatically),
  * then execs `crocgw cgi -token <gateway token>` for the actual HTTP ops.

  Layout example (binary inside the web root, CGI one level down):

  ```text
  ~/public_html/crocgw                 ← binary (chmod 0755)
  ~/public_html/cgi-bin/<random>.cgi   ← uploaded crocgw.cgi (chmod 0755 or 0700)
  ```

  Note: the script starts the daemon with `CROC_GW_DAEMON_DEBUG=1` but discards
  its output (`>/dev/null`) — redirect it to a log file inside the script if you
  want session diagnostics.

* **`crocgw_start_client.sh`** — client-side launcher. Reads `CROC_GATEWAY` and
  `CROC_GATEWAY_TOKEN` from the environment and bridges ports 9009–9012 on
  localhost; pair it with the bashrc envs from TL;DR step 3, and copy the
  `crocgw` binary to every client machine.

> **Prevent binary download.** When the binary sits inside the web root (as in
> the layout above), deny it in that directory's `.htaccess` so nobody can fetch
> the ~11 MiB executable:
>
> ```apache
> <Files "crocgw">
>     Require all denied
> </Files>
> ```
>
> Apache 2.2 hosts: use `Order allow,deny` + `Deny from all` inside the `<Files>`
> block instead — or simply keep the binary outside the web root and adjust `BIN`
> in `crocgw.cgi`.

### Manual deployment (no helper scripts)

```sh
# 1. Daemon on the hosting server (example: control 9009, data 9010-9012)
./crocgw daemon -socket /tmp/croc-gw-1001.sock -password 'LONG-RANDOM-PASSWORD' \
                -ports 9009,9010,9011,9012

# 2. CGI script in the web directory (see deploy notes above); optionally
#    set CROC_GW_TOKEN so only token-holders can use the gateway.

# 3. On each client machine (add -token only if CROC_GW_TOKEN is set on the CGI):
./crocgw client -gateway https://example.com/cgi-bin/crocgw.cgi \
                -ports 9009,9010,9011,9012 [-token 'GATEWAY-TOKEN']

# 4. Stock Croc, unmodified — it just points at the local sidecar:
croc --relay 127.0.0.1:9009 --pass 'LONG-RANDOM-PASSWORD' send somefile
croc --relay 127.0.0.1:9009 --pass 'LONG-RANDOM-PASSWORD' receive
```

Notes: `-password` is the relay password (all ports share it, like upstream
`croc relay`); clients pass the same via `--pass`/`CROC_PASS`. The gateway
token (`CROC_GW_TOKEN`) is a *separate* shared secret gating HTTP access to
the CGI endpoint — use both. Env overrides: `CROC_GW_SOCKET`, `CROC_GW_TOKEN`,
`CROC_GW_URL`.

## Compatibility limitations

* **Latency/throughput:** HTTPS long polling adds request overhead per 64 KiB
  upload chunk and per poll cycle; throughput is fine for interactive use but
  well below a native TCP relay on large transfers. This is inherent to the
  no-listener/no-WebSocket constraint set.
* **Synthetic source port:** virtual connections report `<ip>:0`; anything
  inspecting the peer *port* (not used by Croc's relay paths) sees ":0".
* **Collapsed sources behind non-preserving proxies:** see prerequisite 6 —
  per-source rate limiting becomes global; fast-admission binding weakens to
  "any client behind that proxy" (still post-authentication).
* **Idle session lifetime:** if a client machine dies without a clean TCP
  close, the session persists until upstream timeouts act (handshake/first-
  message timeouts for unpaired connections; room TTL — default 3 h — for
  paired ones), same class of behavior as a TCP relay losing FIN packets.
* **Ordering:** per-session byte order is preserved (single TCP connection →
  ordered chunked uploads). Across the multiple channels of one transfer,
  ordering guarantees are exactly those of upstream Croc over multiple TCP
  connections — unchanged.
* **Tailscale-based transports** (`tailcat`) and SSH-rendezvous flows pass
  through byte-transparently where the peers can reach each other; anything
  that *requires* direct peer connectivity is unaffected by the relay choice.
* **Single binary, no clustering:** one daemon per account; state is in-memory,
  so a daemon restart drops live sessions (clients reconnect; Croc retries).
* **Relay room granularity (inherited upstream property):** Croc derives each
  relay room from a coarse prefix of the code phrase (`codephrase.Parse` —
  the first four characters for legacy-format codes, the first word for
  three-word codes), and a room holds exactly two peers. Two concurrent
  transfers whose secrets share that prefix contend for one room and the
  loser is refused ("room full"). This behaves identically on real TCP relays;
  the gateway changes nothing here, but operators running many simultaneous
  transfers should know that distinct code prefixes are required for
  concurrency.

## Unresolved issues / future work

* **Daemon supervision on shared hosting** is provider-specific; the README
  lists options but no universal supervisor is shipped (a cron watchdog using
  `?op=ping` is the portable fallback).
* **X-Forwarded-For trust** is intentionally absent. If a deployment runs
  behind a proxy that preserves client IPs via XFF *and* the operator accepts
  the spoofing tradeoff, a trusted-proxy opt-in could be added later; it is
  out of scope for the minimal design.
* **Admission-limit tuning under collapsed sources** (prerequisite 6) may want
  per-room-only limiting in practice; upstream limits apply as configured.
* **Binary size:** embedding upstream Croc pulls its full dependency tree
  (incl. Tailscale packages); the binary is large but self-contained.

## Development

```sh
go build ./...            # requires Go >= 1.27.5 (toolchain auto-download works)
go vet ./...
gofmt -l .                # must print nothing
go test ./internal/...    # unit tests: queue semantics (FIFO, backpressure,
                          #   buffer ownership), vconn deadline/backpressure
                          #   emulation, listener lifecycle, config validation,
                          #   UDS frame codec
go test -v .              # integration suite. TestMain builds the STOCK croc
                          #   CLI from the pinned module and drives real transfers:
                          #   ping/pong, REMOTE_ADDR preservation, bad password,
                          #   room pairing, upstream real-relay baselines (plain
                          #   and fast-admission — these validate the harness
                          #   itself and isolate gateway-segment regressions),
                          #   4 MiB file + text E2E (CLI sender, library receiver),
                          #   concurrent transfers (all-CLI endpoints, shared stack),
                          #   admission rate limiting, session-close propagation,
                          #   long-poll contract, HTTPS transport, token auth,
                          #   CGI binary smoke test, pairing latency probe.
```

First integration runs compile Croc's full dependency tree (may take minutes);
later runs hit the Go build cache.

### Diagnostics

Verbose lifecycle logging — session IDs, ports, byte counts; never message
payloads or secrets — is available via environment variables:

| Variable | Component | Events |
|---|---|---|
| `CROC_GW_DAEMON_DEBUG=1` | daemon | OPEN / CLOSE / PUSH / POLL per session, failure reasons |
| `CROC_GW_CLIENT_DEBUG=1` | adapter (`client` mode) | session open/close, upload/download termination reasons |
| `CROC_GW_TEST_LOGLEVEL=debug` | test stack | daemon log level; also enables `--debug` on the stock CLI sender and debug logging on the in-process receiver |

Integration tests mirror upstream's own relay test pattern: in-process croc
clients as receivers and the stock CLI as senders, with `CROC_SECRET`,
`CROC_PASS`, isolated config dirs, and proxy env cleared. REMOTE_ADDR
preservation is asserted two ways: handler-level invocation with synthetic
trusted metadata (checking the daemon's session registry), and full-chain
connections with Croc's own client helpers (checking banner and returned IP).

## License

crocgw is released under the **GNU General Public License v3.0** — see
[LICENSE](LICENSE) for the full text.

Upstream Croc remains MIT-licensed at the pinned commit above; it is consumed
unmodified as a Go module dependency, and crocgw's GPL-3.0 licensing applies
only to this project's own code.