# AGENTS.md

## Project overview

zlodev = local reverse proxy w/ TLS termination, custom DNS, terminal UI. Sits between browser and local dev server. Gives HTTPS w/ auto-generated certs at `https://dev.lo`, plus TUI for inspect/intercept/replay HTTP traffic. Domain hardcoded to `dev.lo`. No custom domains or TLDs.

Zig 0.17 (CI and releases use the version in `.zig-version`, minimum 0.17.0). BoringSSL (compiled from source) for TLS, libvaxis for TUI.

## Build & test

```sh
zig build                            # build (output: zig-out/bin/zlodev)
zig build -Doptimize=ReleaseSafe     # release build
zig test src/dns.zig                 # run DNS unit tests
zig test src/har.zig                 # run HAR + requests tests
zig build test-c                     # run proxy + cert + share_probe tests (they import BoringSSL headers)
zig build test-tui                   # run TUI draw + key tests (needs vaxis)
zig test src/intercept.zig           # run intercept tests
zig test src/requests.zig            # run requests tests
zig test src/http_wire.zig           # run HTTP wire parsing tests
zig test src/hold.zig                # run hold coordinator tests
zig test src/jsonfmt.zig             # run JSON formatting tests
zig test src/subprocess.zig          # run subprocess/log ring tests
zig test src/child.zig               # run child process group (spawn/terminate) tests
zig test src/search.zig              # run search tests
zig test src/clipboard.zig           # run clipboard tests
zig test src/share.zig               # run share (tunnel state, URL parse) tests
zig test src/rt.zig                  # run runtime (Io, timestamps, worker slots) tests
zig test src/compat.zig              # run socket layer tests
zig test src/http_server.zig         # run HTTP server tests
zig test src/shutdown.zig            # run shutdown/signal tests
zig test src/tunnel.zig              # run cloudflared preflight/process tests
zig test src/cli.zig                 # run CLI flag/size parsing tests
zig test src/sys.zig -lc             # run temp file / data dir tests
zig test src/log.zig -lc             # run log file tests
zig test tests/install.zig           # run install/uninstall tests
zig test tests/integration.zig       # run integration tests (needs running zlodev + httpbin, see CI)
```

CI builds BoringSSL once (`zig build boringssl --prefix .boringssl -Dcpu=baseline`), caches it by `build.zig` + `build.zig.zon` hash and links it with `-Dboringssl-lib-dir=.boringssl/lib`; without the option (local, release) it is compiled from source.

No `zig build test` step. Tests run per-file w/ `zig test src/<file>.zig`, except `proxy.zig`, `cert.zig` and `share_probe.zig`, which need translated BoringSSL headers → run via `zig build test-c` (each root filtered to its own tests; `client_tls.zig` runs with proxy); `tui.zig` (needs vaxis + proxy) → `zig build test-tui` (runs only tests named `tui: …`). Without a filter a file also runs tests of its imports; CI adds `--test-filter <file>.test.`, so a new file with tests needs its own CI step. RSA keys are shared in tests (`testServerKey` in proxy.zig, three rotating keys behind `generateRsaKey` in cert.zig): generating one takes seconds in Debug.

## Architecture

```
main.zig          CLI parsing, config file loading, command dispatch, thread orchestration
proxy.zig         HTTPS reverse proxy (TLS termination, upstream forwarding, replay, route resolution)
client_tls.zig    Outbound TLS setup shared by external Routes and the share probe
http_wire.zig     HTTP/1.1 wire format (header inspection, chunked decoding, body streaming, header forwarding) — pure, no sockets/TLS
hold.zig          Hold coordinator for one intercepted entry (owns ring pin + intercept slot: begin → awaitDecision → accept/drop)
jsonfmt.zig       JSON pretty/compact reserialization for TUI body views and edited bodies
tui.zig           Terminal UI (vaxis-based, list/detail/edit views, split-pane logs, route colors; `TuiState` + `handleKey` + `refreshFrame`, outside side effects behind `Effects`)
subprocess.zig    Dev server launcher & log capture (process spawn, pipe reading, ANSI strip, log ring buffer)
child.zig         Child process group (own pgid / Windows kill-on-close job; spawn, terminate with grace, release)
dns.zig           UDP DNS server (resolves *.lo → 127.0.0.1)
http_server.zig   HTTP server on port 80 (CA cert download page, HTTPS redirect)
cert.zig          Certificate generation and system trust store management (BoringSSL)
requests.zig      Thread-safe ring buffer for captured request/response entries
intercept.zig     Request interception (pattern matching, hold/accept/drop with thread sync, dropAll/getPendingCount)
shutdown.zig      Global atomic shutdown flag + signal handlers (SIGINT/SIGTERM)
log.zig           Structured logging (stderr or file when TUI is active, mutex-protected writes)
search.zig        Entry search/filter logic
clipboard.zig     Copy-as-curl and case-insensitive string helpers
har.zig           HAR (HTTP Archive) export
sys.zig           System command helpers (sudo, private tmp files, dir checks, data dir `dataDir`)
cli.zig           Pure CLI helpers (flag matching, size parsing)
compat.zig        Cross-platform socket layer (Winsock on Windows, BSD sockets on POSIX: bind/listen/accept/connect/UDP, poll, SocketStream)
rt.zig            Process-wide std.Io handle, timestamps, sleep, worker spawn + slot caps
win32.zig         Win32/Winsock bindings Zig 0.17 std no longer exposes (console, sockets, job objects)
tunnel.zig        cloudflared quick-tunnel for `start --share` (preflight, spawn via ChildGroup, stderr URL scrape → share.zig)
share_probe.zig   End-to-end check of the share URL (A lookup at 1.1.1.1, then 1.0.0.1 if silent, never the system resolver; non-blocking TLS w/ SNI + verify, no proxy logging; `GET /.zlodev/health` → `200 ok`; `Client` holds SSL_CTX + roots for the loop)
```

## Key design decisions

- **Thread model**: `main` creates one `std.Io.Threaded` (4MB stacks on x86_64, 1MB elsewhere, unlimited concurrency), installs via `rt.setIo`; `rt.io()` returns it (or `std.testing.io` under tests). Proxy and HTTP server run each connection as `Io.Group` task, capped by `rt.acquireWorkerSlot` at 64 and 8. At cap, accept waits for free slot (excess connections queue in listen backlog). DNS single-threaded. Subprocess uses 2 reader threads (stdout/stderr). All loops use `poll()` w/ 1s timeout + `shutdown.isRunning()` check.
- **Ring buffers**: 
  - `requests.zig` stores captured Entries in a fixed-size ring (`max_entries`, default 500). Summaries carry an `EntryId` that identifies a slot and its generation. TUI actions use that ID, and the requests module checks it under the ring mutex. Workers can pin Entries while forwarding. Stars independently protect Entries from overwrite. Clear History hides Entries and drops pending Holds. Workers retain their captures until they release their pins.
  - `subprocess.zig`: dev server log lines in fixed-size ring (`max_log_lines`, default 5000). `LogLine` entries (~4KB each) heap-allocated only when `--command` used. Oldest lines evicted unconditionally on overflow. Mutex-protected; `copyRange()` gives thread-safe window reads for TUI.
- **TLS**: BoringSSL headers translated in `build.zig` (`addBoringSslHeaders` → `b.addTranslateC`, imported as `ssl_c`/`cert_c` modules; OpenSSL API-compatible). `SSL_set_fd` uses `BIO_NOCLOSE` — caller must close socket after `SSL_free`. `acceptTls` gives client `handshake_timeout_s` (10s) to send ClientHello and finish handshake, so silent TCP clients can't pin worker. Any loop reading TLS into buffer smaller than record (16KB) must drain `SSL_pending` before back to `poll()` — keep-alive loop and `relayWebSocket` both do. Proxy tests needing real TLS session use `TlsPair` (self-signed `testServerCtx`, loopback `TcpPair`).
- **Entry lifecycle**. Normal captures use `push()`. `hold.begin()` publishes a pinned Entry and registers its intercept slot under the ring mutex. `awaitDecision()` releases the intercept slot. A drop releases the worker pin immediately. An accept retains the pin until the Hold finishes forwarding or handles an error. `requests.editHeld()` snapshots the Entry and classifies its Phase under the same mutex. The editor validates the ID and phase again on commit.
- **Replay**: Connects to proxy's own TLS endpoint (127.0.0.1:443) so request goes through full proxy path, gets captured naturally.
- **Client gone during a relay**: `relayResponse` stops when a client write fails (`SslSink.failed`) or `ClientWatch` sees the client close while the upstream is quiet (SSE), so closed tabs free their worker. It returns false for a body the upstream cut short; the connection is then closed, never kept alive.
- **Local upstream**: `127.0.0.1` first, then `::1` when refused (dev servers bound to `localhost` may be IPv6-only).
- **Untrusted text**: captured paths, headers and bodies go to the terminal only through `writeAscii` (TUI) or `log.formatLine`; both replace control bytes, so a request can't send escape codes.
- **Fuzz tests**: `src/fuzz.zig` mutates sample messages for the tests named `fuzz: ...`. They run in the normal suite with a random seed; replay a failure with the printed `--seed`.
- **Chunked encoding**: State machine parser (`chunkedStep` in `http_wire.zig`, driven by `pumpChunked`) decodes chunks for body capture while forwarding raw chunked data to client. Invalid hex → `.parse_error` state; all forwarding loops check this alongside `.done`.
- **Routing**: `--route=api=3001` (subdomain) and `--route=/api=3001` (path prefix). `resolveRoute()` in proxy.zig matches Host header for subdomains, longest prefix for paths, falls back to default port. Each entry stores `route_index` for TUI color-coding. Routes can target external hosts (`--route=api=staging.example.com:443`) — `Route.hostname` set, proxy connects via outbound TLS w/ SNI, rewrites `Host` header to upstream, rewrites `Set-Cookie Domain=` to proxy domain. Upstream cert verified (`SSL_VERIFY_PEER` + `SSL_set1_host`, or `X509_VERIFY_PARAM_set1_ip_asc` for IP hosts) against roots loaded by `client_tls.zig`: BoringSSL defaults + known PEM bundles on macOS/Linux, crypt32 `ROOT` store on Windows (`win32.CertOpenSystemStoreW`). Rejected cert = `error.UpstreamCertUntrusted` → 502 naming `--insecure-upstream` (`ProxyConfig.insecure_upstream`, config `insecure-upstream`), which sets `SSL_VERIFY_NONE`. `src/c/ssl.h` defines `NOCRYPT` on Windows so wincrypt macros don't clash w/ OpenSSL names.
- **WebSockets**: `handleWebSocket` connects via `connectUpstream` like plain requests, so external routes get TLS + verification. Upgrade head goes through `forwardRequestHead` like plain requests (`X-Real-IP`, `X-Forwarded-Proto`; external: `Host` rewritten, original → `X-Forwarded-Host`), `Origin` untouched. `relayWebSocket` takes `UpstreamConn`, drains `SSL_pending` both sides, no idle timeout (ends when either side closes or within 1s of shutdown). Tests: `FakeWsUpstream` (TLS, records upgrade head) + `ProxyHarness.startWith(routes, client_ctx)`.
- **Config file**: `.zlodev` in project dir, parsed by `readConfigFile()` in main.zig. One option per line (same keys as CLI). CLI args override config. Only read for `start` command. Supports `intercept=PATTERN` for default intercept pattern and `command=SHELL_CMD` for dev server integration.
- **Intercept patterns**: `intercept.zig` stores pattern (`pattern_buf`/`pattern_len` w/ `pattern_mutex`) and `Phase` (`.both`, `.request`, `.response`). `shouldInterceptRequest`/`shouldInterceptResponse` match a leading HTTP method word exactly and the rest as case-insensitive path substring. Empty pattern matches all. Prefix `req:` = requests only, `resp:` = responses only, no prefix = both. TUI prompts for pattern on `i` key. Config file can set default.
- **Response intercept**: When `shouldInterceptResponse` matches, proxy buffers whole response body (no streaming), stores in entry w/ `resp_intercepted=true`, pins, waits. TUI shows "RESP" in status column. `e` opens response editor (status, headers, body). On accept, `forwardResponseFromEntry` sends (maybe edited) response w/ corrected `Content-Length`. `finishResponseIntercept` unpins without overwriting response data.
- **Sockets**: all networking through `compat.zig`, not `std.Io.net` — on Windows `std.Io.net` returns AFD handles that Winsock calls (`WSAPoll`, `recv`/`send`) and BoringSSL's `SSL_set_fd` reject. Sockets created close-on-exec (`WSA_FLAG_NO_HANDLE_INHERIT` on Windows) so `--command` children don't inherit listeners. Winsock started lazily on first socket. `SO_REUSEADDR` set on POSIX only — on Windows it lets second bind steal taken port instead of failing w/ `AddressInUse`.
- **Bind and loopback-only**: default bind stays `0.0.0.0` because macOS allows ports 80/443 without sudo only on wildcard address (`127.0.0.1:443` gets `EACCES`). In default mode w/ no explicit bind (`-b`/`--bind` or config `bind=`, tracked as `bind_explicit` in main.zig), `ProxyConfig.loopback_only` and `http_server.serve`'s `loopback_only` close connections whose peer fails `compat.isLoopback` (127/8, `::1`, `::ffff:127.x`). `-l` and explicit bind accept everyone.
- **Health check**: `http_wire.health_path` (`/.zlodev/health`) answered by proxy and HTTP server w/ `ok`; every other path, incl. `/health`, reaches app.
- **Key files**: `cert.writePemKey` builds PEM in memory BIO, writes to file created `0600` (tightens keys left `0644` by older versions); `makePrivateDir` makes cert dir `0700`. Windows relies on user-profile ACL. CA key kept so `start` can renew leaf: `cert.ensureLeaf` (called in `doStart` before `getCert`) re-signs when <30 days left (`needsRenewal`), leaf unreadable, or key mismatch (crash between two renames in `writeLeaf`, key first). Leaf = 398 days, clamped to CA's notAfter, written tmp+rename. If renewal fails while old leaf still valid, start warns and keeps it; else exits (`CaExpired` → `install -f`, `CaNotFound` (no CA cert) → `install`, `CaKeyNotFound` → `install -f`). `ensureLeafIn` also tightens old `0644` keys and dir. Tests go through `ensureLeafIn(allocator, domain, cert_dir, now)`. New CAs carry critical `nameConstraints` (`permitted;DNS:<domain>`, all IPv4/IPv6 excluded); BoringSSL rejects IP-SAN leaves with `UNSUPPORTED_CONSTRAINT_TYPE`, not `EXCLUDED_VIOLATION`. Old CAs untouched (release notes say `install -f`).
- **Windows**: `compat.SocketStream` wraps Winsock `recv`/`send`. `socketToFd`/`fdToSocket` handle SOCKET↔c_int conversion. TUI skips `queryTerminal` on Windows to avoid spurious key events. Subprocess puts `cmd.exe` in kill-on-close job object (`win32.assignToKillJob`); stop calls `TerminateJobObject`, kills whole tree, no graceful signal (falls back to `TerminateProcess` if job setup failed).
- **Share (`start --share`)**: `tunnel.zig` runs `cloudflared tunnel --no-autoupdate --grace-period=1s --url https://127.0.0.1:443 --no-tls-verify` (refuses if a cloudflared config file exists in its default dirs), scrapes the `*.trycloudflare.com` host from stderr into `share.zig` state (`starting` → `verifying` on URL → `ready`; 30s w/o URL or 60s unverified → failed, tunnel keeps running and checking; exit shown, no restart). URL shown/copied/printed only when `ready`: after cloudflared's `Registered tunnel connection` (`share.markConnected`) or 5s after the URL (`share.shouldProbe`), main's `shareProbeLoop` runs `Client.probe` every 1s (10s once failed) until ok → `share.markVerified`. Probe waits are 100ms slices checking shutdown + stop flag; connect/TLS/read share a hard 5s deadline. Last result's words (`share.setProbeHint`) go into the 60s reason; failed-with-host (`Snapshot.hasUnverifiedUrl`) lets `u` copy the URL as unverified and `--no-tui` print `share: https://<host> (unverified)`. Probe thread spawn failure → `share.skipVerification` (URL ready unverified). cloudflared output + probe results logged via `log.note` (reaches `zlodev.log` in TUI mode; `log.info` is dropped there). Hybrid host handling in proxy: request on the public host reaches app with `Host: <domain>`, public host in `X-Forwarded-Host`, `X-Forwarded-Proto: https`, `X-Real-IP` from `CF-Connecting-IP`; response `Location`/`Content-Location` to local domain rewritten to public host, `Set-Cookie Domain=<domain>` dropped. Entries from the tunnel set `shared` (TUI `^`). Subdomain routes unreachable (one host); path routes and default port work. Quick-tunnel limits: URL per run, no SSE, ~200 in flight. Cannot combine with `--dns`. SIGKILL of zlodev can orphan cloudflared on Unix.
- **Dev server integration**: `subprocess.zig` spawns shell command (`sh -c` on Unix, `cmd /c` on Windows), captures stdout/stderr into log ring, strips ANSI escapes on ingest, splits bytes on `\n` into fixed-length lines. Reader threads check `shutdown.isRunning()` for graceful shutdown. TUI split-pane (60% requests, 40% logs) toggled w/ `l` key; focus switch w/ `Tab`; autoscroll per-pane via `s` key. Child stdin is `.ignore` (`/dev/null`): in background process group, reading TUI's terminal would raise SIGTTIN and stop it. On Unix child spawns in own process group (`pgid = 0`, stored as `ChildGroup.pgid` in `child.zig`); restart w/ `R` key sends SIGTERM to group (3s grace) then SIGKILL — signals stored group even if shell already exited, since its children may outlive it. After the grace, readers abandon pipes a detached (`setsid`) process still holds (`abandon_readers`). On Windows terminates job.

## Code conventions

- Structured log format: `component=X op=Y field=value`
- Error handling: functions return `!void` or `!T`, errors logged w/ context before propagating
- BoringSSL interop via translate-c modules — C types/functions through `ssl_c.*` (proxy) or `c.*` (cert)
- TUI renders at 50ms intervals via `rt.sleepMs`, not event-driven
- HTTP header parsing lives in `http_wire.zig`; header name comparisons use `std.ascii.startsWithIgnoreCase` (no hand-rolled helpers)
- `isChunkedEncoding` (http_wire.zig) splits Transfer-Encoding by comma, checks each token (handles `gzip, chunked`)
- HTTP server sets `SO_RCVTIMEO` (5s) on accepted connections to prevent slow-client thread exhaustion
- HTTP server rejects paths containing `\r` or `\n` to prevent CRLF injection in redirects
- DNS server sets AA (Authoritative Answer) flag, rejects compression pointers in queries
- `cert.zig` uses atomic write (temp file + rename) for git CA bundle modification
- `clipboard.zig` detects truncation during curl command build, skips clipboard copy if truncated

## Important notes

- `Entry` ~69KB. Never pass by value to threads — heap-allocate w/ `page_allocator.create()`, callee `destroy()`s.
- `sudoCmd` switches on `Term` variants — process may exit via signal, not just exit code.
- Log muted before spawning server threads in TUI mode so stderr doesn't leak through alt screen buffer.
- `max_body_len` (32KB) and `max_header_len` (2KB) are compile-time constants in `requests.zig`.
- CLI flag `-c` is `--config`, not `--cert`. `-d` removed — use `--dns` and `--cert` (no short forms).
- Subdomain routes blocked in local mode (`-l`) since mDNS doesn't support arbitrary subdomains.
- `start --dns` can't combine w/ other start options (port, bind, routes, etc.).
- `--command` can't combine w/ `--dns` (no TUI to show logs) or `--no-tui` (no pane for output).
- Error messages use full flag names (`--dns` and `--cert`, not `-d` and `-c`).
- Forwarding never goes through `Entry`: request head forwarded from `req_buf` (`forwardRequestHead`), bodies streamed (`streamBody` exact-length / `pumpChunkedResume`), first 32KB captured. Bytes past a body carry to next keep-alive request (`carry_buf`). Head >16KB → 431, body >`--max-body` → 413, bad chunked → 400 (`discardPendingInput` before close so error isn't lost to RST). Intercept holds only complete captures; else relayed unheld, `too_large_to_intercept` (TUI `BIG`). Chunked/read-to-close bodies probed into `probe_cap` heap buffer first; overflow relays probed raw bytes then resumes same `ChunkedDecoder`. Held chunked messages forwarded de-chunked. Replay/copy-as-curl refuse `requestTruncated()` entries. Proxy tests use `RecordingUpstream` (records exact request bytes), `AutoAccept`, `freshRing()` + `waitNewestEntry`, comptime `rep(s, n)` (Zig 0.17 has no `**`).
- Trust entries are per domain: Linux anchor `zlodevCA-<domain>.<ext>` (uninstall also removes legacy `zlodevCA.<ext>` only if it holds this CA), Windows Git bundle `# BEGIN zlodev CA <domain>`. Linux `install` also adds the CA via `certutil` (as user, `sys.runUserCmd`) to `~/.pki/nssdb` (created if missing), existing `~/snap/*/current/.pki/nssdb` and Firefox profiles (`~/.mozilla/firefox`, `$XDG_CONFIG_HOME/mozilla/firefox`, snap; `nssDatabases`); missing `certutil` only warns.
- Linux `install`/`install --dns` call `requireSystemdResolved`, then pick backend (`dns.chooseLinuxBackend`): networkd active → `zlodev0.netdev`/`.network` (failed reload aborts; `networkctl reload`, restart only if reload fails, systemd < 244 — restart reconfigures every link, can drop real network (stalled CI runners)); else NetworkManager → `nmcli` dummy connection `zlodev` (reinstall = `modify` + `up` in place; a duplicate add crashes NM 1.46); else exit 1 — checked at top of `doInstall`/`doInstallDns`, before CA or `-f` uninstall. `zlodev0` = `192.0.0.8/32`, DNS `192.0.0.8:53` (NM can't set port), socket `IP_FREEBIND` (`compat.udpBindFreebind`) so start binds before link up. Install via one backend removes the other's config; uninstall removes both, reloads networkd only if running (restart fallback would start it). `start` and `start --dns` warn (`dns.linuxDnsWarning`: 0.6.0 `:5354` config or no `zlodev0` link); TUI shows it as `DNS` header row (stderr hidden by alt screen).
- After `sslSendError`, always `return` (never `continue` in keep-alive loop) — TLS state may be corrupted.
- TUI tests (`test "tui: …"`, only those run by `zig build test-tui`): draw tests use `TestScreen` (in-memory `vaxis.Screen`; `rowText`/`cellText`/`hasText`/`countText`); key tests use `testState` (sets `accepting_input = true`, default is false on Windows) + `handleKey` + `refreshFrame` against the real ring; copy/curl/HAR/replay/restart go through `Effects`, recorded by `KeyRec`. Reset globals (`share`, `intercept`, ring) with `defer`. Tests don't press `C` or edit-view keys.
- Proxy-made errors go through `failRequest` (reason as body, entry w/ `error_msg`, or `finishFailed` for held entries; TUI shows `502!`). `--timeout` (`upstream_timeout_s`) = connect (`compat.tcpConnectTimeout`) + response-head deadline → 504; upstream reads go through `UpstreamReader` (poll + shutdown check; TLS upstream sockets non-blocking after handshake, `WouldBlock` → re-poll), body relay has no deadline (SSE/long poll safe).
- Proxy-owned headers (`proxy_owned_headers`): client `Accept-Encoding`, `Cache-Control`, `X-Forwarded-*`, `X-Real-IP` dropped; `writeProxyHeaders` emits its own (XFF appends `client_xff`, `Accept-Encoding: identity`). Port-80 redirect host via `http_wire.sameSiteHost`.
- Release (`release.yml`, on `v*` tag): matrix builds 5 targets in parallel (linux amd64/arm64, macos arm64/amd64, windows amd64) → `zlodev-<os>-<arch>` archives; release job builds deb/rpm/Arch from the Linux tarballs with `nfpm` (`packaging/nfpm.yaml`, binary at `build/zlodev`, `postinstall.sh` runs `setcap`), `SHA256SUMS` + attestation over `zlodev*`; `publish` job renders `packaging/zlodev.rb.in` → `vandot/homebrew-tap` and `zlodev.json.in` → `vandot/scoop-bucket` via `packaging/render.sh` (needs `TAP_GITHUB_TOKEN` secret). Asset names are relied on by `install.sh`.
- Zig deps aren't covered by Dependabot or Renovate: `.github/workflows/zig-deps.yml` (monthly + manual) opens one PR per dep in `build.zig.zon`, plus one for a new stable Zig (`.zig-version`), via `.github/scripts/update-zig-dep.py <name>`, which pins the newest upstream commit and, for BoringSSL, regenerates `crypto_sources`/`ssl_sources` in `build.zig` from its `gen/sources.json` (`crypto` + `bcm`, `ssl` `srcs`; `err_data.cc` comes pre-generated from `gen/crypto`). The script also works locally. `minimum_zig_version` and README are raised by hand. The version lives in a file because the workflow token can't edit workflows. The job never builds the new code (it holds a write token); CI on the PR does.
- Temp files for sudo: `sys.writeTmpFile` (random name, exclusive, 0600) + `sudo install -m 644` + `sys.removeTmpFile`. Log: `<sys.dataDir>/zlodev.log`, rotated at 1 MB on open. CLI value flags take `--flag=value` or `--flag value` (`cli.matchFlag`); unknown args exit 1.
- `forwardResponseFromEntry` emits recomputed `Content-Length`, even for zero-length bodies, except for bodiless responses (HEAD/1xx/204/304).
- Responses to HEAD and 1xx/204/304 never carry body (`http_wire.responseHasBody`): proxy reads no body, keeps connection alive, forwards upstream headers unchanged (HEAD keeps `Content-Length`). `readResponseHead` skips interim 1xx heads (100 Continue, 103 Early Hints), returns 101 as final. Proxy tests needing full `handleConnection` path use `ProxyHarness` + `FakeUpstream`.
- TUI split-pane layout uses `win.child()` for clipping; requests pane rendered into child window w/ `draw_footer=false` so footer not drawn mid-split.
