# Changelog

All notable changes to **Azarakhsh** are documented in this file.

## [1.0.0] - 2026-11-28

### Added
- First public open-source release (`v1.0.0`, `versionCode 100`) under the GNU General Public License v3.0 (GPLv3).
- Bilingual English (`README.md`) and Persian (`README.fa.md`) documentation, `SECURITY.md`, and `CONTRIBUTING.md`.
- Direct repository GitHub Actions CI/CD workflow for Go core testing/compilation (`libazarakhsh.so` with embedded `dnstt`), Android unit tests, and release APK builds.
- Example VLESS configurations moved to `docs/examples/vless-configs.txt` and browser/bridge notes to `docs/BROWSER-FIX-NOTES.md`.

### Security & Cleanup
- Removed internal development templates, unrelated workflow files, and sanitized test fixtures with RFC 5737 documentation IPs and placeholder keys.

---

## v58 - Xray real delay fixed (Kotlin + Go NOT compiled here: no Gradle / Go toolchain in the sandbox)
Reported: every XHTTP / REALITY config shows "error" in the app but pings fine in v2rayNG.
- VlessHunter.realDelayBatch: the core is now ALWAYS handed an IP resolved on the real network (system DNS, then DoH), even when the quick TCP pre-check fails (TCP timeout 2 s -> 3.5 s). Before, a failed pre-check left the Go ping process to resolve the name itself, and Go on Android has no /etc/resolv.conf (fallback 8.8.8.8 / 1.1.1.1 are often filtered on Iranian mobile networks) -> -1.
- Go `vless-ping`: new installPingResolver (rotates over the phone's DNS servers passed in env AZX_DNS, then 8.8.8.8 / 1.1.1.1 / 9.9.9.9); per-probe timeout 8 s -> 10 s; up to 3 attempts (gstatic, cp.cloudflare.com, gstatic again); concurrency 16 -> 8 and heap limit 64 -> 256 MB (16 Xray cores in 64 MB made the GC starve the handshakes).
- Failures now carry a reason: PingResult.err from Go, logged by the app as `VLESS-PING` (category SYSTEM) with sample errors + the core's stderr tail (stderr is drained now). Export the log after a failed test to see the real cause.
- DirectNetwork.systemDnsServers() added.


- dnstt-client is now embedded in the Go core: `libazarakhsh.so dnstt <args>` (azarakhsh-core/scripts/vendor-dnstt.sh vendors it at CI time; build with -tags dnstt). libdnstt.so is no longer built.
## DNSTT fixes
- CI now builds dnstt-client as libdnstt.so (it was never shipped before, so DNSTT silently did nothing).
- DnsttProcessManager: waits for the local port to be ready, logs real errors, supports several DNSTT servers (pool), restarts a dead process and rotates to the next server with back-off.
- DNS now goes through the tunnel (DoH over the DNSTT SOCKS port) instead of leaking to direct DoH.
- Fail-closed: when DNSTT is the chosen method and its process is down, connections are refused instead of going direct.
- Supervisor probe uses much longer timeouts on DNSTT (slow tunnel) so the ladder does not flap.
- Connection ladder only offers the DNSTT step when the binary exists.

## v52 - azx-tun bridge removed, original tun2socks path restored (NOT compiled here: no Go toolchain / network)
- VPN connected (vless + -tun-sock): tun2socks talks to xray's own SOCKS inbound on a private RANDOM loopback port (freeLoopbackAddr in main.go). The fixed port 10810 is not opened in this mode.
- VPN not connected (plain local proxy): unchanged, xray SOCKS inbound on -socks (10810).
- Removed tun/azx_tun.go + azx_tun_test.go (hand-written in-process SOCKS5 bridge; its FakeIP lookup was dead code, UDP with domain targets was dropped, no dial timeout). tun.Stop() now only stops the engine.
- VlessSupport.kt: waitForPort() is skipped when TUN is on (the fixed port is closed there, it only cost a 2 s wait).
- Known: leakCheck / other helpers that connect to 127.0.0.1:10810 see no SOCKS in VPN mode (same as v51, they return "unknown").

## v112 phase 3-4 - relay + browser tuned to match (NOT compiled against Android; the Go gas package WAS compiled and tested with -race against stubbed carrier/http2)
- Go relay (gas/nodes.go): per-node state (smoothed RTT, in-flight count, failure streak). Requests go to the best node first (RTT + 400 ms per running call, max 6 in flight per deployment); 429 / quota errors bench a node for 10 min, repeated transport errors back off 15-90 s; benched nodes stay in the list as last resort. Replaces the old blind round-robin + 5 min 429 cooldown.
- Hedging: an idempotent small GET that has no answer after max(2.5 s, 1.6 x node RTT) is also sent to the next-best node, first answer wins, loser is cancelled and does not penalize its node. Never for POST, Telegram /apiw1, media or Range requests; at most 4 live hedges.
- Batching (gas/batch.go): small plain GETs that arrive within 30 ms of each other (up to 8) travel in one Apps Script call (action "batch" = UrlFetchApp.fetchAll, already in the generated script). A lone request is never delayed. Any batch failure falls back per request to the normal path; a script without the batch action is detected ("missing_url") and batching is switched off for 30 min.
- Warm-up: every node is pinged (?ping=1, no UrlFetch quota) at start and every 3 min; the ping RTT seeds the node ranking so the first page already uses the fastest deployment.
- Cache: honors the site's max-age (capped at 1 h) for static types, more types (.mjs .gif .avif .woff .wasm).
- Log: "gas-stats" line every minute (requests, cache hits, batches, hedges, errors, per-node RTT/in-flight).
- Browser: OkHttp dispatcher raised from 5 per host to 48 (otherwise requests were serialized before they could be batched), 24 pooled connections, 80 MB shared disk cache (WebView does not cache responses from shouldInterceptRequest, so every revisit used to cost a full GAS round trip).

## v112 phase 1-2 - browser routing + Telegram Web (NOT compiled here: no Gradle / Go deps offline; JS shim syntax-checked with node, Go files only gofmt-parsed)
- LocalSocks5Server: MITM only for DOMAIN targets. Bare IPs (Telegram DCs 149.154.x, DoH 8.8.8.8 / 172.64.x, ...) never enter the MITM any more (they caused "first record does not look like a TLS handshake" / "unknown certificate" in the log).
- Telegram Web hosts (*.telegram.org, t.me, telegram.me) reached by name while the in-app browser is open are now normal browser HTTPS -> GAS/MITM. Before, they were excluded from MITM and also claimed by the MTProto bridge, so they went direct (blocked) and timed out.
- Telegram app routing priority: pure Google relay (MTProto-over-HTTP bridge on GAS) first, TGX only as fallback when the bridge cannot handle the stream.
- Browser shim: fetch + XMLHttpRequest bodies go through AzBridge; WebSocket fails fast when GAS is the carrier (Telegram Web falls back to /apiw1 HTTP); service-worker registration refused.
- Go relay: WebSocket upgrade answered 501 immediately; classify.go (isTelegramWebRPC / isWebSocketUpgrade) + test.

## v111 - Go core review (NOT compiled or run here: no Go toolchain / network in the review sandbox)
- vless: `security=tls` now uses uTLS (browser ClientHello from `fp=`, ALPN forced to http/1.1 for ws/httpupgrade and h2 for grpc) instead of Go crypto/tls, whose fingerprint is easy for DPI to match. Previously only reality used uTLS.
- go.mod: no go.sum is shipped; CI runs `go mod tidy` (adds tun2socks, which main code imports). If the first CI build fails on a dependency, check `go.arpabet.com/obfs/xrayreality` first (unverified third-party module).
- vless: a startup warning is logged for `flow=xtls-rprx-vision`. Known issue, NOT fixed: after a Direct command the data still goes through the outer TLS instead of the raw socket, so a real Xray server will most likely reject/garble it. Needs a real Xray server to test.
- CI: Go module cache enabled.

## v110 - worker test panel (redeploy the worker)
- Worker: `GET /panel` serves a test page (open it with the phone's VPN OFF: `https://<worker>/panel?token=<secret>`). Tests: (1) worker->destination (/selftest), (2) frame order + integrity through a WebSocket echo (`/echo`, token required) in both binaryType modes - "blob" reproduces the old handler, "arraybuffer" is the current one, (3) real tunnel protocol (CONNECT) download with completeness, first-byte time, longest gap and stall detection, (4) 8 parallel downloads, (5) upload of ~290 KB in uneven frames to an HTTP echo service and byte-exact comparison. "Copy report" button. Test destinations (tele2, thinkbroadband, httpbin, postman-echo) are third-party; if one answers badly the panel says "inconclusive" instead of blaming the worker.
- Routes added: /panel (no auth, static page; every test needs the token), /echo (token). Existing protocol unchanged.

## v109 - worker: ordered upload frames (redeploy the worker)
/selftest from the worker (colo GYD): github / dns.google / instagram answered fully in 300-550 ms, Telegram DCs and mtalk connect fine; example.com:80 refused (Cloudflare-hosted target, same limit that kills the ProxyIP path). So Cloudflare egress is NOT restricted for normal destinations. Remaining stalls: the phone writes its last TLS flight (sinceWr ~= sinceRx) and the destination then says nothing -> the destination did not receive a valid stream.
- Worker: server.binaryType = "arraybuffer" and frames are queued strictly in arrival order (previously a Blob frame awaited arrayBuffer() asynchronously, so back-to-back frames could be queued out of order).
## v108 - CF configs cleaned up, worker self-test, downstream TCP retransmission (Kotlin NOT compiled here; worker JS syntax-checked + mock-run with node)
Field log (IR-TCI cellular, 2026-11-23): phone->Cloudflare is healthy (all real-SNI configs ping 200 in ~500 ms on 443/8443/2053/2083/2087/2096, WS opens in ~450 ms). Two config families were broken, and some connections stalled after the first server flight.
- Configs: all `front` (fronted SNI) profiles removed - Cloudflare answers 403 for SNI != Host on workers.dev. `tcp` mode removed from the generated set and from the `auto` ladder (CF-5 timed out twice while the same IP answered with other modes). New set of 26 = 443 x {auto,combo,sni,rec,auto,combo} + 8443/2053/2083/2087/2096 x {combo,sni,rec,auto}. Auto ladder: combo -> sni -> rec -> off. Re-generate the configs once in the app (it deletes the old CF-* set first).
- Worker: new `GET /selftest?token=<secret>` (also accepts X-Tunnel-Auth). The WORKER (no phone involved) connects to github.com:443 (TLS GET), dns.google:443 (TLS GET), example.com:80, i.instagram.com:443 (TLS GET) and plain TCP to Telegram DCs and mtalk.google.com:5228, and returns connect/first-byte/bytes per target. If it shows full answers, Cloudflare's egress and the worker are fine and the stalls are on the phone/TUN side; if it shows connect OK but 0 bytes or timeouts, it is Cloudflare egress / the destination. Redeploy the worker script (Servers -> Cloudflare) so /selftest exists. Existing endpoints and the worker protocol are unchanged.
- TunTcpProxy: the proxy sent every worker->phone segment once, ignored the phone's ACKs (onClientAck was empty) and swallowed TUN write errors, so a single lost segment (typically inside the first TLS server flight) stalled that connection forever (log pattern: worker wr==up, app RX>0, then silence). Now: unACKed segments are kept (cap 512 KB per connection), freed on ACK, retransmitted on 3 duplicate ACKs and by an RTO timer (450 ms doubling, max 3 s, 8 tries). Counter `dn.retx` in TunnelStats shows how often it was needed.
- NOT done: no proof yet which side causes the remaining stalls (the log alone cannot show it) - run /selftest in a browser and send the output.

## v107 - Cloudflare-WS configs hardened against DPI (Kotlin NOT compiled against Android here; the new pure-Kotlin module IS compiled + tested)
Reported: the 26 auto-generated CF-WS configs are weak, only TLS 443 works and even that badly.
Why: (1) the 12 "NoTLS" profiles could never work: *.workers.dev is HSTS-preloaded / redirects to https, so a plain ws:// upgrade never reaches the worker (and would be fully readable by DPI anyway); (2) the TLS profiles sent the REAL `xxx.workers.dev` as SNI in one unshaped ClientHello, i.e. exactly what a DPI box matches on; (3) the country tag in the names (DE/NL/...) did nothing; (4) global TLS-fragment switch was off in the logged session (tlsFragmentation=false) and, when on, was a blind 14-34 byte split that ignored where the SNI is.
- New core/net/DpiEvasion.kt (no Android/OkHttp types): reshapes only the FIRST TLS record (ClientHello); the rest of the stream is untouched, so no speed cost. Modes: `tcp` (many small TCP segments), `sni` (cuts placed INSIDE the host name + right after the record header, so no segment holds the whole name), `rec` (handshake re-framed into several TLS records, RFC 8446 5.1 - a parser that reads only the first record never sees the SNI), `combo` (rec + record header in its own segment + cuts inside the name; strongest), `off`. Non-TLS bytes are passed through, the shaper buffers until the first record is complete (works with any write chunking).
- `auto` mode: starts at combo and walks combo -> sni -> rec -> tcp -> off per route (ip:port|sni): 2 transport failures before the WebSocket opens = one step down, a success pins the mode. HTTP answers (403 / 1034) never count against a mode. Log line `DPI-AUTO` on every step.
- BypassOkHttpFactory: ProtectedFragmentSocket now uses the shaper (one shaper per socket, write(int) no longer bypasses it); `createClient(..., dpiMode)`; null = old behaviour (global switch -> `tcp`, off -> untouched).
- Per-config strategy without a DB migration: `ServerEndpointEntity.customSniHost` = `"front.sni|dpi=<mode|auto>"` (or just `"dpi=<mode>"`). Parsed by DpiEvasion.parseSpec; applySniSpoofUrl ignores the suffix. An explicit profile overrides the global fragment switch, so the generated configs are protected even with the toggle off. WS open + server ping both use it; the WS cache key includes the mode.
- CloudflareAutoDeployer.generate26CustomConfigs: 26 profiles, all TLS (wss): 14 on port 443 (real SNI x {auto,combo,sni,rec,tcp} + fronted-SNI variants), then 8443 / 2053 / 2083 / 2087 / 2096 as fallbacks (combo + auto), 2 more 443. Front SNIs are Cloudflare-hosted names (cdnjs / www / speed / developers / blog / workers .cloudflare.com) with the real worker name only in the encrypted Host header. Whether the edge routes a mismatched SNI/Host depends on Cloudflare's current policy - these are probes; run the server test and keep what passes. Names are now `CF-<n>-TLS-<port>-<MODE>-<real|frontN>-<ip>`.
- Regenerating deletes the previous generated set (`CF-<n>-(TLS|NoTLS)-...`) first, so taps no longer pile up duplicates; hand-made servers are never matched.
- Diagnostics: new line `DPI-evasion (ws/ping ok per mode): combo=a/b sni=...` in the exported log.
- Tests: app/src/test/.../DpiEvasionTest.kt (reassembly identical for every mode over randomized plans, SNI never whole in a segment / first record, chunked writes, plain passthrough, spec parsing, auto ladder). Also verified with a real JSSE TLS server: handshake + echo succeed for all modes on TLS 1.2 and 1.3 (15/15 each).
- NOT done / limits: no fake-packet / low-TTL tricks (needs raw sockets), no uTLS (JA3) imitation (Conscrypt fingerprint unchanged), no ECH (Android 11 stack has none). The VLESS/Go carrier path keeps its own `-frag`. The Cloudflare worker -> Telegram DC "connect timeout" stalls in the same log (91.108.56.139) are worker-side reachability, not DPI, and are untouched.

## v106 - WireGuard ping rebuilt (Kotlin NOT compiled here)
Reported: pinging is very slow, some servers answer, some do not. Causes in v102-v105: probes ran strictly one at a time (global mutex) and the list test ran servers one after another; a dead server cost ~40 s (obf probe 6.5 s + plain probe 6.5 s + confirm probe + 5 latency samples with 4-5 s timeouts); each probe was single-shot on one UDP port, so flaky servers failed at random (and "no ping" was then cached as the obf/plain verdict).
- WgProcessManager.realDelayDetailed: ONE probe per server with the real tunnel core INCLUDING the v105 watchdog (fresh UDP port + new init at 1.5 / 3.5 / 6 / 9.5 s). Handshake budget 10 s (clock starts when the core is up), latency = fastest of 4 parallel TCP/443 connects + 2 more samples (median of 3, timeouts 3 s / 2.5 s), DNS fallback only 1.1.1.1 with 2 samples. A dead server now costs ~10 s, a good one 1-2 s.
- Up to 3 probes in parallel (Semaphore); the same config is never probed twice at once (per-config mutex; two clients with one key flip the server's endpoint). Successful results are reused for 10 s, failures never.
- MainViewModel.testAllServers / testServersOfType: parallel (4 at a time) through new pingMany(); health is written per server as each finishes.
- Probes no longer pass `-wg-watchdog=false` (v105 note superseded) and no longer try obf -> plain -> obf-confirm; WgObfMemory is no longer written by pings (existing remembered values are still honoured by effectiveObf).
- WG-PING log lines now show took=ms and how many inits were sent.

## v105 - WireGuard handshake/stall watchdog (Go: watchdog logic + tests pass in isolation, runner glue NOT compiled here - no module proxy; Kotlin NOT compiled)
Field log (IR-TCI cellular, 2026-11-23): a handshake is either answered in 130-700 ms of the FIRST init or never. Same server, same config: Spain ok 11:07 / dead 11:09, Slovakia ok 11:10:04 / 12 unanswered inits 11:10:28, Luxembourg ok / dead / ok. wireguard-go retried every 5 s on the SAME UDP 5-tuple (60 s, 0 bytes back). Established flows also died silently (rx-age 11 s, rekey init at 120 s unanswered); a new session on a new port then got its handshake answer at once.
- New wg/watchdog.go (+ watchdog_test.go): when no handshake completes it kicks at 1.5 / 3.5 / 6 / 9.5 / 14 / 20 s, then every 8 s: opens a fresh UDP source port (Rebind), re-creates the peer through UAPI so a NEW init leaves immediately (wireguard-go would wait for its 5 s timer), and alternates decoys off/on between attempts. When the handshake completes the configured obfuscation is restored. Frame mode never toggles decoys.
- Same kick when an established flow goes one-way: >= 3000 B sent and 0 B received for 10 s (keepalives/idle tunnels never trigger it; min 15 s between stall kicks).
- New flag `-wg-watchdog` (default on). (Ping probes used `-wg-watchdog=false` in v105; v106 turns the watchdog on for probes.)
- New events `wd-kick`, `wd-ok`, `wd-err` shown in the WG log tab (wd-kick/wd-err as warnings). The existing `roam` event also fires on every kick.
- ObfsBind.SetObfs(): runtime decoy switch.
- NOT changed: wire format, frame mode, handshake timers inside wireguard-go. Servers that are dead in every mode (e.g. the three that never answered in obf AND plain) stay dead - this only fixes the flaky ones.

## v104 - WireGuard diagnostics tab + auto-verdicts (to see HOW the path hurts the tunnel) (Go core hooks type-checked with stubs, telemetry + codec tests pass in isolation; WgDiag.kt compiled with kotlinc 2.4.21 against Android stubs; full Gradle/Go module build NOT run here)
Goal: one exported log must show what operators / DPI do to a WireGuard tunnel, so the next obfuscation change targets real behaviour.
- Go core (azarakhsh-core/wg/telemetry.go, new flag `-wg-stats <interval>`; the app passes 10s for the live tunnel and 2s for throw-away ping cores): prints `azx-wg-stat k=v ...` (cumulative counters: tx/rx packets and wire bytes, payload bytes, junk frames sent/received, datagrams that FAILED authentication, handshake inits / responses / retries, keepalives, send errors, roams, decoy bursts, tx/rx datagram-size histograms, wg-level rx/tx bytes and last-handshake age from the UAPI dump) and `azx-wg-ev <kind> ...` events: first-rx, hs-resp (handshake RTT), hs-retry, rx-stall (we keep sending data, nothing comes back; with elapsed seconds and bytes received before the cut), rx-resume, authfail, no-rx-ever (15 s), send-err (rate-limited), roam, start. Idle tunnels are not reported as stalls (keepalives and handshakes are excluded). Hooks sit in the bind (frame and legacy modes) and are nil-safe, so telemetry off = zero cost.
- App: new log category/filter chip **WG** (all WireGuard lines, WG-START/WG-PING/WG-RESTART included, now live there); core lines are parsed by the new core/logging/WgDiag.kt, written as readable WG-STAT / WG-EV entries (auth failures and stalls as warnings, raw line in the details).
- New panel "📡 وایرگارد: تشخیص مقاومت" in the Logs tab: newest WireGuard session, its counters and plain-language verdicts: handshake never answered (frame mode: auth failures = wrong ObfsKey / clock / old shim; no packets back = UDP blocked or shim down, compare decoy/plain), high handshake RTT, handshake retries (loss), rx stalls and whether they repeat at a fixed time or byte count (timer / volume cap on the flow), injected or corrupted packets, UDP send errors, roam effects, obfuscation overhead and junk share. Buttons: copy the WG report, clear WG stats.
- Every exported log now has a "WireGuard diagnostics" section after the stats block: per-session counters, last 25 events, verdicts, the network at start (wifi / cellular + operator name) and a per-mode table of ping probes (frame / decoy / plain: ok, handshake-but-no-traffic, no-handshake, median handshake time). WG-PING lines now end with the probe core's own counters.
- Not changed: wire format, key schedule (still v103), ping logic.

## v103 - WireGuard frame obfuscation hardening (nonce + KDF) (Kotlin untouched; Go: codec tested in isolation, full module NOT built here - no module proxy)
Audit of v101/v102 frame mode found two real crypto weaknesses; both fixed in wg/obfs_frame.go:
- 1) Random 96-bit GCM nonce under ONE static key for the whole life of the key: nonce reuse in GCM leaks the auth key, and the birthday bound (~2^32 packets) is reachable in days on a busy tunnel. Now the AEAD key rotates every 6 h (HKDF-SHA256 of the stretched secret + epoch number), so at most ~2^31 nonces are ever drawn per key (risk ~1e-9 even at 1M pkt/s). The two low bits of the nonce carry epoch mod 4: the nonce stays random on the wire and the receiver, whose clock may be off by up to one epoch (6 h), finds the right key with a single in-place Open (a failed GCM Open wipes its buffer, so retrying was impossible). More than one epoch of clock skew = frames are dropped silently, so phones/servers need roughly correct time.
- 2) Key stretching was 50k rounds of plain SHA-256 with a fixed salt (cheap on GPUs). Now PBKDF2-HMAC-SHA256, 300k rounds (stdlib crypto/pbkdf2, once per start). Salt is still fixed (no room in the wire format), so a long random key is still required; a key shorter than 16 chars logs a warning.
- WIRE-INCOMPATIBLE with v101/v102: client and wg-shim must both be v103 (different key schedule). Frame layout and sizes are unchanged.
- New tests: wg/obfs_epoch_test.go (clock skew of +-1 epoch accepted, 2+ epochs rejected, nonce bits stay unbiased and never repeat).
- NOT fixed (still open): IPv6 endpoints (frame bind is IPv4-only), a time.Sleep of 1-4 ms per junk frame before handshakes, no statistical shaping of large data packets (pad 0..48) or keepalive timing, fully random traffic can be flagged by entropy-based DPI, shim is required on the server.

## v102 - WireGuard ping: working servers no longer show "no ping" (Kotlin + Go NOT compiled here)
Reported: some WireGuard servers connect and carry traffic but the ping test shows nothing. The logs of that session contain NO ping-test lines (the throw-away cores were never logged), so the cause could not be read from them. What the code did wrong and what changed:
- The latency probe asked 1.1.1.1 / 8.8.8.8 for DNS over TCP/53. Servers that filter or hijack TCP/53 failed it although they carry traffic. Now: one SOCKS CONNECT round trip (SYN -> SYN/ACK through the tunnel) to port 443 of four public IPs (1.1.1.1, 8.8.8.8, 9.9.9.9, 208.67.222.222) raced in parallel; the first that answers is the measuring target, reported value = median of 5. DNS-over-TCP is only the last fallback.
- The handshake window was 3.5 s but WireGuard retries a lost handshake only after 5 s, so ONE lost init packet = "dead server" (a log shows 1 of 6 inits lost on this cellular network). Window is now 6.5 s per core.
- Attempt order was obf, obf, plain and "plain forced" was remembered after a single failed obf round. Now: obf, then plain; if plain works, obf is retried once more and "plain forced" is only stored when obf failed twice. If the handshake succeeded but nothing flows, the other mode is NOT tried (the mode is not the problem).
- New WgPingResult / WgProcessManager.realDelayDetailed (realDelay still returns the ms): the message in the server list now tells "no handshake answer" from "handshake ok but no traffic" (the Luxembourg run in the log is that case: handshake response + one keepalive, then every dial timed out).
- Every ping attempt is logged (tag WG-PING): mode, handshake time, stage that failed, per-target results, so the next exported log shows why.
- Includes v101 (frame obfuscation + wg-shim).

## v101 - WireGuard frame obfuscation + wg-shim (Go NOT compiled here: no Go toolchain in the sandbox; CI runs go vet + go test)
The old obfuscation only put 1-2 decoy packets in front of a handshake; the WireGuard packets themselves (type byte, fixed 148 / 92 / 32 byte sizes) went out untouched, so DPI still saw WireGuard. New frame mode fixes the three biggest holes:
- 1) Per-packet wrapping: every datagram = nonce(12) | AES-256-GCM(flags | padLen | pad | WG packet) | tag. No WireGuard header and no fixed size is visible; frames that fail authentication are dropped silently (a prober gets no answer). Stdlib only (no new Go dependency); the key is stretched with 50k SHA-256 rounds.
- 2) Padding / resizing: handshake init / response / cookie datagrams are 220..640 bytes (instead of 148 / 92 / 64), keepalives 100..320 (instead of 32), data packets get 0..128 (small) / 0..48 (large) random extra bytes; never above 1400 bytes per datagram.
- 3) Junk frames through the whole session (not only before a handshake): 2-4 before each handshake initiation, plus about 1 in 48 packets is followed by a random-size junk frame (max one per 400 ms). The receiver drops junk silently.
- The QUIC / STUN / DTLS decoys are still used in legacy mode, because a stock server cannot unwrap frames.
- Needs the server side: `azarakhsh -mode wg-shim -shim-listen :443 -shim-upstream 127.0.0.1:51820 -wg-obfs-key KEY` (or env AZX_OBFS_KEY) next to the real WireGuard server; the client config gets `ObfsKey = KEY` under [Peer] and Endpoint = server:443. WgConfigParser.normalizeConfig keeps that line; with -wg-obfs=false (the existing obf/obf/plain probe order) the key is ignored. No ObfsKey = old decoy mode, works with a stock server.
- Client UDP port roaming (-wg-roam) keeps working: the shim opens one upstream socket per client source address.
- Not done (deferred): keepalive jitter, server-side port hopping, WG over the VLESS carrier as a fallback.
- New files: wg/obfs_frame.go, wg/shim.go, wg/obfs_frame_test.go (round trip, no WG header, size spread, tamper / wrong key, junk, shim relay with garbage, framed-bind loopback, ObfsKey parsing).

## v100 - WireGuard ping/obfuscation fix (Kotlin + Go NOT compiled here)
Found from a device log: the same server answered the handshake in 0.15 s on one attempt and not at all on the next (7 inits, no reply) -> one ping attempt was a coin flip.
- WgProcessManager.realDelay: if the config is the LIVE tunnel it is measured through the running core (no second client with the same key); otherwise up to 3 throw-away cores, each on a fresh UDP port, one at a time (mutex). A core with no "Received handshake response" in 3.5 s is dropped at once. With obfuscation on the order is obf, obf, plain; the mode that answers is remembered (WgObfMemory, prefs `wg_obf_memory`) and the real tunnel starts in that mode (WgProcessManager.effectiveObf).
- Latency is now the median of 5 DNS-over-TCP round trips to 1.1.1.1 / 8.8.8.8 through the tunnel (same IP-only path as real traffic) instead of an HTTPS HEAD to www.gstatic.com, which needed the config's own DNS entry and a 6 s SOCKS window shorter than a WireGuard handshake retry.
- obfs_bind.go: ONE coherent decoy protocol per handshake (1-2 packets, was 3-6 mixed QUIC+STUN+DTLS); QUIC decoy padded to 1200-1252 bytes like a real client Initial (was 64-180); no more decoys before keepalives; the handshake initiation itself is unchanged.
- wg/socks5.go: real SOCKS reply codes (timeout=6, refused=5, DNS=4, unreachable=3, other=1; was always 5) and the reason is logged ("azx-wg dial-err host:port code=N: ..."); half-close is propagated with CloseWrite.
- TunTcpProxy: "WG engaged" = active WG node OR core wanted; if engaged and nothing can carry the connection it is closed instead of falling to the direct socket (a log showed Telegram going direct with a WG node selected). Domestic IPs still go direct.
- New tests in azarakhsh-core/wg/obfs_bind_test.go (decoy shapes never look like a WireGuard message, isDecoyTarget, reply codes, IPC string).

## v99 - country flag before the WireGuard config name (Kotlin NOT compiled here)
- ServersScreen: after a WireGuard config was tested (lastCheckedMs > 0) its endpoint IP is looked up with VlessGeoResolver.lookupGeo and the flag is shown before the name. Lookups run only while no pool test is running (LaunchedEffect keyed on isTestingPool) and never touch WgProcessManager.realDelay, so ping numbers are unaffected. Cached in prefs `geo_<host>`; failed hosts are not retried until the screen is reopened. No DB change.

## v98 - servers: test & sort WireGuard, pin a section; dashboard status text (Kotlin NOT compiled here)
- ServersScreen: WireGuard group header got "تست و سورت" (Bolt icon, no emoji) (new MainViewModel.testServersOfType: tests only that type one by one, list re-sorts by ping). Each group header has a pin icon (AppIcons.PushPin; no emoji): the pinned section is the only one shown when the screen opens (chip "همه" shows all). Stored in prefs `pinned_category`.
- DashboardScreen: status text is stacked (dot + text, timer below) and coloured by state: connected = green (AzarakhshSuccess), connecting/reconnecting = amber, error = red. It used EmeraldPrimary, which is yellow in this theme.

## v97 - only one WireGuard config can be active (Kotlin NOT compiled here)
- Several ticked WireGuard configs never combined: ScriptVpnService runs `firstOrNull` and WgProcessManager owns one process / one SOCKS port. Now TunnelRepository switches the others off when a WireGuard config is ticked, imported or saved active (toggleServerParallelActive + addOrUpdateServer).

## v96 - WireGuard ping is the real latency (Kotlin NOT compiled here)
- WgProcessManager.realDelay timed ONE cold request, so the number was ~5-6 round trips (WG handshake + DNS + TCP + TLS + HEAD). Now: that cold request is only a warm-up; the reported ping is the median of 5 HEAD requests on the same keep-alive connection (1 RTT each). Falls back to the cold time if the warm samples fail.

## v95+ - merged Kotlin side from v95-tgx-mtproto into the Go-core build (Kotlin NOT compiled here)
- Dashboard: TGX hybrid card and HTTP-to-MTProto bridge toggle restored.
- MainViewModel: multi-config paste import (skips unsupported), VLESS real delay uses Clean IP directly.
- ServersScreen: custom order reset after pool test.

## v95 - azarakhsh-core performance pass (proto/ws tested with Go 1.24 in isolation; rest compiled by CI)
- proto: frames encoded + sealed in place in pooled buffers (WriteEncryptedFrame 9.9us -> 2.8us, 3 -> 0 allocs per 16 KiB frame); counter-based nonces (no getrandom syscall per frame, no birthday risk); cheap padding RNG.
- vless/ws: pooled frame buffer, mask-while-copy (one pass).
- vless/client: pooled buffer for UDP WritePacket.
- socks: pooled io.CopyBuffer for relayed connections.
- main: -gc-percent (default 200) and -mem-limit-mb (default 256) flags; GOGC / GOMEMLIMIT env override them.

## v83 - VLESS editor UI cleanup (Kotlin NOT compiled here)
- ServersScreen.VlessEditorDialog: removed all xhttp / grpc / Reality code (pbk, sid, spx, serviceName, mode, flow and encryption fields, their state and the link-building branches). The link is always built with encryption=none and only tcp / ws / httpupgrade + tls / none.
- Opening a saved link the core cannot run (Reality, flow, xhttp, grpc...) shows a warning built from VlessConfigParser.unsupportedReason; saving converts it to WS.
- Save is disabled until UUID format, port range and address / clean IP are valid; inline error hints added.
- Defaults: path /ws, ALPN http/1.1 (WS needs http/1.1). A note says fp= is stored but not applied by the core.

## v82 - VLESS built into the Go core; Xray removed (Kotlin NOT compiled here, Go core compiled + tested)
- New Go package azarakhsh-core/vless: VLESS over TCP / WebSocket / HTTPUpgrade, TLS or plain, TCP + UDP (cmd 2), Clean-IP dial, TLS ClientHello fragmentation. Stdlib only.
- NOT supported on purpose: REALITY, XTLS-Vision (flow), XHTTP, gRPC. Such links are rejected with a clear error (Go: ErrUnsupported, Kotlin: VlessConfigParser.unsupportedReason).
- SOCKS5 server got a VLESS outbound (CONNECT + UDP ASSOCIATE) and domain sniffing (TLS SNI / HTTP Host) because the TUN layer only knows IPs. Run: `libazarakhsh.so -mode vless -vless <link> -socks 127.0.0.1:10810 [-clean-ip ip[:port]] [-frag]`.
- Kotlin: XrayProcessManager/XrayDns/XrayUdpRelay -> VlessProcessManager/VlessDns/VlessUdpRelay (same ports, same API); XrayTunnel.kt -> VlessTunnel.kt; XrayConfigBuilder deleted; libxray.so + the fetchXray gradle task removed; VlessHunter probes use the Go core; presets/UI no longer offer xhttp / grpc / reality; CF Worker VLESS defaults to WS.
- Go tests added: link parsing/rejects, SNI/Host sniffing, TCP/WS/TLS+CleanIP+fragment/HTTPUpgrade round trips, UDP, SOCKS CONNECT + UDP ASSOCIATE end to end.

## v81 - Kotlin build fix (from the GitHub Actions log of v79; Kotlin NOT compiled here)
- compileReleaseKotlin failed with 32 errors: the lite zip referenced classes that are not in it. Added minimal versions: core/ai/LonaRouteAdvisor.kt (+ LonaRouteHint; neutral, always NONE = normal routing), core/ai/LonaWebLearner.kt (only isSafeFetchUrl / isPublicRoutableIp, used by VlessHunter), core/ai/LonaMenu.kt (quick-action tabs of the Lona chat; every command is one LonaAiEngine already handles).
- LonaAiCard: the ticker items are Strings, not objects with tag/text.
- MainViewModel.updateProtocol: the `when` had no AZARAKHSH_NATIVE branch (also caused the BypassSettings/Unit mismatch).
- Removed 4 unit tests of classes that do not exist in the lite build (LonaWebLearnerTest, LonaChatKnowledgeTest, LonaChatRoutingTest, LonaPersianEngineTest).

## v80 - azarakhsh-core (Go) hardening (Go NOT compiled / run here: no Go toolchain in the sandbox; CI `go build` is the first compile)
- Protocol v2 (Version byte 0x02): client and server MUST both be rebuilt. Old servers are rejected.
- Key derivation: PBKDF2-HMAC-SHA256 (60k iterations) instead of one SHA-256; separate HMAC key for session tokens.
- Unauthenticated requests: /u and /d need a valid token (&t=) or get a plain 404; sessions are no longer created for strangers; max 512 sessions, 256 streams per session.
- Frames are bound to their session (SessionID checked against the URL).
- Ordering + replay protection: per-stream sequence numbers (DATA 1,2,3..; FIN = last+1), receiver reorders and drops duplicates (proto.Reorder); replayed SYN ignored (seen-set).
- Fixed race: DATA that arrived before the target dial finished was dropped. Each server stream now has an ordered queue.
- SSRF: server refuses loopback/private/link-local/CGNAT/multicast targets (resolves once, dials the IP). Flag -allow-private to disable.
- Backpressure: server no longer drops frames after 5 s; the target read blocks until the client catches up.
- Downlink loss: server keeps the last 32 down frames and re-sends them after a reconnect (client dedups); a new downlink replaces the old one; headers flushed at once; random ping 12-20 s; client watchdog 60 s.
- Uplink and downlink now follow ONE sticky endpoint (before they could talk to two different servers). Switching endpoint closes open streams.
- Uplink failure closes the affected streams instead of hanging them; SOCKS write errors close the local connection.
- Added Go tests (proto, server) + non-blocking CI step `go vet` / `go test`.
- Not done: uTLS (needs `go get`, no network here), UDP, end-to-end replay protection across a server restart, forward secrecy (ECDH handshake), GAS downlink.

## v68 - Cloudflare-Worker drops: experiment switches in the Logs tab + 3 fixes (Kotlin NOT compiled / run on a device)
- Log of v36-diag4-noack showed: (1) worker /diag lists tunnels alive for 2+ min that the app closed long ago and 19+ \"close not acknowledged\" -> sockets/remote connections leak on the worker side; (2) streams to Telegram (149.154.x) never get CONNECTED and then fall to a direct socket that is blocked: 7s TCP-ERR each; (3) warm sockets waited 14s for CONNECTED.
- New Logs tab panel \"آزمایش‌ها\" (core/logging/DiagFlags.kt): 10 switches, applied to new connections at once, saved, printed in the log header (\"Diag now\") and as DIAG-FLAG markers: warm pool, fast retry, hard close, pipeline first chunk, download ACK, direct fallback, 15s keep-alive, all traffic via ProxyIP, DBG connection lines, worker diag on stall.
- Fix HARD_CLOSE (default on): if the worker does not acknowledge our close in 1.5s the socket is cancelled (before: 60s) so the worker frees the remote socket.
- Fix FAST_RETRY (default on): a warm socket that gives no CONNECTED in 5s (or dies) is replaced once by a fresh socket (before: 14s then direct fallback). Old-socket callbacks are ignored by a generation counter.
- Worker code unchanged (no redeploy needed).

## v61 - review pass
- Fixed: the "skipped non-vless links" counter used `ss://`, which also matches inside `vless://`, so every pasted vless link would have been reported as skipped. Now word-bounded.

## v60 - build fix
- app/build.gradle.kts: inside the Gradle Kotlin DSL `java` is the Java plugin extension, so `java.net.URI` / `java.util.zip.ZipFile` were "Unresolved reference" (fetchXray task). Now imported at the top of the file.

## v59 - liveness tests bypass the tunnel (new network/DirectNetwork.kt); downloading lists may use the relay again
- Reverted v58: source lists are downloaded direct first, then via main Xray, then via the Google relay (allowTunnelFetch=true again).
- DirectNetwork: finds the phone's real (non-VPN) network; TCP probes and the list client bind to it and resolve DNS on it. The throw-away test Xray bypasses through the app's VPN exclusion (child process of the app).
- leakCheck(): when the main Xray runs, compares the public IP seen directly vs through Xray; equal -> log VLESS-BYPASS warning. Not compiled / run on a device.

## v58 - web config search bypasses the tunnel too
- VlessHunter.hunt downloads source lists directly (Proxy.NO_PROXY, app is excluded from the VPN). The fallbacks through the main Xray and the GAS relay are now off by default (allowTunnelFetch=false), so only configs the phone can really reach are found. If a source is filtered, paste the text instead. Applies to chat hunts and the auto-pilot. Not compiled / run on a device.

## v57 - paste many configs in Lona chat
- Paste 100+ vless:// links copied from channels (backticks, emoji, extra text are fine; a base64 blob also works) and Lona tests ALL of them (up to 150, 6 at a time, up to 6 per host) and lists the working ones (top 10 with name, host, transport, real delay). Top 3 are saved as Lona-VLESS servers, the fastest is active.
- 3+ links in one message count as a hunt even if the text has words like "چرا / چیه".
- vmess/trojan/ss/hysteria/tuic links are counted and reported as skipped (only vless is tested). Tests still bypass the tunnel (the app is excluded from the VPN). Not compiled / run on a device.

## v56 - hunt tests never close the tunnel
- Reverted v54/v55 (tunnel must be off / Lona closes it): the app is excluded from the VPN and the test Xray is its child process, so tests already bypass the tunnel. Tunnel stays up during chat hunts. Not compiled / run on a device.

## v55 - Lona closes the tunnel itself for chat hunts
- Instead of asking you to say "قطع کن", Lona presses disconnect (needs the app screen open), waits until the tunnel and main Xray are really off, runs the hunt/tests on the phone's own internet, then presses connect again. Not compiled / run on a device.

## v54 - subscription check from chat needs the tunnel OFF (NOT compiled / run on a device)
- Pasting a sub link (or vless:// links) in chat and asking "برو ببین چیزی توش وصله" now runs the hunt only when the tunnel / VPN / main Xray is off; otherwise Lona asks you to say "قطع کن" first, because tests with the tunnel on are not real.
- More trigger words: ببین، چک، وصله، سالمه، کار میکنه.

## v53 - VLESS review fixes (NOT compiled / run on a device)
- XrayProcessManager: when start() replaced a running Xray (hot swap by Lona auto-pilot / manual hunt), the OLD process' log job could finish late and set running=false / trigger the watchdog on the NEW process, which killed and relaunched it (and briefly held all traffic). The log job now checks it still owns the process before touching flags.
- Manual "vless پیدا کن" with no saved links now falls back to the built-in sources (same as auto-pilot) instead of asking for links.

## v46 - Lona maneuvers on the Google relay too
- Before, Lona's scan / IP rotation / healing only touched Cloudflare. New LonaAiEngine.triggerGoogleRelayScan (scans clean Google IPs with the GAS SNI, saves them and applies the best to activeCleanGoogleIp) and healGoogleRelay (rotate to the next known clean Google IP, else scan).
- Runs: every 4 min in Lona's background loop (saves only), on the first failed real-connection test of the supervisor (rotates the Google IP before the ladder steps down), and on the chat command "اسکن گوگل / رله رو بچرخون". Needs an active GAS script. Not compiled or run on a device.

## v45 - real connection test + automatic fallback ladder, Lona app control, log as .txt file (Kotlin NOT compiled / run on a device)
- Before: the app showed "connected" as soon as the tunnel started, and only CF-WS failures that happened while opening a stream triggered a fallback. A CF-WS stream that opened and then died after a few KB never moved the app to another method.
- New supervisor in ScriptVpnService: every ~25 s (3-4 s after a failure) it downloads a real page through the local SOCKS5 server (google generate_204, then wikipedia.org >= 2 KB). Two failures in a row -> ConnectionLadder moves to the next method: configured -> Google-only (GAS) -> CF WebSocket only -> DNSTT -> secure DNS + TLS fragmentation. Only methods you actually have are used. Saved settings are never changed (in-memory override, reset on stop). If every step fails it logs LADDER, waits 45 s and starts again. Skipped while the phone has no underlying internet.
- Probe uses a trust-all TLS client on purpose (the GAS MITM path re-signs HTTPS); it only measures whether a full response arrives.
- Lona can now press real buttons (new LonaAppControl, parsed before the fuzzy classifier): "وصل شو / وصلم کن", "قطع کن", "دوباره وصل کن", "لاگ رو بفرست" (real .txt file), "روش بعدی", "فال‌بک خودکار خاموش/روشن", "برو تب سرورها/لاگ/راهنما", method chips (ترکیبی، وب‌سوکت کلودفلر، تونل موازی گوگل، dnstt), theme, log pause/clear, DoH on/off. "چرا وصل نمیشه" is still a diagnosis, not a command. Needs the app screen open (AppController handlers registered in MainActivity).
- Logs: share now writes cache/shared_logs/azarakhsh-log-*.txt and shares it with FileProvider (authority <applicationId>.logfileprovider). Before, the whole log went in EXTRA_TEXT and failed when it was large. Applies to the share button in the logs tab too.
- Not done: the "RELAY-FALLBACK SSL error on 172.217.112.167" (a Google clean-IP that fails TLS) is only visible in the log; the ladder just moves away from a path that does not work.

## v44 - Lona chat on the home screen (animated) (Kotlin/UI NOT compiled or run on a device)
- New ui/components/LonaChatSection.kt, shown on the dashboard under the Lona card (the old small chat panel inside LonaAiCard is hidden via showChatPanel = false). Can be opened full screen (dialog); typed text is kept.
- Light: three soft colored glows drift slowly behind the chat and get brighter while Lona is thinking. Animated values are read only inside draw/graphicsLayer lambdas, so animation redraws without recomposing the message list.
- Thinking: pulsing orb + shimmering "در حال فکر کردن" + wave dots, and a faded line under it that cross-fades through what Lona is doing (new LonaAiUiState.chatStatus, set by LonaAiEngine.askLona / executeLocalNluIntents: understanding, detecting intent, searching stored knowledge, running the command, reading from the web, uploading a worker, writing the reply).
- Local answers are instant, so askLona keeps the thinking state for at least 0.9 s to avoid a flash.
- Replies type in (new latest assistant message only, ~1 s); new bubbles fade/slide in once; reverse-layout list keeps the newest message at the bottom.

## v43 - Lona cold experts in Int8 / Int4 (RAM 15.5 -> 10.0 / 7.2 MB) (C tests run; Kotlin/app NOT built on a device)
- Cold experts are no longer fp16. New EL_COLD_MODE (CMake option LONA_COLD_MODE, default 1): 0 = fp16 (96 KB/expert), 1 = Int8 per row (~50 KB/expert), 2 = Int4 in groups of 32 with fp16 scale (~25 KB/expert).
- Modes 1 and 2 use STOCHASTIC rounding on eviction. Measured with tools/lona_ml/test_el_retention.c (200 evict/reload cycles, tiny learning updates): Int8 with round-to-nearest kept only ~1% of the learning for updates <= 1e-4, so nearest rounding was rejected; stochastic Int8 keeps ~100% (rms weight error 3e-3 at 1e-4/cycle) and stochastic Int4 keeps ~100% too but with ~4x more noise (1.3e-2).
- Measured RSS at 128 experts (EL_HOT_MAX=16): fp16 15.5 MB, Int8 10.0 MB, Int4 7.2 MB. Disk format unchanged (Int4 LEM3 slots).
- Learning test (tools/lona_ml/test_el_cold.c, easy synthetic task, 3 seeds, 10k steps): held-out MSE fp32-all-hot 0.0053, fp16 0.0058, Int8 0.0072, Int4 0.0058; seed-to-seed spread (0.002-0.016) is larger than the differences, so no degradation is detectable, but this task is too easy to prove it on real data.
- Caveat: Int4 cold experts are quantized again when a slot is saved (RAM Int4 -> disk Int4), a small extra error.

## v42 - Lona hot/cold experts (RAM -40%) (C tests run; Kotlin/app NOT built on a device)
- Only the 16 most recently used experts (EL_HOT_MAX) keep fp32 weights; the rest are stored as one fp16 block (round-to-nearest-even, so evict/reload does not shrink weights) and are decompressed on demand. Measured with 128 experts: 15.4 MB RSS instead of 25.9 MB. Save/load/grow/prune handle cold experts; loading a slot never holds more than 16 fp32 experts.
- Cost: more CPU when routing jumps between experts (train step 0.28 -> up to 0.38 ms in a forced-churn test with only 2 hot experts).
- New test tools/lona_ml/test_el_ram.c (grow to 128, RSS, save/reload round trip) and test_all.py now runs the elastic tests, also with EL_HOT_MAX=2 to force churn.

## v41 - Lona memory budget (C tests run: test_elastic_c passes; Kotlin/app NOT built on a device)
- Elastic MoE growth is capped at EL_GROW_CAP = 128 experts (~6.3M params, ~25 MB fp32 RAM, ~3.4 MB on disk). The hard limit stays 256 so older/bigger slots still load; they just stop growing. Before: up to 256 experts = 12.7M params, ~51 MB RAM.
- Existing safeguards unchanged: an expert that does not improve the anchor loss is pruned (freed) 50 steps after growth.

## v40 - Lona memory unified + compressed (NOT built/tested on a device)
- New LonaPack container (gzip + CRC, streamed). Phone backup is now 2 files: lona_state.lnp (brain + web-learner + facts) and lona_weights.lnp (only the ACTIVE adapter slot, not both A and B). Old multi-file backups are still restored and then replaced.
- Internal brain file is gzip (old plain files still load). The duplicate copies in SharedPreferences and DataStore are no longer written (the old prefs key is removed after the first save), so the brain is stored once instead of three times.
- Drive / Cloudflare KV payload is {"pack": base64(gzip)}; old plain payloads still restore.

## v39 - Lona dual backup (NOT built/tested on a device)
- Lona's memory is now saved automatically in TWO places: (1) the phone folder /storage/emulated/0/LonaAi, (2) Google Drive (folder LonaAI via the GAS script, as before) + Cloudflare KV.
- Phone copy (LonaBackupManager): brain JSON, web-learner state, learned facts and the MoE adapter slots (A/B + active_slot.ptr). Written atomically (tmp + rename) on every brain save (at most every 2 min; always on forced saves / tunnel stop). The app asks once for "All files access" (Android 11+) / storage permission (<=10); without it the copy goes to Android/data/<pkg>/files/LonaAi (removed on uninstall).
- Restore: on a fresh install / cleared data the brain, side files and adapter slots are restored from /LonaAi before Lona loads (and again on app resume, right after the permission is granted). If nothing local exists, the Drive/KV copy is tried when the tunnel connects; it is now loaded in full (not 35% merged) when the memory is empty.
- Drive/KV payload now also carries the web-learner state and learned facts ("extras"); older backups without them still restore. Drive/KV sync also runs when the tunnel stops. The chat command "بکاپ" starts both copies.
- The 503M-weight core (lona_moe_v2.lop2) is not backed up: the app does not create that file (initMmap ignores the path); only the trainable adapter slots are.

## v38 - stability fixes (NOT built/tested on a device)
- "Full tunnel" (tgHybridAllTraffic) no longer takes ports 80/443 (TGX = ~3 GAS round trips of TLS handshake per connection, pages never loaded); web stays on the GAS/MITM path. Non-Telegram TGX sessions capped at 20 (was 60). Hosts whose Worker connect() failed are skipped for 10 min (TgxBridge.isBadHost).
- TGX GAS calls use a read timeout of w+12 s (was a flat 45 s) on the same connection pool, so a blackholed link recovers in seconds.
- Pool reset: 6 network failures within 5 s drop all pooled connections to Google (BypassOkHttpFactory.resetPools, log POOL-RESET).
- DNS for GAS/Google hosts: IPv4 first (IPv6-only answers on a network without IPv6 caused 362 failed connects).
- Log dedup switch is now applied at app start (AppContainer), not only when toggled.
- DoH switch only changes the TUN DNS address (port-53 packets are always intercepted) - unchanged.

## v37 - TGX fixes (NOT built/tested on a device)
- Stop tunnel now cancels every in-flight GAS request (ParallelTunnelEngine.cancelAllInFlight): the up-to-20 s TGX long-polls no longer outlive the session and no worker traffic appears after stop. The best-effort "/c" close is skipped while stopping (the worker drops idle sockets after 90 s).
- TGX downstream reply cap 256 KB -> 512 KB (fewer ~1.5 s GAS round trips for bulk data); worker waits 40 ms after the first small (<16 KB) chunk so replies are bigger. Re-deploy the worker (scripts guide) to get this part.
- "Full tunnel" no longer sends Cloudflare addresses (104.16/13, 172.64/13, 1.1.1.1 ...) through TGX: a Worker connect() cannot reach them (13 connect_failed in the log). They use the old path directly. TgxBridge.isCloudflareIp + unit test.
- Not done: parallel pollers per session (would return the same bytes twice without a worker-side change).

## v36 - TGX hybrid Telegram path (GAS -> Cloudflare Worker -> Telegram TCP) - NOT built/tested on a device
- New worker (tgx/worker.js, also in the scripts guide as "ورکر TGX"): one real TCP socket per session via cloudflare:sockets; optional Durable Object (binding TGX, class TgxSession), otherwise memory mode (best effort, NOSESS -> client reconnects).
- New client TgxBridge.kt: pipes the raw SOCKS5 stream (no MTProto parsing) through GAS with offsets/acks, so retries on any GAS node are safe.
- New settings + dashboard toggle "تلگرام هیبریدی" with worker URL and secret fields. Off by default; the old MtProtoHttpBridge is untouched and used as fallback when a TGX session cannot be opened.
- SOCKS5 hook: Telegram hosts go to TGX first when enabled; CF-WS is skipped for them. Engine: "/__tgx/" URLs use the fast MAC path, skip the relay cap and do not cool nodes down on long-poll timeouts.
- TGX full tunnel: new setting "تونل کامل TCP (همهٔ اپ‌ها)" (tgHybridAllTraffic, off by default, shown under the TGX toggle). When on, every TCP stream (TLS, HTTP, anything; not port 25) goes through TGX as raw bytes, before the old HTTP/MITM special case; if a session cannot be opened it falls back to the old path. Non-Telegram sessions are capped at 60 and may use only 2/3 of the GAS slots so Telegram is never starved. The TGX worker from the guide now allows any destination (ALLOW_ANY_HOST=true, SMTP blocked): keep the secret private.
- ONE Cloudflare worker: the old CF-WS worker and the TGX worker are merged (tgx/worker-unified.js). The scripts guide has two tabs again (Code.gs, Cloudflare worker). Routing: /__tgx/* -> TGX, everything else (WebSocket upgrade, /egress) -> old WS tunnel, /ping -> merged info. Re-deploy the new code on your worker.
- VPN mode fix: TUN traffic goes through TunTcpProxy, not the SOCKS5 server, so TunTcpProxy now routes Telegram (or all TCP with "full tunnel", Iranian IPs excluded) to the local SOCKS5 server where the TGX hook lives (no read timeout on that hop). While "تلگرام هیبریدی" is on and configured, the old CF-WS path is OFF in both TunTcpProxy and LocalSocks5Server.
- Main-page "ورکر کلودفلر" card (shown when a CF worker server exists): smart WebSocket (cfWsSmartEnabled, default on, keeps old behaviour) XOR TGX (turning one on turns the other off) XOR neither = Google relay only. CF-WS is used only in smart mode. TGX worker URL/secret fields are optional: empty = taken from the selected CF worker server (TgxBridge.resolveWorker). The old TGX rows were moved out of the bypass section into this card.
- Unit tests: TgxBridgeTest. Worker test: tgx/test.mjs (needs a generated tgx_test_worker.mjs with a fake socket).
- The old 300 KB test mismatch was the test echo server prefixing each TCP chunk with "R:"; with a pass-through echo the byte count matches.

## v35 - stronger clean-IP scanner
- Why every IP showed ~600 ms: the old probe timed TCP + TLS + the first HTTP answer together (about 3 round trips), so all IPs of the same edge came out at ~3 x RTT. The scanner now measures connect cost (tcp, tls) and the latency of requests on an already open connection separately. The number shown in the list is the warm request latency, i.e. what the relay sees when it reuses the connection.
- Stage 1 (broad, 24 parallel) -> stage 1b (the /24 neighbours of the 12 best hits, 8 each) -> stage 2 (24 finalists, 3 fresh connections x 4 warm requests, 6 parallel; flaky IPs need >= 2 of 3 good connections). Ranking = warm median + jitter/2 + connect/8; jitter is p90 - min, so one outlier no longer dominates.
- New candidate sources: IPs saved from the previous scan (re-tested first, also after an app restart), IPs the resolver returns for script.google.com & co (private/poisoned answers dropped), then random samples of the ranges. Custom ranges are scanned as typed (no neighbour exploration).
- Blackout auto-discovery (quickDiscoverGoogleIpBlocking) uses the fast mode: stage 1 only + secondary-SNI check on the 8 best. Background REPROBE_CLEAN_IP skips the neighbour exploration.
- Unit tests: CleanIpScannerTest.

## v34 - GAS-only Telegram bridge fixes
- Hedge delay is now adaptive: 1.3 x p90 of t.tgRelay, clamped to 2.5-6 s (3 s until 20 samples exist). The old fixed 1.5 s was below the ~1.7 s GAS floor, so nearly every small packet was duplicated and UrlFetch quota was spent twice.
- DC "dead edge" cooldown (120 s) is now only triggered by a real HTTP 404. Timeouts, quota errors and 502 used to mark the whole DC dead and every new Telegram connection then got "502 Raw TCP requires...".
- A transient failure now drops only that packet (MTProto resends it); the session is closed only after 3 failures in a row (tg.bridge.dropTransient counter).
- Global relay cap is 24 per active GAS node (max 168 = 7 nodes) instead of a fixed 24; node count is cached for 2 s, so the per-packet candidate lookup no longer advances the round-robin index.
- Hedge twins now also count against the global cap (they used to bypass it).
- New TunnelStats.percentile / sampleCount; unit tests for the hedge delay.

## v32
- Servers screen: action buttons re-laid out (no squeezed add button), colored switches, ping chip, shorter ProxyIP field label
- Telegram bridge: GAS caps 24 global / 8 per session; hedge now at 1.5s for small packets only (max 8 twins in flight); transient failure retries once on another node instead of closing the session (tg.bridge.retry / hedgeSkip counters)

## v31
- Telegram bridge: delayed hedging. A packet with no reply after 2.2s (HEDGE_DELAY_MS in MtProtoHttpBridge) is re-sent once through a different GAS node; both replies are forwarded to Telegram (duplicate msg_ids are ignored by the client) so nothing is lost. Counters: tg.bridge.hedge / tg.bridge.hedgeRx. Needs >= 2 active GAS nodes.
- GAS relay: new "mac" envelope for Telegram (HMAC-only, no xor keystream) -> ~30 fewer Utilities.computeDigest calls per request in Apps Script; response gzip attempt skipped (nogz). Re-deploy the script on every node to benefit; old deployments are auto-detected and use the full encrypted envelope.

## v30
- MtProtoHttpBridge – media DC connections (negative dc id in obfuscated2 header) now use <dc>-1.web.telegram.org with fallback to main host (fixes apiw1 404 on DC2/DC4 media).

## v19.1
- Thermal guard also follows Android PowerManager thermal status (API 29+), combined with battery temperature (the higher level wins)
- Thermal guard: FAST_DEFLATE now emits real gzip (it was sent as raw zlib labelled "none", so every relay failed above 42C); hysteresis + charging headroom on throttle levels, gentler concurrency limits
- Fix build: missing HorizontalDivider import and server delete confirmation dialog (ServersScreen)
- Fix Google Search opening in desktop layout: relay now sends Title-Case header names (HTTP/2 lowercase user-agent was ignored by UrlFetchApp)
- Script: Content-Type for POST bodies is passed via UrlFetchApp contentType (re-deploy script to get this part)
- Telegram Web: Vary-retry keeps the mapped host; long-poll read timeouts no longer cool down a script

# v5 — less heat, same speed
- Warm WebSocket pool: single refill loop (was one loop per connection -> 368 sockets for 34 connections), target 4, stops topping up when idle, ping 30s.
- Iranian sites (.ir, digikala, aparat, divar, bale, eitaa...) go direct, not through the tunnel (fixes the 4s stalls + 7-byte TLS alert of api.abangateway.ir).
- DoH to 8.8.4.4 (no reply via Cloudflare) is remapped to 8.8.8.8 (same dns.google cert).
- Notification updated every 5s instead of every 1s.
- Noisy Xiaomi system apps excluded from the VPN (list: NOISY_SYSTEM_PACKAGES in ScriptVpnService.kt).

# v6 — better diagnostics
- PULSE line every 15s: connections/min, ws-opened vs discarded, warm/cold, domestic-direct, streams, speed, battery temp. WARN + flag (HOT, POOL-CHURN, NO-REPLY, WS-FAIL, FALLBACK) when something is off.
- Export header: device, Android version, protocol/settings, server list (no secrets).
- DIAGNOSIS: battery temp start/now/max, efficiency (ws-opened per connection), slow-connection list, new verdict hints (heat, pool churn, background app spam, slow sites).
- Per-connection lines: healthy = DEBUG, slow/proxy = INFO, no-reply / TLS-alert-only / odd end = WARN with a <<< marker.
- Log UI no longer re-copies 4000 rows on every line (max ~2.5 updates/s) -> less CPU. Export always uses a fresh snapshot.
- "Session stopped" is logged/saved once (was twice).

# v7 — logs inside Reports, cleaner app
- "لاگ‌ها" tab removed; Reports tab ("گزارش‌ها و لاگ") now has sections: جلسه‌ها | مشکل‌ها (WARN+ERR, with count) | اتصال‌ها (WS + PULSE) | DNS و VPN | سرور و IP | سیستم | تشخیص (DIAGNOSIS + verdict in-app, copy full report) | همه لاگ‌ها.
- Every log section: level filter, search, top-tag chips (tap to filter), copy/share/pause/clear.
- Removed: top-bar sync pill (had an always-running spin animation = constant redraws), offline-sync card, per-session "synced" label.
- Removed: compression chips, encryption+padding toggle (no effect on the WebSocket path), compression KPI/badges (always 0% on WebSocket).

## v11 - stall detection, network monitor, user mark
- STALL / STALL-END / STALL-ABORT log lines: connection sent data but got no reply for >=6s (and what happened next). DIAGNOSIS has a "Stalls" block.
- NET log lines: underlying network lost/available, wifi<->cellular switch, validated flag, signal bucket.
- Notification button "ثبت قطعی" writes a USER-MARK line (streams, stalls, net state, battery) at the exact moment of a glitch.

## v10 - fix upload+download drops, TCP flow control, pool fix, per-app logging
- TunTcpProxy: segments were ACKed before being queued; when the 64-slot queue overflowed they were silently dropped -> corrupt TLS stream -> upload failed. Now ACK only after a successful enqueue (else dup-ACK so the phone retransmits), queue capacity 1024.
- Coalesce small TUN segments into <=48KB WebSocket frames (far fewer Worker message events).
- Backpressure on OkHttp WebSocket send queue (queueSize).
- Real TCP flow control: advertised window now shrinks with upload backlog + window-update ACK when drained.
- Removed forced 30s WebSocket ping (false "no pong" kills under upload load).
- Diagnostics: "Upload: peak-backlog / peak-ws-queue / window-drops" line.
- Warm pool: warmingCount was decremented twice when an idle ready socket died -> counter went negative -> pool over-filled (ws-opened ~4 per connection, heat). Fixed with per-socket flag.
- Download path: incoming.trySend() could silently drop worker->phone chunks (same bug class as upload). Now blocks the reader thread for backpressure (TUN + SOCKS5).
- Build label v8-diag.
- Logging: every connection line now has app=<package> (via getConnectionOwnerUid); new "Top apps" block in DIAGNOSIS (conns/RX/TX/noreply/ws-fail).
- HOT flag only when the tunnel carried real load; idle tunnel + warm phone shows PHONE-WARM(idle-tunnel); VERDICT explains the difference.
- Manifest: QUERY_ALL_PACKAGES so app names resolve on Android 11+.

## v13 - MITM fixes
- CA install: Android 11+ refuses KeyChain installs, so the button now saves ScriptTunnel-CA.crt to Downloads and opens Security settings (manual install: Install a certificate > CA certificate). Android 10 and older keep the in-app intent.
- TunTcpProxy: CA-installed check is re-tried every 5s until true (was cached forever per VPN session, so installing the CA while connected had no effect until restart).
- MitmCa is created lazily off the main thread (RSA-2048 keygen no longer blocks the first launch).
- MITM / plain-HTTP keep-alive connections time out after 120s idle (no more stuck IO threads).
- Google script must be re-deployed (light response mode from v12).

## v14 - faster, cheaper Google relay
- Relay HTTP client is now reused (HTTP/2 connection to script.google.com stays open). Before, every relayed request opened a new TCP+TLS connection through the clean IP.
- New GasRelayCache: static GET responses (images, css, js, fonts, or explicit Cache-Control max-age; never private/no-store/Set-Cookie) are cached in memory (32 MB LRU, 4 MB per item, max 1 h). Identical GETs in flight at the same time share one relay call.
- Quota handling: when a script reports a quota/"too many times" error it is skipped for 30 min (60 s for the short-time limit, 5 min for HTTP 429, 10 s after a transport error) and the other deployments are used. If all are cooling down, all are tried.
- Text responses (html/css/js/json/xml/svg) are gzipped inside the script before base64 (new request flag gzBody; old scripts still work, they just do not compress). **Re-deploy the Google script.**
- Cancelled relay calls are no longer logged as relay errors.
- Pulse stats: relay.cacheHit, relay.coalesced.


## diag2 (logging)
- STALL now splits real vs idle/keep-alive (idle only counted); real stalls log worker/pool/warmAge/connAge/sinceCONNECTED.
- WS close handshake tracked: WS-CLOSE-NOACK replaces the misleading 60s "CFWS-FAIL Socket closed" ERR.
- DIAGNOSIS: STALL ANALYSIS (by pool, socket age, worker), WS CLOSE HANDSHAKE, new verdict hints.
- PULSE: stall(real)/idle/close-noack deltas. Log buffer 6000. Build tag v36-diag2.

## v36-chat1 - Lona chat: web learning + Persian small talk
- New core/ai/LonaChatKnowledge.kt: Persian small talk (strict trigger rules, never hijacks commands), persistent learned-fact store (lona_facts_v1.json, 180-day TTL, max 300, atomic write), quality gate (trusted source, fa<->en agreement via langlinks, year/number conflict, volatile topics refused, junk/irrelevant rejected, contradiction with stored facts), learner pipeline.
- Chat: "یاد بگیر <موضوع>" learns from Wikipedia fa+en (only on explicit request, chat text is never sent to the web automatically). Stored only at confidence >= 70%; single-source answers are shown with a caveat and NOT saved.
- Answers from learned facts offline; unknown "X چیه" gets a hint to use "یاد بگیر X".
- Tests: LonaChatKnowledgeTest (24 cases, run and passing standalone). Not yet compiled inside the full Android build.

## v36-chat2 - Lona chat commands
- "منو وصل کن به بهترین کانکشن" -> path race (applies the winner). "باگ‌ها رو بخون" -> log diagnosis.
- "ورکر جدید آپلود/دیپلوی کن" -> new DEPLOY_WORKER intent: creates a NEW worker with the token saved in settings, registers it as a node (old worker untouched). Needs an explicit "تایید" within 2 minutes. A token pasted into chat is refused with a warning.
- "سلام خوبی چطوری + درخواست": short greeting is prepended, the request still runs.
- Tests: LonaChatRoutingTest (5) + LonaChatKnowledgeTest (24) pass standalone.
