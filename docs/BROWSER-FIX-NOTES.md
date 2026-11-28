# Azarakhsh in-app browser: Telegram Web login fix (v47-v49)
Only file changed: app/src/main/java/com/example/ui/screens/InAppBrowserScreen.kt

- Phase 1 (diag): BROWSER-DIAG logs (shim load, Worker, POST, WebSocket, JS errors, native POSTs).
- Phase 2: Worker wrapper (telegram.org only): fetch/WebSocket inside Web Workers go through AzBridge -> SOCKS -> GAS relay. SharedWorker disabled on telegram.org.
- Phase 3: native Telegram POSTs fail fast (503) in GAS mode; Telegram POSTs retried up to 2x; 70 s read timeout; sendBeacon via AzBridge.
- Phase 4/5: WebView debugging only on debuggable builds; diag log cap 120/page; Worker/SharedWorker changes limited to telegram.org (no effect on other sites).

Test: connect tunnel, open web.telegram.org, enter phone. Expected logs: worker-wrapped -> post-js -> post-res st=200.

## v50 (log-driven)
Log of v49 showed: Worker wrapper works (worker-wrapped / ready), but Telegram Web only sent empty POSTs (body=0) to /apiw1 that never got an answer;
Web K speaks MTProto over WebSocket (wss://dcX.web.telegram.org/apiws), and the GAS relay cannot carry a WebSocket.
- WebSocket emulation inside the wrapped Worker: WS frames -> AzBridge.wsSend -> TgWsSession -> MtProtoHttpBridge.bridgeObfuscatedStream
  (the same MTProto->HTTP(GAS) bridge the Telegram app uses); every packet the bridge writes becomes one WS message.
- ".../k/undefined" script request and t.me/_websync_ ping now fail fast (404/204) instead of a 45 s GAS timeout.
- Worker wrapper skips undefined/invalid script URLs.
Expected new log lines: [ws-emu] open ..., [w-ws-emu-open], [ws-emu] bridge ended ok=..., and TG-BRIDGE start lines for the browser session.

## v51 (log-driven, from the v50 log: build v68-diag-flags, Xiaomi M1908C3JGG)
v50 log: `[ws-emu] open kws2.web.telegram.org id=s1` appears but NO `TG-BRIDGE ... DC2/venus`, NO `[ws-emu] bridge ended`, and Telegram Web
sends nothing else -> the 64-byte obfuscated2 init never reached Kotlin (or never left the page). Candidate causes could not be separated
from the log alone, so v51 removes the one unverified hop and instruments every hop:
- WebSocket `open` is now fired locally in the Worker (setTimeout 0) instead of waiting for the native evaluateJavascript round trip;
  the native `open` event is ignored if already open (no double open).
- `send()` is queued through `withPort` (never silently dropped when the port is not ready) and logs `ws-emu-send-drop` if readyState != OPEN.
- New log lines (BROWSER-DIAG): `ws-emu-evt` (open local/native), `ws-emu-send`, `ws-emu-recv`, `ws-ev-nomap`,
  Kotlin `[ws-emu] from-page`, `init complete ... starting bridge`, `to-page`, `watchdog` (10 s: fromPage/started/toPage counters),
  `page closed`, `bridge threw`, `open refused/FAILED`, `send for unknown session`.
- Verified only with a node simulation of page+Worker+MessageChannel (shim.js); Kotlin not compiled here.

## v53
- PowerConnectOrb redesigned as a glass plasma sphere (single Canvas, draw-phase animation only, no blur/clipPath).
- Launcher icon: logo scaled down (0.52 -> 0.40) to sit inside the adaptive-icon safe zone.
- VLESS/Xray ping: the pre-ping DNS+TCP stage no longer drops configs (resolves with system DNS, then DoH fallback, falls back to letting Xray resolve); XHTTP/gRPC keep the original domain as Host/authority when dialing a pre-resolved IP; per-probe timeout 5s -> 8s.

## v55
- PowerConnectOrb rebuilt to match the approved Plasma demo: gradients now fade to the same hue with alpha 0 (Color.Transparent made Android gradients go muddy/grey), removed the dark edge vignette and the outlined bolt, plasma = soft orbiting radial lobes, glass highlights drawn like the demo, lighter drop shadow on the light theme, idle state costs no per-frame work.

## v56
- ServersScreen: the VLESS actions ("test and auto-delete broken", "delete N broken") were nested inside the top toolbar Row, squeezing and clipping the toolbar when the VLESS filter was selected. They now sit in their own row under the toolbar.

## v57
- Dashboard ping tile: VLESS and WireGuard cores never recorded a round-trip (only GAS / CF-WS requests did), so it always showed "—". ScriptVpnService now times a kept-alive HTTP 204 through the running core's local SOCKS port every 5 s and feeds it to the engine (ParallelTunnelEngine.reportExternalLatency), which also makes the stability score meaningful for these protocols.

## v58 (Google Sign-In JS fix)
- **Root cause**: Google `accounts.google.com` returned "Couldn't sign you in — browser doesn't support JavaScript" because:
  1. CSP was stripped but `<script nonce="...">` attributes remained — scripts with an orphaned nonce do not execute in a nonce-free document.
  2. Native POST requests (form submits) to Google domains bypassed the tunnel entirely; Google detected the IP/context mismatch.
  3. The form-submit shim used `document.open/write/close` which broke the script execution context on the new page.
  4. Missing `Sec-CH-UA` / `Sec-Fetch-*` headers made Google treat the client as a legacy/bot browser.
- **Fixes applied**:
  - Strip `nonce="..."` attributes from all `<script>` tags after removing CSP headers, so inline scripts execute normally.
  - Native POST main-frame requests to `*.google.com` / `*.googleapis.com` / `*.youtube.com` / `*.gstatic.com` now return a meta-refresh redirect that reloads the URL as GET (intercepted → shim injected → subsequent POSTs go through AzBridge).
  - Form-submit POST shim now calls `AzBridge.navTo(finalUrl)` (native `WebView.loadUrl`) instead of `document.write`, preserving proper navigation context.
  - Added `navTo()` `@JavascriptInterface` method to `PostBridge`.
  - Added `Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest` headers to OkHttp intercepted requests.
  - Updated User-Agent from Chrome/131 → Chrome/136.
- **Test**: connect tunnel → open YouTube → tap profile → sign in with Google account. Expected: sign-in page loads JS-based UI; no "JavaScript not supported" error.
