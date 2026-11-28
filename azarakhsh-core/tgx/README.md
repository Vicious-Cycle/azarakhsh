# tgx (Go port, direct-to-Worker)

Raw TCP session tunnel over the unified Cloudflare Worker `/__tgx/` API
(Worker code: `tgx/worker-unified.js` in the Android app project).

    azarakhsh-core -mode tgx -socks 127.0.0.1:10810 \
        -tgx-worker https://your-worker.workers.dev -tgx-secret SECRET \
        [-tgx-all] [-clean-ip 1.2.3.4] [-tgx-sni host] [-frag]

- Telegram DC hosts always go through the Worker; everything else connects directly.
- `-tgx-all`: send every TCP stream (not port 25, not Cloudflare IPs) through the Worker.
  The Worker must have `ALLOW_ANY_HOST = true`. If a session cannot be opened, non-Telegram streams fall back to a direct connection.
- No Google Apps Script hop and no MTProto parsing: the app's own obfuscated2 stream is piped byte for byte.
- NOT built or run (no Go toolchain was available): run `go build ./... && go vet ./... && go test ./tgx`.
