<div align="center">

# ⚡ Azarakhsh (آذرخش)

**A multi-protocol Android proxy & censorship-circumvention client powered by a native Go core (`azarakhsh-core`).**

[![Release](https://img.shields.io/badge/version-1.0.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/Android-7.0%2B%20(API%2024%2B)-3DDC84.svg?style=flat-square&logo=android&logoColor=white)](app/build.gradle.kts)
[![Go Core](https://img.shields.io/badge/Go-1.25%2B-00ADD8.svg?style=flat-square&logo=go&logoColor=white)](azarakhsh-core/go.mod)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)

**English** | [فارسی](README.fa.md)

</div>

---

## Overview

**Azarakhsh** is an open-source Android VPN and local SOCKS5 proxy client built with **Kotlin / Jetpack Compose** and a custom **Go native core (`libazarakhsh.so`)**. It is designed for both everyday high-speed tunneling and extreme network shutdown scenarios—supporting **VLESS (Xray-core)**, **WireGuard with DPI frame obfuscation**, **Cloudflare Workers (WS + TGX)**, **DNS Tunneling (`dnstt` / built-in ARQ)**, and a serverless **Google Apps Script (GAS) multi-node relay**.

## Supported Protocols & Transports

| Protocol / Mode | Transports & Security | Key Capabilities |
| :--- | :--- | :--- |
| **VLESS** (`xray-core`) | `TCP`, `WS`, `HTTPUpgrade`, `gRPC`, `XHTTP` · `TLS`, `REALITY`, `xtls-rprx-vision` | `leastPing` failover pool, Xray `Mux`, `FakeDNS`, `finalmask` TLS/REALITY fragmentation, Clean-IP override |
| **GAS Relay** (`gas`) | HTTPS via Google Apps Script Web Apps (`/exec`) | Serverless multi-node load balancing, quota cooldown, static caching, local MITM CA, Telegram HTTP-to-MTProto bridge |
| **WireGuard** (`wg` / `wg-shim`) | UDP with optional AES-256-GCM Frame Obfuscation | 6-hour PBKDF2 key rotation, random padding & junk packets for DPI evasion, PMTUD, watchdog, SOCKS5 over WG |
| **Cloudflare TGX** (`tgx` / `cf-ws`) | WebSocket TCP Tunnel & `/__tgx/` Raw TCP Session API | Unified Worker (`tgx/worker-unified.js`), direct Telegram obfuscated2 piping, optional Durable Objects |
| **DNS Tunnel** (`dnstunnel` / `dnstt`) | Built-in ARQ DNS Tunnel + embedded `dnstt-client` | Multi-resolver pool & scoring balancer, Base32/Base36/RawBase64 codecs, MTU probing, DoH-over-tunnel |

## Key Features

- **Clean-IP Scanner**: Probes Google and Cloudflare edge IPs with separate TCP connect and open-connection TTFB latency checks, neighbor scanning, and re-verification of previously fast IPs.
- **Smart Routing Engine**: Domain suffix-trie router (`router/`) with DoH and FakeIP support—routes domestic/Iranian domains directly while tunneling international traffic.
- **Telegram Resilience**: Built-in local SOCKS5 (`127.0.0.1:10808`) with an adaptive HTTP-to-MTProto bridge for GAS mode and byte-for-byte obfuscated2 piping over Cloudflare TGX.
- **In-App Browser**: Integrated WebView with a custom request/WebSocket bridge (`AzBridge`) supporting Telegram Web and Google Sign-In over tunneled connections.
- **Batch Config Tester & Deep Links**: Import `azarakhsh://`, `azarakhshbundle://`, and `vless://` links via clipboard, share sheet, or QR/text, with concurrent real-delay testing (`vless-ping`).
- **Diagnostics & Thermal Guard**: Live latency/stability dashboard (`PowerConnectOrb`), per-protocol analytics, thermal throttling protection, and sanitized log export.

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                         Android App (Kotlin / Compose)                  │
│   Dashboard · Servers · Scripts Guide · In-App Browser · Reports · Logs │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ VpnService (TUN) / Local SOCKS5
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     azarakhsh-core (Go -> libazarakhsh.so)              │
│  ┌───────────┐  ┌──────────┐  ┌──────────┐  ┌───────────┐  ┌─────────┐  │
│  │   VLESS   │  │   GAS    │  │WireGuard │  │  CF-TGX   │  │   DNS   │  │
│  │ Xray-core │  │  Relay   │  │  + Obfs  │  │  Worker   │  │ Tunnel  │  │
│  └─────┬─────┘  └────┬─────┘  └────┬─────┘  └─────┬─────┘  └────┬────┘  │
│        └─────────────┴─────────────┴──────────────┴─────────────┘       │
│              Smart Router (Suffix Trie · DoH · FakeIP) · Scanner        │
└─────────────────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. VLESS (Xray-core)
1. Open the **Servers** tab and import your `vless://` link(s) (see [`docs/examples/vless-configs.txt`](docs/examples/vless-configs.txt) for template examples).
2. *(Optional)* Run the **Clean-IP Scanner** for Cloudflare if using CDN-backed WebSocket/HTTPUpgrade/XHTTP configs.
3. Tap **Connect** on the Dashboard.

### 2. Google Apps Script (GAS) Relay *(Serverless Emergency Mode)*
1. Open **Scripts Guide** in the app, copy the generated GAS code, and deploy it on [Google Apps Script](https://script.google.com/) as a **Web App** (`Execute as: Me`, `Who has access: Anyone`).
2. Add one `/exec` URL per Google account in **Servers** (multiple deployments on the same account share one quota).
3. Scan and apply a clean Google IP, connect the VPN, and install the local MITM CA certificate if HTTPS interception is enabled.
4. For Telegram in GAS mode, enable the **HTTP-to-MTProto Bridge** in settings and point Telegram's SOCKS5 proxy to `127.0.0.1:10808`.

> **Note on GAS limits:** Each request triggers an Apps Script execution (~1.8–5 s latency for Telegram messages). UDP, raw TCP, WebSocket, and gRPC are not supported over GAS; daily `UrlFetch` quotas apply per Google account.

### 3. Cloudflare Worker (WS + TGX)
1. Deploy [`tgx/worker-unified.js`](tgx/worker-unified.js) to Cloudflare Workers and set a strong `APP_SECRET`.
2. Add the Worker URL and secret in the app's **Servers** tab (optionally pair with a scanned Cloudflare Clean IP).

### 4. WireGuard Frame Obfuscation (`wg-shim`)
To bypass DPI fingerprinting on WireGuard, run `azarakhsh-core` in `wg-shim` mode alongside your WireGuard server:

```bash
# On the server (with WireGuard listening on 127.0.0.1:51820)
AZX_OBFS_KEY="your-long-random-secret-key" \
  ./azarakhsh -mode wg-shim -shim-listen :443 -shim-upstream 127.0.0.1:51820
```

In your client WireGuard config under `[Peer]`:

```ini
[Peer]
Endpoint = SERVER_IP:443
ObfsKey = your-long-random-secret-key
```

- Keys must be at least 16 characters with no spaces, `#`, or `;` (e.g., `openssl rand -base64 24`).
- Encryption keys rotate automatically every 6 hours using PBKDF2; ensure both client and server clocks are within ~6 hours.

## Project Structure

```text
.
├── app/                        # Android app (Kotlin, Jetpack Compose, Material 3)
│   ├── src/main/java/          # UI screens, VpnService, MITM CA, network & data layers
│   └── src/test/               # Android unit tests
├── azarakhsh-core/             # Native Go core (libazarakhsh.so)
│   ├── carrier/                # Fragment dialer & SplitHTTP transport
│   ├── dnstunnel/              # ARQ DNS tunnel engine, codecs, resolver balancer
│   ├── gas/                    # Multi-node GAS relay, batching, hedging, TG bridge
│   ├── router/                 # Suffix-trie domain router, DoH, FakeIP
│   ├── scanner/                # Clean-IP scanner
│   ├── socks/                  # Local SOCKS5 servers
│   ├── tgx/                    # Direct-to-Worker TGX tunnel client
│   ├── vless/                  # Xray-core runner, link parser, fragmentation
│   └── wg/                     # WireGuard userspace runner & frame obfuscation shim
├── tgx/                        # Unified Cloudflare Worker (worker-unified.js)
├── docs/                       # Technical notes & example configs
└── .github/workflows/          # GitHub Actions CI/CD (build.yml)
```

## Build from Source

### Prerequisites
- **Android Studio** (or Android SDK with `compileSdk 36`, `minSdk 24`, JDK 17+)
- **Go 1.25+** (to compile `libazarakhsh.so` for `arm64-v8a`)

### Steps

1. **Test & build the Go core**:
   ```bash
   cd azarakhsh-core
   go test ./... -count=1
   mkdir -p ../app/src/main/jniLibs/arm64-v8a
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -trimpath \
     -o ../app/src/main/jniLibs/arm64-v8a/libazarakhsh.so .
   ```
   *(To embed `dnstt-client`, run `./scripts/vendor-dnstt.sh` and add `-tags dnstt`.)*

2. **Build the Android APK**:
   ```bash
   cd ..
   ./gradlew assembleDebug
   ```
   GitHub Actions workflows in [`.github/workflows/build.yml`](.github/workflows/build.yml) automate Go testing, `libazarakhsh.so` compilation, Android unit tests, and release APK builds on every push and `v*` tag.

## Contributing & Security

- Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- To report a security issue, see [SECURITY.md](SECURITY.md).
- Release history is tracked in [CHANGELOG.md](CHANGELOG.md).

## Disclaimer

This software is provided for educational, research, and personal privacy purposes in accordance with applicable laws. Users are solely responsible for how they deploy and use this tool.

## License

Licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE).
