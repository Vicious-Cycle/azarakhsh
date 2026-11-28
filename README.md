<div align="center">

<img src="docs/banner.png" alt="Azarakhsh — multi-protocol Android proxy and censorship-circumvention client" width="100%">

<br>

[![Version](https://img.shields.io/badge/version-1.0.0-ff9a2e?style=flat-square)](CHANGELOG.md)
[![Android](https://img.shields.io/badge/Android-7.0%2B%20(API%2024)-3DDC84?style=flat-square&logo=android&logoColor=white)](app/build.gradle.kts)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](azarakhsh-core/go.mod)
[![Kotlin](https://img.shields.io/badge/Kotlin-Jetpack%20Compose-7F52FF?style=flat-square&logo=kotlin&logoColor=white)](app/)
[![License](https://img.shields.io/badge/license-GPLv3-blue?style=flat-square)](LICENSE)

**English** · [فارسی](README.fa.md)

[Overview](#overview) · [Features](#features) · [Protocols](#supported-protocols) · [Getting Started](#getting-started) · [Architecture](#architecture) · [Build](#build-from-source) · [Contributing](#contributing)

</div>

---

## Overview

**Azarakhsh** (آذرخش, *"lightning"*) is an open-source Android VPN and local SOCKS5 proxy client. The interface is built with **Kotlin and Jetpack Compose**; all networking runs in a custom **Go native core** (`azarakhsh-core`, shipped as `libazarakhsh.so`).

It is designed for two situations at once: fast everyday tunneling, and heavily restricted networks where conventional protocols are blocked. For that reason it bundles several independent transports and lets you fall back between them without leaving the app.

| | |
| :--- | :--- |
| **Platform** | Android 7.0+ (API 24) · `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86` |
| **UI languages** | English, Persian (فارسی) |
| **Core** | Go 1.25+, statically built, no CGO |
| **License** | GPLv3 |

## Features

- **Five transports in one app** — VLESS (Xray-core), Google Apps Script relay, WireGuard with obfuscation, Cloudflare Workers, and DNS tunneling.
- **Clean-IP scanner** — probes Google and Cloudflare edge addresses with separate TCP-connect and time-to-first-byte checks, scans neighboring ranges, and re-verifies previously fast IPs.
- **Smart routing** — a domain suffix-trie router with DoH and FakeIP sends domestic traffic directly and tunnels everything else.
- **Telegram resilience** — a built-in local SOCKS5 proxy (`127.0.0.1:10808`) with an adaptive HTTP-to-MTProto bridge for GAS mode, and direct obfuscated2 piping over Cloudflare TGX.
- **DPI evasion** — uTLS browser fingerprints, TLS/REALITY fragmentation, and WireGuard frame obfuscation with random padding and junk packets.
- **In-app browser** — a WebView with a custom request and WebSocket bridge (`AzBridge`) that supports Telegram Web and Google Sign-In over the tunnel.
- **Config management** — import `azarakhsh://`, `azarakhshbundle://` and `vless://` links from the clipboard, share sheet or QR/text, subscription import, and concurrent real-delay testing of whole batches.
- **Per-app proxy** — choose which installed apps go through the tunnel.
- **Diagnostics** — live latency and stability dashboard, per-protocol analytics, thermal-throttling protection, and sanitized log export.

## Supported Protocols

| Mode | Transports and security | Highlights |
| :--- | :--- | :--- |
| **VLESS** · `xray-core` | `TCP` `WS` `HTTPUpgrade` `gRPC` `XHTTP` · `TLS` `REALITY` `xtls-rprx-vision` | `leastPing` failover pool, Xray `Mux`, `FakeDNS`, TLS/REALITY fragmentation, Clean-IP override |
| **GAS Relay** · `gas` | HTTPS through Google Apps Script Web Apps (`/exec`) | Serverless multi-node balancing, quota cooldown, request batching and hedging, static caching, local MITM CA, Telegram HTTP-to-MTProto bridge |
| **WireGuard** · `wg` / `wg-shim` | UDP, optional AES-256-GCM frame obfuscation | 6-hour PBKDF2 key rotation, padding and junk packets, PMTUD, watchdog, SOCKS5 over WireGuard |
| **Cloudflare TGX** · `tgx` / `cf-ws` | WebSocket TCP tunnel and `/__tgx/` raw TCP session API | Unified Worker (`tgx/worker-unified.js`), direct Telegram obfuscated2 piping, optional Durable Objects |
| **DNS Tunnel** · `dnstunnel` / `dnstt` | Built-in ARQ DNS tunnel and embedded `dnstt-client` | Multi-resolver pool with scoring balancer, Base32 / Base36 / RawBase64 codecs, MTU probing, DoH over the tunnel |

## Getting Started

### Install

1. Download the APK that matches your device from the [Releases](../../releases) page. Most phones need `arm64-v8a`; older 32-bit phones need `armeabi-v7a`. If you are unsure, use the `universal` APK.
2. Install it on your device (you may need to allow installs from your browser or file manager).
3. Open the app, pick a mode below, and tap **Connect** on the dashboard.

### Choose a mode

<details open>
<summary><b>VLESS (Xray-core)</b> — fastest option for everyday use</summary>

<br>

1. Open the **Servers** tab and import your `vless://` link(s). Templates are in [`docs/examples/vless-configs.txt`](docs/examples/vless-configs.txt).
2. *(Optional)* Run the **Clean-IP Scanner** for Cloudflare when using CDN-backed WebSocket, HTTPUpgrade or XHTTP configs.
3. Tap **Connect** on the dashboard.

</details>

<details>
<summary><b>Google Apps Script relay</b> — serverless emergency mode</summary>

<br>

1. Open **Scripts Guide** in the app, copy the generated GAS code, and deploy it at [script.google.com](https://script.google.com/) as a **Web App** (`Execute as: Me`, `Who has access: Anyone`).
2. Add one `/exec` URL per Google account under **Servers**. Multiple deployments on the same account share a single quota.
3. Scan and apply a clean Google IP, connect, and install the local MITM CA certificate if HTTPS interception is enabled.
4. For Telegram, enable the **HTTP-to-MTProto Bridge** in settings and point Telegram's SOCKS5 proxy to `127.0.0.1:10808`.

> [!NOTE]
> Every request triggers an Apps Script execution, so expect roughly 1.8–5 s latency for Telegram messages. UDP, raw TCP, WebSocket and gRPC are not supported over GAS, and daily `UrlFetch` quotas apply per Google account.

</details>

<details>
<summary><b>Cloudflare Worker (WS + TGX)</b></summary>

<br>

1. Deploy [`tgx/worker-unified.js`](tgx/worker-unified.js) to Cloudflare Workers and set a strong `APP_SECRET`.
2. Add the Worker URL and secret under **Servers**. You can pair it with a scanned Cloudflare Clean IP.

</details>

<details>
<summary><b>WireGuard frame obfuscation (<code>wg-shim</code>)</b></summary>

<br>

To defeat DPI fingerprinting of WireGuard, run `azarakhsh-core` in `wg-shim` mode next to your WireGuard server:

```bash
# On the server, with WireGuard listening on 127.0.0.1:51820
AZX_OBFS_KEY="your-long-random-secret-key" \
  ./azarakhsh -mode wg-shim -shim-listen :443 -shim-upstream 127.0.0.1:51820
```

Then add the obfuscation key to the `[Peer]` section of your client config:

```ini
[Peer]
Endpoint = SERVER_IP:443
ObfsKey = your-long-random-secret-key
```

- Keys must be at least 16 characters and must not contain spaces, `#` or `;`. Generate one with `openssl rand -base64 24`.
- Encryption keys rotate every 6 hours using PBKDF2, so keep the client and server clocks within roughly 6 hours of each other.

</details>

## Architecture

```mermaid
flowchart TB
    subgraph APP["Android app · Kotlin / Jetpack Compose"]
        UI["Dashboard · Servers · Scripts Guide<br/>In-App Browser · Reports · Logs"]
    end

    UI -- "VpnService (TUN) / local SOCKS5" --> CORE

    subgraph CORE["azarakhsh-core · Go → libazarakhsh.so"]
        direction TB
        subgraph T["Transports"]
            direction LR
            V["VLESS<br/>Xray-core"]
            G["GAS<br/>Relay"]
            W["WireGuard<br/>+ Obfs"]
            C["CF-TGX<br/>Worker"]
            D["DNS<br/>Tunnel"]
        end
        R["Smart Router · suffix trie · DoH · FakeIP<br/>Clean-IP Scanner"]
        R --> T
    end
```

## Project Structure

```text
.
├── app/                    Android app (Kotlin, Jetpack Compose, Material 3)
│   ├── src/main/java/      UI screens, VpnService, MITM CA, network and data layers
│   └── src/test/           Android unit tests
├── azarakhsh-core/         Native Go core (libazarakhsh.so)
│   ├── carrier/            Fragment dialer and SplitHTTP transport
│   ├── dnstunnel/          ARQ DNS tunnel engine, codecs, resolver balancer
│   ├── gas/                Multi-node GAS relay: batching, hedging, Telegram bridge
│   ├── proto/              Frame protocol
│   ├── router/             Suffix-trie domain router, DoH, FakeIP
│   ├── scanner/            Clean-IP scanner
│   ├── server/             Server-side components
│   ├── socks/              Local SOCKS5 servers
│   ├── tgx/                Direct-to-Worker TGX tunnel client
│   ├── vless/              Xray-core runner, link parser, fragmentation
│   └── wg/                 WireGuard userspace runner and obfuscation shim
├── tgx/                    Unified Cloudflare Worker (worker-unified.js)
├── docs/                   Technical notes and example configs
└── .github/workflows/      CI/CD (build.yml)
```

## Build from Source

**Prerequisites**

- Android Studio, or the Android SDK with `compileSdk 36`, `minSdk 24` and JDK 17+
- Go 1.25+ to compile `libazarakhsh.so` for each target ABI

**1. Test and build the Go core**

```bash
cd azarakhsh-core
go test ./... -count=1

# arm64-v8a shown here; also build armeabi-v7a (GOARCH=arm GOARM=7),
# x86_64 (GOARCH=amd64) and x86 (GOARCH=386) the same way
mkdir -p ../app/src/main/jniLibs/arm64-v8a
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -trimpath \
  -o ../app/src/main/jniLibs/arm64-v8a/libazarakhsh.so .
```

To embed `dnstt-client`, run `./scripts/vendor-dnstt.sh` first and add `-tags dnstt` to the build command.

**2. Build the APK**

```bash
cd ..
./gradlew assembleDebug
```

The [`build.yml`](.github/workflows/build.yml) workflow automates Go vet and tests, `libazarakhsh.so` compilation for every ABI, Android unit tests, APK signing and verification only when a `v*` tag is pushed (or when started manually from the Actions tab); the tag run also publishes a GitHub Release with one signed APK per ABI plus a universal APK.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and keep keystores, real server endpoints, UUIDs and personal `/exec` URLs out of commits.

- Found a vulnerability? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- Release history lives in [CHANGELOG.md](CHANGELOG.md).

## Disclaimer

This software is provided for education, research and personal privacy, in accordance with applicable laws. You are solely responsible for how you deploy and use it.

## License

Azarakhsh is licensed under the [GNU General Public License v3.0](LICENSE).
