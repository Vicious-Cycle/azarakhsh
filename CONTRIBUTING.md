# Contributing to Azarakhsh

Contributions are welcome! Whether you are fixing a bug, improving protocol resilience, or refining the Android UI, please follow these guidelines.

## Project Layout

- `app/` — Android application (Kotlin, Jetpack Compose, Material 3, Room, DataStore, VpnService)
- `azarakhsh-core/` — Native Go core (`libazarakhsh.so`) implementing Xray/VLESS, GAS relay, WireGuard obfuscation, CF-TGX, DNS tunnel, smart router, and clean-IP scanner
- `tgx/` — Unified Cloudflare Worker (`worker-unified.js`) for WebSocket + TGX TCP session relaying
- `docs/` — Additional technical notes and example configurations

## Development Workflow

1. **Test the Go core** before opening a PR:
   ```bash
   cd azarakhsh-core
   go vet ./...
   go test ./... -count=1
   ```
2. **Build the native binary for Android (`arm64-v8a`)**:
   ```bash
   cd azarakhsh-core
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -trimpath \
     -o ../app/src/main/jniLibs/arm64-v8a/libazarakhsh.so .
   ```
3. **Run Android unit tests**:
   ```bash
   ./gradlew testDebugUnitTest
   ```
4. **Pull Requests**:
   - Keep PRs focused and well-scoped.
   - Do not include compiled `.apk`, `.so`, `.jks`, or personal server/script configs.
   - Update `CHANGELOG.md` if your change is user-facing.

## License

By contributing, you agree that your contributions will be licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE).
