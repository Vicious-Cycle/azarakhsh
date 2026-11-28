# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in **Azarakhsh** (Android client, `azarakhsh-core`, or Cloudflare Worker scripts), please do **not** open a public GitHub issue with exploit details.

Instead:
1. Use GitHub's **Private Vulnerability Reporting** (Security Advisories) if enabled on the repository, or contact the maintainers privately.
2. Include a clear description of the issue, affected component/version, and steps to reproduce.
3. Allow reasonable time for a fix and coordinated disclosure before publishing details.

## Operational Security Notes for Contributors
- Never commit `.jks` / `.keystore` signing keys, `google-services.json`, `.env` files, real VLESS/WireGuard server endpoints, UUIDs, Reality private/public keys, or personal Google Apps Script `/exec` URLs.
- Use RFC 5737 documentation IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and placeholder UUIDs (`11111111-2222-4333-8444-555555555555`) in unit tests and examples.
