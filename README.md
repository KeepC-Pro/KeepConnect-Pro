<p align="center">
  <img src="docs/logo.png" alt="KeepConnect Pro Logo" width="128" />
</p>

<h1 align="center">KeepConnect Pro (KpC Pro)</h1>

<p align="center">
  <b>Next-generation multi-core anti-censorship VPN, proxy & network diagnostics suite for Android</b>
</p>

<p align="center">
  <a href="READMEfa.md"><b>نسخه فارسی مستندات (READMEfa.md)</b></a> •
  <a href="https://github.com/KeepC-Pro/KeepConnect-Pro/releases/latest"><b>Download Latest Release (APK)</b></a> •
  <a href="https://github.com/KeepC-Pro/KeepConnect-Pro/actions"><b>GitHub Actions CI</b></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Android%208.0%E2%80%9317%20(API%2026%2B)-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Platform" />
  <img src="https://img.shields.io/badge/Kotlin-2.0.20-7F52FF?style=flat-square&logo=kotlin&logoColor=white" alt="Kotlin" />
  <img src="https://img.shields.io/badge/UI-Jetpack%20Compose-4285F4?style=flat-square&logo=jetpackcompose&logoColor=white" alt="Compose" />
  <img src="https://img.shields.io/badge/Cores-Go%20%7C%20Rust%20%7C%20C%2B%2B-00ADD8?style=flat-square" alt="Native Cores" />
  <img src="https://img.shields.io/badge/Release-v1.1.3-2563EB?style=flat-square" alt="Version" />
  <img src="https://img.shields.io/badge/CI-GitHub%20Actions%20Signed-10B981?style=flat-square&logo=githubactions&logoColor=white" alt="CI" />
  <img src="https://img.shields.io/badge/License-GPLv3-blue?style=flat-square" alt="License" />
</p>

---

## App Preview

| Home & Flower of Life Deck | Psiphon & Cloudflare WARP Hub | 7-in-1 Pro Network Scanners | Sculpted Settings & Core Control |
| :---: | :---: | :---: | :---: |
| <img src="docs/screenshots/home.png" alt="Home Screen" width="210" /> | <img src="docs/screenshots/services.png" alt="Psiphon & Cloudflare WARP" width="210" /> | <img src="docs/screenshots/scanners.png" alt="Pro Scanners" width="210" /> | <img src="docs/screenshots/settings.png" alt="Settings" width="210" /> |

---

## Multi-Core Tunneling Architecture

KeepConnect Pro integrates multiple native engines and protocol bridges behind a unified Android `VpnService` with clean non-blocking TUN teardown (Android 14–17 verified):

| Engine / Protocol | Core Language | Capabilities |
|---|---|---|
| **Xray-core** | Go (`.aar`) | VLESS, VMess, Trojan, Reality, XHTTP, gRPC, WS, Fragment, Mux |
| **V2Fly Core (v5)** | Go (`.so`) | High-compatibility V2Ray v5 routing & transport stack |
| **Sing-box Hybrid** | Go (`.so`) | Hysteria2, TUIC, ShadowTLS, WireGuard, Reality |
| **Aether Engine** | Rust (`.so`) | Cloudflare WARP / MASQUE H2 & H3 QUIC, obfuscated UDP, IPv4/IPv6 |
| **Psiphon Core** | Go (`.so`) | Native `libpsiphon-tunnel-core.so` with RSA-signed offline server list & MASQUE chaining |
| **AmneziaWG / WireGuard** | Go / Kotlin | Obfuscated WireGuard (`Jc/Jmin/Jmax/S1/S2/H1-H4`) local proxy |
| **OpenVPN** | Kotlin / Native | TCP/UDP `.ovpn` client with TLS/DPI evasion |
| **Tor + Lyrebird** | Go (`.so`) | Pluggable Transports (`obfs4`, `webtunnel`, `snowflake`) & Moat bridge fetcher |
| **DNS Tunnel & DPI Bypass** | Go / Kotlin | MasterDNS, StormDNS, DoH/DoT, TLS ClientHello fragmentation |
| **SSH Tunnel** | Kotlin (JSch) | Dynamic SOCKS5 SSH forwarding (password & PEM key) |

### Built-in Free VPN Integrations
- **Psiphon Tunnel** — Native embedded Psiphon core with country selector, OSSH / Fronted-Meek / QUIC transports, offline RSA-verified server list, and MASQUE chaining
- **Cloudflare WARP & MASQUE** — One-tap free key registration, MASQUE HTTP/2, MASQUE HTTP/3 QUIC, WireGuard UDP, WARP-in-WARP, and built-in endpoint scanner
- **Firefox VPN (Mozilla FPN)** — Live quota tracking, Fastly POP city resolution, HTTP/2 & HTTP/1.1 proxy bridge
- **Riseup VPN** — Anti-DPI certificate bootstrap and cached gateway discovery

---

## Key Features

- **Modern Sculpted UI**: Sacred-geometry Flower of Life connect orb, refined Settings control center, interactive MTU slider & preset keycaps, Android Launcher App Shortcuts, and Quick Settings tiles.
- **DogLog Live Diagnostic Console**: Real-time core packet/handshake streaming, selectable line copy, and per-config live diagnostics.
- **7-in-1 Pro Scanner Suite**:
  - Clean IPv4 / IPv6 Scanner (11 CDN providers, up to 500 IPs, TLS & HTTPing, Colo detection)
  - WARP / MASQUE Endpoint Scanner (UDP, MASQUE H2 & H3 QUIC)
  - SNI Pro Scanner (120+ Reality/TLS 1.3 domains across 5 categories)
  - DNS Resolver Scanner (180+ DoH/DoT/UDP resolvers), Port & TLS/ECH Scanner (200 ports), BrowserLeaks Privacy Audit, and SpeedTest Pro
- **Android 14–17 Clean Disconnect**: Non-blocking TUN descriptor lifecycle, synchronous native core shutdown, `/proc/self/fd` TUN sweep, and clean network unbinding so domestic and banking apps immediately restore connectivity upon disconnect.
- **Automated GitHub Actions CI & Releases**: Signed multi-ABI (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`, `universal`) and F-Droid builds automatically compiled and published directly by GitHub Actions.

---

## Tech Stack & Repository Structure

- **Kotlin & Jetpack Compose** (`app/src/main/java/`) — Android app, sculpted UI, protocol bridges, scanners, `DogLog`
- **XML** (`app/src/main/res/`, `AndroidManifest.xml`) — Adaptive icons, launcher shortcuts, Quick Settings tiles, notifications
- **Go** (`native/go/`) — Multi-core JSON/VLESS config validator & Android ABI binary manifest verifier
- **Rust** (`native/rust/`) — Aether / WARP / MASQUE endpoint, obfuscation noise, and CLI argument validator
- **C++17** (`native/cpp/`) — Native Android TUN IPv4/IPv6 packet inspector, RFC 1071 checksum, DNS & TLS SNI parser
- **JavaScript** (`cloudflare-worker/src/worker.js`) — Cloudflare Worker edge backend

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for details.
