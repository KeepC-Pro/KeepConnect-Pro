# KeepConnect Pro (KpC Pro)

> **[نسخه فارسی مستندات (READMEfa.md)](READMEfa.md)**

![Platform](https://img.shields.io/badge/Platform-Android%208.0%2B%20(API%2026%2B)-3DDC84?style=flat-square&logo=android&logoColor=white)
![Kotlin](https://img.shields.io/badge/Kotlin-2.0.20-7F52FF?style=flat-square&logo=kotlin&logoColor=white)
![Jetpack Compose](https://img.shields.io/badge/UI-Jetpack%20Compose%203D-4285F4?style=flat-square&logo=jetpackcompose&logoColor=white)
![Cloudflare Worker](https://img.shields.io/badge/Backend-Cloudflare%20Workers%20(JS)-F38020?style=flat-square&logo=cloudflareworkers&logoColor=white)
![Cores](https://img.shields.io/badge/Native%20Cores-Go%20%7C%20Rust%20%7C%20C-00ADD8?style=flat-square)
![Version](https://img.shields.io/badge/Release-v1.0.14-8B5CF6?style=flat-square)
![License](https://img.shields.io/badge/License-GPLv3-blue?style=flat-square)

**KeepConnect Pro (KpC Pro)** is a next-generation multi-core anti-censorship VPN, proxy, and network diagnostics suite for Android, engineered with Jetpack Compose, custom 3D themes (`KeepTheme`), and built-in multi-protocol tunneling engines.

---

## Multi-Core Tunneling Architecture

KeepConnect Pro integrates multiple native engines and protocol bridges behind a unified VPN service:

| Engine / Protocol | Core Language | Capabilities |
|---|---|---|
| **Xray-core** | Go (`.aar`) | VLESS, VMess, Trojan, Reality, XHTTP, gRPC, WS, Fragment, Mux |
| **V2Fly Core (v5)** | Go (`.so`) | High-compatibility V2Ray v5 routing & transport stack |
| **Sing-box Hybrid** | Go (`.so`) | Hysteria2, TUIC, ShadowTLS, WireGuard, Reality |
| **Aether Engine** | Rust (`.so`) | Next-gen WARP / MASQUE / obfuscated UDP & IPv4/IPv6 transport |
| **AmneziaWG / WireGuard** | Go / Kotlin | Obfuscated WireGuard (`Jc/Jmin/Jmax/S1/S2/H1-H4`) local proxy |
| **OpenVPN** | Kotlin / Native | TCP/UDP `.ovpn` client with TLS/DPI evasion |
| **Tor + Lyrebird** | Go (`.so`) | Pluggable Transports (`obfs4`, `webtunnel`, `snowflake`) |
| **Psiphon Chain** | Go (`.so`) | Embedded Psiphon tunnel core with bundled server list |
| **DNS Tunnel & DPI Bypass** | Go / Kotlin | MasterDNS, StormDNS, DoH/DoT, TLS ClientHello fragmentation |
| **SSH Tunnel** | Kotlin (JSch) | Dynamic SOCKS5 SSH forwarding |

### Built-in Free VPN Integrations
- **Firefox VPN (Mozilla FPN)** — Live quota tracking, Fastly POP city resolution, HTTP/2 & HTTP/1.1 proxy bridge
- **Opera Free VPN** — RFC 2617 Digest auth, Anti-DPI TLS fragmentation, automatic DoH & fallback IP resolution
- **Riseup VPN** — Anti-DPI certificate bootstrap and cached gateway discovery

---

## Key Features

- **KeepTheme & 3D UI System**: Flagship `KeepTheme` featuring an animated Flower of Life sacred-geometry deck, sculpted 3D Settings (`Settings3DScreen`), interactive MTU slider & preset keycaps, and custom 3D toast notifications.
- **7-in-1 Pro Scanner Hub**:
  - Clean IPv4 / IPv6 Scanner (TLS & plain-HTTP ports, Custom CIDR, HTTPing & Colo detection, IPv6 download benchmark)
  - SNI Pro Scanner (Direct Reality certificate verification & Bug-Host TLS 1.3 + H2 probing)
  - Port & TLS/ECH Scanner, DNS Resolver Scanner, WARP Endpoint Scanner, and SpeedTest Pro
- **Network & Privacy Toolkit**: Per-App Split Tunneling, GeoIP/GeoSite Routing Rules, Wi-Fi Share HTTP/SOCKS5 Proxy Server, GPS Spoof utility, Quick Settings Tiles (VPN & DNS), and built-in KeepTerminal diagnostics.
- **Battery & Performance Engineered**: Background/screen-off GPU animation gating (`0` background Compose redraws), Doze-friendly 15s screen-off traffic monitor, async startup initialization, and instant protocol switching without orphaned engines.
- **Cloudflare Worker Backend** (`cloudflare-worker/`): Edge JavaScript worker (`worker.js`) for VIP/subscription distribution and HMAC-signed API endpoints.

---

## Tech Stack & Repository Structure

- **Kotlin & Jetpack Compose** (`app/src/main/java/`) — Core Android application, UI, protocol bridges, scanners
- **XML** (`app/src/main/res/`, `AndroidManifest.xml`) — Vector drawables, custom notification layouts, themes, network security config
- **JavaScript** (`cloudflare-worker/src/worker.js`) — Cloudflare Worker edge backend
- **PowerShell** (`publish_update.ps1`, `restore_keepconnectDev.ps1`) — Automated version bumping, signed APK building, SHA-256 manifest generation, and VPS deployment
- **YAML & Gradle Kotlin DSL** (`.github/workflows/android-ci.yml`, `*.gradle.kts`, `gradle/libs.versions.toml`) — CI/CD pipeline & dependency management

---

## Building Locally

### Prerequisites
- **Android Studio** (or Android SDK Platform 34 & Build-Tools `36.0.0`)
- **JDK 25** (configured via `gradle/gradle-daemon-jvm.properties`)
- **Gradle 9.5.1** (via `./gradlew`)

### Build Full Release APKs
```bash
./gradlew assembleRelease --no-configuration-cache
```
Output APKs are generated in `app/build/outputs/apk/release/`:
- `app-arm64-v8a-release.apk`
- `app-armeabi-v7a-release.apk`
- `app-universal-release.apk`

> **Release Signing & Private Endpoints:** Copy `local_private.properties.example` to `local_private.properties` (git-ignored) if you want custom Update/Push/Worker endpoints, and provide a local `keystore.properties` (git-ignored) or GitHub Actions Secrets (`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) for signed CI builds.

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for details.
