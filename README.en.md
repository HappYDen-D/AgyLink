<div align="center">

<a href="https://github.com/HappYDen-D/AgyLink/releases/latest">
  <img src="assets/github/banner.png" alt="AgyLink — Route Switchboard for Antigravity" width="100%" />
</a>

<br />

<p>
  <a href="README.md">🇷🇺 Русский</a> &nbsp;·&nbsp; <b>🇬🇧 English</b>
</p>

<p>
  <a href="https://github.com/HappYDen-D/AgyLink/releases/latest"><img src="https://img.shields.io/github/v/release/HappYDen-D/AgyLink?style=for-the-badge&color=20df9f&labelColor=10141b&label=RELEASE" alt="Release" /></a>
  <a href="https://github.com/HappYDen-D/AgyLink/releases"><img src="https://img.shields.io/github/downloads/HappYDen-D/AgyLink/total?style=for-the-badge&color=38bdf8&labelColor=10141b&label=DOWNLOADS" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-e11d48?style=for-the-badge&labelColor=10141b&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Windows-x64-cbd5e1?style=for-the-badge&labelColor=10141b&logo=windows&logoColor=white" alt="Windows x64" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/HappYDen-D/AgyLink?style=for-the-badge&color=20df9f&labelColor=10141b" alt="MIT License" /></a>
</p>

<h3>
  One-click selective router &amp; eligibility patcher for Antigravity on Windows — no system VPN required.
</h3>

<p>
  Native <b>Rust</b> desktop utility (<code>egui / glow</code> + system tray) that resolves both regional blocks in <b>Antigravity</b> (CLI 1.6.0, Manager, IDE, VS Code Extension)<br />
  — no admin privileges, no paid VPS required, and zero MITM root certificates.
</p>

<p>
  <a href="https://github.com/HappYDen-D/AgyLink/releases/latest/download/agy-link.exe">
    <img src="https://img.shields.io/badge/%E2%AC%87%20DOWNLOAD%20AGY--LINK.EXE%20(v0.2.0)-20df9f?style=for-the-badge&labelColor=0a0d12" alt="Download agy-link.exe" height="36" />
  </a>
</p>

</div>

---

## 🎯 What AgyLink Solves

| Issue | Symptom in Antigravity | How AgyLink Fixes It |
| :--- | :--- | :--- |
| **1. Local Eligibility Gate** | `Your current account is not eligible for Antigravity, because it is not currently available in your location` | Safe, uniqueness-verified x64 binary patches (`agy.exe` **CLI 1.6.0** — both `handleAuthResult.func1` and `checkConsumerPlanEligibility`, `language_server.exe`, `main.js`) scanned strictly inside executable PE sections, with verified `.agybak` backup and one-click restore. |
| **2. API Region Rejection (`403`)** | `FAILED_PRECONDITION: User location is not supported` | Selective local HTTP `CONNECT` proxy (`127.0.0.1:53129`) + reversible `https_proxy` → `AG_LS_PROXY` scoping inside Antigravity binaries. Only **5 Google AI domains** are routed; Google OAuth, browsers, `git`, and the rest of Windows stay strictly `DIRECT`. |

---

## ⚡ 4-Tier Failover Architecture

```mermaid
flowchart LR
    APP["Antigravity / agy CLI<br/>(AG_LS_PROXY)"] --> PROXY["AgyLink Local Proxy<br/>127.0.0.1:53129"]

    PROXY -->|"OAuth / GitHub / MCP / everything else"| DIRECT["DIRECT"]
    PROXY -->|"5 Google AI domains"| DIAL["GateDialer + TLS ClientHello Replay<br/>(Zero MITM · up to 4 attempts)"]

    DIAL --> T1["Tier 1 · Custom Upstreams<br/>http / https / socks5h / socks4a / sni"]
    T1 -.->|"if unset or failed"| T2["Tier 2 · 24 SmartDNS / SNI Nodes<br/>DoH · DoT · UDP · [4/4] per-host verified"]
    T2 -.->|"if blocked"| T3["Tier 3 · Local VPN Auto-Detect<br/>20 ports (v2rayN / Hiddify / Clash / WARP / Tor)"]
    T3 -.->|"if no VPN"| T4["Tier 4 · Emergency Multi-Port Proxies<br/>Google-TLS verified HTTP / SOCKS5 / SOCKS4a"]
```

---

## ✨ Highlights

- **24 Built-in SmartDNS / SNI Nodes (`[4/4]` Per-Host Scored):** concurrently probes `cloudcode-pa`, `daily-cloudcode-pa`, `aicode`, and `generativelanguage` with genuine Google TLS + HTTP verification and negative per-host caching so partial/broken nodes never receive unsupported domains.
- **Transparent TLS `ClientHello` Replay (Zero MITM):** if an upstream drops a handshake (`EOF`/RST, `ServerHello` timeout, or TLS Alert `0x15 0x03`), AgyLink silently sidelines it and replays the exact raw `ClientHello` to the next healthy node (up to 4 attempts).
- **Happy Eyeballs (`1.2s`) & Optional Anti-DPI Fragmentation:** races backups if the primary node stalls on DPI/TSPU, plus optional userspace `ClientHello` splitting (`2 + 3 + rest`).
- **Update Watchdog & Direct Launch:** detects Antigravity auto-updates even while minimized to tray, and provides a **▶ Antigravity** button that spawns `Antigravity.exe` with `AG_LS_PROXY` directly (bypassing Windows 11 Explorer env caching).
- **Route Switchboard UI + 10 Agy Companion Poses:** matte 2-column dashboard with segmented health bars, 2×2 client cards, KPI tiles, and a one-click minimalist toggle (`★ / ◎`).

<div align="center">
  <img src="assets/github/mascot_strip.png" alt="AgyLink Mascot States" width="100%" />
</div>

---

## 🚀 Quick Start

1. Download standalone **[agy-link.exe](https://github.com/HappYDen-D/AgyLink/releases/latest/download/agy-link.exe)** (no installer, no admin rights).
2. Run `agy-link.exe` and click **⚡ ВКЛЮЧИТЬ** (Enable).
3. Launch Antigravity via **▶ Antigravity** in the top bar (or open a new terminal for `agy`).

### CLI Utilities

```powershell
.\agy-link.exe --check              # Inspect local clients + probe all 24 SmartDNS & local VPN ports
.\agy-link.exe --check --emergency  # Same + harvest & verify Tier-4 multi-port public proxies
.\agy-link.exe --run -- agy         # Scoped one-shot run via ephemeral local proxy (no disk patch)
```

### Build from Source

```powershell
git clone https://github.com/HappYDen-D/AgyLink.git
cd AgyLink
cargo test
cargo build --release
```

---

<div align="center">
  <sub>Built in Rust · Licensed under <a href="LICENSE">MIT</a></sub>
</div>
