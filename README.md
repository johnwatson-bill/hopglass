<p align="right">
  <strong>English</strong> | <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <img src="winres/icon.png" width="96" height="96" alt="HopGlass Logo" />
</p>

<h1 align="center">HopGlass</h1>

<p align="center">
  <strong>Cross-platform portable network diagnostics, Wi-Fi / Bluetooth LE airspace radar, and remote access suite (SSH / VNC / RDP) for Windows 10/11 and macOS 13+</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-10%2F11%20x64-0078D6?logo=windows&logoColor=white" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/macOS-13%2B%20Universal%20(M1--M4%20%2B%20Intel)-000000?logo=apple&logoColor=white" alt="macOS Universal" />
  <img src="https://img.shields.io/badge/Go-1.26%2B%20%2B%20Gio%20UI-00ADD8?logo=go&logoColor=white" alt="Go + Gio UI" />
  <img src="https://img.shields.io/badge/UI-EN%20%7C%20RU-6366F1" alt="Bilingual EN / RU" />
  <img src="https://img.shields.io/badge/License-MIT-22C55E" alt="MIT License" />
</p>

---

**HopGlass** combines 13 professional network tools in a single fast native macOS Sequoia-style desktop app (Dark & Light themes, GPU-accelerated D3D11 / Metal rendering, automatic OS language detection + live **Auto | RU | EN** switcher, zero Electron or browser runtimes).

- **Windows:** single standalone `HopGlass.exe` (~17 MB), runs immediately with no installer.
- **macOS:** Universal `HopGlass.app` / `.dmg` bundle (Apple Silicon M1–M4 + Intel in one binary).
- **Strict Source Interface Binding:** global adapter selector in the header lets you route diagnostic probes strictly through any chosen interface — Wi-Fi, Ethernet, WireGuard, OpenVPN, or corporate VPN.

---

## Interface Screenshots

### 1. Network Monitor, Public IP, Split-VPN & Router Detection
External IPv4/IPv6, geolocation, ASN/ISP, reverse DNS (PTR), Split-VPN detector, automatic router/gateway model discovery (UPnP / OUI / HTTP / ports), live Rx/Tx graphs, and active TCP/UDP connections with process names.

![Network & IP Monitor](docs/screenshots/01-monitor.png)

### 2. Visual Advanced MTR with Offline World Map
**ICMP** and **TCP SYN** tracing, interactive offline world map (Natural Earth 110m), batch GeoIP, fiber speed-of-light latency verification, automatic route diagnosis (distinguishing ICMP rate-limiting from real packet loss), 120-round live P95 timeline, Privacy Mode (hides home IP/location), and export to `TXT / CSV / JSON` or ready-to-send ISP report.

![Advanced MTR — Visual Route Map](docs/screenshots/02-mtr-map.png)

### 3. Live Wi-Fi (2.4 / 5 / 6 GHz) + Bluetooth LE Radar & Signal Finder
Native radio scanning (`wlanapi.dll` + WinRT BLE on Windows; `CoreWLAN` + `CoreLocation` + `CoreBluetooth` on macOS), RSSI-based distance estimation in meters, IEEE 802.11 Information Elements decoding (20–160 MHz channel width, WPA2/WPA3, WPS model, QBSS load, Open Drone ID), tracker (AirTag / SmartTag / Tile) and Evil Twin alerts, **Hot / Cold Signal Finder** with Geiger audio, channel advisor, and saved Wi-Fi profile manager.

![Wi-Fi & BLE Radar](docs/screenshots/03-wifi-radar.png)

### 4. Built-in Speedtest with Persistent History
Multi-threaded download/upload, ping, and jitter testing via **Yandex Internetometer** and **Cloudflare CDN**, recording the server-observed client IP and preserving history across restarts.

![Speedtest](docs/screenshots/04-speedtest.png)

### 5. DPI / Censorship & Block Diagnostics
Step-by-step reachability diagnostics for websites, IP addresses, and SSH: System DNS vs DNS-over-HTTPS (DoH), TCP probe, TLS handshake with real and neutral control SNI, 16 KB transfer threshold check, external global probes (`check-host.net`), and side-by-side adapter comparison (e.g. direct ISP vs VPN).

![DPI / Block Diagnostics](docs/screenshots/05-tspu.png)

### 6. Remote Access: SSH (VT100), VNC, Telnet & RDP
Built-in interactive SSH terminal (`xterm-256color`, mouse support for `htop`/`mc`/`vim`, PuTTY-style selection & right-click paste, multi-tab sessions, quick commands), automatic key pickup from **PuTTY Pageant** / **OpenSSH Agent** / `SSH_AUTH_SOCK`, `.ppk` (v2/v3) and `.pem` key support, built-in VNC & Telnet clients, and RDP launcher (`mstsc.exe` on Windows / **Windows App** on macOS). All saved credentials are encrypted with OS-native secret storage (**Windows DPAPI** / **macOS Keychain + AES-256-GCM**) and never stored in plaintext.

![Remote Access SSH / VNC / RDP](docs/screenshots/06-remote.png)

---

## All 13 HopGlass Tabs

| Section | Tab | Capabilities |
|---|---|---|
| **Monitoring** | **Network & IP** | Public IP, Split-VPN detector, router/gateway info, live Rx/Tx traffic graph, active TCP/UDP sockets & PIDs |
| **Monitoring** | **Speedtest** | Yandex Internetometer + Cloudflare CDN, live throughput chart, persistent history with observed IP |
| **Monitoring** | **Wi-Fi Analyzer** | 2.4/5/6 GHz spectrum, channel advisor, live Wi-Fi + BLE distance radar, Signal Finder, airspace log, saved Wi-Fi profiles |
| **Monitoring** | **Multi-Ping** | Parallel multi-host ping with live latency graph, jitter, and packet loss |
| **Diagnostics** | **Advanced MTR** | ICMP & TCP SYN tracing, offline world map, GeoIP, speed-of-light check, route auto-diagnosis, P95 timeline, ISP report |
| **Diagnostics** | **HTTP & TLS** | Redirect chain, timing breakdown (`DNS -> TCP -> TLS -> TTFB -> Transfer`), headers & response preview |
| **Diagnostics** | **SSL Checker** | Certificate & trust chain verification, SAN, expiry, OCSP, STARTTLS, TLS 1.0–1.3 protocol matrix |
| **Diagnostics** | **Ports & MTU** | Multi-threaded TCP port scanner and binary-search Path MTU Discovery with `DF` (Don't Fragment) flag |
| **Diagnostics** | **DPI / Block Check** | End-to-end DPI / censorship check (DNS/DoH, SNI, control SNI, 16 KB test, SSH banner, check-host.net) |
| **LAN Utilities** | **LAN & IP Scanner** | Subnet host discovery (ICMP + ARP + OUI vendor lookup), ARP table, and Wake-on-LAN |
| **LAN Utilities** | **DNS, WHOIS & Net** | DNS Lookup (`A/AAAA/MX/TXT/NS/CNAME`), universal WHOIS + RDAP (1500+ TLDs, IDN/Punycode), CIDR calculator, adapters & routes |
| **LAN Utilities** | **TCP Stack & DNS** | Safe TCP/IP optimization with automatic backup & 1-click rollback (`netsh` on Windows / `sysctl` on macOS), DNS benchmark, DNS switcher, Flush DNS/ARP/DHCP & `hosts` viewer |
| **Remote Access** | **SSH / VNC / RDP** | Built-in SSH terminal (VT100/`htop`), VNC, Telnet, RDP launcher, encrypted server profiles |

---

## Installation & Quick Start

Download a prebuilt binary from **[GitHub Releases](../../releases)** or **[update.pcheck.info](https://update.pcheck.info/)**:

### Windows 10 / 11 (x64)
1. Download `HopGlass-2.6.0-win64.exe`.
2. Run it directly — no installer required (Windows UAC prompts for administrator privileges needed for raw ICMP, TCP stack tuning, and Wi-Fi diagnostics).

### macOS 13+ (Universal: Apple Silicon M1–M4 + Intel)
1. Download `HopGlass-2.6.0-macos-universal.dmg`.
2. Open the `.dmg` and drag **HopGlass.app** into **Applications**.
3. **First launch (unsigned open-source build):** macOS Gatekeeper may warn about an unidentified developer — clear the quarantine attribute once in Terminal:
   ```bash
   xattr -cr /Applications/HopGlass.app
   ```
   *(or open System Settings -> Privacy & Security -> Open Anyway).*
4. **For Wi-Fi network names (SSID) and BLE radar on macOS 14/15:** allow *Location Services* and *Bluetooth* access for HopGlass when prompted (or in *System Settings -> Privacy & Security*).

---

## Security & Privacy

- Saved server passwords (SSH/RDP/VNC/Telnet) are **never stored in plaintext** — encrypted via **Windows DPAPI** on Windows and **macOS Keychain** (256-bit master key) + **AES-256-GCM** on macOS.
- Built-in updater uses strict **HTTPS (TLS 1.2+)** and verifies **SHA-256** checksums before saving any downloaded binary.
- Network stack optimization always saves a clean backup before the first change for 1-click rollback.
- Advanced MTR includes a built-in **Privacy Mode** toggle that masks your public IP and home location before sharing screenshots or ISP reports.

---

## Building from Source

Requires **Go 1.26+**.

### Windows (x64, `CGO_ENABLED=0`)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```
Output: `dist\HopGlass.exe` (single standalone binary with icon, UAC manifest, and embedded version metadata).

### macOS (Universal `arm64 + amd64`, requires Xcode Command Line Tools)
```bash
chmod +x ./scripts/build_macos.sh
./scripts/build_macos.sh
```
Output: `dist/HopGlass.app` and `dist/HopGlass-2.6.0-macos-universal.dmg`.

---

## License

Released under the [MIT](LICENSE) License.
