<div align="center">

# 🛰️ WiFi-Nightmare

### Advanced Wi-Fi Security Auditing, Multi-Vector Eviction & Penetration Testing Suite

Combines standard 802.11 attack vectors (monitor mode & packet injection) with an automated
multi-OS captive-portal engine, clientless hash harvesting, and optional **ESP32 / ESP8266**
hardware offload — all driven from a single Rich-powered terminal dashboard.

[![Version](https://img.shields.io/badge/version-3.0.5-blue.svg)](https://github.com/UserJoo9/WiFi-Nightmare/releases)
[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux-FCC624.svg?logo=linux&logoColor=black)](#-hardware--os-requirements)
[![Build](https://github.com/UserJoo9/WiFi-Nightmare/actions/workflows/build-deb.yml/badge.svg)](https://github.com/UserJoo9/WiFi-Nightmare/actions/workflows/build-deb.yml)
[![Status](https://img.shields.io/badge/status-production%2Fstable-success.svg)](#)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#-contributing)

</div>

> [!WARNING]
> **For authorized security auditing and education only.** Using these tools against networks you
> do not own or lack **explicit written permission** to test is illegal in most jurisdictions.
> See the [Legal Disclaimer](#-legal-disclaimer) before you run anything.

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Feature Highlights](#-feature-highlights)
- [Attack Matrix](#-attack-matrix)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Usage](#-usage)
- [Dual-Card Aggregation](#-dual-card-aggregation)
- [ESP32 / ESP8266 Hardware Offload](#-esp32--esp8266-hardware-offload)
- [Configuration](#-configuration)
- [Hardware & OS Requirements](#-hardware--os-requirements)
- [Dependencies](#-dependencies)
- [Build & Release System](#-build--release-system)
- [Project Layout](#-project-layout)
- [Troubleshooting](#-troubleshooting)
- [Contributing](#-contributing)
- [Legal Disclaimer](#-legal-disclaimer)
- [License](#-license)

---

## 🔍 Overview

**WiFi-Nightmare** is a Python-based 802.11 penetration-testing framework with a terminal UI. It
unifies reconnaissance, handshake capture, PMF-bypassing client eviction, rogue-AP / Evil-Twin
attacks, WPS exploitation, and offline cracking behind a single live dashboard, and gracefully
falls back to a pure-[Scapy](https://scapy.net/) engine whenever an external tool is missing.

| | |
|---|---|
| **Entry point** | `wifi_nightmare/main.py → entry_point()` (`WifiGTR` orchestrator) |
| **Run as** | `sudo wifi-nightmare <iface>` *(installed)* · `sudo python -m wifi_nightmare <iface>` *(dev)* |
| **Language** | Python 3.9+ |
| **Platform** | Linux (Kali · ParrotOS · Debian · Ubuntu) |
| **Packet engine** | Scapy (native) with `aircrack-ng` / `mdk4` acceleration when present |
| **Hardware offload** | Optional ESP32 / ESP8266 (deauth + captive portal) |

---

## ✨ Feature Highlights

- **🔭 Dual-Band Recon** — Live beacon scanner that channel-hops across 2.4 GHz (1–13) and 5 GHz
  (36/40/44/48/149/153/157/161), parsing SSID, BSSID, channel, encryption, WPS, client count, and
  RSSI with manufacturer OUI resolution. Detects **WPA3/SAE** (AKM `00:0F:AC:08`) and **PMF**
  (802.11w) directly from RSN capabilities, and decloaks hidden SSIDs.
- **🤝 Handshake Capture** — WPA/WPA2/WPA3 4-way EAPOL capture via `airodump-ng` with live client
  tracking and `aircrack-ng` verification, or via the native Scapy sniffer.
- **🔑 Clientless PMKID** — Harvests PMKID straight from the AP's EAPOL M1 (no connected clients,
  no deauth) and exports hashcat-ready `.hc22000` (mode 22000).
- **💥 Multi-Vector Eviction** — Bypasses **802.11w / PMF** by combining classic deauth/disassoc
  with **CSA** (Channel Switch Announcement, IE 37, carried in unprotected beacons) and **802.11v
  BTM** transition requests, with per-client intelligence.
- **🎭 Evil Twin (Software & Hardware)** — Full rogue AP (`hostapd` + DHCP + DNS + HTTP) with an
  automated captive portal that renders on **Android, iOS, Windows, and macOS**, or offloaded to an
  ESP board.
- **🏢 WPA-Enterprise Harvesting** — Rogue 802.1X AP with an embedded fake RADIUS server that
  captures PEAP/TTLS credentials and NT challenge/response hashes.
- **🔓 WPS Suite** — Pixie-Dust offline PIN recovery (E-S1/E-S2 nonces), Push-Button (PBC) sniffer,
  and algorithmic default-PIN generators (ComputePIN, D-Link, EasyBox) with 8th-digit checksum.
- **📡 Specialized Attacks** — Karma probe-response luring, high-rate Beacon flooding, and a
  WPA3→WPA2 transition **downgrade** attack.
- **🧠 Smart Wordlists** — SSID/MAC-aware candidate generation, ISP default patterns for Egypt/MENA
  carriers, and automatic `rockyou.txt` retrieval.
- **📊 Rich TUI Dashboard** — Real-time signal bars, color-coded security badges, client counters,
  and an event log.
- **🗺️ Geo-Location** — Resolves BSSIDs to physical coordinates and Google Maps links via WiGLE /
  OpenWiFi.
- **📁 Session Export** — Dumps full recon + attack datasets to JSON, CSV, and human-readable reports.
- **🛡️ Self-Healing Injector** — Automatically rebuilds monitor mode after an AP-mode attack tears
  it down, with a dead-interface circuit breaker to prevent error floods.

---

## 🎯 Attack Matrix

After selecting a target from the live scan, the following actions are available:

| # | Attack | Technique | Clients Needed |
|:-:|--------|-----------|:--------------:|
| 1 | **Capture Handshake (WPA2/3)** | `airodump-ng` + multi-vector deauth → `.cap` | Yes |
| 2 | **Reveal Hidden SSID** | Deauth clients, capture association/probe frames | Yes |
| 3 | **Multi-Vector Eviction** | Deauth + Disassoc + CSA (IE 37) + 802.11v BTM | No |
| 4 | **Passive Monitor (Stealth)** | Zero-transmission silent capture | — |
| 5 | **Generate Hashcat (hc22000)** | Convert captured pcap → hashcat m22000 | — |
| 6 | **Evil Twin (Hardware ESP)** | Rogue AP + captive portal offloaded to ESP | No |
| 7 | **Evil Twin (Software AP)** | Virtual AP (`hostapd` + `dnsmasq`) via VIF | No |
| 8 | **WPS Attack Suite** | Pixie Dust + PBC sniffer + default-PIN DB | No |
| 9 | **Crack Handshake** | Offline `aircrack-ng` dictionary attack | — |
| 10 | **WPA3 Downgrade** | Force WPA2 fallback via CSA beacons | Yes |
| 11 | **PMKID Attack (Clientless)** | Harvest PMKID from AP EAPOL M1 | **No** |
| 12 | **Karma Attack (Auto-Probe)** | Respond to probe requests to lure devices | No |
| 13 | **Beacon Flood** | High-frequency fake-AP beacon storm | No |
| 14 | **WPA-Enterprise Evil Twin** | Rogue 802.1X AP + fake RADIUS logger | No |
| 15 | **Smart Crack** | SSID-smart wordlist generator + rockyou | — |
| 16 | **Deauth Flood (Standalone)** | Continuous `mdk4 -B` / aireplay + Scapy multi-vector | No |

> [!NOTE]
> Every attack degrades gracefully: if `mdk4`, `aireplay-ng`, or `airbase-ng` are unavailable or
> crash, WiFi-Nightmare automatically falls back to its pure-Scapy implementation.

---

## 🏗️ Architecture

```text
                        sudo wifi-nightmare wlan0 [/dev/ttyUSB0]
                                      │
                                      ▼
                            WifiGTR  (main.py)
            ┌─────────────────────────┼─────────────────────────┐
            ▼                         ▼                         ▼
     enable_monitor_mode()     CardManager            NetworkScanner
       (utils.py)            (role assignment)        (dual-band hopper)
     airmon-ng / iw        single ◄──► dual-card      beacon / probe parse
            │                 sniffer + injector               │
            ▼                                                   ▼
  ┌───────────────────────── Attack Orchestration ─────────────────────────┐
  │                                                                         │
  │  BaseAttacker ──► AdvancedEviction          PMKIDAttack   KarmaAttack   │
  │  (deauth.py)      (Deauth+CSA+BTM, PMF)     BeaconFlood   WPAEnterprise │
  │       │                                     EvilTwin (SW/HW)            │
  │       ▼                                     WPS / PixieDust             │
  │  NetworkAttacker ──► sniffer_callback()                                 │
  │  (handshake.py)      EAPOL · PMKID · SSID reveal                        │
  └─────────────────────────────────────────────────────────────────────────┘
            │                                                   │
            ▼                                                   ▼
     DatabaseHandler (wifi_db.json)                 TUIDashboard (rich)
     SessionExporter (JSON/CSV/report)              GeoLocator (WiGLE)
```

**Key design invariants**

- `self.sniffer_interface` is used for all packet capture; `self.injector_interface` for all
  injection. In single-card mode both equal `self.interface`.
- The **eviction engine** sends CSA inside beacon frames specifically because beacons are *not*
  protected by PMF — PMF-hardened clients still honor the channel switch, disconnect, and
  re-associate (re-triggering the 4-way handshake).
- Monitor-mode lifecycle is owned centrally by `WifiGTR`; individual attacks never silently revert
  the shared radio to managed mode.

See [`CLAUDE.md`](CLAUDE.md) for the full developer reference (module-by-module workflows, class
APIs, and the complete fix history).

---

## 📦 Installation

### Option A — One-Line APT Install (recommended)

```bash
curl -sSL https://userjoo9.github.io/WiFi-Nightmare/install.sh | sudo bash
```

### Option B — Manual APT Repository

```bash
sudo apt update && sudo apt install -y curl
echo "deb [trusted=yes] https://userjoo9.github.io/WiFi-Nightmare stable main" \
  | sudo tee /etc/apt/sources.list.d/wifi-nightmare.list
sudo apt update && sudo apt install -y wifi-nightmare
```

### Option C — From Source (development)

```bash
git clone https://github.com/UserJoo9/WiFi-Nightmare.git
cd WiFi-Nightmare
pip install -e .
# optional external tooling:
sudo apt install -y aircrack-ng mdk4 reaver pixiewps hostapd dnsmasq hcxtools iw
sudo python -m wifi_nightmare wlan0
```

### Update / Uninstall

```bash
# update
sudo apt update && sudo apt upgrade wifi-nightmare

# uninstall
sudo apt purge wifi-nightmare
sudo rm -f /etc/apt/sources.list.d/wifi-nightmare.list
```

---

## 🚀 Usage

```bash
# Launch against a wireless interface (monitor mode is enabled automatically)
sudo wifi-nightmare wlan0

# Launch with optional ESP hardware acceleration
sudo wifi-nightmare wlan0 /dev/ttyUSB0

# Flash firmware to a connected ESP board
sudo wifi-nightmare flash-esp /dev/ttyUSB0 --board esp32
sudo wifi-nightmare flash-esp /dev/ttyUSB0 --board esp8266
```

> [!TIP]
> Run `iw dev` to find your wireless interface name. Monitor mode (via `airmon-ng`, with an `iw`
> fallback) is handled automatically at startup, and the card is restored to managed mode on exit.

**Typical workflow**

1. Launch → the live **Scan & Reconnaissance** dashboard discovers APs, clients, and encryption.
2. Select a target by its ID from the table.
3. Pick an attack from the [Attack Matrix](#-attack-matrix).
4. Captured handshakes/PMKID are saved automatically and tracked in `wifi_db.json`; crack them
   in-tool (options 9 / 15) or export the session (main menu) for offline work.

---

## 🔗 Dual-Card Aggregation

WiFi-Nightmare auto-detects multiple **physical** adapters (deduplicated by `phy#`, so a card and
its `*mon` sibling are never mistaken for two cards) and assigns dedicated roles:

| Mode | Sniffer | Injector | Benefit |
|------|---------|----------|---------|
| **Single card** | `wlan0mon` | `wlan0mon` | Standard operation |
| **Dual card** | card A (e.g. `wlan0mon`) | card B (e.g. `wlan1mon`) | Zero-loss capture **while** continuously injecting on a separate radio |

Every injection path re-tunes the injector to the target's channel per target, so deauth never
silently lands on the wrong channel.

---

## 🔌 ESP32 / ESP8266 Hardware Offload

An optional NodeMCU **ESP8266** or **ESP32** dev board (CP2102 / CH340 serial) can offload the deauth
and captive-portal workload from the host radio. Prebuilt firmware ships under
[`esp_firmware/`](esp_firmware/), and the PlatformIO sources live in
[`ESP32-DePortal2/`](ESP32-DePortal2/) and [`ESP8266-DePortal2/`](ESP8266-DePortal2/). Flash with the
built-in `flash-esp` subcommand (powered by `esptool`).

---

## ⚙️ Configuration

Runtime behavior is controlled by [`wifi_nightmare/config.yaml`](wifi_nightmare/config.yaml):

```yaml
scanning:
  channel_hop_interval: 0.5    # seconds between channel hops
  timeout: 60

attacks:
  deauth_packets: 50
  handshake_timeout: 120
  pmkid_timeout: 30

pixie_dust:
  timeout: 120
  verbose: true

database:
  path: "./wifi_db.json"
  auto_backup: true
  backup_count: 5

esp32:
  baudrate: 115200
  timeout: 10

output:
  cracked_passwords: "./cracked.txt"
  handshakes_dir: "handshakes"
  log_file: "logs/wifinightmare.log"
```

---

## 🖥️ Hardware & OS Requirements

- **OS:** Linux — Kali, ParrotOS, Debian, or Ubuntu.
- **Wireless adapter:** must support **monitor mode** and **packet injection**. Recommended chipsets:
  - **RTL8812AU** — e.g. Alfa AWUS036ACH (dual-band)
  - **AR9271** — e.g. TP-Link TL-WN722N **v1** (ath9k_htc)
  - **MT7612U** — dual-band
  - *Built-in laptop cards usually cannot inject; an external USB adapter is strongly recommended.*
- **(Optional) ESP board:** NodeMCU ESP8266 or ESP32 with a CP2102 / CH340 USB-serial bridge.

> [!NOTE]
> Some adapters (e.g. AR9271 / ath9k_htc) cannot run **AP + monitor concurrently**. On such cards,
> single-card Software Evil Twin runs the fake AP + captive portal without integrated deauth — use a
> second adapter or the standalone Deauth Flood option for simultaneous eviction.

---

## 🧩 Dependencies

**Python (installed automatically):**
`scapy==2.7.0` · `pyserial==3.5` · `PyYAML==6.0.3` · `esptool>=4.0` · *(recommended)* `rich`

**External tools** — all probed at runtime with `shutil.which()`; missing ones fall back to Scapy:

| Tool | Role | Fallback |
|------|------|----------|
| `airmon-ng` | Monitor mode (primary) | `iw dev set type monitor` |
| `airodump-ng` | Handshake capture (option 1) | — |
| `aircrack-ng` | Handshake verification / cracking | Scapy EAPOL heuristic |
| `aireplay-ng` / `mdk4` | Deauth acceleration | Scapy `AdvancedEviction` |
| `hostapd` + `dnsmasq` | Evil Twin / WPA-Enterprise AP | — |
| `reaver` / `pixiewps` | WPS brute-force / Pixie Dust | — |
| `airbase-ng` | Karma (native) | Pure-Scapy Karma engine |
| `hashcat` | GPU cracking (m22000) | `aircrack-ng` |
| `hcxtools` | PMKID / hash conversion | — |
| `iw` · `rfkill` | Interface / radio control | silently skipped |

---

## 🛠️ Build & Release System

Releases are built by [GitHub Actions](.github/workflows/build-deb.yml) on every `v*` tag:

1. `dpkg-buildpackage` builds the `.deb` — **version comes from `debian/changelog`**.
2. A GitHub Release is created with notes parsed from the matching `## [vX.Y.Z]` section of
   [`CHANGELOG.md`](CHANGELOG.md).
3. The `.deb` is uploaded as a release asset.
4. The APT repository on the `gh-pages` branch is regenerated.

```bash
# Cutting a release (update debian/changelog to match first!)
git add -A
git commit -m "fix: describe changes"
git tag v3.0.X
git push origin main
git push origin v3.0.X
```

> [!IMPORTANT]
> Every version bump **must** update `debian/changelog` to match, or the `.deb` will carry the wrong
> version number.

---

## 🗂️ Project Layout

```text
wifi_nightmare/
├── main.py              # WifiGTR orchestrator — menus & attack dispatch
├── config.py            # YAML loader, path constants, color codes
├── utils.py             # enable_monitor_mode(), restore_managed_mode(), run_command()
├── card_manager.py      # CardManager — dual-adapter role assignment (phy dedup)
├── scanner.py           # NetworkScanner (beacon scan) + ClientMonitor
├── deauth.py            # BaseAttacker — aggressive deauth loop
├── eviction.py          # AdvancedEviction — Deauth + CSA + 802.11v BTM
├── handshake.py         # NetworkAttacker — reveal / passive / deauth / pmkid
├── capture_native.py    # capture_handshake() — airodump-ng + deauth → .cap
├── pmkid_attack.py      # PMKIDAttack — clientless WPA2 hash → .hc22000
├── karma_attack.py      # KarmaAttack — probe-response luring
├── beacon_flood.py      # BeaconFlood — fake beacon storm
├── radius_fake.py       # WPAEnterpriseEvil — rogue hostapd + fake RADIUS
├── evil_twin_software.py# SoftwareEvilTwin — rogue AP + captive portal
├── eviltwin.py          # EvilTwinAttack — ESP-driven evil twin
├── wordlist_manager.py  # Smart wordlist selection / rockyou download
├── wps_suite.py         # WPS attacks (reaver / PBC / known-PINs)
├── pixie_dust.py        # PixieDust offline WPS PIN attack
├── geo_lookup.py        # GeoLocator — WiGLE API + GPS
├── session_export.py    # SessionExporter — JSON / CSV / report
├── database.py          # DatabaseHandler — wifi_db.json
├── esp_driver.py        # ESP32/ESP8266 serial deauth driver
├── flash_esp.py         # flash-esp subcommand (esptool)
├── vif_check.py         # Virtual-interface capability probe
├── dep_check.py         # Runtime dependency checker
├── ui.py / tui_dashboard.py  # Terminal UI + live Rich dashboard
├── vendors.py           # MAC vendor (OUI) lookup
├── portals.py           # Captive-portal templates
└── config.yaml          # Default configuration
```

---

## 🧯 Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `Operation not permitted` on inject | Not running as root | Prefix with `sudo` |
| Adapter "missing" at startup | Wrong interface name | Run `iw dev`; pass the real name |
| Deauth seems to do nothing | Card can't inject / wrong channel | Use a supported chipset; try a 2nd adapter |
| Evil Twin AP won't start (1 card) | Adapter can't do AP + monitor | Use 2 adapters, or ESP offload |
| No networks in scan | NetworkManager interfering | It is stopped automatically; re-run after a clean boot |
| Injection errors after Evil Twin | Monitor VIF torn down | Handled automatically by the self-healing injector |

---

## 🤝 Contributing

Issues and pull requests are welcome. Please read [`CLAUDE.md`](CLAUDE.md) first — it documents the
architecture, the dual-card invariants, and the full bug-fix history so you don't re-analyze from
scratch. When fixing a bug, append it to the fix history with **symptom → root cause → fix**.

---

## ⚖️ Legal Disclaimer

This software is provided **solely for authorized network security auditing, research, and
education**. You are responsible for complying with all applicable local, national, and
international laws. Running these attacks against any network or device for which you do not have
**explicit, written authorization** is illegal and unethical. The author and contributors accept
**no liability** for misuse or for any damage caused by this software. **Use it only on networks you
own or are explicitly permitted to test.**

---

## 📄 License

Released under the **[Apache License 2.0](LICENSE)**.

<div align="center">

**WiFi-Nightmare** · by [Youssef Alkhodary](https://github.com/UserJoo9) · ⭐ it if it helped.

</div>
