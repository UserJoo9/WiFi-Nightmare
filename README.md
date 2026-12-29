<div align="center">

# 🛰️ WiFi-Nightmare

### Wi-Fi security testing suite for Linux (x86_64, ARM64, ARMHF) and macOS

Test Wi-Fi networks from one terminal dashboard. Capture handshakes, run evil-twin
attacks, audit WPS, and crack hashes offline.

[![Version](https://img.shields.io/badge/version-3.0.6-blue.svg)](https://github.com/UserJoo9/WiFi-Nightmare/releases)
[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Build](https://github.com/UserJoo9/WiFi-Nightmare/actions/workflows/build-deb.yml/badge.svg)](https://github.com/UserJoo9/WiFi-Nightmare/actions/workflows/build-deb.yml)

</div>

> [!WARNING]
> Use this tool only on networks you own or have **written permission** to test.
> Testing other networks is illegal in most countries. See the [Legal Disclaimer](#legal-disclaimer).

## Quick start

```bash
# 1. Install WiFi-Nightmare (Linux)
curl -sSL https://userjoo9.github.io/WiFi-Nightmare/install.sh | sudo bash

# 2. Let the tool check and install all requirements
sudo wifi-nightmare install-deps

# 3. Run it (monitor mode turns on automatically)
sudo wifi-nightmare wlan0
```

The tool also checks requirements at every start. When something is missing, it
offers to install it for you (pip packages, `apt-get` / `brew` tools, `cloudflared`).

Run `iw dev` to find your wireless interface name.

## Install options

| Method | Command |
|--------|---------|
| **APT install (recommended)** | `curl -sSL https://userjoo9.github.io/WiFi-Nightmare/install.sh \| sudo bash` |
| **From source** | `git clone https://github.com/UserJoo9/WiFi-Nightmare.git && cd WiFi-Nightmare && pip install -e . && sudo wifi-nightmare install-deps` |
| **macOS** | `brew install aircrack-ng hcxtools hashcat && pip install wifi-nightmare && sudo wifi-nightmare install-deps` |

Update: `sudo apt update && sudo apt upgrade wifi-nightmare`
Uninstall: `sudo apt purge wifi-nightmare`

## Platform support

| Platform | Support |
|----------|---------|
| **Linux x86_64** | Full |
| **Linux ARM64 (aarch64)** | Full |
| **Linux ARMHF (armv7l)** | Full |
| **macOS Apple Silicon / Intel** | Partial: ESP32/ESP8266 attacks, `flash-esp`, offline cracking, hash conversion, session export, geo lookup |
| **Windows** | Not supported. Use WSL2 or a Linux VM |

**About macOS:** macOS does not allow monitor mode or frame injection. For native
radio attacks on a Mac, run WiFi-Nightmare in an ARM Linux VM (or on a Raspberry Pi)
and pass a USB Wi-Fi adapter to it. On macOS itself, use an ESP32/ESP8266 board or
the offline tools.

**About ARM Linux:** all features work the same as on x86_64. The `.deb` package is
`Architecture: all`, so the APT install works on ARM64 and ARMHF too.

## Usage

```bash
sudo wifi-nightmare install-deps                    # check and install requirements
sudo wifi-nightmare wlan0                           # run with a wireless adapter
sudo wifi-nightmare wlan0 /dev/ttyUSB0              # run with an ESP board
sudo wifi-nightmare flash-esp /dev/ttyUSB0 --board esp32
sudo wifi-nightmare flash-esp /dev/ttyUSB0 --board esp8266
```

1. Start the tool. The dashboard scans nearby networks and clients.
2. Pick a target by ID.
3. Pick an attack from the menu.
4. Captures are saved automatically to `wifi_db.json` and the `handshakes/` folder.

## Main features

- **Scan** 2.4 GHz and 5 GHz networks. Detects WPA3, PMF, hidden SSIDs, and WPS.
- **Capture** WPA/WPA2/WPA3 handshakes and clientless PMKID hashes.
- **Evict clients** with deauth, CSA, and 802.11v BTM, including PMF networks.
- **Evil Twin** with a captive portal for Android, iOS, Windows, and macOS.
- **WPA-Enterprise** fake AP with a RADIUS logger.
- **WPS attacks**: Pixie Dust, PBC sniffing, and default PIN lists.
- **More attacks**: Karma, beacon flood, WPA3 downgrade, deauth flood.
- **Crack** captured hashes with `aircrack-ng` or `hashcat`, or build a wordlist
  from the SSID name.
- **Dual adapters**: capture on one card and inject on the other.
- **ESP32 / ESP8266**: offload deauth and captive portal to a small board.

If an external tool is missing, most attacks fall back to a pure Python (Scapy) version.

## Requirements

- **System:** Linux (Kali, ParrotOS, Debian, Ubuntu) on x86_64, ARM64, or ARMHF.
  macOS works for ESP and offline features only.
- **Wireless adapter:** must support monitor mode and packet injection, for
  example Alfa AWUS036ACH (RTL8812AU) or TP-Link TL-WN722N v1 (AR9271).
  An external USB adapter is strongly recommended.
- **ESP board (optional):** NodeMCU ESP8266 or ESP32 with a CP2102 / CH340 USB chip.
- **Python packages:** `scapy==2.7.0`, `pyserial==3.5`, `PyYAML==6.0.3`,
  `esptool>=4.0`, and `rich` (recommended). `install-deps` installs all of them.
- **Tools:** `aircrack-ng`, `iw`, `hcxtools`, and others. `install-deps` checks
  and installs them.

## Configuration

Edit `wifi_nightmare/config.yaml` to change scan timing, attack timeouts, output
paths, and ESP settings. The defaults work for most users.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `Operation not permitted` | Run with `sudo` |
| Adapter not found at startup | Run `iw dev` and use the real interface name |
| Deauth has no effect | Check that your adapter can inject. Try a second adapter |
| Evil Twin AP fails with one card | Use two adapters, or use an ESP board |
| No networks in the scan | NetworkManager is stopped automatically. Try after a reboot |
| macOS: monitor mode not available | Use ESP hardware, or run on Linux |

More help: [`CLAUDE.md`](CLAUDE.md) has developer notes and the fix history.

## Legal Disclaimer

This software is for authorized security auditing, research, and education only.
You must follow all local, national, and international laws. Running these attacks
on any network without **explicit, written permission** is illegal. The author and
contributors accept no liability for misuse or damage. Use it only on networks you
own or are permitted to test.

## License

Released under the [Apache License 2.0](LICENSE).

<div align="center">

**WiFi-Nightmare** by [Youssef Alkhodary](https://github.com/UserJoo9)

</div>
