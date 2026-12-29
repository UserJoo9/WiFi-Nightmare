# Changelog

## [3.0.6] - 2026-12-29 — Cross-Platform Support (macOS + ARM Linux) + install-deps

Platform and CPU support patch. Adds macOS support for the features that do
not need native Wi-Fi monitor mode, makes the package installable on ARM
Linux (ARM64 / ARMHF), and adds a one-shot `install-deps` subcommand.

### New features

- **macOS support (Apple Silicon and Intel).** Works on macOS: ESP32/ESP8266
  hardware attacks, `flash-esp`, offline DB and cracking, hash conversion,
  session export and geo lookup. Native monitor mode and frame injection
  stay Linux-only; the tool says so at startup.
- **ARM Linux support (ARM64 and ARMHF).** The `.deb` is `Architecture: all`;
  the APT repository now publishes `Packages` for `amd64`, `arm64`, `armhf`
  and `all`. `install.sh` checks for Linux, reports the CPU architecture, and
  points macOS users to Homebrew + pip.
- **New `platform_support` module** — OS/CPU detection, wireless interface
  discovery (`iw` on Linux, `networksetup` on macOS), package names and
  install hints for `apt-get` / `brew`, and cloudflared release asset
  selection (`linux-amd64`, `linux-arm64`, `linux-arm`, `darwin-amd64.tgz`,
  `darwin-arm64.tgz`; macOS tarballs are extracted to the binary).
- **New `wifi-nightmare install-deps` subcommand** (also `--install-deps`,
  `--install`). Checks and installs every requirement (pip packages, system
  tools, cloudflared). It runs before the heavy imports, so it also works on
  a fresh system without scapy or pyserial.
- **Dependency installer rework** (`dep_check.py`) — OS-aware install flow
  with prompts, `sudo` handling, and progress output.
- Console entry point is now `wifi_nightmare.__main__:main`; the platform
  check runs before other imports. Other operating systems are rejected with
  a clean message.
- README rewritten for the new install paths; CLAUDE.md updated.

### Bug fixes

- `install-deps` on an unsupported OS now exits with a clear message instead
  of continuing.
- Python packages installed by `install-deps` (for example scapy) can now be
  imported in the same run (import caches are invalidated after pip).
- cloudflared download always used a Linux amd64 asset; it now picks the
  correct asset for the OS and CPU.

## [3.0.5] - 2026-12-04 — Code-Review Hardening Pass (post-Evil-Twin attacks, startup, PMKID records)

Fixes found during a full static review and import audit of every menu
option. These are code-level robustness fixes; unlike 3.0.4 they have not
yet been re-confirmed on hardware.

### Bug fixes

- **PMKID, Karma, Beacon Flood and all WPS/Pixie Dust sub-modes silently
  failed after a Software Evil Twin or WPA-Enterprise run.** Those attacks
  switch the single card to AP/managed mode and tear down the monitor VIF;
  the four attacks above kept injecting/sniffing on the now-dead monitor
  interface and failed with "No such device". They now call the existing
  `_ensure_injector_ready()` self-heal first — the same guard already used by
  Deauth Flood, Multi-Vector Eviction and the handshake/reveal/passive path —
  which rebuilds monitor mode before injecting. No-op when the interface is
  already healthy, so the normal flow is unchanged (Bug 24).
- **NameError on non-Linux startup** — `entry_point()` referenced `APP_NAME`
  without importing it, so running on a non-Linux OS raised a traceback
  instead of the intended clean "requires Linux" message (Bug 25).
- **PMKID recorded a truncated hashcat line as the capture filename** in the
  database instead of the real saved `.hc22000` path, so the Crack and Evil
  Twin "existing capture" checks could not find the file. It now stores the
  actual path.
- **handshake.py** now defines `Raw = None` in the scapy-missing fallback to
  avoid a latent NameError when scapy is not installed.

### Review coverage

Every menu option was re-reviewed (Handshake, Reveal, Passive, Multi-Vector
Eviction, WPA3 Downgrade, PMKID, Karma, Beacon Flood, WPS/Pixie Dust,
WPA-Enterprise, Evil Twin, Crack, Smart Crack, Gen Hash, Deauth Flood).
mdk4/aireplay flags verified correct at all call sites (`-B` for mdk4, `-b`
only for mdk3). All 32 modules pass a clean import + static-analysis run.

## [3.0.4] - 2026-10-28 — Live-Hardware Fix Pass (Deauth, Evil Twin, Beacon) + Standalone Deauth Flood

Every fix in this release was reproduced and confirmed on real hardware
(Kali Linux, single TP-Link WN722N v1 / AR9271 adapter) during live testing,
unlike the previous [UNTESTED] 3.0.3 release.

### Bug fixes (CONFIRMED on real hardware)

- **Beacon Flood always failed instantly** — mdk4's `-a` (auto-SSID) flag is
  mutually exclusive with `-n`/`-f`/`-v`; the tool was combining them, causing
  mdk4 to exit immediately on every run (Bug 18)
- **Deauth was weak/unreliable** — the mdk4 path used the mdk3-era
  `-b <blacklist file>` mode, which only reacts to observed traffic, instead
  of `-B <BSSID>` direct/active AP targeting. All mdk4 deauth call sites
  (standalone broadcast deauth, Software Evil Twin's integrated deauth
  thread) now use `-B` (Bug 19)
- **Software Evil Twin could crash the entire program** — an uncaught
  `TimeoutExpired` from a stale phy-detection chain brought down the whole
  session. Fixed the root cause AND wrapped every menu action in
  `scan_workflow()` in a try/except, so no single attack can ever take the
  whole program down again (Bug 20)
- **Software Evil Twin single-card AP creation always failed** — the phy was
  being detected *after* the only interface was already deleted during
  teardown, leaving nothing to detect. Phy detection now happens before
  teardown, with a re-detect safety net after (Bug 21)
- **Software Evil Twin AP vif creation used the wrong `iw` interface type**
  for ath9k_htc-class cards (`type ap`, which needs a management daemon and
  fails outright) — now tries `managed` first (airgeddon-style, paired with
  hostapd) before falling back to `__ap`. Cards that genuinely can't run
  AP + monitor concurrently (confirmed via `iw phy info`) now get a clear
  "AP only - No Deauth (1 card)" label instead of a failure (Bug 22)
- **Injection error-flood after Evil Twin** — once an Evil Twin attack tore
  down the monitor interface, every later deauth/injection attempt spammed
  "No such device" / "Network is down" errors hundreds of times per second
  with no rate limiting. Added a dead-interface circuit breaker to the
  injection engine and a self-healing `_ensure_injector_ready()` check before
  every injection path (standalone deauth, multi-vector eviction, general
  attacks, post-Evil-Twin) that restores monitor mode automatically (Bug 23)

### New feature

- **Standalone "Deauth Flood" menu option** — runs continuous deauth on its
  own (previously only bundled inside other attacks), using mdk4 `-B` /
  aireplay-ng as a background process plus Scapy multi-vector bursts
  (broadcast + per-client targeted deauth/disassoc/CSA) against every client
  discovered live on the sniffer interface. Shows a live, redrawing table of
  connected client MACs (privacy-masked), OUI vendor, and per-client packet
  count so you can visually confirm the attack is landing, with a final
  summary on Ctrl+C

### UX improvements

- Scan results and the saved-network database now number entries starting
  from 1 instead of 0
- Menu option number brackets (`[N]`) are now a single, uniform green across
  every menu, instead of varying by item status
- Removed the stale hardcoded "WiFi-Nightmare v3.0.0" title from the live
  Rich dashboard panel — the version number is now shown in the main menu
  banner only

## [3.0.3] - 2026-10-22 — Deep-Scan Bug-Fix Pass (Startup, Evil Twin, Deauth) [UNTESTED]

This release has NOT been tested on real hardware yet. It bundles every fix
found in deep-scan passes 4-7 (Bugs 9-17), all code-reviewed and logically
verified, but none of them have been run against a live adapter/AP yet.
Treat it as a release candidate, not a confirmed-working build.

### Bug fixes

**Startup / adapter detection**
- Adapter-existence check silently accepted an unrelated, unrequested
  wireless card (hardcoded `wlan0`/`wlan0mon`/`mon0` fallback) instead of
  reporting that the requested antenna was missing or unplugged (Bug 9)
- Dual-card: monitor-mode "already enabled?" check could falsely match a
  leftover `wlan0mon` from the first card while preparing the second card,
  silently collapsing sniffer and injector onto the same physical adapter (Bug 9)

**Evil Twin interface-corruption disasters**
- Handshake capture forgot previously-seen clients between deauth bursts,
  shrinking the target list and the on-screen client count (Bug 10)
- ESP-driven Evil Twin attack silently reverted the shared injector card to
  managed mode when it finished, breaking every later deauth/injection in
  the same run until the program was restarted (Bug 11)
- Software Evil Twin silently restored the primary radio to managed mode
  AND restarted NetworkManager when it finished, breaking every later
  scan/attack in the same run (Bug 12)
- WPA-Enterprise Evil Twin now checks the interface is in managed mode
  (and fixes it if not) before starting hostapd, instead of failing silently

**Native-tool silent failures**
- Karma Attack: airbase-ng crashing instantly was reported as a successful
  finished attack, and never fell back to the working Scapy engine (Bug 13)
- Beacon Flood: mdk4/mdk3 crashing instantly had the identical bug (Bug 14)

**Deauth channel-sync audit (full review of every deauth-using option)**
- WPA3 Downgrade sent its CSA eviction burst with no channel lock on the
  injector card at all (Bug 15)
- Mass Attack only re-tuned the sniffer card per target, not the injector
  actually doing the deauth — every target after the first in a batch got
  deauth on the wrong channel in dual-card mode (Bug 16)
- `run_attack()` — the Reveal/Passive deauth path, the most heavily used
  deauth feature in the tool — never synced the injector's channel except
  for handshake-capture mode; Reveal's deauth was a silent no-op in
  dual-card setups whenever the injector was left on a different channel (Bug 17)

## [3.0.2] - 2026-10-19 — Dual-Card Interface Bug-Fix Pass

### Bug fixes
- **Dual-card: mass attack sniffed on injector card instead of sniffer (Bug 7)** — `run_scanner_process()` and `run_mass_attack()` were passing `self.interface` to `sniff()` in dual-card mode, which pointed to the primary injector card rather than the dedicated sniffer; moved to `self.sniffer_interface` for packet capture and `self.injector_interface` for `NetworkAttacker` injection
- **Dual-card: WPS attack workflow used wrong interface on all 4 paths (Bug 6)** — `run_pixie_dust_workflow()` used `self.interface` for `WPSPbcSniffer`, `iw set channel`, `reaver -i`, and `PixieDustAttack`; corrected to `sniffer_interface` for sniffing and `injector_interface` for injection/channel control
- **Dual-card: Evil Twin deauth ran on sniffer card (Bug 8)** — `run_eviltwin_workflow()` passed `interface=self.interface` (= wlan0mon, the sniffer) to `EvilTwinAttack`; since `EvilTwinAttack` uses `BaseAttacker` for all deauth injection, deauth frames were silently sent from the wrong card; fixed to `interface=self.injector_interface`
- **Dual-card: handshake capture EAPOL sniffer used wrong interface (Bug 5)** — `run_mass_attack()` sniffed EAPOL handshake frames on `self.interface` (injector) instead of `self.sniffer_interface`; missed handshakes on the dedicated capture card
- **Variable scope crash in handshake sniffer callback (Bug 4)** — `addr1`/`addr2`/`addr3` were defined inside the `if pkt.haslayer(Dot11)` block but referenced in the outer EAPOL check, causing `NameError` on non-Dot11 EAPOL frames (e.g. Ethernet-encapsulated); moved variable definitions outside the block with safe defaults
- **OSError recovery brought up the wrong interface (Bugs 5, 7)** — the `ip link set ... up` recovery line in the scan and mass-attack loops referenced `self.interface` instead of `self.sniffer_interface`, leaving the sniffer interface down after a transient error

## [3.0.1] - 2026-10-18 — Deauth Fix [NOT TESTED]

### Bug fixes
- **Deauth no longer silently fails when mdk4/aireplay-ng are not installed** — previously the tool would abort the entire handshake capture if no external deauth tool was found, even though Scapy-based eviction was available; now it falls back to Scapy-only injection automatically with a warning message
- **External deauth tool check is now non-blocking** — `_start_burst()` in `capture_native.py` now skips the external broadcast step gracefully if no tool is present, instead of crashing the capture flow
- **Deauth/CSA injection errors are now visible to the user** — previously all `sendp()` failures in `eviction.py` were silently swallowed into `logger.debug`; now `PermissionError` (run as root) and `OSError` (interface down / not in monitor mode) print a clear red error message so the user knows exactly what went wrong

---

## [3.0.0] - 2026-10-17 — The Giant Update 🚀

### What's new
- **PMKID Attack (Option 11)** — Clientless WPA2 hash harvesting from EAPOL Association frames without requiring clients or sending deauth. Formatted directly for Hashcat mode 22000 (`.hc22000`).
- **Karma Attack (Option 12)** — Automatically sniffs 802.11 Probe Requests from nearby devices and responds with spoofed Probe Responses to attract clients seamlessly.
- **Beacon Flooding (Option 13)** — Transmits high-frequency 802.11 Beacon storms with common SSIDs, cloned networks, or random SSIDs.
- **WPA-Enterprise Fake RADIUS (Option 14)** — Launches a rogue 802.1X Access Point with an embedded fake UDP RADIUS server to harvest PEAP/TTLS credentials and challenge responses.
- **Smart Wordlists & Auto-Rockyou (Option 15)** — Dynamic candidate generation tailored to the target SSID name/MAC, ISP default patterns for Egypt/MENA (WE, Vodafone, Orange, Etisalat), and automatic rockyou.txt download.
- **Session Export (Main Menu Option 5)** — Exports complete recon and attack datasets to structured JSON, CSV spreadsheets, and clean human-readable reports.
- **Rich TUI Live Dashboard** — Real-time terminal visualization using `rich` with RSSI signal bars, color-coded security badges, client badges, and event logging.
- **Geo-Location BSSID Lookup (Main Menu Option 6)** — Resolves Access Point BSSIDs to physical latitude/longitude and Google Maps links via Wigle.net and OpenWifi APIs.
- **Multi-Vector Eviction (Deauth + CSA + BTM)** — Bypasses 802.11w PMF (Protected Management Frames) by injecting Channel Switch Announcements (Element ID 37) and 802.11v BTM requests.
- **WPA3/SAE Transition Downgrade Attack (Option 10)** — Forces clients connected to WPA3/WPA2 Transition networks to fall back to WPA2-PSK via CSA beacons, capturing crackable M2 4-way handshakes.
- **WPS Push-Button (PBC) Sniffer** — Sniffs physical WPS button presses on the router to extract plaintext WPA-PSK credentials immediately without brute force or PIN cracking.
- **Algorithmic Known-PINs Database** — Built-in offline mathematical generators for ComputePIN, D-Link, and EasyBox algorithms with standardized 8th-digit checksum validation.
- **Multi-Card Aggregation Engine** — Automatically detects and coordinates dual physical adapters: assigns a **Dedicated Sniffer** (zero packet loss on handshake capture) and a **Dedicated Injector** (continuous deauth/CSA injection).
- **Dual-Band Scanning (2.4 GHz + 5 GHz)** — Live scanner now hops across 2.4 GHz (1-13) and 5 GHz channels (36-161) simultaneously.
- **WPA3 & PMF Detection in Live Scanner** — Scanner parses RSN Capabilities to identify WPA3/SAE networks and Protected Management Frames (marked as `WPA3/WPA2+PMF`).

### Bug fixes
- **Monitor mode now uses `airmon-ng` as the primary method** — the old manual `iw` approach caused some wireless adapters to freeze or fail to detect networks; `airmon-ng start` handles adapter quirks automatically and creates a clean monitor-mode interface (e.g. `wlan0mon`)
- **Automatic interface name detection** — the tool now parses `airmon-ng` output to find the exact new interface name instead of assuming it stays the same
- **Smart fallback** — if `airmon-ng` is not installed, falls back to manual `iw` method automatically with a clear warning message

---

## [2.1.2] - 2026-09-29

### What's new
- **Crack passwords directly from the menu** — after capturing a handshake, use the new Option 9 to crack it with any wordlist without leaving the tool

### Bug fixes
- **Fake AP (Evil Twin) now works with a single Wi-Fi card** — previously deauth wouldn't run if you only had one adapter; now it works automatically
- **Captive portal now shows up on modern phones** — fixed an issue where Android 14/15, Samsung One UI 6/7, iPhone, Oppo, Xiaomi, and Vivo devices wouldn't show the login page
- **Password verification was wrong** — the tool sometimes said the password was incorrect even when it was right; this is now fixed
- **Revealed network names are now remembered** — after revealing a hidden network's name, it stays visible in the menu instead of going back to hidden
- **MAC addresses were shown in full in some screens** — they are now always masked for privacy

---

## [2.1.1] - 2026-08-07

### What's new
- MAC addresses are now masked everywhere in the tool (shown as `xx:xx:xx` instead of the full address)
- Saved files are now named after the network name instead of its MAC address

### Improvements
- Handshake capture is faster and more reliable
- Pixie Dust (WPS) attack results are more accurate
- Menus are cleaner

---

## [2.1.0] - 2026-07-19

### What's new
- **Software Evil Twin** — you can now run the Evil Twin attack without an ESP32/ESP8266 device, using just your Wi-Fi adapter (if it supports it)
- **Custom captive portal** — upload your own HTML login page without reflashing the ESP
- **5 built-in portal templates** — choose from TP-Link, Huawei, hotel, corporate, and more

### Improvements
- The tool now shows at startup whether your adapter supports the Software Evil Twin feature
- Better stability and performance across all attack modes

