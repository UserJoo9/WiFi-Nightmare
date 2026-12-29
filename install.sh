#!/bin/bash
#
# WiFi-Nightmare APT Repository Setup
#
# Usage: curl -sSL https://userjoo9.github.io/WiFi-Nightmare/install.sh | sudo bash
#
# This script:
#   1. Checks that the OS is Linux and reports the CPU architecture
#   2. Adds the WiFi-Nightmare APT repository (unsigned, HTTPS-served)
#   3. Installs the wifi-nightmare package (architecture-independent .deb)
#
# The package is "Architecture: all", so the same package works on
# x86_64, ARM64 (aarch64) and ARMHF (armv7l) Linux systems.

set -e

REPO_BASE="https://userjoo9.github.io/WiFi-Nightmare"
SOURCES_LIST="/etc/apt/sources.list.d/wifi-nightmare.list"

echo "========================================"
echo "  WiFi-Nightmare APT Repository Setup"
echo "========================================"
echo ""

# This installer uses APT, so it only works on Linux.
if [ "$(uname -s)" != "Linux" ]; then
    echo "[!] This installer is for Linux only (it uses APT)."
    echo "    Detected OS: $(uname -s)"
    echo ""
    echo "    macOS (Apple Silicon / Intel):"
    echo "      brew install aircrack-ng hcxtools"
    echo "      pip install wifi-nightmare"
    echo "      sudo wifi-nightmare en0 /dev/cu.usbserial-0001"
    echo "    Note: macOS supports ESP32/ESP8266 hardware attacks and offline features."
    echo "          Native monitor mode and injection need Linux (x86_64 / ARM64 / ARMHF)."
    exit 1
fi

# Report the CPU architecture. The package is arch-independent, so ARM Linux
# (Raspberry Pi, Kali ARM, ARM servers) is fully supported.
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)           ARCH_LABEL="x86_64 (amd64)" ;;
    aarch64|arm64|armv8l)   ARCH_LABEL="ARM64 (aarch64)" ;;
    armv7l|armv7|armv6l|armhf) ARCH_LABEL="ARM 32-bit (armhf)" ;;
    *)                      ARCH_LABEL="$ARCH (untested)" ;;
esac
echo "[*] Linux CPU architecture: $ARCH_LABEL"
echo ""

# Check for root
if [ "$(id -u)" -ne 0 ]; then
    echo "[!] This script must be run as root (sudo)."
    echo "    Usage: curl -sSL $REPO_BASE/install.sh | sudo bash"
    exit 1
fi

echo "[*] Installing prerequisites..."
apt-get update -qq
apt-get install -y -qq curl 2>/dev/null || true

echo "[*] Adding APT repository (unsigned)..."
echo "deb [trusted=yes] $REPO_BASE stable main" | tee "$SOURCES_LIST" > /dev/null

echo "[*] Updating package list..."
apt-get update -qq

echo "[*] Installing WiFi-Nightmare..."
apt-get install -y wifi-nightmare

echo ""
echo "========================================"
echo "  Installation complete!"
echo "========================================"
echo ""
echo "  Run: sudo wifi-nightmare wlan0"
echo "  With ESP: sudo wifi-nightmare wlan0 /dev/ttyUSB0"
echo "  Flash ESP: sudo wifi-nightmare flash-esp /dev/ttyUSB0 --board esp32"
echo ""
echo "  Update: sudo apt update && sudo apt upgrade wifi-nightmare"
echo "========================================"
