# platform_support.py — OS and CPU architecture support.
#
# Full support : Linux on x86_64 and ARM (aarch64/arm64, armv7l/armv6l/armhf).
# Partial      : macOS on Apple Silicon (arm64) and Intel (x86_64).
#                macOS has no native Wi-Fi monitor mode or frame injection.
#                ESP32/ESP8266 hardware attacks, flash-esp, offline cracking,
#                database, hash conversion, session export and geo lookup work.
#
# Every module that needs the OS or CPU architecture should ask this module
# instead of hardcoding "wlan0", "/sys/class/net", "amd64" or "apt-get".

import os
import platform
import shutil
import subprocess
import sys

# --- CPU architecture normalisation ---------------------------------------

_ARCH_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "armv8l": "arm64",
    "armv8b": "arm64",
    "armv7l": "armhf",
    "armv7": "armhf",
    "armv6l": "armhf",
    "armhf": "armhf",
    "arm": "armhf",
    "i386": "x86",
    "i686": "x86",
    "x86": "x86",
}


def normalize_arch(machine=None):
    """Map a `platform.machine()` value to x86_64 / arm64 / armhf / x86."""
    m = (machine if machine is not None else platform.machine()) or ""
    m = m.strip().lower()
    return _ARCH_ALIASES.get(m, m or "unknown")


def _detect_os():
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("win"):
        return "windows"
    return "other"


OS_NAME = _detect_os()
IS_LINUX = OS_NAME == "linux"
IS_MACOS = OS_NAME == "macos"
IS_WINDOWS = OS_NAME == "windows"

MACHINE = platform.machine()
ARCH = normalize_arch(MACHINE)
IS_ARM = ARCH in ("arm64", "armhf")
IS_APPLE_SILICON = IS_MACOS and ARCH == "arm64"

# Tools that only exist on Linux (mac80211 / hostapd / WPS tooling).
LINUX_ONLY_TOOLS = (
    "airmon-ng", "airodump-ng", "aireplay-ng", "airbase-ng", "iw",
    "hostapd", "dnsmasq", "mdk4", "reaver", "pixiewps", "rfkill",
)


def platform_label():
    """Human-readable OS + CPU label, e.g. 'macOS Apple Silicon (arm64)'."""
    if IS_LINUX:
        if IS_ARM:
            return f"Linux ARM ({MACHINE})"
        return f"Linux ({MACHINE})"
    if IS_MACOS:
        if IS_APPLE_SILICON:
            return "macOS Apple Silicon (arm64)"
        if ARCH == "x86_64":
            return f"macOS Intel ({MACHINE})"
        return f"macOS ({MACHINE})"
    return f"{OS_NAME} ({MACHINE})"


def is_supported_platform():
    """Linux and macOS are supported entry points."""
    return IS_LINUX or IS_MACOS


def native_wifi_supported():
    """True when native monitor mode + frame injection are available.

    Only Linux exposes these (mac80211 + iw/airmon-ng). macOS does not let
    user-space tools put the built-in Wi-Fi into monitor mode or inject.
    """
    return IS_LINUX


# --- Network interface discovery ------------------------------------------

def _macos_wifi_devices():
    """Wi-Fi device names on macOS (usually ['en0']) via networksetup."""
    devices = []
    for path in ("/usr/sbin/networksetup", "networksetup"):
        if not shutil.which(path) and not os.path.exists(path):
            continue
        try:
            out = subprocess.run(
                [path, "-listallhardwareports"],
                capture_output=True, text=True, timeout=5,
            ).stdout
        except Exception:
            return devices
        in_wifi = False
        for line in out.splitlines():
            if line.startswith("Hardware Port:"):
                port = line.split(":", 1)[1].strip().lower()
                in_wifi = ("wi-fi" in port) or ("airport" in port)
            elif line.startswith("Device:") and in_wifi:
                dev = line.split(":", 1)[1].strip()
                if dev:
                    devices.append(dev)
                in_wifi = False
        return devices
    return devices


def list_interfaces():
    """All network interface names known to the OS."""
    if IS_LINUX:
        try:
            return sorted(os.listdir("/sys/class/net"))
        except OSError:
            return []
    if IS_MACOS:
        for path in ("/sbin/ifconfig", "ifconfig"):
            try:
                out = subprocess.run(
                    [path, "-l"], capture_output=True, text=True, timeout=5,
                ).stdout
                return out.split()
            except Exception:
                continue
    return []


def interface_exists(name):
    """True when the named network interface exists on this OS."""
    if not name:
        return False
    if IS_LINUX:
        return os.path.exists(f"/sys/class/net/{name}")
    if IS_MACOS:
        return name in list_interfaces()
    return False


def wireless_interfaces():
    """Wireless interface names (Linux: /sys wireless or phy80211)."""
    if IS_LINUX:
        result = []
        for name in list_interfaces():
            base = f"/sys/class/net/{name}"
            if os.path.isdir(f"{base}/wireless") or os.path.isdir(f"{base}/phy80211"):
                result.append(name)
        return result
    if IS_MACOS:
        return _macos_wifi_devices()
    return []


def default_wifi_interface():
    """Best guess Wi-Fi interface name when the user did not pass one."""
    wifi = wireless_interfaces()
    if wifi:
        return wifi[0]
    return "en0" if IS_MACOS else "wlan0"


def serial_port_example():
    """Example serial port for documentation / usage text."""
    if IS_MACOS:
        return "/dev/cu.usbserial-0001"
    return "/dev/ttyUSB0"


# --- Package install hints ------------------------------------------------

_APT_PACKAGES = {
    "aircrack-ng": "aircrack-ng",
    "airodump-ng": "aircrack-ng",
    "aireplay-ng": "aircrack-ng",
    "airmon-ng": "aircrack-ng",
    "airbase-ng": "aircrack-ng",
    "hcxpcapngtool": "hcxtools",
    "iw": "iw",
    "hostapd": "hostapd",
    "dnsmasq": "dnsmasq",
    "mdk4": "mdk4",
    "reaver": "reaver",
    "pixiewps": "pixiewps",
    "hashcat": "hashcat",
    "rfkill": "util-linux",
    "cloudflared": None,  # not in Debian repos; use the built-in downloader
}

_BREW_PACKAGES = {
    "aircrack-ng": "aircrack-ng",
    "airodump-ng": "aircrack-ng",
    "aireplay-ng": "aircrack-ng",
    "hcxpcapngtool": "hcxtools",
    "hashcat": "hashcat",
    "cloudflared": "cloudflared",
}


def package_names(tools):
    """Package-manager names for *tools* on the current OS.

    Linux -> apt package names (deduplicated, order kept).
    macOS -> Homebrew package names (Linux-only tools are omitted).
    """
    if isinstance(tools, str):
        tools = [tools]
    tools = [t for t in tools if t]
    pkgs = []

    if IS_LINUX:
        for tool in tools:
            pkg = _APT_PACKAGES.get(tool, tool)
            if pkg and pkg not in pkgs:
                pkgs.append(pkg)
    elif IS_MACOS:
        for tool in tools:
            pkg = _BREW_PACKAGES.get(tool)
            if pkg and pkg not in pkgs:
                pkgs.append(pkg)
    return pkgs


def install_hint(tools):
    """Return an install command for *tools* on the current OS.

    Linux  -> `sudo apt-get install ...`
    macOS  -> `brew install ...` plus a note for Linux-only tools.
    """
    if isinstance(tools, str):
        tools = [tools]
    tools = [t for t in tools if t]
    pkgs = package_names(tools)

    if IS_LINUX:
        return f"sudo apt-get install {' '.join(pkgs)}" if pkgs else ""

    if IS_MACOS:
        skipped = [t for t in tools if t not in _BREW_PACKAGES]
        hint = f"brew install {' '.join(pkgs)}" if pkgs else ""
        if skipped:
            extra = (f"{', '.join(skipped)} not available on macOS "
                     f"(use ESP hardware or a Linux host)")
            hint = f"{hint} | {extra}" if hint else extra
        return hint

    return ""


# --- cloudflared release asset selection ----------------------------------

CLOUDFLARED_PATHS = (
    ("/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", "/tmp/cloudflared")
    if IS_MACOS else
    ("/usr/local/bin/cloudflared", "/tmp/cloudflared")
)


def cloudflared_release_asset():
    """Official cloudflared release asset suffix for this OS + CPU.

    Returns e.g. "linux-amd64", "linux-arm64", "linux-arm",
    "darwin-arm64.tgz" or None when unsupported.
    """
    if IS_LINUX:
        os_slug = "linux"
    elif IS_MACOS:
        os_slug = "darwin"
    else:
        return None

    if ARCH == "x86_64":
        arch_slug = "amd64"
    elif ARCH == "arm64":
        arch_slug = "arm64"
    elif ARCH == "armhf" and IS_LINUX:
        arch_slug = "arm"
    elif ARCH == "x86" and IS_LINUX:
        arch_slug = "386"
    else:
        return None

    asset = f"{os_slug}-{arch_slug}"
    # Only the macOS builds are published as .tgz archives.
    if IS_MACOS:
        asset += ".tgz"
    return asset


def cloudflared_default_dest():
    """Writable install path for cloudflared on this OS."""
    for cand in CLOUDFLARED_PATHS:
        parent = os.path.dirname(cand)
        if os.path.isdir(parent) and os.access(parent, os.W_OK):
            return cand
    return "/tmp/cloudflared"


def cloudflared_manual_install_hint():
    """One-line manual install command for cloudflared on this OS."""
    if IS_MACOS:
        return "brew install cloudflared"
    asset = cloudflared_release_asset()
    if asset:
        return (f"sudo wget -O /usr/local/bin/cloudflared "
                f"https://github.com/cloudflare/cloudflared/releases/latest/download/"
                f"cloudflared-{asset} && sudo chmod +x /usr/local/bin/cloudflared")
    return ""
