import importlib
import importlib.util
import os
import shutil
import subprocess
import sys

from wifi_nightmare import platform_support


def _kick_networkmanager():
    """Best-effort reconnect of wifi/ethernet devices before we wait for a link."""
    try:
        subprocess.run(["nmcli", "radio", "wifi", "on"], capture_output=True, timeout=5)
    except Exception:
        pass
    try:
        status = subprocess.run(
            ["nmcli", "-t", "device", "status"],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return
    for line in status.splitlines():
        cols = line.split(":")
        if len(cols) > 2 and cols[0] and cols[1] in ("wifi", "ethernet"):
            try:
                subprocess.run(["nmcli", "device", "connect", cols[0]],
                               capture_output=True, timeout=10)
            except Exception:
                pass


# --- Python packages --------------------------------------------------------

# import name -> pip requirement
PYTHON_REQUIREMENTS = {
    "scapy": "scapy==2.7.0",
    "serial": "pyserial==3.5",
    "yaml": "PyYAML==6.0.3",
    "esptool": "esptool>=4.0",
}
PYTHON_OPTIONAL = {
    "rich": "rich",
}


def _module_found(name):
    try:
        return importlib.util.find_spec(name) is not None
    except Exception:
        return False


def missing_python_packages():
    """Return {module: (pip_spec, is_required)} for missing Python packages."""
    missing = {}
    for mod, spec in PYTHON_REQUIREMENTS.items():
        if not _module_found(mod):
            missing[mod] = (spec, True)
    for mod, spec in PYTHON_OPTIONAL.items():
        if not _module_found(mod):
            missing[mod] = (spec, False)
    return missing


# --- System tools -----------------------------------------------------------

# Tool sets depend on the OS. Linux has the full native toolchain
# (x86_64 and ARM). macOS has no native monitor mode, so only the tools used
# by offline features and ESP-hardware attacks are checked.
if platform_support.IS_LINUX:
    REQUIRED_SYSTEM_TOOLS = {
        "aircrack-ng": "Handshake verification and cracking",
        "hcxpcapngtool": "hc22000 hash generation",
        "iw": "Wireless interface management",
    }
    OPTIONAL_TOOLS = {
        "airmon-ng": "Monitor mode (primary)",
        "airodump-ng": "Fast handshake capture",
        "aireplay-ng": "Deauth assist",
        "hostapd": "Software Evil Twin AP",
        "dnsmasq": "Software Evil Twin DHCP/DNS",
        "mdk4": "Fast deauth / beacon flood",
        "reaver": "WPS PIN attack",
        "pixiewps": "WPS Pixie Dust",
        "hashcat": "GPU cracking",
    }
else:
    REQUIRED_SYSTEM_TOOLS = {
        "aircrack-ng": "Offline handshake verification / cracking",
    }
    OPTIONAL_TOOLS = {
        "hcxpcapngtool": "hc22000 hash generation",
        "hashcat": "GPU cracking",
    }

CLOUDFLARED_PATHS = platform_support.CLOUDFLARED_PATHS


def missing_system_tools(tools=None):
    """Names from *tools* (default: REQUIRED_SYSTEM_TOOLS) not found in PATH."""
    table = REQUIRED_SYSTEM_TOOLS if tools is None else tools
    if isinstance(table, dict):
        table = list(table.keys())
    return [t for t in table if not shutil.which(t)]


# --- Installation helpers ---------------------------------------------------

def _is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _linux_admin_prefix():
    """Command prefix for package installation, or None when not possible."""
    if _is_root():
        return []
    if shutil.which("sudo"):
        return ["sudo"]
    return None


def _ask(prompt, default=True):
    try:
        ans = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not ans:
        return default
    return ans in ("y", "yes")


def _pip_works():
    try:
        return subprocess.run(
            [sys.executable, "-m", "pip", "--version"],
            capture_output=True,
        ).returncode == 0
    except Exception:
        return False


def _ensure_pip():
    """Make sure 'python -m pip' works. Returns True on success."""
    if _pip_works():
        return True
    try:
        subprocess.run([sys.executable, "-m", "ensurepip", "--upgrade"],
                       capture_output=True)
    except Exception:
        pass
    if _pip_works():
        return True
    if platform_support.IS_LINUX and shutil.which("apt-get"):
        prefix = _linux_admin_prefix()
        if prefix is not None:
            try:
                subprocess.run(prefix + ["apt-get", "update", "-qq"])
                subprocess.run(prefix + ["apt-get", "install", "-y", "python3-pip"])
            except Exception:
                pass
    return _pip_works()


def install_python_packages(specs):
    """Install pip requirement strings with the current Python interpreter."""
    specs = [s for s in specs if s]
    if not specs:
        return True
    if not _ensure_pip():
        print("[!] pip is not available. Install pip (Linux: sudo apt-get install "
              "python3-pip, macOS: brew install python), then run "
              "'wifi-nightmare install-deps' again.")
        return False

    base = [sys.executable, "-m", "pip", "install"]
    user = [] if _is_root() else ["--user"]
    print(f"[*] Installing Python packages: {', '.join(specs)}")
    try:
        r = subprocess.run(base + user + specs)
        if r.returncode != 0:
            # Debian/Ubuntu PEP 668 "externally managed" environment.
            r = subprocess.run(base + user + ["--break-system-packages", *specs])
        return r.returncode == 0
    except Exception as e:
        print(f"[!] pip failed: {e}")
        return False


def install_system_packages(tools):
    """Install the packages for *tools* with apt-get (Linux) or brew (macOS)."""
    pkgs = platform_support.package_names(tools)
    if not pkgs:
        print("[!] No installable packages found for these tools on this OS.")
        return False

    if platform_support.IS_LINUX:
        if not shutil.which("apt-get"):
            print("[!] apt-get not found. Install these packages with your "
                  f"package manager: {' '.join(pkgs)}")
            return False
        prefix = _linux_admin_prefix()
        if prefix is None:
            print("[!] Root is required to install system packages. "
                  "Run this command with sudo.")
            return False
        print(f"[*] Installing system packages: {' '.join(pkgs)}")
        try:
            subprocess.run(prefix + ["apt-get", "update", "-qq"])
            r = subprocess.run(prefix + ["apt-get", "install", "-y", *pkgs])
        except Exception as e:
            print(f"[!] apt-get failed: {e}")
            return False
        return r.returncode == 0

    if platform_support.IS_MACOS:
        if _is_root():
            print("[!] Homebrew must not run as root. Run "
                  "'wifi-nightmare install-deps' as your normal user (without sudo).")
            return False
        if not shutil.which("brew"):
            print("[!] Homebrew not found. Install it from https://brew.sh "
                  "and run 'wifi-nightmare install-deps' again.")
            return False
        print(f"[*] Installing Homebrew packages: {' '.join(pkgs)}")
        try:
            r = subprocess.run(["brew", "install", *pkgs])
        except Exception as e:
            print(f"[!] brew failed: {e}")
            return False
        return r.returncode == 0

    return False


def check_cloudflared():
    """Boot-time readiness: verify cloudflared, or download+install it NOW."""
    for p in CLOUDFLARED_PATHS:
        if os.path.exists(p):
            print(f"[+] cloudflared ready: {p}")
            return p
    which = shutil.which("cloudflared")
    if which:
        print(f"[+] cloudflared ready: {which}")
        return which

    print("[*] cloudflared not installed — trying to fetch it now, before "
          "monitor mode disconnects this box's link.")
    try:
        from wifi_nightmare.evil_twin_software import download_cloudflared
    except ImportError:
        try:
            from evil_twin_software import download_cloudflared
        except ImportError:
            print("[!] cloudflared download module not available.")
            return None
    path = download_cloudflared()
    if path:
        print("[+] HTTPS-first captive API ready — will be advertised via DHCP "
              "option 114 on the Software Evil Twin attack.")
    else:
        print(f"[!] No internet reached — HTTPS-first captive API will be OFF "
              f"this run. Once this box has a link, install cloudflared once "
              f"and it persists (no internet needed on later boots):")
        hint = platform_support.cloudflared_manual_install_hint()
        if hint:
            print(f"    {hint}")
        print("    Or let this tool download it automatically:")
        print("    sudo python3 -c 'from wifi_nightmare.evil_twin_software import "
              "download_cloudflared; download_cloudflared()'")
    print()
    return path


def install_dependencies(include_optional=True):
    """Check all requirements and install whatever is missing.

    Installs missing Python packages (pip), missing system tools
    (apt-get on Linux, brew on macOS) and cloudflared.
    Returns True when no required dependency is missing afterwards.
    """
    print(f"[i] Platform: {platform_support.platform_label()}")

    # 1. Python packages.
    missing_py = missing_python_packages()
    py_specs = [spec for spec, req in missing_py.values()
                if include_optional or req]
    if py_specs:
        install_python_packages(py_specs)
    # New packages may now be importable in this same process (e.g. scapy).
    importlib.invalidate_caches()

    # 2. System tools.
    tool_table = dict(REQUIRED_SYSTEM_TOOLS)
    if include_optional:
        tool_table.update(OPTIONAL_TOOLS)
    missing_tools = missing_system_tools(tool_table)
    if missing_tools:
        install_system_packages(missing_tools)

    # 3. cloudflared comes from GitHub releases, not from a package manager.
    try:
        check_cloudflared()
    except Exception as e:
        print(f"[!] cloudflared setup failed: {e}")

    # 4. Final verification.
    importlib.invalidate_caches()
    still_py = [PYTHON_REQUIREMENTS[mod] for mod, (spec, req)
                in missing_python_packages().items() if req]
    still_tools = missing_system_tools(REQUIRED_SYSTEM_TOOLS)
    if still_py or still_tools:
        print("[!] Some required dependencies are still missing:")
        for spec in still_py:
            print(f"  - Python package: {spec}")
        for t in still_tools:
            print(f"  - {t}: {REQUIRED_SYSTEM_TOOLS[t]}")
        if still_py:
            print(f"[*] Python install hint:\n    {sys.executable} -m pip install "
                  f"{' '.join(still_py)}")
        if still_tools:
            hint = platform_support.install_hint(list(REQUIRED_SYSTEM_TOOLS.keys()))
            if hint:
                print(f"[*] System install hint:\n    {hint}")
        if include_optional:
            opt_missing = missing_system_tools(OPTIONAL_TOOLS)
            if opt_missing:
                print("[i] Optional tools still missing: " + ", ".join(opt_missing))
        print()
        return False

    print("[+] All required dependencies are installed.")
    if include_optional:
        opt_missing = missing_system_tools(OPTIONAL_TOOLS)
        if opt_missing:
            print("[i] Optional tools not available on this system: "
                  + ", ".join(opt_missing))
    print()
    return True


def check_dependencies():
    """Startup check: report missing requirements and offer to install them."""
    print(f"[i] Platform: {platform_support.platform_label()}")
    if platform_support.IS_MACOS:
        print("[i] macOS: native Wi-Fi monitor mode and frame injection are not available.")
        print("[i] Working here: ESP32/ESP8266 hardware attacks, flash-esp, offline")
        print("    database/cracking, hash conversion, session export, geo lookup.")
        print("[i] Native radio attacks need Linux (x86_64, ARM64 or ARMHF).")
        print()
    elif platform_support.IS_ARM:
        print(f"[i] ARM CPU detected ({platform_support.MACHINE}) — full native support enabled.")
        print()

    missing_py = missing_python_packages()
    missing_req_py = [spec for spec, req in missing_py.values() if req]
    missing_opt_py = [spec for spec, req in missing_py.values() if not req]
    missing_req_tools = [t for t in missing_system_tools(REQUIRED_SYSTEM_TOOLS)
                         if t in REQUIRED_SYSTEM_TOOLS]
    missing_opt_tools = [t for t in missing_system_tools(OPTIONAL_TOOLS)
                         if t in OPTIONAL_TOOLS]

    if not (missing_req_py or missing_opt_py or missing_req_tools or missing_opt_tools):
        print("[+] All dependencies are installed.")
        print()
        return

    print("[!] Missing requirements:")
    for spec in missing_req_py:
        print(f"  - Python package (required): {spec}")
    for spec in missing_opt_py:
        print(f"  - Python package (optional): {spec}")
    for t in missing_req_tools:
        print(f"  - {t}: {REQUIRED_SYSTEM_TOOLS[t]}")
    for t in missing_opt_tools:
        print(f"  - {t}: {OPTIONAL_TOOLS[t]} (optional)")

    if _ask("[?] Install all missing requirements now? (Y/n): ", True):
        if install_dependencies(include_optional=True):
            return
        # Auto-install did not finish; check what is still required below.
        missing_py = missing_python_packages()
        missing_req_py = [spec for spec, req in missing_py.values() if req]
        missing_req_tools = missing_system_tools(REQUIRED_SYSTEM_TOOLS)
        if not missing_req_py and not missing_req_tools:
            return

    # Not installed (declined or failed): show manual hints for required items.
    if missing_req_py or missing_req_tools:
        if missing_req_py:
            print("[*] Install Python packages with:")
            print(f"    {sys.executable} -m pip install {' '.join(missing_req_py)}")
        if missing_req_tools:
            hint = platform_support.install_hint(list(REQUIRED_SYSTEM_TOOLS.keys()))
            if hint:
                print("[*] Install system tools with:")
                print(f"    {hint}")
        print("[*] Or let the tool do everything: sudo wifi-nightmare install-deps")
        print()
        if not _ask("[?] Continue anyway? (y/N): ", False):
            sys.exit(1)
    else:
        if missing_opt_tools:
            hint = platform_support.install_hint(list(OPTIONAL_TOOLS.keys()))
            if hint:
                print(f"[*] Install optional tools with: {hint}")
        print()
