"""Enable 'python -m wifi_nightmare' support.

'install-deps' is handled here, before main.py is imported, so it also works
when Python packages such as scapy or pyserial are not installed yet.
"""
import sys

_INSTALL_COMMANDS = ("install-deps", "--install-deps", "--install")


def main():
    if len(sys.argv) >= 2 and sys.argv[1] in _INSTALL_COMMANDS:
        import platform
        from wifi_nightmare import platform_support
        if not platform_support.is_supported_platform():
            print(f"[!] This tool requires Linux or macOS. Current OS: {platform.system()}")
            sys.exit(1)
        from wifi_nightmare.dep_check import install_dependencies
        sys.exit(0 if install_dependencies() else 1)

    from wifi_nightmare.main import entry_point
    entry_point()


if __name__ == "__main__":
    main()
