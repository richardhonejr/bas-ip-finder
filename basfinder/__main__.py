import argparse
import ctypes
import logging
import os
import sys
import threading
import time
import webbrowser


def is_admin():
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def pause_exit(code):
    if os.name == "nt" and getattr(sys, "frozen", False):
        input("\nPress Enter to close...")
    sys.exit(code)


def main():
    ap = argparse.ArgumentParser(prog="bas-ip-finder",
                                 description="Find BAS controllers with unknown IP addresses")
    ap.add_argument("--port", type=int, default=8765, help="local web UI port (default 8765)")
    ap.add_argument("--iface", help="start listening on this interface immediately")
    ap.add_argument("--no-browser", action="store_true", help="don't open the browser")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    logging.getLogger("scapy").setLevel(logging.ERROR)

    print("BAS IP Finder")
    print("=" * 40)
    if not is_admin():
        print("ERROR: run this as Administrator (Windows) or with sudo (Linux/macOS).")
        print("Raw packet capture and sending need admin rights.")
        pause_exit(1)

    try:
        from scapy.all import conf
        if os.name == "nt" and not conf.use_pcap:
            raise ImportError("Npcap not found")
    except Exception as e:
        print(f"ERROR: packet capture library not available ({e}).")
        if os.name == "nt":
            print("Install Npcap from https://npcap.com (Wireshark installs it too).")
        pause_exit(1)

    from .engine import Engine
    from .web import serve

    engine = Engine()
    if args.iface:
        engine.start(args.iface)
    try:
        httpd = serve(engine, args.port)
    except OSError as e:
        print(f"ERROR: can't open port {args.port}: {e}  (already running?)")
        pause_exit(1)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Open {url} in your browser. Leave this window open; Ctrl+C to quit.")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()


if __name__ == "__main__":
    main()
