"""Tiny local web UI (127.0.0.1 only) - no extra dependencies."""
import csv
import io
import json
import logging
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .engine import Engine, join_commands

log = logging.getLogger("basfinder")


def _static_dir():
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    d = os.path.join(base, "static")
    if not os.path.isdir(d):
        d = os.path.join(base, "basfinder", "static")
    return d


def make_handler(engine: Engine):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

        def _send(self, code, body, ctype="application/json", extra=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            u = urlparse(self.path)
            if u.path in ("/", "/index.html"):
                with open(os.path.join(_static_dir(), "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if u.path == "/api/interfaces":
                return self._send(200, engine.list_interfaces())
            if u.path == "/api/state":
                return self._send(200, engine.snapshot())
            if u.path == "/api/subnets":
                return self._send(200, engine.seen_subnets())
            if u.path == "/api/join":
                q = parse_qs(u.query)
                ip = q.get("ip", [""])[0]
                prefix = int(q.get("prefix", ["24"])[0])
                return self._send(200, join_commands(engine.iface or "Ethernet", ip, prefix))
            if u.path == "/api/export.csv":
                return self._send(200, self._csv(), "text/csv", {
                    "Content-Disposition":
                        f'attachment; filename="bas-ip-finder-{time.strftime("%Y%m%d-%H%M")}.csv"'})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            # Only accept requests from our own page (blocks drive-by CSRF from other sites)
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin and urlparse(origin).netloc != host:
                return self._send(403, {"error": "bad origin"})
            u = urlparse(self.path)
            try:
                b = self._body()
                if u.path == "/api/start":
                    engine.start(b["iface"])
                    return self._send(200, {"ok": True})
                if u.path == "/api/stop":
                    engine.stop()
                    return self._send(200, {"ok": True})
                if u.path == "/api/clear":
                    engine.clear()
                    return self._send(200, {"ok": True})
                if u.path == "/api/sweep":
                    n = engine.sweep(b.get("ranges", ""), b.get("rate", 300))
                    return self._send(200, {"ok": True, "total": n})
                if u.path == "/api/whois":
                    engine.whois(bool(b.get("global", True)))
                    return self._send(200, {"ok": True})
                if u.path == "/api/probe":
                    engine.probe(b["ip"])
                    return self._send(200, {"ok": True})
                if u.path == "/api/cancel":
                    engine.cancel_task()
                    return self._send(200, {"ok": True})
            except Exception as e:
                return self._send(400, {"error": str(e)})
            return self._send(404, {"error": "not found"})

        def _csv(self):
            snap = engine.snapshot()
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["IP", "MAC", "MAC Vendor", "BACnet Instance", "BACnet Vendor",
                        "BACnet Name", "Model", "Firmware", "Open Ports", "Seen Via",
                        "Hostname", "ARPs For (gateway?)", "Notes", "Duplicate MACs",
                        "Routed?", "Last Seen"])
            for d in snap["devices"]:
                b = d["bacnet"]
                w.writerow([d["ip"], d["mac"], d["vendor"], b.get("instance", ""),
                            b.get("vendor", ""), b.get("name", ""), b.get("model", ""),
                            b.get("firmware", ""),
                            " ".join(f"{p}/{n}" for p, n in d["ports"].items()),
                            " ".join(d["sources"]), d["hostname"], " ".join(d["looking_for"]),
                            "; ".join(d["notes"]), " ".join(d["duplicate_macs"]),
                            "yes" if d["routed"] else "",
                            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(d["last_seen"]))])
                for m in d["bacnet_behind"]:
                    w.writerow([f"{d['ip']} -> net {m.get('network')} mac {m.get('mac')}", "", "",
                                m.get("instance", ""), m.get("vendor", ""), "", "", "", "",
                                "bacnet (routed MS/TP)", "", "", "", "", "", ""])
            for c in snap["dhcp_clients"]:
                w.writerow(["(no IP - asking DHCP)", c["mac"], c.get("vendor", ""), "", "", "", "",
                            "", "", "dhcp", c.get("hostname", ""),
                            f"old IP {c['requested_ip']}" if c.get("requested_ip") else "",
                            "", "", "", time.strftime("%Y-%m-%d %H:%M:%S",
                                                      time.localtime(c["last_seen"]))])
            return out.getvalue()

    return Handler


def serve(engine, port=8765):
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(engine))
    httpd.daemon_threads = True
    return httpd
