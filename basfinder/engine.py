"""Discovery engine.

How it finds devices even when the laptop is on the wrong subnet:

1. Passive listening. Every device chatters at Layer 2 no matter what subnet it
   thinks it's on: ARP requests for its gateway, BACnet I-Am / Who-Is
   broadcasts, DHCP requests, gratuitous ARP at boot. Each of those carries the
   device's IP and MAC. We just listen on the wire.

2. Cross-subnet ARP sweep. ARP is Layer 2, so we can ask "who has
   192.168.1.50?" even though the laptop is on 10.0.0.x. We send RFC 5227
   ARP *probes* (sender IP 0.0.0.0) which every IPv4 stack answers and which
   cannot poison anybody's ARP cache. We also send a normal ARP request from
   the laptop's real IP (if it has one) for stacks that ignore probes.

3. BACnet Who-Is to 255.255.255.255. Replies (I-Am) are usually broadcast;
   when they're not, the device ARPs for its gateway, which we also catch.

4. Deep probe of one device. We "borrow" a free IP in the device's own subnet
   (verified free with an ARP probe first), answer ARP for it ourselves, and
   talk to the device directly at Layer 2: TCP SYN check of the common BAS ports
   and BACnet ReadProperty of the Device object (name, model, firmware...).
   Nothing on the laptop's network config changes.
"""
import ipaddress
import logging
import random
import socket
import sys
import threading
import time
from dataclasses import dataclass, field

from scapy.all import (ARP, BOOTP, DHCP, IP, TCP, UDP, Ether, AsyncSniffer,
                       conf, get_if_addr, get_if_hwaddr)

from . import bacnet, winadapters

log = logging.getLogger("basfinder")

BCAST = "ff:ff:ff:ff:ff:ff"

PORTS = {
    80: "HTTP", 443: "HTTPS", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    1911: "Niagara Fox", 4911: "Niagara Fox TLS",
    3011: "Niagara Platform", 5011: "Niagara Platform TLS",
    502: "Modbus TCP", 22: "SSH", 23: "Telnet", 21: "FTP",
    1628: "LonWorks/IP", 44818: "EtherNet/IP", 102: "S7/ISO-TSAP",
}

# Adapters that are almost never the one plugged into a BAS network.
VIRTUAL_ADAPTER_WORDS = [
    "bluetooth", "virtual", "wi-fi direct", "tap-windows", "tap-", "vpn", "hyper-v",
    "vmware", "virtualbox", "loopback", "wan miniport", "teredo", "isatap",
    "npcap", "wintun", "tailscale", "zerotier", "docker", "vethernet", "pseudo",
    "fortinet", "cisco anyconnect", "globalprotect", "pangp",
]

# Words in the OUI vendor name that suggest building-automation gear.
BAS_KEYWORDS = [
    "tridium", "honeywell", "johnson", "siemens", "schneider", "distech",
    "automated logic", "carrier", "delta control", "kmc", "reliable control",
    "contemporary control", "lynxspring", "alerton", "trane", "belimo", "sauter",
    "daikin", "loytec", "optergy", "cimetrics", "control solutions", "moxa",
    "lantronix", "red lion", "phoenix contact", "wago", "beckhoff", "abb",
    "emerson", "danfoss", "yaskawa", "veris", "acuity", "kieback", "priva",
    "teletrol", "american auto", "york", "lennox", "mitsubishi", "sierra monitor",
    "echelon", "adesto", "netburner", "digi international", "rabbit",
    "hms industrial", "anybus", "prolon", "neptronic", "s+s regeltechnik",
    "e-mon", "obvius", "babel", "titan", "easyio", "sontay", "trend control",
    "regin", "sauermann", "johnson controls", "jci", "ewon", "advantech",
    "westermo", "hirschmann", "sixnet", "red lion", "cisco", "ubiquiti",
]


def _is_unicast_v4(ip):
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_multicast or a.is_unspecified or ip == "255.255.255.255"
                or a.is_loopback)


def _oui(mac):
    try:
        r = conf.manufdb.lookup(mac)
        if isinstance(r, tuple):
            r = r[1] or r[0] or ""
        r = r or ""
        if r.lower().replace("-", ":") == mac.lower():
            return ""  # unknown OUI (scapy echoes the MAC back)
        return r
    except Exception:
        return ""


@dataclass
class Device:
    ip: str
    mac: str
    vendor: str = ""
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    sources: set = field(default_factory=set)
    hostname: str = ""
    arp_targets: dict = field(default_factory=dict)   # who this device ARPs for
    other_macs: set = field(default_factory=set)       # duplicate-IP detection
    bacnet: dict = field(default_factory=dict)
    bacnet_behind: dict = field(default_factory=dict)  # MS/TP devices behind a router
    ports: dict = field(default_factory=dict)
    probe: dict = field(default_factory=dict)
    arp_confirmed: bool = False
    notes: list = field(default_factory=list)

    def to_json(self, router_macs):
        ipobj = ipaddress.IPv4Address(self.ip)
        is_bas = any(k in self.vendor.lower() for k in BAS_KEYWORDS) or bool(self.bacnet)
        routed = (self.mac in router_macs and not self.arp_confirmed
                  and not self.bacnet and "dhcp" not in self.sources)
        likely_gw = sorted(self.arp_targets.items(), key=lambda kv: -kv[1])[:3]
        return {
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "is_bas": is_bas,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "sources": sorted(self.sources),
            "hostname": self.hostname,
            "looking_for": [k for k, _ in likely_gw],
            "duplicate_macs": sorted(self.other_macs),
            "bacnet": self.bacnet,
            "bacnet_behind": list(self.bacnet_behind.values()),
            "ports": {str(k): v for k, v in sorted(self.ports.items())},
            "probe": self.probe,
            "routed": routed,
            "link_local": ipobj.is_link_local,
            "subnet24": str(ipaddress.IPv4Network(self.ip + "/24", strict=False)),
            "notes": self.notes,
        }


class Engine:
    def __init__(self):
        self.lock = threading.RLock()
        self.devices = {}            # ip -> Device
        self.dhcp_clients = {}       # mac -> info (devices asking for an address)
        self.mac_ips = {}            # mac -> set(ip) (router detection)
        self.iface = None
        self.my_mac = None
        self.my_ip = None
        self.sniffer = None
        self.sock = None
        self.pkt_count = 0
        self.borrowed = {}           # ip -> expiry (we answer ARP for these)
        self._hooks = []
        self.task = {"name": "", "progress": 0, "total": 0, "running": False, "message": ""}
        self._stop_task = threading.Event()
        self.events = []             # small activity log for the UI

    # ------------------------------------------------------------ interfaces
    @staticmethod
    def _iface_ipv4s(iface):
        """All IPv4 addresses on an adapter, real ones first and 169.254 last."""
        ips = []
        try:
            ips = list((getattr(iface, "ips", None) or {}).get(4, []))
        except Exception:
            pass
        if not ips and getattr(iface, "ip", None):
            ips = [iface.ip]
        ips = [i for i in dict.fromkeys(ips) if i and i != "0.0.0.0"]
        return sorted(ips, key=lambda i: i.startswith("169.254."))

    @staticmethod
    def list_interfaces():
        # Re-read adapters every time so a cable plugged in (or an IP changed)
        # after the app started shows up.
        try:
            conf.ifaces.reload()
        except Exception:
            pass
        win = winadapters.adapter_info()
        out = []
        for iface in conf.ifaces.values():
            try:
                mac = iface.mac or ""
            except Exception:
                mac = ""
            name = str(iface.name)
            if not mac or mac == "00:00:00:00:00:00" or name == "lo":
                continue
            desc = getattr(iface, "description", "") or name
            low = (desc + " " + name).lower()
            virtual = any(k in low for k in VIRTUAL_ADAPTER_WORDS)
            wireless = any(k in low for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11"))
            ips = Engine._iface_ipv4s(iface)
            w = win.get(winadapters.guid_of(iface), {})
            static_ips = w.get("static_ips") or []
            out.append({
                "connected": w.get("connected"),
                "dhcp": w.get("dhcp"),
                "static_ips": static_ips,
                "masks": w.get("masks") or [],
                # Configured static IP that Windows isn't actually using right now
                "static_inactive": [i for i in static_ips if i not in ips],
                "id": name,
                "name": name,
                "description": desc,
                "mac": mac,
                "ip": ips[0] if ips else "",
                "ips": ips,
                "link_local_only": bool(ips) and all(i.startswith("169.254.") for i in ips),
                "virtual": virtual,
                "wireless": wireless,
            })
        # Wired physical adapters first, then wireless, then virtual ones.
        out.sort(key=lambda i: (i["virtual"], i["wireless"], i["description"].lower()))
        return out

    def log_event(self, msg):
        with self.lock:
            self.events.append({"t": time.time(), "msg": msg})
            self.events = self.events[-200:]
        log.info(msg)

    # ------------------------------------------------------------ lifecycle
    def start(self, iface):
        self.stop()
        self.iface = iface
        self.my_mac = get_if_hwaddr(iface).lower()
        self.my_ip = None
        try:
            ips = self._iface_ipv4s(conf.ifaces.dev_from_name(iface))
            self.my_ip = ips[0] if ips else None
        except Exception:
            pass
        if not self.my_ip:
            try:
                ip = get_if_addr(iface)
                self.my_ip = ip if ip and ip != "0.0.0.0" else None
            except Exception:
                pass
        self.sock = conf.L2socket(iface=iface)
        # A BPF filter needs libpcap/Npcap; without it we filter in Python instead.
        bpf = "arp or ip" if conf.use_pcap else None
        self.sniffer = AsyncSniffer(iface=iface, prn=self._on_packet, store=False, filter=bpf)
        self.sniffer.start()
        time.sleep(0.3)
        if not self.sniffer.running and getattr(self.sniffer, "exception", None):
            err = self.sniffer.exception
            self.sniffer = None
            raise RuntimeError(f"Capture failed on {iface}: {err}")
        self.log_event(f"Listening on {iface} (MAC {self.my_mac}, IP {self.my_ip or 'none'})")

    def stop(self):
        self._stop_task.set()
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception:
                pass
            self.sniffer = None
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def clear(self):
        with self.lock:
            self.devices.clear()
            self.dhcp_clients.clear()
            self.mac_ips.clear()

    def send(self, pkt):
        if self.sock is None:
            raise RuntimeError("Not listening on an interface")
        self.sock.send(pkt)

    # ------------------------------------------------------------ passive
    def _device(self, ip, mac, source):
        mac = mac.lower()
        d = self.devices.get(ip)
        now = time.time()
        if d is None:
            d = Device(ip=ip, mac=mac, vendor=_oui(mac))
            self.devices[ip] = d
            if source != "ip":
                self.log_event(f"Found {ip} ({mac} {d.vendor or 'unknown vendor'}) via {source}")
        elif d.mac != mac:
            if source in ("arp", "arp-sweep", "bacnet", "probe"):
                # A trustworthy L2 sighting with a different MAC: possible duplicate IP
                if d.arp_confirmed and source in ("arp", "arp-sweep"):
                    if mac not in d.other_macs:
                        d.other_macs.add(mac)
                        self.log_event(f"WARNING: {ip} answered from two MACs ({d.mac}, {mac}) - duplicate IP?")
                else:
                    d.other_macs.discard(mac)
                    d.mac, d.vendor = mac, _oui(mac)
        d.last_seen = now
        d.sources.add(source)
        if source in ("arp", "arp-sweep", "probe"):
            d.arp_confirmed = True
        self.mac_ips.setdefault(mac, set()).add(ip)
        return d

    def _router_macs(self):
        return {m for m, ips in self.mac_ips.items() if len(ips) > 3}

    def _on_packet(self, pkt):
        try:
            self.pkt_count += 1
            for h in list(self._hooks):
                try:
                    h(pkt)
                except Exception:
                    log.exception("hook failed")
            if Ether not in pkt:
                return
            src_mac = pkt[Ether].src.lower()
            if src_mac == self.my_mac:
                return
            if ARP in pkt:
                self._on_arp(pkt, src_mac)
            elif IP in pkt:
                self._on_ip(pkt, src_mac)
        except Exception:
            log.exception("packet handling failed")

    def _on_arp(self, pkt, src_mac):
        a = pkt[ARP]
        # Answer ARP for IPs we've borrowed for a deep probe.
        if a.op == 1 and a.pdst in self.borrowed and self.borrowed[a.pdst] > time.time():
            reply = (Ether(dst=a.hwsrc, src=self.my_mac) /
                     ARP(op=2, hwsrc=self.my_mac, psrc=a.pdst, hwdst=a.hwsrc, pdst=a.psrc))
            self.send(reply)
            return
        if a.psrc in self.borrowed:
            return
        if not _is_unicast_v4(a.psrc):
            return  # ARP probe from a device doing DAD; its MAC is still useful below
        with self.lock:
            d = self._device(a.psrc, a.hwsrc, "arp-sweep" if a.op == 2 and a.pdst in ("0.0.0.0", self.my_ip) else "arp")
            if a.op == 1 and a.pdst != a.psrc:
                d.arp_targets[a.pdst] = d.arp_targets.get(a.pdst, 0) + 1
            elif a.op == 1 and a.pdst == a.psrc and "gratuitous" not in d.notes:
                d.notes.append("gratuitous")

    def _on_ip(self, pkt, src_mac):
        ip = pkt[IP]
        if UDP in pkt:
            u = pkt[UDP]
            if u.sport in (67, 68) and BOOTP in pkt:
                self._on_dhcp(pkt, src_mac)
                if ip.src == "0.0.0.0":
                    return
            if bacnet.BACNET_PORT in (u.sport, u.dport) or (47808 <= u.sport <= 47823):
                self._on_bacnet(pkt, src_mac)
        if not _is_unicast_v4(ip.src) or ip.src in self.borrowed or ip.src == self.my_ip:
            return
        with self.lock:
            if ip.src not in self.devices or self.devices[ip.src].mac == src_mac:
                self._device(ip.src, src_mac, "ip")
            else:
                self.devices[ip.src].last_seen = time.time()

    def _on_dhcp(self, pkt, src_mac):
        b = pkt[BOOTP]
        if b.op != 1:
            return
        opts = {}
        if DHCP in pkt:
            for o in pkt[DHCP].options:
                if isinstance(o, tuple) and len(o) >= 2:
                    opts[o[0]] = o[1]
        mac = ":".join(f"{x:02x}" for x in bytes(b.chaddr)[:6])
        host = opts.get("hostname", b"")
        host = host.decode("latin-1", "replace") if isinstance(host, bytes) else str(host)
        req = opts.get("requested_addr")
        with self.lock:
            info = self.dhcp_clients.setdefault(mac, {"mac": mac, "vendor": _oui(mac), "count": 0})
            info.update(last_seen=time.time(), hostname=host or info.get("hostname", ""),
                        requested_ip=req or info.get("requested_ip", ""))
            info["count"] += 1
            if info["count"] == 1:
                self.log_event(f"DHCP request from {mac} ({info['vendor'] or 'unknown'})"
                               + (f" asking for its old IP {req}" if req else ""))
            if b.ciaddr and b.ciaddr != "0.0.0.0":
                d = self._device(b.ciaddr, mac, "dhcp")
                if host:
                    d.hostname = host
            for d in self.devices.values():
                if d.mac == mac and host:
                    d.hostname = host

    def _on_bacnet(self, pkt, src_mac):
        ip = pkt[IP]
        info = bacnet.parse(bytes(pkt[UDP].payload))
        if not info:
            return
        with self.lock:
            src_ip = info.get("orig_ip") or ip.src
            if not _is_unicast_v4(src_ip):
                return
            if info.get("orig_ip"):
                # Came through a BBMD: we know the IP but not its MAC.
                d = self.devices.get(src_ip)
                if d is None:
                    d = Device(ip=src_ip, mac="(via BBMD)", vendor="")
                    self.devices[src_ip] = d
                    self.log_event(f"Found {src_ip} via BBMD {ip.src}")
                d.last_seen = time.time()
                d.sources.add("bacnet-bbmd")
            else:
                d = self._device(src_ip, src_mac, "bacnet")
            if info.get("bvlc_func") == bacnet.BVLC_FORWARDED_NPDU:
                bb = self.devices.get(ip.src)
                if bb is not None and "BBMD" not in bb.notes:
                    bb.notes.append("BBMD")
            if info["kind"] == "i-am" and info.get("object_type") == bacnet.OBJECT_TYPE_DEVICE:
                entry = {
                    "instance": info["instance"],
                    "vendor_id": info["vendor_id"],
                    "vendor": bacnet.vendor_name(info["vendor_id"]),
                    "max_apdu": info["max_apdu"],
                    "port": pkt[UDP].sport,
                }
                if "snet" in info:
                    entry.update(network=info["snet"], mac=info["sadr"])
                    key = (info["snet"], info["sadr"])
                    if key not in d.bacnet_behind:
                        self.log_event(f"BACnet device {info['instance']} on network {info['snet']} "
                                       f"MAC {info['sadr']} behind router {src_ip}")
                    d.bacnet_behind[key] = entry
                    if "BACnet router" not in d.notes:
                        d.notes.append("BACnet router")
                else:
                    if not d.bacnet:
                        self.log_event(f"BACnet device {info['instance']} ({entry['vendor']}) at {src_ip}")
                    d.bacnet.update(entry)
            elif info["kind"] == "who-is" and "BACnet client (sends Who-Is)" not in d.notes:
                d.notes.append("BACnet client (sends Who-Is)")

    # ------------------------------------------------------------ tasks
    def _run_task(self, name, fn, *args):
        if self.task["running"]:
            raise RuntimeError(f"'{self.task['name']}' is already running")
        if self.sock is None:
            raise RuntimeError("Pick an interface and start listening first")
        self._stop_task.clear()
        self.task = {"name": name, "progress": 0, "total": 0, "running": True, "message": ""}

        def runner():
            try:
                fn(*args)
            except Exception as e:  # report to UI
                log.exception("task failed")
                self.task["message"] = f"Error: {e}"
            finally:
                self.task["running"] = False
        threading.Thread(target=runner, daemon=True).start()

    def cancel_task(self):
        self._stop_task.set()

    # ARP sweep ----------------------------------------------------
    @staticmethod
    def parse_ranges(text):
        """Return list of (label, first_int, last_int) inclusive address ranges.
        CIDRs skip their network/broadcast address; explicit ranges don't."""
        out = []
        for part in text.replace(",", "\n").split():
            part = part.strip()
            if not part or part.startswith("#"):
                continue
            if "-" in part and "/" not in part:
                a, b = part.split("-", 1)
                a = ipaddress.IPv4Address(a)
                b = ipaddress.IPv4Address(b) if "." in b else ipaddress.IPv4Address(
                    str(a).rsplit(".", 1)[0] + "." + b)
                if int(b) < int(a):
                    raise ValueError(f"Bad range {part}")
                out.append((part, int(a), int(b)))
            else:
                n = ipaddress.IPv4Network(part, strict=False)
                lo, hi = int(n.network_address), int(n.broadcast_address)
                if n.prefixlen < 31:
                    lo, hi = lo + 1, hi - 1
                out.append((str(n), lo, hi))
        return out

    def sweep(self, ranges_text, rate=300):
        ranges = self.parse_ranges(ranges_text)
        if not ranges:
            raise ValueError("Enter at least one range to sweep")
        total = sum(hi - lo + 1 for _, lo, hi in ranges)
        if total > 1_200_000:
            raise ValueError(f"{total:,} addresses is too many - narrow the ranges (max ~1.2M)")
        self._run_task("ARP sweep", self._sweep, ranges, total, max(10, min(int(rate), 5000)))
        return total

    def _sweep(self, ranges, total, rate):
        self.task["total"] = total
        self.log_event(f"ARP sweep of {', '.join(r[0] for r in ranges)} ({total:,} addresses @ {rate}/s)")
        found_before = len(self.devices)
        interval = 1.0 / rate
        nxt = time.perf_counter()
        n = 0
        for _, lo, hi in ranges:
            for addr in range(lo, hi + 1):
                if self._stop_task.is_set():
                    self.task["message"] = "Cancelled"
                    return
                h = str(ipaddress.IPv4Address(addr))
                # RFC 5227 probe: sender IP 0.0.0.0 - can't poison anyone's ARP cache.
                self.send(Ether(dst=BCAST, src=self.my_mac) /
                          ARP(op=1, hwsrc=self.my_mac, psrc="0.0.0.0", pdst=h))
                if self.my_ip:
                    self.send(Ether(dst=BCAST, src=self.my_mac) /
                              ARP(op=1, hwsrc=self.my_mac, psrc=self.my_ip, pdst=h))
                n += 1
                self.task["progress"] = n
                nxt += interval
                delay = nxt - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
        time.sleep(2)
        self.task["message"] = f"Done - {len(self.devices) - found_before} new"
        self.log_event(f"ARP sweep finished, {len(self.devices) - found_before} new addresses")

    def seen_subnets(self):
        with self.lock:
            rm = self._router_macs()
            subs = set()
            for d in self.devices.values():
                j = d.to_json(rm)
                if j["routed"]:
                    continue
                subs.add(j["subnet24"])
                for t in j["looking_for"]:
                    if _is_unicast_v4(t):
                        subs.add(str(ipaddress.IPv4Network(t + "/24", strict=False)))
            for c in self.dhcp_clients.values():
                if c.get("requested_ip"):
                    subs.add(str(ipaddress.IPv4Network(c["requested_ip"] + "/24", strict=False)))
        return sorted(subs, key=lambda s: ipaddress.IPv4Network(s))

    # BACnet Who-Is ------------------------------------------------
    def whois(self, global_broadcast=True):
        self._run_task("BACnet Who-Is", self._whois, global_broadcast)

    def _whois(self, global_broadcast):
        src = self.my_ip or "0.0.0.0"
        payload = bacnet.who_is(global_broadcast=global_broadcast)
        self.task["total"] = 3
        for i in range(3):
            if self._stop_task.is_set():
                return
            self.send(Ether(dst=BCAST, src=self.my_mac) /
                      IP(src=src, dst="255.255.255.255", ttl=64) /
                      UDP(sport=bacnet.BACNET_PORT, dport=bacnet.BACNET_PORT) / payload)
            self.task["progress"] = i + 1
            time.sleep(1.5)
        time.sleep(2)
        self.task["message"] = "Done"
        self.log_event("BACnet Who-Is (255.255.255.255) sent")

    # Deep probe ---------------------------------------------------
    def probe(self, ip):
        with self.lock:
            d = self.devices.get(ip)
        if d is None:
            raise ValueError("Unknown device")
        if not d.mac or ":" not in d.mac:
            raise ValueError("Device MAC unknown (seen via BBMD) - can't probe it directly")
        self._run_task(f"Probe {ip}", self._probe, d)

    def _arp_probe(self, ip, timeout=1.0):
        """Return MAC that answers for ip, or None."""
        got = {}
        ev = threading.Event()

        def hook(pkt):
            if ARP in pkt and pkt[ARP].op == 2 and pkt[ARP].psrc == ip:
                got["mac"] = pkt[ARP].hwsrc
                ev.set()
        self._hooks.append(hook)
        try:
            for _ in range(2):
                self.send(Ether(dst=BCAST, src=self.my_mac) /
                          ARP(op=1, hwsrc=self.my_mac, psrc="0.0.0.0", pdst=ip))
                if ev.wait(timeout / 2):
                    break
        finally:
            self._hooks.remove(hook)
        return got.get("mac")

    def _find_free_ip(self, ip):
        base = ipaddress.IPv4Address(ip)
        net = ipaddress.IPv4Network(ip + "/24", strict=False)
        with self.lock:
            known = set(self.devices)
        for off in [1, -1, 2, -2, 3, -3, 5, -5, 7, -7, 10, -10, 20, -20, 50, -50, 100, -100]:
            cand = base + off
            if cand not in net or cand in (net.network_address, net.broadcast_address):
                continue
            c = str(cand)
            if c in known or c == self.my_ip:
                continue
            if self._arp_probe(c) is None:
                return c
        return None

    def _probe(self, d):
        ip, mac = d.ip, d.mac
        steps = ["arp", "borrow", "tcp", "bacnet"]
        self.task["total"] = len(steps)
        result = {"time": time.time()}

        # 1. Is it alive right now?
        self.task["message"] = "Checking device is alive"
        live = self._arp_probe(ip, 1.5)
        result["alive"] = bool(live)
        if live:
            with self.lock:
                self._device(ip, live, "probe")
                mac = live
        self.task["progress"] = 1

        # 2. Borrow an IP in its subnet
        self.task["message"] = "Finding a free IP in the device's subnet"
        borrowed = self._find_free_ip(ip)
        result["borrowed_ip"] = borrowed
        self.task["progress"] = 2
        if not borrowed:
            result["error"] = "Couldn't find a free IP next to the device"
            d.probe = result
            self.task["message"] = result["error"]
            return
        self.borrowed[borrowed] = time.time() + 60
        # Pre-seed the device's ARP cache with an unsolicited reply to it alone
        self.send(Ether(dst=mac, src=self.my_mac) /
                  ARP(op=2, hwsrc=self.my_mac, psrc=borrowed, hwdst=mac, pdst=ip))

        try:
            # 3. TCP SYN check
            self.task["message"] = "Checking TCP ports"
            ports = self._syn_scan(ip, mac, borrowed, list(PORTS))
            with self.lock:
                d.ports = {p: PORTS[p] for p, st in ports.items() if st == "open"}
            result["closed_ports"] = sorted(p for p, st in ports.items() if st == "closed")
            result["tcp_responded"] = any(st != "filtered" for st in ports.values())
            self.task["progress"] = 3

            # 4. BACnet
            self.task["message"] = "Asking BACnet device for its details"
            bac = self._bacnet_probe(ip, mac, borrowed, d.bacnet.get("instance"),
                                     d.bacnet.get("port", bacnet.BACNET_PORT))
            if bac:
                with self.lock:
                    d.bacnet.update(bac)
            result["bacnet"] = bool(bac)
            self.task["progress"] = 4
        finally:
            self.borrowed.pop(borrowed, None)
        d.probe = result
        open_s = ", ".join(f"{p} {PORTS[p]}" for p in sorted(d.ports)) or "none"
        self.task["message"] = f"Done - open ports: {open_s}"
        self.log_event(f"Probe {ip}: open ports {open_s}; BACnet {'yes' if bac else 'no'}")

    def _syn_scan(self, ip, mac, src_ip, ports, timeout=2.5):
        state = {p: "filtered" for p in ports}
        sport_base = random.randint(40000, 60000)
        sports = {sport_base + i: p for i, p in enumerate(ports)}

        def hook(pkt):
            if IP in pkt and TCP in pkt and pkt[IP].src == ip and pkt[IP].dst == src_ip:
                t = pkt[TCP]
                p = sports.get(t.dport)
                if p is None:
                    return
                if t.flags & 0x12 == 0x12:
                    state[p] = "open"
                    # tear it down politely
                    self.send(Ether(dst=mac, src=self.my_mac) /
                              IP(src=src_ip, dst=ip) /
                              TCP(sport=t.dport, dport=t.sport, flags="R", seq=t.ack))
                elif t.flags & 0x04:
                    state[p] = "closed"
        self._hooks.append(hook)
        try:
            for attempt in range(2):
                for sp, p in sports.items():
                    if state[p] != "filtered":
                        continue
                    self.send(Ether(dst=mac, src=self.my_mac) /
                              IP(src=src_ip, dst=ip) /
                              TCP(sport=sp, dport=p, flags="S", seq=random.randint(0, 2**31),
                                  options=[("MSS", 1460)]))
                    time.sleep(0.01)
                end = time.time() + timeout
                while time.time() < end and any(v == "filtered" for v in state.values()):
                    time.sleep(0.1)
        finally:
            self._hooks.remove(hook)
        return state

    def _bacnet_probe(self, ip, mac, src_ip, instance, port):
        replies = {}
        lock = threading.Lock()
        ev = threading.Event()

        def hook(pkt):
            # I-Am is often broadcast even when asked by unicast, so don't require dst == us
            if IP in pkt and UDP in pkt and pkt[IP].src == ip:
                info = bacnet.parse(bytes(pkt[UDP].payload))
                if info:
                    with lock:
                        if info["kind"] == "i-am" and "snet" not in info:
                            replies["i-am"] = info
                        elif "invoke_id" in info and pkt[IP].dst == src_ip:
                            replies[info["invoke_id"]] = info
                    ev.set()

        def send(payload):
            self.send(Ether(dst=mac, src=self.my_mac) / IP(src=src_ip, dst=ip) /
                      UDP(sport=bacnet.BACNET_PORT, dport=port) / payload)

        self._hooks.append(hook)
        out = {}
        try:
            if instance is None:
                for _ in range(2):
                    send(bacnet.who_is(global_broadcast=False, unicast=True))
                    end = time.time() + 1.5
                    while time.time() < end and "i-am" not in replies:
                        time.sleep(0.05)
                    if "i-am" in replies:
                        break
                ia = replies.get("i-am")
                if not ia:
                    return {}
                instance = ia["instance"]
                out.update(instance=instance, vendor_id=ia["vendor_id"],
                           vendor=bacnet.vendor_name(ia["vendor_id"]), max_apdu=ia["max_apdu"],
                           port=port)
            invoke = random.randint(1, 200)
            for i, (prop, key) in enumerate(bacnet.PROBE_PROPERTIES.items()):
                inv = (invoke + i) & 0xFF
                for _ in range(2):
                    send(bacnet.read_property(instance, prop, inv))
                    end = time.time() + 1.2
                    while time.time() < end and inv not in replies:
                        time.sleep(0.03)
                    if inv in replies:
                        break
                r = replies.get(inv)
                if r and r["kind"] == "complex-ack" and r.get("value") not in (None, ""):
                    out[key] = r["value"]
        finally:
            self._hooks.remove(hook)
        return out

    # ------------------------------------------------------------ snapshot
    def snapshot(self):
        with self.lock:
            rm = self._router_macs()
            devs = [d.to_json(rm) for d in self.devices.values()]
            dhcp = [dict(c) for c in self.dhcp_clients.values()]
            return {
                "iface": self.iface,
                "my_ip": self.my_ip,
                "my_mac": self.my_mac,
                "listening": self.sniffer is not None,
                "packets": self.pkt_count,
                "devices": sorted(devs, key=lambda x: ipaddress.IPv4Address(x["ip"])),
                "dhcp_clients": dhcp,
                "router_macs": sorted(rm),
                "task": dict(self.task),
                "events": self.events[-40:],
                "platform": sys.platform,
            }


def join_commands(iface_name, ip, prefix=24):
    """Commands to temporarily put the laptop on the device's subnet."""
    net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    mask = str(net.netmask)
    return {
        "windows": [
            f'netsh interface ipv4 set address name="{iface_name}" static {ip} {mask}',
            f'REM ...when finished, go back to DHCP:',
            f'netsh interface ipv4 set address name="{iface_name}" dhcp',
        ],
        "windows_add": [
            f'REM If the adapter already has a static IP you can ADD a second one instead:',
            f'netsh interface ipv4 add address name="{iface_name}" {ip} {mask}',
            f'netsh interface ipv4 delete address name="{iface_name}" {ip}',
        ],
        "linux": [f"sudo ip addr add {ip}/{prefix} dev {iface_name}",
                  f"sudo ip addr del {ip}/{prefix} dev {iface_name}"],
        "macos": [f"sudo ifconfig {iface_name} alias {ip} {mask}",
                  f"sudo ifconfig {iface_name} -alias {ip}"],
    }
