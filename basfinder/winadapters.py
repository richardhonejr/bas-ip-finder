"""Windows-only: what each adapter is *configured* with, and whether it's connected.

Windows stops reporting a static IP while the adapter is down (cable unplugged)
and may show only a leftover 169.254 address. Reading the configured settings
from the registry lets the app show "192.168.1.200 (static) - cable unplugged"
instead of a confusing 169.254 address.

Everything here fails soft: on any error, or on other platforms, it returns {}.
"""
import sys

IF_OPER_STATUS_UP = 1


def _norm_guid(g):
    if isinstance(g, bytes):
        g = g.decode("ascii", "ignore")
    g = str(g or "").strip().upper()
    if g and not g.startswith("{"):
        g = "{" + g + "}"
    return g


def _registry_config(guid):
    import winreg
    key = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" + "\\" + guid
    out = {"dhcp": None, "static_ips": [], "masks": []}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
        def val(name):
            try:
                return winreg.QueryValueEx(k, name)[0]
            except OSError:
                return None
        dhcp = val("EnableDHCP")
        out["dhcp"] = bool(dhcp) if dhcp is not None else None
        ips = val("IPAddress") or []
        masks = val("SubnetMask") or []
        if isinstance(ips, str):
            ips = [ips]
        if isinstance(masks, str):
            masks = [masks]
        pairs = [(i, m) for i, m in zip(ips, masks + [""] * len(ips)) if i and i != "0.0.0.0"]
        out["static_ips"] = [i for i, _ in pairs]
        out["masks"] = [m for _, m in pairs]
    return out


def adapter_info():
    """Return {GUID: {"connected": bool|None, "dhcp": bool|None, "static_ips": [...], "masks": [...]}}."""
    if sys.platform != "win32":
        return {}
    info = {}
    try:
        from scapy.arch.windows.structures import GetAdaptersAddresses
        for a in GetAdaptersAddresses():
            guid = _norm_guid(a.get("adapter_name"))
            if not guid:
                continue
            st = a.get("oper_status")
            try:
                st = int(st)
            except (TypeError, ValueError):
                st = None
            info[guid] = {"connected": (st == IF_OPER_STATUS_UP) if st is not None else None}
    except Exception:
        pass
    for guid in list(info):
        try:
            info[guid].update(_registry_config(guid))
        except Exception:
            info[guid].update(dhcp=None, static_ips=[], masks=[])
    return info


def guid_of(iface):
    """Best-effort GUID for a scapy interface object."""
    for attr in ("guid", "network_name", "pcap_name"):
        v = getattr(iface, attr, None)
        if v and "{" in str(v):
            return _norm_guid("{" + str(v).split("{", 1)[1])
    return ""
