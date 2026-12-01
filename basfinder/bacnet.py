"""Minimal BACnet/IP encode/decode - just enough for discovery.

Only what we need: Who-Is, I-Am, ReadProperty of a few Device properties,
and enough BVLC/NPDU parsing to see devices behind BBMDs and MS/TP routers.
"""
import struct

BACNET_PORT = 47808

# BVLC functions
BVLC_FORWARDED_NPDU = 0x04
BVLC_ORIGINAL_UNICAST = 0x0A
BVLC_ORIGINAL_BROADCAST = 0x0B

# Device object properties we ask for during a deep probe
PROP_OBJECT_NAME = 77
PROP_MODEL_NAME = 70
PROP_VENDOR_NAME = 121
PROP_FIRMWARE = 44
PROP_APP_SOFTWARE = 12
PROP_LOCATION = 58
PROP_DESCRIPTION = 28

PROBE_PROPERTIES = {
    PROP_OBJECT_NAME: "name",
    PROP_MODEL_NAME: "model",
    PROP_VENDOR_NAME: "vendor_name",
    PROP_FIRMWARE: "firmware",
    PROP_APP_SOFTWARE: "app_version",
    PROP_LOCATION: "location",
    PROP_DESCRIPTION: "description",
}

# A partial list of ASHRAE-assigned BACnet vendor IDs (most common in the field).
# Anything not listed is shown as "Vendor ID n" - look it up at bacnet.org/vendorid.
VENDOR_IDS = {
    0: "ASHRAE", 1: "NIST", 2: "Trane", 3: "Daikin Applied (McQuay)", 4: "PolarSoft",
    5: "Johnson Controls", 6: "American Auto-Matrix", 7: "Siemens", 8: "Delta Controls",
    9: "Siemens", 10: "Schneider Electric", 11: "TAC", 12: "Orion Analysis",
    13: "Teletrol", 14: "Cimetrics", 15: "Cornell University", 16: "Carrier",
    17: "Honeywell", 18: "Alerton / Honeywell", 19: "TAC AB", 20: "Hewlett-Packard",
    22: "Siemens (Cerberus)", 23: "York Controls", 24: "Automated Logic",
    25: "CSI Control Systems", 26: "Phoenix Controls", 28: "KMC Controls",
    32: "Simplex", 34: "Notifier", 35: "Reliable Controls", 36: "Tridium",
    37: "Sierra Monitor / MSA", 39: "Kieback & Peter", 42: "Acuity Brands",
    364: "Distech Controls",
}

OBJECT_TYPE_DEVICE = 8


def vendor_name(vid):
    if vid is None:
        return ""
    return VENDOR_IDS.get(vid, f"Vendor ID {vid}")


# ---------------------------------------------------------------- encoding

def _bvlc(function, npdu_apdu):
    return struct.pack("!BBH", 0x81, function, 4 + len(npdu_apdu)) + npdu_apdu


def who_is(global_broadcast=True, unicast=False, low=None, high=None):
    """Build a Who-Is. global_broadcast adds DNET=0xFFFF so routers forward it
    to MS/TP trunks too (that's what YABE / Niagara do)."""
    if global_broadcast:
        npdu = bytes([0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF])
    else:
        npdu = bytes([0x01, 0x00])
    apdu = bytes([0x10, 0x08])
    if low is not None and high is not None:
        apdu += _ctx_unsigned(0, low) + _ctx_unsigned(1, high)
    func = BVLC_ORIGINAL_UNICAST if unicast else BVLC_ORIGINAL_BROADCAST
    return _bvlc(func, npdu + apdu)


def _ctx_unsigned(tag, value):
    if value < 0x100:
        data = struct.pack("!B", value)
    elif value < 0x10000:
        data = struct.pack("!H", value)
    elif value < 0x1000000:
        data = struct.pack("!I", value)[1:]
    else:
        data = struct.pack("!I", value)
    return bytes([(tag << 4) | 0x08 | len(data)]) + data


def read_property(instance, prop, invoke_id):
    objid = (OBJECT_TYPE_DEVICE << 22) | (instance & 0x3FFFFF)
    npdu = bytes([0x01, 0x04])  # expecting reply
    apdu = bytes([0x00, 0x05, invoke_id & 0xFF, 0x0C])
    apdu += bytes([0x0C]) + struct.pack("!I", objid)
    apdu += _ctx_unsigned(1, prop)
    return _bvlc(BVLC_ORIGINAL_UNICAST, npdu + apdu)


# ---------------------------------------------------------------- decoding

class Tag:
    __slots__ = ("number", "context", "length", "data", "opening", "closing", "size")


def _read_tag(buf, i):
    t = Tag()
    b = buf[i]
    t.number = b >> 4
    t.context = bool(b & 0x08)
    lvt = b & 0x07
    i += 1
    if t.number == 0x0F:
        t.number = buf[i]
        i += 1
    t.opening = t.context and lvt == 6
    t.closing = t.context and lvt == 7
    if t.opening or t.closing:
        t.length = 0
        t.data = b""
        t.size = i
        return t, i
    if not t.context and t.number == 1:  # boolean, value in LVT
        t.length = 0
        t.data = bytes([lvt])
        return t, i
    if lvt == 5:
        ln = buf[i]
        i += 1
        if ln == 254:
            ln = struct.unpack("!H", buf[i:i + 2])[0]
            i += 2
        elif ln == 255:
            ln = struct.unpack("!I", buf[i:i + 4])[0]
            i += 4
    else:
        ln = lvt
    t.length = ln
    t.data = bytes(buf[i:i + ln])
    return t, i + ln


def _unsigned(data):
    v = 0
    for b in data:
        v = (v << 8) | b
    return v


def _decode_value(tag):
    """Decode an application-tagged primitive into something printable."""
    if tag.context:
        return None
    n, d = tag.number, tag.data
    if n == 2 or n == 9:  # unsigned / enumerated
        return _unsigned(d)
    if n == 7:  # character string
        if not d:
            return ""
        charset, s = d[0], d[1:]
        if charset == 4:
            return s.decode("utf-16-be", "replace")
        if charset == 5:
            return s.decode("utf-32-be", "replace")
        return s.decode("utf-8", "replace") if charset == 0 else s.decode("latin-1", "replace")
    if n == 12:  # object id
        v = _unsigned(d)
        return (v >> 22, v & 0x3FFFFF)
    if n == 1:
        return bool(d[0])
    return d.hex()


def parse(payload):
    """Parse a BACnet/IP UDP payload.

    Returns dict with keys:
      bvlc_func, orig_ip (for Forwarded-NPDU), snet, sadr (routed source),
      kind ('i-am', 'who-is', 'complex-ack', 'error', 'other'), and decoded fields.
    Returns None if this isn't BACnet/IP.
    """
    try:
        buf = bytes(payload)
        if len(buf) < 4 or buf[0] != 0x81:
            return None
        func = buf[1]
        blen = struct.unpack("!H", buf[2:4])[0]
        buf = buf[:blen]
        out = {"bvlc_func": func, "kind": "other"}
        i = 4
        if func == BVLC_FORWARDED_NPDU:
            out["orig_ip"] = ".".join(str(x) for x in buf[4:8])
            out["orig_port"] = struct.unpack("!H", buf[8:10])[0]
            i = 10
        elif func not in (BVLC_ORIGINAL_UNICAST, BVLC_ORIGINAL_BROADCAST, 0x09):
            out["kind"] = "bvlc"
            return out
        # NPDU
        if buf[i] != 0x01:
            return out
        ctrl = buf[i + 1]
        i += 2
        if ctrl & 0x20:  # DNET present
            dlen = buf[i + 2]
            i += 3 + dlen
        if ctrl & 0x08:  # SNET present
            out["snet"] = struct.unpack("!H", buf[i:i + 2])[0]
            slen = buf[i + 2]
            out["sadr"] = buf[i + 3:i + 3 + slen].hex()
            i += 3 + slen
        if ctrl & 0x20:
            i += 1  # hop count
        if ctrl & 0x80:
            out["kind"] = "network-msg"
            return out
        apdu = buf[i:]
        if not apdu:
            return out
        ptype = apdu[0] >> 4
        if ptype == 1:  # unconfirmed request
            svc = apdu[1]
            if svc == 0x00:  # I-Am
                j = 2
                t, j = _read_tag(apdu, j)
                otype, inst = _decode_value(t)
                t, j = _read_tag(apdu, j)
                max_apdu = _decode_value(t)
                t, j = _read_tag(apdu, j)
                seg = _decode_value(t)
                t, j = _read_tag(apdu, j)
                vid = _decode_value(t)
                out.update(kind="i-am", object_type=otype, instance=inst,
                           max_apdu=max_apdu, segmentation=seg, vendor_id=vid)
            elif svc == 0x08:
                out["kind"] = "who-is"
            elif svc == 0x07:
                out["kind"] = "who-has"
        elif ptype == 3:  # complex ack
            out["kind"] = "complex-ack"
            out["invoke_id"] = apdu[1]
            svc = apdu[2]
            if svc == 0x0C:  # ReadProperty-ACK
                j = 3
                t, j = _read_tag(apdu, j)  # object id
                t, j = _read_tag(apdu, j)  # property id
                out["property"] = _unsigned(t.data)
                t, j = _read_tag(apdu, j)
                if t.context and t.number == 1:  # optional array index
                    t, j = _read_tag(apdu, j)
                if t.opening:
                    t, j = _read_tag(apdu, j)
                    out["value"] = _decode_value(t)
        elif ptype == 5:
            out["kind"] = "error"
            out["invoke_id"] = apdu[1]
        elif ptype in (6, 7):
            out["kind"] = "reject" if ptype == 6 else "abort"
            out["invoke_id"] = apdu[1]
        return out
    except (IndexError, struct.error, TypeError, ValueError):
        return None
