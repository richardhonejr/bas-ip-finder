"""Fake BACnet/IP controller for lab testing. Usage: fake_bacnet_device.py <instance> <vendor_id> <name> <bcast>"""
import socket, struct, sys
inst, vid, name, bcast = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 47808))
objid = struct.pack("!I", (8 << 22) | inst)
def bvlc(f, body): return struct.pack("!BBH", 0x81, f, 4 + len(body)) + body
def cstr(v):
    b = b"\x00" + v.encode()
    return (bytes([0x75, len(b)]) if len(b) > 4 else bytes([0x70 | len(b)])) + b
props = {77: name, 70: "FAKE-CTRL-100", 121: "Lab Controls Inc", 44: "4.2.1", 12: "app 1.0"}
while True:
    data, addr = s.recvfrom(1500)
    if len(data) < 8 or data[0] != 0x81: continue
    i = 4; ctrl = data[i+1]; i += 2
    if ctrl & 0x20: i += 3 + data[i+2]
    if ctrl & 0x08: i += 3 + data[i+2]
    if ctrl & 0x20: i += 1
    apdu = data[i:]
    if apdu[:2] == b"\x10\x08":
        iam = b"\x01\x00" + b"\x10\x00\xc4" + objid + b"\x22\x05\xc4\x91\x00\x21" + bytes([vid])
        s.sendto(bvlc(0x0b, iam), (bcast, 47808))
    elif apdu[0] >> 4 == 0 and apdu[3] == 0x0c:
        inv = apdu[2]; prop = apdu[10]
        if prop in props:
            body = b"\x01\x00" + bytes([0x30, inv, 0x0c, 0x0c]) + objid + bytes([0x19, prop, 0x3e]) + cstr(props[prop]) + b"\x3f"
        else:
            body = b"\x01\x00" + bytes([0x50, inv, 0x0c, 0x91, 0x02, 0x91, 0x20])
        s.sendto(bvlc(0x0a, body), addr)
