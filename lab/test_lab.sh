#!/bin/bash
# End-to-end test against the namespace lab. Run as root on Linux.
cd "$(dirname "$0")/.."
lab/lab.sh down; lab/lab.sh up
ip netns exec laptop python3 -m basfinder --iface eth0 --no-browser > /tmp/basfinder-lab.log 2>&1 &
APP=$!; trap 'kill $APP; lab/lab.sh down' EXIT
N="ip netns exec laptop curl -s -H Content-Type:application/json"
sleep 6
$N -X POST localhost:8765/api/sweep -d '{"ranges":"192.168.1.0/24\n172.16.5.1-254","rate":1000}' >/dev/null; sleep 4
$N -X POST localhost:8765/api/probe -d '{"ip":"192.168.1.50"}' >/dev/null; sleep 2
for i in $(seq 40); do $N localhost:8765/api/state | grep -q '"running": true' || break; sleep 1; done
$N localhost:8765/api/state | python3 -c '
import json,sys; s=json.load(sys.stdin); d={x["ip"]:x for x in s["devices"]}
ok = lambda c,m: print(("PASS " if c else "FAIL ")+m)
ok("192.168.1.77" in d and d["192.168.1.77"]["looking_for"]==["192.168.1.1"], "passive: chatty device + its gateway")
ok("172.16.5.20" in d, "sweep: silent device on 172.16.5.x")
j=d.get("192.168.1.50",{})
ok(j.get("bacnet",{}).get("instance")==12345, "BACnet instance")
ok(j.get("bacnet",{}).get("name")=="AHU-1 JACE", "BACnet ReadProperty via borrowed IP")
ok("80" in j.get("ports",{}), "cross-subnet port check"); print(j.get("bacnet"), s["task"])
ok(j.get("vendor","").startswith("Tridium"), "OUI vendor")'
