#!/bin/bash
# Builds a fake BAS network with Linux network namespaces (run as root).
#   laptop  10.99.0.5/24        <- wrong subnet, runs BAS IP Finder
#   ctrl1   192.168.1.50/24     fake BACnet controller (#12345) + web server on :80
#   ctrl2   172.16.5.20/24      silent device (only found by ARP sweep)
#   ctrl3   192.168.1.77/24     chatty device that keeps ARPing its gateway 192.168.1.1
# ./lab.sh up | down
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
NS="sw laptop ctrl1 ctrl2 ctrl3"
if [ "$1" = down ]; then
  for n in $NS; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null || true; done
  exit 0
fi
for n in $NS; do ip netns add $n; ip -n $n link set lo up; done
ip -n sw link add br0 type bridge; ip -n sw link set br0 up
i=0
for n in laptop ctrl1 ctrl2 ctrl3; do
  i=$((i+1))
  ip link add v$n type veth peer name eth0 netns $n
  ip link set v$n netns sw; ip -n sw link set v$n master br0 up
  ip -n $n link set eth0 address 02:00:00:00:00:0$i
  ip -n $n link set eth0 up
done
# give ctrl1 a Tridium OUI and ctrl3 a Delta Controls OUI so vendor lookup shows something
ip -n ctrl1 link set eth0 address 00:01:f0:aa:bb:01
ip -n ctrl3 link set eth0 address 00:40:ae:aa:bb:03
ip -n laptop addr add 10.99.0.5/24 dev eth0
ip -n ctrl1 addr add 192.168.1.50/24 dev eth0; ip -n ctrl1 route add default via 192.168.1.1
ip -n ctrl2 addr add 172.16.5.20/24 dev eth0
ip -n ctrl3 addr add 192.168.1.77/24 dev eth0; ip -n ctrl3 route add default via 192.168.1.1
ip netns exec ctrl1 python3 "$HERE/fake_bacnet_device.py" 12345 36 "AHU-1 JACE" 192.168.1.255 >/dev/null 2>&1 &
ip netns exec ctrl1 python3 -m http.server 80 >/dev/null 2>&1 &
ip netns exec ctrl3 sh -c 'while true; do ping -c1 -W1 8.8.8.8 >/dev/null 2>&1; sleep 3; done' &
echo "lab up"
