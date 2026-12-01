# BAS IP Finder

Find the IP address of a controller, JACE, router or other BAS device when nobody knows what it's set to. Plug your laptop into the same switch or port as the device. **Your laptop's IP doesn't need to be on the right subnet.**

## How it finds devices you can't reach

| Method | What it does | Where it helps |
|---|---|---|
| **Listen** (always on) | Records every device that sends anything on the wire: ARP for its gateway, BACnet broadcasts, DHCP requests, gratuitous ARP at boot. | Most controllers show up within a minute. **Power-cycling the device** makes it announce itself right away. |
| **"Looking for"** | Shows the address each device keeps ARPing for, which is almost always its configured gateway. | Tells you the subnet the device expects to be on. |
| **BACnet Who-Is** | Sends a global Who-Is to 255.255.255.255:47808. | Finds BACnet/IP devices and the MS/TP devices behind BACnet routers. Shows device instance and vendor. |
| **ARP sweep** | Asks "who has 192.168.1.50?" for every address in the ranges you enter. ARP works below IP, so the subnet doesn't matter. | Finds devices that stay quiet until someone talks to them. |
| **DHCP watch** | Lists devices requesting an address, including their hostname and the **old IP they ask for**. | Catches devices set to DHCP on a network that has no DHCP server. |
| **Probe** (per device) | Borrows a free IP next to the device and checks it first. Then checks the common BAS ports (HTTP/S, Niagara Fox 1911/4911, Platform 3011/5011, Modbus 502, SSH, ...) and reads the BACnet **name, model, firmware and location**. | Identifies the device. Your laptop's network settings are not changed. |

It also flags **duplicate IPs** (one IP answering from two MACs), **169.254 link-local** devices (DHCP failed), BBMDs, BACnet routers, and addresses that only appear in traffic passing through a router.

Once you've found a device, click it. The app gives you copy-and-paste commands to put your laptop on that subnet (with an IP the probe checked is free), plus a link to the device's web page.

## Install on a field laptop (Windows)

1. Install **Npcap** from https://npcap.com. If Wireshark is installed, you already have it. Use the default options.
2. Copy `bas-ip-finder.exe` onto the laptop.
3. Run it. It asks for Administrator access, which it needs to send and capture raw packets. Your browser opens to the app at `http://127.0.0.1:8765`.
4. Pick the Ethernet adapter, then click **Start listening**.

### Getting the .exe

- **Easiest:** download `bas-ip-finder.exe` from this repo's **Releases** page. Pushing a tag like `v1.0.1` builds and publishes a new one automatically; every push to `main` also builds one under **Actions**.
- **Or on any Windows PC with Python 3.10+:** double-click `build_windows.bat`. The result is `dist\bas-ip-finder.exe`.
- **Or run it from source:** run `pip install scapy`, then right-click `run_from_source_windows.bat` and choose **Run as administrator**.

On macOS or Linux, run `pip install scapy`, then `sudo python3 -m basfinder`.

## Suggested workflow on site

1. Plug into the device directly, or into the same switch or VLAN. Start listening.
2. Wait 30 to 60 seconds. If you can, power-cycle the device.
3. Click **BACnet Who-Is**.
4. Click **Subnets seen so far**, then **Sweep**. If nothing shows up, try **Common defaults**, then **All 192.168.x.x** (about 4 minutes at 300/s), then **169.254**.
5. Click the device, then **Probe this device**, and use the "Get on its subnet" commands to reach its web UI.
6. Click **Export CSV** for your job notes.

## Safety on live building networks

- The ARP sweep uses RFC 5227 **ARP probes** (sender IP 0.0.0.0). These can't overwrite any device's ARP table. It also sends normal ARP requests from the laptop's own real IP, if it has one. It never claims anyone else's address.
- The probe only borrows an IP after an ARP probe gets no answer for it. It uses that IP to talk to one device only, then releases it (about a minute at most).
- Sweep rate defaults to 300 packets/s. Turn it down on old or fragile networks.
- Global Who-Is makes every MS/TP device reply. On large sites with slow trunks, untick "include MS/TP" to keep the Who-Is on the IP network only.
- The web UI listens only on 127.0.0.1, so nobody else on the network can reach it.

## Limits

- You must be on the **same Layer 2 segment / VLAN** as the device. Nothing crosses a router or another VLAN at Layer 2. If the switch port is in a different VLAN, connect to the right port or directly to the device.
- A device that never transmits and has no IP in the ranges you sweep can't be found. Power-cycling usually makes it transmit.
- The BACnet vendor-ID list covers the common vendors. Others show as "Vendor ID n" (look it up at bacnet.org).

## Testing (Linux)

`sudo lab/test_lab.sh` builds a fake site with network namespaces: a laptop on 10.99.0.x, a fake Tridium BACnet controller on 192.168.1.50, a chatty Delta device on 192.168.1.77, and a silent device on 172.16.5.20. It checks that all of them are found and probed.
