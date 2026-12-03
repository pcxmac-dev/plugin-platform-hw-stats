# Licence requirements: plugin-platform-hw-stats

What the licences of this repository, and of what it uses, ask of anyone who copies, ships or runs it.

## This repository's code

Everything in this repository that is not listed under the next heading is Liminal's own code, released under the
BSD Zero Clause License (0BSD, SPDX `0BSD`). The full text is in [LICENSE](LICENSE). In short: use it for anything,
copy it, change it, ship it or sell it, with or without credit. There are no conditions, and there is no warranty.

The copyright holder (the Liminal authors, pcxmac-dev) may release future versions under a stricter licence if that
is ever needed. Every version already released stays 0BSD: what you have under 0BSD, you keep under 0BSD.

Outside contributions are accepted only under 0BSD, on terms that keep that freedom: by sending one, you release it
under 0BSD and agree that the copyright holder may release later versions, your contribution included, under a
stricter licence.

## Third-party parts in this repository

None.

## Dependencies (installed, not included)

- **liminal-libs** (`liminal-libs>=1.52.0`): Liminal's own library (pcxmac-dev/liminal-libs). It is 0BSD under the same decision (D21) as this repository. Its own bundled parts and dependencies are listed in its LICENSE.md.
- **pytest** (the `dev` extra, for the tests only; not needed to run the plugin): MIT.

These are installed by pip beside this package. None of them is included in this repository. They are notice-only: if you redistribute one, keep its licence notice with it.

## Software and services it drives

- **Windows' own components** (kernel32, ntdll and iphlpapi; `ping`, `tracert`, `nslookup`): part of Windows, under Microsoft's licence terms for your copy of Windows. Nothing is shipped.
- **Linux**'s `/proc` and `/sys` (the kernel, GPL-2.0, read as files), and `ping`, `traceroute` and `nslookup` (iputils, traceroute, BIND): each under its distribution's licence, not read here: UNKNOWN (to check). Nothing of them is linked or shipped.
- **UPnP Internet Gateway Device** on your router, asked over the network: your router's own software.
- **Npcap** (`wpcap.dll`, Nmap Software), loaded into the platform's process through liminal-libs' `capture.py` (ctypes), and only if you installed it: **proprietary** (the Npcap License). Free on up to five computers (virtual machines and containers count). Copies used only with Nmap, Wireshark or Microsoft Defender for Identity are exempt, but a copy Liminal uses counts. Not on a system shared by more than five users. No redistribution, and its preamble asks special permission from the Nmap Project for use from other software. More than that needs a paid Npcap OEM licence. Liminal never ships Npcap. This is a real licence requirement on the Windows capture path, and it falls on whoever installs and uses Npcap. The plugin uses it for the path check's packet watch.
- **libpcap** (the Tcpdump Group), the Linux side of that watch: BSD-3-Clause.

None of this is shipped by Liminal. You install it, or the plugin installs it on your machine when you ask, and you accept its licence or terms. Liminal runs it as a separate program or talks to it through its API; nothing of it is copied into this repository or linked into its code (Npcap and libpcap aside: liminal-libs loads your installed copy). So its licence puts no requirement on this repository's code. It binds whoever installs, runs or redistributes that software.

## Data terms

- **OpenDNS** (Cisco), for this network's public address: its consumer terms (https://www.opendns.com/consumer-terms/, linked on the plugin's page).
- **Google Public DNS**, the same: its terms (https://developers.google.com/speed/public-dns/terms, linked).
- **portchecker.io**, for the from-the-internet port check: its terms UNKNOWN (to confirm). Its source is GPL-3.0, which asks nothing of a user of the hosted service.
- **check-host.net**, the same: terms UNKNOWN (to confirm); it enforces its own limits.
- **portquiz.net**, for the outbound check: terms UNKNOWN (to confirm).

Each answer is about your own address and ports, asked only while the plugin is attached or when you ask, and shown to you only. Personal use is what they serve; commercial use and redistribution of their answers are not covered by anything the plugin states.

Liminal's master licence summary: https://github.com/pcxmac-dev/liminal/blob/main/LICENSES.md
