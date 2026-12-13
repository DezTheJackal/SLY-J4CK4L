<p align="center"><img src="assets/banner.svg" alt="SLY-J4CK4L"></p>

# SLY-J4CK4L

One-button anonymisation for investigations: **debug → fix → VPN → Tor → proxies → proxy chain → kill switch → verify.**
Terminal (numbered menu, same flow as DiGIT-Scrape) and GUI. Python 3.8+, stdlib only. Debian / Ubuntu / Kali.

## Quick start
```bash
sudo python3 sly_j4ck4l.py            # numbered menu
sudo python3 sly_j4ck4l.py --auto     # no prompts: everything, then verify
sudo python3 sly_j4ck4l.py --gui      # big ENGAGE button
sudo python3 sly_j4ck4l.py --stop     # disengage, restore normal networking
```

## What AUTO does
1. **Clean slate** – removes leftovers from any previous run.
2. **Network debug & auto-fix** – default route, MTU, raw connectivity, DNS (restarts resolver, falls back to 9.9.9.9/1.1.1.1), clock skew (Tor/TLS break above ~2 min), captive portal, missing packages (apt), busy ports, Tor reachability (switches to bridges if blocked).
3. **VPN** – WireGuard (`.conf`) or OpenVPN (`.ovpn`); checks traffic actually flows before continuing.
4. **Proxies** – tests your list (and optionally public lists) concurrently, keeps the fastest working ones.
5. **Tor** – private instance (SOCKS 9250 / control 9251 / DNS 9253 / Trans 9240), optional `--exit-country`.
6. **Firewall** – Tor on: system-wide transparent routing + DNS capture + IPv6 block. VPN only: kill switch.
7. **Verify** – exit IP, real IP hidden, `IsTor`, DNS, IPv6, firewall, VPN interface. JSON report via `--output`.

Layering with everything on: `you → VPN → Tor (system-wide) → internet`. The proxy chain is app-level: `proxychains4 -f /var/lib/sly-j4ck4l/proxychains.conf <cmd>` (or `--run "<cmd>"`).

**Fail-safe:** the firewall is locked only after Tor has bootstrapped / the VPN passes traffic. Any failure rolls everything back.

## Your own VPN
```bash
sudo python3 sly_j4ck4l.py --deploy-vpn root@your-vps     # generates keys, provisions WireGuard over ssh, imports sly-own.conf
sudo python3 sly_j4ck4l.py --import-vpn provider.conf     # or bring any WireGuard/OpenVPN profile
```
OpenVPN profiles needing credentials: put `user` and `pass` on two lines in `/var/lib/sly-j4ck4l/vpn/<profile>.auth`.

## Files (`/var/lib/sly-j4ck4l/`)
`proxies.txt` (`scheme://[user:pass@]host:port` per line) · `bridges.txt` (obfs4 bridge lines) · `vpn/` · `proxychains.conf` · `sly.log`

## Options
`--no-vpn --no-tor --vpn NAME --fetch-public --keep N --exit-country CC --chain-type {dynamic,strict,random} --chain-order {tor-first,proxies-first} --no-transparent --no-killswitch --no-lan --output FILE --timeout N -v`

## OPSEC notes
* **Public proxies are untrusted** (logging, tampering with cleartext). `--fetch-public` is opt-in; never log in to anything through them.
* Tor transparent mode hides your IP, not your **browser fingerprint or accounts** – use Tor Browser / a clean profile for sensitive work.
* VPN → Tor means the VPN provider sees you use Tor; Tor → VPN is not supported here. A self-hosted VPS is tied to you by its payment trail.
* The GUI needs root on your display: the tool runs `xhost +SI:localuser:root` before elevating (Wayland uses XWayland).

## Legal
For authorised investigations, research and privacy protection only. You are responsible for complying with the law and the terms of any service you use. Licensed Apache-2.0.

<p align="center"><img src="assets/logo.svg" width="160"></p>
