<p align="center"><img src="assets/banner.svg" alt="SLY-J4CK4L"></p>

# SLY-J4CK4L v2

One command, one click: **preflight → auto-fix → VPN → Tor → proxies → lock-down → verify.**
Python 3.8+, standard library only. Linux · Windows · macOS · Termux.

```bash
python3 sly_j4ck4l.py --auto      # ONE COMMAND  (elevates itself: sudo / UAC)
python3 sly_j4ck4l.py --gui       # ONE CLICK    (big ENGAGE button)   | or double-click SLY-J4CK4L.bat / .sh
python3 sly_j4ck4l.py --stop      # disengage and restore the network
python3 sly_j4ck4l.py --selftest  # offline self-test, no root needed
```

## Layer order (fixed, best practice)
`you → VPN → Tor → [proxies] → destination`

| Layer | Why here |
|---|---|
| VPN first | Hides Tor use from your ISP/LAN. The VPN provider sees your real IP, so it is a *trust* hop, not the anonymity layer. |
| Tor second | The anonymity layer. |
| Proxies last | They only ever see the Tor exit. They are tested **through Tor**, so your IP never reaches them. `--entry-proxy` (trusted proxy *before* Tor) is available if you really want it. |

## Zero-setup VPN
No profile needed. Order tried: your own profiles → **Cloudflare WARP** (free WireGuard profile, keys generated locally, unofficial API) → **VPN Gate** public relays (volunteer-run, untrusted). Choose with `--vpn-provider {auto,warp,vpngate,own,none}`.
Want a VPN you control? `--deploy-vpn root@your-vps` builds a WireGuard server over SSH and uses it first from then on.

## Platform support
| | Linux | Windows | macOS | Termux |
|---|---|---|---|---|
| Tor | ✔ | ✔ (installs Tor Browser's tor.exe via winget/choco/scoop) | ✔ (brew) | ✔ (pkg) |
| VPN (WireGuard/OpenVPN) | ✔ | ✔ | ✔ | ✘ (needs root; use the Android VPN app) |
| Lock-down | transparent Tor + DNS capture + IPv6 block / VPN kill switch | fail-closed Windows Firewall + system proxy | system SOCKS proxy + pf kill switch while VPN is up | none (SOCKS only) |
| Chain proxy `socks5://127.0.0.1:9150` | ✔ | ✔ | ✔ | ✔ |

Windows/macOS cannot redirect all traffic transparently, so apps must honour the system proxy (Firefox: "use system proxy"); on Windows everything else is **blocked** rather than leaked. If anything ever gets stuck, run `--stop` (Windows: restores your exported firewall policy).

## What AUTO fixes by itself
Default route, DNS (resolver restart → public fallback), clock skew, captive portal detection, missing packages (apt/dnf/pacman/zypper/apk/brew/winget/choco/scoop/pkg), Debian AppArmor profile confining `tor`, tor-geoipdb for `--exit-country`, busy ports, blocked Tor (bridges + fresh state retry), dead VPN endpoints (falls through to the next candidate), half-applied rules (rolls back). `--debug --output bundle.json` writes a support bundle (no keys or passwords).

## Files (`/var/lib/sly-j4ck4l`, `%ProgramData%\sly-j4ck4l`, `~/.sly-j4ck4l` on Termux)
`proxies.txt` · `bridges.txt` · `vpn/` · `chain.json` · `sly.log`

## Options
`--no-vpn --no-tor --vpn NAME --vpn-provider P --vpn-country CC --fetch-public --keep N --exit-country CC --entry-proxy URL --chain-type {dynamic,strict} --no-transparent --no-killswitch --no-lan --output FILE --timeout N -v`

## OPSEC notes
* Public proxies are untrusted; `--fetch-public` is opt-in and never used before Tor.
* Tor hides your IP, not your browser fingerprint or accounts - use Tor Browser for sensitive browsing.
* A free VPN is a third party that learns your real IP. Prefer `--deploy-vpn`.

## Legal
For authorised investigations, research and privacy protection only. You are responsible for complying with the law and the terms of any service used (the WARP provisioning uses Cloudflare's unofficial client API). Apache-2.0.

<p align="center"><img src="assets/logo.svg" width="160"></p>
