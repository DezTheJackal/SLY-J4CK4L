<p align="center"><img src="assets/banner.svg" alt="SLY-J4CK4L"></p>

# SLY-J4CK4L v2.1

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


## Investigator toolkit (v2.1)
| Command | What it gives you |
|---|---|
| `--case NAME` | Names the investigation. Every engage / disengage / rotation / failure / browser launch / watchdog event is appended to a **hash-chained audit log**; Tor streams get **per-case circuit isolation**. |
| `--case-report FILE` | Markdown timeline (UTC), exit IPs seen, chain-head SHA-256 for your client report. `--case-verify` proves the log was not edited. Email the head hash to the client to anchor it: the chain exposes edits, but anyone with root could rebuild it from scratch. |
| `--browser` | Disposable browser that runs **as you, never root**: Tor Browser (through *your* Tor, behind the VPN) if installed, otherwise a throw-away hardened Firefox profile (SOCKS remote DNS, WebRTC/WebGL/geo off, resist-fingerprinting, UTC) in RAM, wiped on exit. |
| `--rotate MIN` | New Tor identity every MIN minutes. A **watchdog** in the background daemon also restarts a dead Tor, reports a dropped VPN (desktop notification) and logs it to the case. |
| `--opsec` | Read-only audit of what deanonymises you *outside* the network path: timezone, locale, hostname containing your name, Wi-Fi MAC randomisation, services exposed on the LAN, disk encryption. |
| `--panic` | Burn: remove every layer, kill and wipe private browsers. |
| `--exit-country de,nl` | Several exit countries. |
| `--save-defaults` | Remember the options on this command line, so `--auto` alone is enough from then on. |

## Troubleshooting engine (v2.1)
* **Why did it fail?** Tor and VPN output is mapped to causes and fixes (clock skew, NOROUTE, blocked relays, TLS interception, AppArmor, missing WireGuard module, no TUN device, ...), shown right under the failure, included in `--debug --output bundle.json` and in the preflight when a recent Tor log has problems.
* **Self-healing Tor start:** AppArmor patch → fresh state → bridges → upstream proxy (a corporate `HTTPS_PROXY` is used automatically when Tor is blocked) → any exit country.
* **Silent VPN tunnel:** WireGuard is retried with MTU 1200 before the next candidate relay is tried.
* **Anti-lockout:** if no traffic can be verified after the lock-down, AUTO tries a new circuit, restarts Tor, and then **rolls everything back** so you are never stranded (`--keep-locked` for the paranoid opposite). Failed runs are written to the case log.
* `--selftest` (37 checks) runs offline without root on every OS.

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

