#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SLY-J4CK4L  -  one-button anonymisation suite (Tor / VPN / proxies / proxy chain)
Author  : DezTheJackal
License : Apache-2.0

Requirements
    Python 3.8+ (stdlib only), Debian/Ubuntu/Kali family (apt), root (auto-sudo).
    Auto-installed when missing: tor, proxychains4, wireguard-tools, openvpn,
    iptables, iproute2, curl, python3-tk (GUI), obfs4proxy (only if bridges used).

Usage
    sudo python3 sly_j4ck4l.py                 # numbered terminal menu (DiGIT-Scrape style)
    sudo python3 sly_j4ck4l.py --auto          # debug + fix + anonymise + verify, no prompts
    sudo python3 sly_j4ck4l.py --gui           # graphical mode (big ENGAGE button)
    sudo python3 sly_j4ck4l.py --debug         # network diagnostics + auto-fix only
    sudo python3 sly_j4ck4l.py --status        # what is active right now
    sudo python3 sly_j4ck4l.py --verify -v     # exit IP / Tor / IPv6 / kill-switch checks
    sudo python3 sly_j4ck4l.py --new-identity  # new Tor circuit
    sudo python3 sly_j4ck4l.py --stop          # disengage and restore the network
    sudo python3 sly_j4ck4l.py --import-vpn my.conf        # WireGuard (.conf) or OpenVPN (.ovpn)
    sudo python3 sly_j4ck4l.py --import-proxies list.txt   # scheme://[user:pass@]host:port per line
    sudo python3 sly_j4ck4l.py --deploy-vpn root@vps.example.com   # build YOUR OWN WireGuard VPN on your VPS
    sudo python3 sly_j4ck4l.py --run "curl https://api.ipify.org"  # run a command through the proxy chain
    sudo python3 sly_j4ck4l.py --auto --exit-country de --output report.json

Design notes
    * Fail-safe: the firewall is only locked down AFTER Tor has bootstrapped / the VPN
      handshake works, so a failed run never strands you without a network.
    * Tor runs as its own instance (SOCKS 9250, control 9251, DNS 9253, Trans 9240) and does
      not touch the system tor service on 9050.
    * Layering when everything is on:  you -> VPN -> Tor (system-wide transparent) -> internet.
      The proxy chain (proxychains4 config) is app-level: tor -> proxies (or proxies -> tor).
"""

import argparse
import concurrent.futures as cf
import json
import os
import pwd
import random
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

APP = "SLY-J4CK4L"
VERSION = "1.0.0"
AUTHOR = "DezTheJackal"

STATE_DIR = Path(os.environ.get("SLY_HOME", "/var/lib/sly-j4ck4l"))
VPN_DIR = STATE_DIR / "vpn"
TOR_DIR = STATE_DIR / "tor"
STATE_FILE = STATE_DIR / "state.json"
PROXY_FILE = STATE_DIR / "proxies.txt"
GOOD_FILE = STATE_DIR / "proxies.good.json"
BRIDGE_FILE = STATE_DIR / "bridges.txt"
PC_CONF = STATE_DIR / "proxychains.conf"
RESOLV_BAK = STATE_DIR / "resolv.conf.bak"
LOG_FILE = STATE_DIR / "sly.log"

SOCKS_PORT, CTRL_PORT, DNS_PORT, TRANS_PORT = 9250, 9251, 9253, 9240
LAN_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
IP_ECHOES = ["https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"]
TOR_CHECK = "https://check.torproject.org/api/ip"
PORTAL_URL = "http://detectportal.firefox.com/success.txt"
TOR_AUTHORITIES = [("128.31.0.39", 9131), ("199.58.81.140", 80), ("131.188.40.189", 80)]
PUBLIC_PROXY_LISTS = [
    ("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
]
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# --------------------------------------------------------------------------- #
#  Look & feel (yellow + blue)                                                #
# --------------------------------------------------------------------------- #
NAVY, BLUE, CYAN, YELLOW, GOLD = "#0a0f1f", "#1e5cff", "#38bdf8", "#ffd60a", "#ffb703"
JACKAL = [(30, 12), (62, 62), (100, 50), (138, 62), (170, 12), (174, 70), (160, 120),
          (128, 160), (100, 190), (72, 160), (40, 120), (26, 70)]


class C:
    Y, YB = "\033[38;5;220m", "\033[1;38;5;226m"
    B, BB = "\033[38;5;33m", "\033[1;38;5;39m"
    G, R, W, D, X = "\033[38;5;46m", "\033[38;5;196m", "\033[97m", "\033[2m", "\033[0m"

    @classmethod
    def disable(cls):
        for k in ("Y", "YB", "B", "BB", "G", "R", "W", "D", "X"):
            setattr(cls, k, "")


if not sys.stdout.isatty():
    C.disable()

TITLE = r"""
███████╗██╗  ██╗   ██╗          ██╗██╗  ██╗ ██████╗██╗  ██╗██╗  ██╗██╗     
██╔════╝██║  ╚██╗ ██╔╝          ██║██║  ██║██╔════╝██║ ██╔╝██║  ██║██║     
███████╗██║   ╚████╔╝█████╗     ██║███████║██║     █████╔╝ ███████║██║     
╚════██║██║    ╚██╔╝ ╚════╝██   ██║╚════██║██║     ██╔═██╗ ╚════██║██║     
███████║███████╗██║        ╚█████╔╝     ██║╚██████╗██║  ██╗     ██║███████╗
╚══════╝╚══════╝╚═╝         ╚════╝      ╚═╝ ╚═════╝╚═╝  ╚═╝     ╚═╝╚══════╝""".strip("\n")

LOGO = r"""
          ╱╲                      ╱╲
         ╱  ╲____________________╱  ╲
        ╱   ╱                    ╲   ╲
       ╱   ╱    ▄▄▄        ▄▄▄    ╲   ╲
      ╱___╱    ▀███▀      ▀███▀    ╲___╲
          │      ▀▀   ╱╲   ▀▀      │
           ╲         ╱██╲         ╱
            ╲        ▀▀▀▀        ╱
             ╲     ╲╱╲╱╲╱╲╱     ╱
              ╲_______╲╱_______╱""".strip("\n")


def banner():
    logo = "\n".join(
        "".join((C.YB + ch + C.B) if ch in "▄▀█" else ch for ch in line) for line in LOGO.splitlines())
    print(f"{C.B}{logo}{C.X}")
    print(f"{C.YB}{TITLE}{C.X}")
    l1 = f"  AUTOMATED ANONYMISATION  ::  TOR · VPN · PROXIES · CHAINS   v{VERSION}"
    l2 = f"  by {AUTHOR}  ::  authorised investigations only"
    print(f"{C.BB}  ╔{'═' * 72}╗{C.X}")
    print(f"{C.BB}  ║{C.Y}{l1.ljust(72)}{C.BB}║{C.X}")
    print(f"{C.BB}  ║{C.B}{l2.ljust(72)}{C.BB}║{C.X}")
    print(f"{C.BB}  ╚{'═' * 72}╝{C.X}\n")


# --------------------------------------------------------------------------- #
#  Logging                                                                    #
# --------------------------------------------------------------------------- #
class Log:
    sinks = []
    verbose = False

    @classmethod
    def emit(cls, level, msg):
        if level == "debug" and not cls.verbose:
            return
        for s in cls.sinks:
            try:
                s(level, msg)
            except Exception:
                pass
        try:
            if STATE_DIR.exists():
                with open(LOG_FILE, "a") as fh:
                    fh.write(f"{time.strftime('%F %T')} [{level}] {msg}\n")
        except OSError:
            pass


def _term_sink(level, msg):
    tag = {"info": f"{C.B}[*]", "ok": f"{C.G}[+]", "warn": f"{C.Y}[!]", "err": f"{C.R}[-]",
           "debug": f"{C.D}[.]", "step": f"{C.YB}[>]"}[level]
    print(f"{tag}{C.X} {msg}" if level != "step" else f"\n{tag} {C.YB}{msg}{C.X}")


Log.sinks.append(_term_sink)
info = lambda m: Log.emit("info", m)
ok = lambda m: Log.emit("ok", m)
warn = lambda m: Log.emit("warn", m)
err = lambda m: Log.emit("err", m)
dbg = lambda m: Log.emit("debug", m)
step = lambda m: Log.emit("step", m)


def run(cmd, timeout=30, input_=None):
    """Run a command, return (rc, combined_output). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_)
        out = (p.stdout + p.stderr).strip()
        dbg(f"$ {' '.join(cmd)} -> rc={p.returncode} {out[:160]!r}")
        return p.returncode, out
    except FileNotFoundError:
        return 127, "command not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


# --------------------------------------------------------------------------- #
#  Tiny network client (SOCKS5 / HTTP proxy / TLS) - no third-party deps       #
# --------------------------------------------------------------------------- #
def parse_proxy(spec, default_scheme="socks5"):
    spec = spec.strip()
    if not spec or spec.startswith("#"):
        return None
    if "://" not in spec:
        spec = f"{default_scheme}://{spec}"
    u = urlparse(spec)
    scheme = {"socks5h": "socks5", "https": "http"}.get(u.scheme, u.scheme)
    if scheme not in ("socks5", "http", "socks4") or not u.hostname or not u.port:
        return None
    return {"scheme": scheme, "host": u.hostname, "port": u.port, "user": u.username, "pw": u.password or ""}


def proxy_str(p):
    auth = f"{p['user']}:{p['pw']}@" if p.get("user") else ""
    return f"{p['scheme']}://{auth}{p['host']}:{p['port']}"


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise OSError("connection closed")
        buf += d
    return buf


def socks5_connect(p, host, port, timeout):
    s = socket.create_connection((p["host"], p["port"]), timeout=timeout)
    try:
        s.settimeout(timeout)
        methods = b"\x00\x02" if p.get("user") else b"\x00"
        s.sendall(b"\x05" + bytes([len(methods)]) + methods)
        r = _recv_exact(s, 2)
        if r[0] != 5:
            raise OSError("not a SOCKS5 server")
        if r[1] == 2:
            u, pw = p["user"].encode(), p["pw"].encode()
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
            if _recv_exact(s, 2)[1] != 0:
                raise OSError("SOCKS5 auth failed")
        elif r[1] != 0:
            raise OSError("no acceptable SOCKS5 auth method")
        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
        rep = _recv_exact(s, 4)
        if rep[1] != 0:
            raise OSError(f"SOCKS5 connect failed (code {rep[1]})")
        if rep[3] == 1:
            _recv_exact(s, 6)
        elif rep[3] == 4:
            _recv_exact(s, 18)
        elif rep[3] == 3:
            _recv_exact(s, _recv_exact(s, 1)[0] + 2)
        return s
    except Exception:
        s.close()
        raise


def http_get(url, via=None, timeout=15):
    """GET over direct / SOCKS5 / HTTP proxy. Returns (status, header_text, body_text)."""
    u = urlparse(url)
    https = u.scheme == "https"
    host, port = u.hostname, u.port or (443 if https else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    auth = ""
    if via and via["scheme"] == "socks5":
        raw = socks5_connect(via, host, port, timeout)
    elif via and via["scheme"] == "http":
        raw = socket.create_connection((via["host"], via["port"]), timeout=timeout)
        raw.settimeout(timeout)
        if via.get("user"):
            import base64
            tok = base64.b64encode(f"{via['user']}:{via['pw']}".encode()).decode()
            auth = f"Proxy-Authorization: Basic {tok}\r\n"
        if https:
            raw.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n".encode())
            first = raw.recv(4096).split(b"\r\n")[0]
            if b" 200" not in first:
                raw.close()
                raise OSError("proxy refused CONNECT")
            auth = ""
        else:
            path = url
    else:
        raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(timeout)
    s = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if https else raw
    try:
        s.sendall((f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: curl/8.4.0\r\n"
                   f"Accept: */*\r\n{auth}Connection: close\r\n\r\n").encode())
        data = b""
        while len(data) < 2_000_000:
            d = s.recv(65536)
            if not d:
                break
            data += d
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else 0
    return status, head.decode(errors="replace"), body.decode(errors="replace")


def get_ip(via=None, timeout=12):
    for url in IP_ECHOES:
        try:
            st, _, body = http_get(url, via, timeout)
            ip = body.strip()
            if st == 200 and IP_RE.match(ip):
                return ip
        except Exception as e:
            dbg(f"ip echo {url}: {e}")
    return None


TOR_SOCKS = {"scheme": "socks5", "host": "127.0.0.1", "port": SOCKS_PORT, "user": None, "pw": ""}


def dns_ok(name="check.torproject.org", timeout=6):
    ex = cf.ThreadPoolExecutor(1)
    try:
        return bool(ex.submit(socket.getaddrinfo, name, 443, socket.AF_INET).result(timeout))
    except Exception:
        return False
    finally:
        ex.shutdown(wait=False)


def tcp_ok(host, port, timeout=4):
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- #
#  State                                                                      #
# --------------------------------------------------------------------------- #
class State:
    @staticmethod
    def load():
        try:
            return json.loads(STATE_FILE.read_text())
        except (OSError, ValueError):
            return {}

    @staticmethod
    def save(d):
        ensure_dirs()
        STATE_FILE.write_text(json.dumps(d, indent=2))

    @staticmethod
    def clear():
        try:
            STATE_FILE.unlink()
        except OSError:
            pass


def ensure_dirs():
    for d in (STATE_DIR, VPN_DIR, TOR_DIR):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o755)


def apt_install(pkgs):
    if not shutil.which("apt-get"):
        warn(f"apt-get not found - install manually: {' '.join(pkgs)}")
        return False
    info(f"Installing: {' '.join(pkgs)}")
    env_cmd = ["env", "DEBIAN_FRONTEND=noninteractive"]
    run(env_cmd + ["apt-get", "update", "-qq"], timeout=180)
    rc, out = run(env_cmd + ["apt-get", "install", "-y", "-qq", "--no-install-recommends"] + pkgs, timeout=600)
    if rc != 0:
        err(f"apt install failed: {out[-200:]}")
    return rc == 0


# --------------------------------------------------------------------------- #
#  Diagnostics + auto-fix                                                     #
# --------------------------------------------------------------------------- #
class Diagnostics:
    DEPS = {"ip": "iproute2", "iptables": "iptables", "tor": "tor", "proxychains4": "proxychains4",
            "wg-quick": "wireguard-tools", "openvpn": "openvpn", "curl": "curl"}

    def __init__(self, timeout=20):
        self.timeout = timeout
        self.checks = []
        self.ctx = {"net_ok": False, "tor_blocked": False, "iface": None}

    def add(self, name, good, detail, fixed=False):
        self.checks.append({"name": name, "ok": good, "detail": detail, "fixed": fixed})
        (ok if good else warn)(f"{name:<22} {detail}" + ("  [auto-fixed]" if fixed else ""))
        return good

    def _route(self):
        rc, out = run(["ip", "route", "show", "default"])
        m = re.search(r"default via (\S+) dev (\S+)", out) or re.search(r"default dev (\S+)", out)
        if not m:
            return None, None
        return (m.group(1), m.group(2)) if m.lastindex == 2 else (None, m.group(1))

    def run_all(self, fix=True):
        self.add("privileges", os.geteuid() == 0, "root" if os.geteuid() == 0 else "NOT root")
        # --- interface / route
        gw, iface = self._route()
        if not iface and fix:
            run(["systemctl", "restart", "NetworkManager"], 40)
            time.sleep(6)
            gw, iface = self._route()
            fixed = bool(iface)
        else:
            fixed = False
        self.ctx["iface"] = iface
        self.add("default route", bool(iface), f"via {gw or 'n/a'} dev {iface}" if iface else "none", fixed)
        if iface:
            rc, out = run(["ip", "link", "show", "dev", iface])
            m = re.search(r"mtu (\d+)", out)
            mtu = int(m.group(1)) if m else 0
            self.add("interface MTU", 1280 <= mtu <= 9000, f"{iface} mtu {mtu}")
        # --- raw connectivity
        conn = any(tcp_ok(h, 443, 4) for h in ("1.1.1.1", "9.9.9.9", "8.8.8.8"))
        fixed = False
        if not conn and fix:
            run(["systemctl", "restart", "NetworkManager"], 40)
            time.sleep(6)
            conn = fixed = any(tcp_ok(h, 443, 4) for h in ("1.1.1.1", "9.9.9.9", "8.8.8.8"))
        self.add("internet (IP)", conn, "reachable" if conn else "no connectivity", fixed)
        self.ctx["net_ok"] = conn
        if not conn:
            return self.finish()
        # --- DNS
        good, fixed = dns_ok(), False
        if not good and fix:
            for svc in ("systemd-resolved", "NetworkManager"):
                run(["systemctl", "restart", svc], 40)
            time.sleep(3)
            good = dns_ok()
            if not good:
                try:
                    ensure_dirs()
                    if not RESOLV_BAK.exists() and Path("/etc/resolv.conf").exists():
                        shutil.copy("/etc/resolv.conf", RESOLV_BAK)
                    p = Path("/etc/resolv.conf")
                    if p.is_symlink():
                        p.unlink()
                    p.write_text("nameserver 9.9.9.9\nnameserver 1.1.1.1\n")
                    good = dns_ok()
                except OSError as e:
                    dbg(f"resolv.conf: {e}")
            fixed = good
        self.add("DNS resolution", good, "working" if good else "broken", fixed)
        # --- clock + captive portal (one plain-HTTP request tells us both)
        try:
            st, head, body = http_get(PORTAL_URL, timeout=self.timeout)
            m = re.search(r"(?im)^date:\s*(.+)$", head)
            skew = abs(time.time() - parsedate_to_datetime(m.group(1).strip()).timestamp()) if m else 0
            fixed = False
            if skew > 120 and fix:
                run(["timedatectl", "set-ntp", "true"])
                run(["systemctl", "restart", "systemd-timesyncd"], 20)
                time.sleep(4)
                st, head, body = http_get(PORTAL_URL, timeout=self.timeout)
                m = re.search(r"(?im)^date:\s*(.+)$", head)
                if m:
                    epoch = int(parsedate_to_datetime(m.group(1).strip()).timestamp())
                    if abs(time.time() - epoch) > 120:
                        run(["date", "-u", "-s", f"@{epoch}"])
                    skew = abs(time.time() - epoch)
                    fixed = skew <= 120
            self.add("system clock", skew <= 120, f"skew {skew:.0f}s (Tor/TLS need < 2 min)", fixed)
            portal = body.strip() == "success"
            self.add("captive portal", portal, "none" if portal else "captive portal / HTTP interception suspected")
        except Exception as e:
            self.add("clock/portal probe", False, f"failed: {e}")
        # --- dependencies
        missing = [b for b in self.DEPS if not shutil.which(b)]
        fixed = False
        if missing and fix:
            fixed = apt_install(sorted({self.DEPS[b] for b in missing}))
            missing = [b for b in self.DEPS if not shutil.which(b)]
        self.add("dependencies", not missing, "all present" if not missing else f"missing: {', '.join(missing)}", fixed)
        # --- ports
        busy = []
        for port in (SOCKS_PORT, CTRL_PORT, TRANS_PORT):
            s = socket.socket()
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                busy.append(port)
            finally:
                s.close()
        self.add("local ports", not busy, "free" if not busy else f"in use: {busy}")
        # --- Tor reachability
        reach = any(tcp_ok(h, p, 5) for h, p in TOR_AUTHORITIES)
        self.ctx["tor_blocked"] = not reach
        self.add("Tor reachability", reach, "directory authorities reachable" if reach
                 else "Tor looks BLOCKED - bridges will be used if bridges.txt exists")
        # --- IPv6 + leftovers
        rc, v6 = run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"])
        self.add("IPv6", True, "disabled" if v6 == "1" else "enabled (SLY firewall will block it)")
        if Firewall.active():
            self.add("previous session", False, "SLY firewall rules still active (use Stop to clear)")
        return self.finish()

    def finish(self):
        bad = [c for c in self.checks if not c["ok"]]
        (ok if not bad else warn)(f"diagnostics: {len(self.checks) - len(bad)}/{len(self.checks)} OK")
        return {"checks": self.checks, **self.ctx}


# --------------------------------------------------------------------------- #
#  Tor                                                                        #
# --------------------------------------------------------------------------- #
class Tor:
    @staticmethod
    def user():
        for n in ("debian-tor", "tor", "_tor"):
            try:
                return pwd.getpwnam(n)
            except KeyError:
                continue
        raise RuntimeError("no tor system user found (is the tor package installed?)")

    @staticmethod
    def bridges():
        if not BRIDGE_FILE.exists():
            return []
        out = []
        for ln in BRIDGE_FILE.read_text().splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                out.append(re.sub(r"^bridge\s+", "", ln, flags=re.I))
        return out

    @staticmethod
    def pid():
        try:
            pid = int((TOR_DIR / "tor.pid").read_text().strip())
            os.kill(pid, 0)
            return pid
        except (OSError, ValueError):
            return None

    @staticmethod
    def write_torrc(exit_country=None, use_bridges=False):
        u = Tor.user()
        data = TOR_DIR / "data"
        data.mkdir(parents=True, exist_ok=True)
        log = TOR_DIR / "tor.log"
        log.touch()
        for p in (TOR_DIR, data, log):
            os.chown(p, u.pw_uid, u.pw_gid)
        os.chmod(data, 0o700)
        os.chmod(TOR_DIR, 0o755)
        lines = [f"User {u.pw_name}", f"DataDirectory {data}", f"PidFile {TOR_DIR / 'tor.pid'}", "RunAsDaemon 1",
                 f"Log notice file {log}", f"SocksPort 127.0.0.1:{SOCKS_PORT}",
                 f"ControlPort 127.0.0.1:{CTRL_PORT}", "CookieAuthentication 1",
                 f"DNSPort 127.0.0.1:{DNS_PORT}", f"TransPort 127.0.0.1:{TRANS_PORT}",
                 "AutomapHostsOnResolve 1", "VirtualAddrNetworkIPv4 10.192.0.0/10", "AvoidDiskWrites 1"]
        if exit_country:
            lines += [f"ExitNodes {{{exit_country.lower()}}}", "StrictNodes 1"]
        if use_bridges:
            br = Tor.bridges()
            obfs = shutil.which("obfs4proxy") or (apt_install(["obfs4proxy"]) and shutil.which("obfs4proxy"))
            if br and obfs:
                lines += ["UseBridges 1", f"ClientTransportPlugin obfs4 exec {obfs}"] + [f"Bridge {b}" for b in br]
            else:
                warn("bridges requested but bridges.txt / obfs4proxy unavailable - trying direct")
        path = TOR_DIR / "torrc"
        path.write_text("\n".join(lines) + "\n")
        return path

    @staticmethod
    def ctl(*cmds):
        cookie = (TOR_DIR / "data" / "control_auth_cookie").read_bytes().hex()
        s = socket.create_connection(("127.0.0.1", CTRL_PORT), timeout=5)
        f = s.makefile("rw", newline="\r\n")
        out = []
        for c in (f"AUTHENTICATE {cookie}",) + cmds + ("QUIT",):
            f.write(c + "\r\n")
            f.flush()
            while True:
                ln = f.readline()
                if not ln:
                    break
                out.append(ln.strip())
                if re.match(r"^\d{3} ", ln):
                    break
        s.close()
        return "\n".join(out)

    @staticmethod
    def progress():
        try:
            m = re.search(r"PROGRESS=(\d+)", Tor.ctl("GETINFO status/bootstrap-phase"))
            return int(m.group(1)) if m else None
        except (OSError, ValueError):
            return None

    @staticmethod
    def start(exit_country=None, use_bridges=False, wait=150):
        Tor.stop()
        torrc = Tor.write_torrc(exit_country, use_bridges)
        rc, out = run(["tor", "-f", str(torrc), "--verify-config"])
        if rc != 0:
            err(f"torrc invalid: {out[-300:]}")
            return False
        rc, out = run(["tor", "-f", str(torrc)], 30)
        if rc != 0:
            err(f"tor failed to start: {out[-300:]}")
            return False
        info("Tor started - bootstrapping" + (" via bridges" if use_bridges else ""))
        t0, last = time.time(), -1
        while time.time() - t0 < wait:
            if not Tor.pid():
                err("tor exited: " + (TOR_DIR / "tor.log").read_text()[-300:])
                return False
            p = Tor.progress()
            if p is not None and p != last and (p % 10 == 0 or p == 100):
                info(f"Tor bootstrap {p}%")
                last = p
            if p == 100:
                ok("Tor circuit ready")
                return True
            time.sleep(1.5)
        err("Tor bootstrap timed out")
        return False

    @staticmethod
    def stop():
        pid = Tor.pid()
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
                for _ in range(20):
                    time.sleep(0.25)
                    if not Tor.pid():
                        break
                else:
                    os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            info("Tor stopped")

    @staticmethod
    def new_identity():
        if not Tor.pid():
            err("Tor is not running")
            return False
        out = Tor.ctl("SIGNAL NEWNYM")
        good = "250 OK" in out
        (ok if good else err)("New Tor identity requested" if good else f"NEWNYM failed: {out}")
        return good


# --------------------------------------------------------------------------- #
#  VPN (WireGuard / OpenVPN) incl. self-hosted WireGuard deployment           #
# --------------------------------------------------------------------------- #
class VPN:
    @staticmethod
    def profiles():
        return sorted(list(VPN_DIR.glob("*.conf")) + list(VPN_DIR.glob("*.ovpn")))

    @staticmethod
    def import_profile(src):
        src = Path(src).expanduser()
        if not src.is_file():
            raise FileNotFoundError(src)
        ensure_dirs()
        stem = re.sub(r"[^A-Za-z0-9_=+.-]", "-", src.stem)[:15]
        dst = VPN_DIR / (stem + src.suffix.lower())
        shutil.copy(src, dst)
        os.chmod(dst, 0o600)
        ok(f"VPN profile imported: {dst.name}")
        return dst

    @staticmethod
    def endpoints(profile):
        txt = Path(profile).read_text(errors="replace")
        hosts = re.findall(r"(?im)^\s*Endpoint\s*=\s*\[?([^\]\s:]+|[0-9a-f:]+)\]?:\d+", txt)
        hosts += re.findall(r"(?im)^\s*remote\s+(\S+)\s+\d+", txt)
        ips = set()
        for h in hosts:
            try:
                ips.update(a[4][0] for a in socket.getaddrinfo(h, None, socket.AF_INET))
            except OSError:
                warn(f"cannot resolve VPN endpoint {h}")
        return sorted(ips)

    @staticmethod
    def up(profile, timeout=45):
        profile = Path(profile)
        eps = VPN.endpoints(profile)
        if profile.suffix == ".conf":
            iface = profile.stem
            rc, out = run(["wg-quick", "up", str(profile)], 40)
            path = profile
            if rc != 0 and re.search(r"resolvconf|resolvectl", out):
                warn("no resolvconf - retrying without DNS= line")
                nodns = VPN_DIR / ".nodns"
                nodns.mkdir(exist_ok=True)
                path = nodns / profile.name
                path.write_text(re.sub(r"(?im)^\s*DNS\s*=.*$", "", profile.read_text()))
                os.chmod(path, 0o600)
                run(["wg-quick", "down", str(path)])
                rc, out = run(["wg-quick", "up", str(path)], 40)
            if rc != 0:
                err(f"wg-quick failed: {out[-300:]}")
                return None
            st = {"type": "wg", "iface": iface, "path": str(path), "endpoints": eps, "profile": profile.name}
        else:
            auth = VPN_DIR / (profile.stem + ".auth")
            cmd = ["openvpn", "--config", str(profile), "--daemon", "sly-ovpn", "--writepid",
                   str(VPN_DIR / "ovpn.pid"), "--log", str(VPN_DIR / "ovpn.log"), "--verb", "3"]
            if auth.exists():
                cmd += ["--auth-user-pass", str(auth)]
            (VPN_DIR / "ovpn.log").write_text("")
            rc, out = run(cmd, 20)
            if rc != 0:
                err(f"openvpn failed: {out[-300:]}")
                return None
            iface, t0 = "tun0", time.time()
            while time.time() - t0 < timeout:
                log = (VPN_DIR / "ovpn.log").read_text(errors="replace")
                m = re.search(r"TUN/TAP device (\S+) opened", log)
                iface = m.group(1) if m else iface
                if "Initialization Sequence Completed" in log:
                    break
                if "AUTH_FAILED" in log:
                    err("OpenVPN auth failed (put 'user\\npass' in <profile>.auth)")
                    VPN.down({"type": "ovpn"})
                    return None
                time.sleep(1)
            else:
                err("OpenVPN did not connect in time")
                VPN.down({"type": "ovpn"})
                return None
            st = {"type": "ovpn", "iface": iface, "endpoints": eps, "profile": profile.name}
        # a handshake only happens once traffic flows -> probe until we get through
        t0 = time.time()
        while time.time() - t0 < timeout:
            if get_ip(timeout=5):
                ok(f"VPN up ({st['profile']} on {st['iface']})")
                return st
            time.sleep(2)
        err("VPN interface is up but no traffic passes (bad keys/endpoint?)")
        VPN.down(st)
        return None

    @staticmethod
    def down(st):
        if not st:
            return
        if st.get("type") == "wg" and st.get("path"):
            run(["wg-quick", "down", st["path"]], 30)
        else:
            try:
                os.kill(int((VPN_DIR / "ovpn.pid").read_text().strip()), signal.SIGTERM)
            except (OSError, ValueError):
                pass
        info("VPN down")

    @staticmethod
    def genkeys():
        rc, priv = run(["wg", "genkey"])
        rc2, pub = run(["wg", "pubkey"], input_=priv + "\n")
        if rc or rc2:
            raise RuntimeError("wg genkey/pubkey failed (is wireguard-tools installed?)")
        return priv, pub

    SERVER_SCRIPT = r"""set -e
export DEBIAN_FRONTEND=noninteractive
command -v wg >/dev/null || { apt-get update -qq; apt-get install -y -qq wireguard iptables; }
IFACE=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
umask 077
mkdir -p /etc/wireguard
cat > /etc/wireguard/sly0.conf <<EOF
[Interface]
Address = 10.66.66.1/24
ListenPort = @PORT@
PrivateKey = @SPRIV@
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -o $IFACE -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o $IFACE -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT

[Peer]
PublicKey = @CPUB@
AllowedIPs = 10.66.66.2/32
EOF
(command -v ufw >/dev/null && ufw allow @PORT@/udp) || true
systemctl enable wg-quick@sly0 >/dev/null 2>&1 || true
systemctl restart wg-quick@sly0
echo SLY_DEPLOY_OK
"""

    @staticmethod
    def deploy_own(target, port=51820):
        """Provision a private WireGuard server on a VPS you control and import the client profile."""
        if not shutil.which("wg"):
            apt_install(["wireguard-tools"])
        spriv, spub = VPN.genkeys()
        cpriv, cpub = VPN.genkeys()
        host = target.split("@")[-1]
        ip = socket.gethostbyname(host)
        script = (VPN.SERVER_SCRIPT.replace("@PORT@", str(port)).replace("@SPRIV@", spriv)
                  .replace("@CPUB@", cpub))
        remote = "bash -s" if target.startswith("root@") else "sudo bash -s"
        info(f"Provisioning WireGuard on {target} (this can take a minute)...")
        rc, out = run(["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15",
                       target, remote], timeout=300, input_=script)
        if rc != 0 or "SLY_DEPLOY_OK" not in out:
            err(f"deployment failed: {out[-300:]}")
            return None
        conf = (f"[Interface]\nPrivateKey = {cpriv}\nAddress = 10.66.66.2/24\nDNS = 9.9.9.9\n\n"
                f"[Peer]\nPublicKey = {spub}\nEndpoint = {ip}:{port}\nAllowedIPs = 0.0.0.0/0\n"
                "PersistentKeepalive = 25\n")
        ensure_dirs()
        dst = VPN_DIR / "sly-own.conf"
        dst.write_text(conf)
        os.chmod(dst, 0o600)
        ok(f"Your own VPN is live on {ip}:{port} -> profile sly-own.conf")
        return dst


# --------------------------------------------------------------------------- #
#  Proxies + proxy chain                                                      #
# --------------------------------------------------------------------------- #
class Proxies:
    @staticmethod
    def load():
        out = []
        if PROXY_FILE.exists():
            for ln in PROXY_FILE.read_text().splitlines():
                if "://" in ln or not ln.strip() or ln.strip().startswith("#"):
                    p = parse_proxy(ln)
                    if p:
                        out.append(p)
                else:  # bare host:port -> try both protocols
                    out += [p for p in (parse_proxy(ln, "socks5"), parse_proxy(ln, "http")) if p]
        return out

    @staticmethod
    def import_file(src):
        ensure_dirs()
        lines = [ln.strip() for ln in Path(src).expanduser().read_text().splitlines() if ln.strip()]
        old = PROXY_FILE.read_text().splitlines() if PROXY_FILE.exists() else []
        merged = list(dict.fromkeys(old + lines))
        PROXY_FILE.write_text("\n".join(merged) + "\n")
        ok(f"{len(merged)} proxies stored ({len(lines)} from {src})")

    @staticmethod
    def fetch_public(sample=500, timeout=15):
        warn("PUBLIC proxies are untrusted: they can log or tamper with cleartext traffic. Use only for low-risk lookups.")
        found = []
        for scheme, url in PUBLIC_PROXY_LISTS:
            try:
                _, _, body = http_get(url, timeout=timeout)
                found += [p for p in (parse_proxy(ln, scheme) for ln in body.splitlines()) if p]
            except Exception as e:
                warn(f"proxy list fetch failed: {e}")
        random.shuffle(found)
        info(f"{len(found)} public proxies fetched (testing {min(sample, len(found))})")
        return found[:sample]

    @staticmethod
    def _test(p, real_ip, timeout):
        t = time.time()
        try:
            st, _, body = http_get("http://api.ipify.org", via=p, timeout=timeout)
            ip = body.strip()
            if st == 200 and IP_RE.match(ip) and ip != real_ip:
                return {**p, "latency": round(time.time() - t, 2), "exit_ip": ip}
        except Exception:
            pass
        return None

    @staticmethod
    def select(candidates, real_ip, keep=5, timeout=7, workers=80):
        if not candidates:
            return []
        info(f"Testing {len(candidates)} proxies ({workers} threads)...")
        good = []
        with cf.ThreadPoolExecutor(workers) as ex:
            for r in ex.map(lambda p: Proxies._test(p, real_ip, timeout), candidates):
                if r:
                    good.append(r)
        good.sort(key=lambda p: p["latency"])
        good = good[:keep]
        GOOD_FILE.write_text(json.dumps(good, indent=2))
        (ok if good else warn)(f"{len(good)} working proxies selected")
        return good


class Chain:
    @staticmethod
    def write_conf(proxies, tor=True, order="tor-first", chain_type="dynamic"):
        ensure_dirs()
        hops = []
        if tor:
            hops.append(f"socks5 127.0.0.1 {SOCKS_PORT}")
        px = [f"{p['scheme']} {p['host']} {p['port']}" + (f" {p['user']} {p['pw']}" if p.get("user") else "")
              for p in proxies if p["scheme"] in ("socks5", "http", "socks4")]
        hops = hops + px if order == "tor-first" else px + hops
        if not hops:
            return None
        PC_CONF.write_text(f"{chain_type}_chain\nproxy_dns\nquiet_mode\ntcp_read_time_out 20000\n"
                           f"tcp_connect_time_out 10000\n[ProxyList]\n" + "\n".join(hops) + "\n")
        ok(f"proxychains config written ({len(hops)} hops, {chain_type}, {order}): {PC_CONF}")
        return PC_CONF

    @staticmethod
    def exec(cmdline, timeout=60):
        if not PC_CONF.exists():
            err("no proxy chain configured yet - run Auto or build a chain first")
            return 1, ""
        import shlex
        return run(["proxychains4", "-q", "-f", str(PC_CONF)] + shlex.split(cmdline), timeout)

    @staticmethod
    def test():
        rc, out = Chain.exec(f"curl -s -m 30 {IP_ECHOES[0]}", 45)
        good = rc == 0 and IP_RE.match(out.strip() or "")
        (ok if good else err)(f"proxy chain exit IP: {out.strip()}" if good else f"chain test failed: {out[-200:]}")
        return out.strip() if good else None


# --------------------------------------------------------------------------- #
#  Firewall (iptables custom chains: SLY_NAT / SLY_OUT)                        #
# --------------------------------------------------------------------------- #
class Firewall:
    @staticmethod
    def _ipt(args, v6=False):
        return run(["ip6tables" if v6 else "iptables", "-w", "5"] + args)

    @staticmethod
    def active():
        return shutil.which("iptables") is not None and Firewall._ipt(["-S", "SLY_OUT"])[0] == 0

    @staticmethod
    def teardown():
        for v6 in (False, True):
            if not shutil.which("ip6tables" if v6 else "iptables"):
                continue
            for table, chain in (("nat", "SLY_NAT"), ("filter", "SLY_OUT")):
                while Firewall._ipt(["-t", table, "-D", "OUTPUT", "-j", chain], v6)[0] == 0:
                    pass
                Firewall._ipt(["-t", table, "-F", chain], v6)
                Firewall._ipt(["-t", table, "-X", chain], v6)

    @staticmethod
    def _apply(rules, v6=False):
        for args in rules:
            rc, out = Firewall._ipt(args, v6)
            if rc != 0:
                Firewall.teardown()
                raise RuntimeError(f"iptables {' '.join(args)}: {out[-200:]}")

    @staticmethod
    def _v6_lock():
        if not shutil.which("ip6tables"):
            warn("ip6tables missing - IPv6 NOT blocked")
            return
        rules = [["-N", "SLY_OUT"], ["-A", "SLY_OUT", "-o", "lo", "-j", "ACCEPT"],
                 ["-A", "SLY_OUT", "-j", "DROP"], ["-I", "OUTPUT", "1", "-j", "SLY_OUT"]]
        Firewall._apply(rules, v6=True)

    @staticmethod
    def _common_out(endpoints, lan):
        r = [["-N", "SLY_OUT"], ["-A", "SLY_OUT", "-o", "lo", "-j", "ACCEPT"],
             ["-A", "SLY_OUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
             ["-A", "SLY_OUT", "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]]
        r += [["-A", "SLY_OUT", "-d", ep, "-j", "ACCEPT"] for ep in endpoints]
        if lan:
            r += [["-A", "SLY_OUT", "-d", n, "-j", "ACCEPT"] for n in LAN_RANGES]
        return r

    @staticmethod
    def transparent(tor_uid, endpoints=(), lan=True):
        """System-wide Tor: all TCP -> TransPort, all DNS -> DNSPort, everything else blocked."""
        Firewall.teardown()
        nat = [["-t", "nat", "-N", "SLY_NAT"],
               ["-t", "nat", "-A", "SLY_NAT", "-m", "owner", "--uid-owner", str(tor_uid), "-j", "RETURN"],
               ["-t", "nat", "-A", "SLY_NAT", "-o", "lo", "-j", "RETURN"],
               ["-t", "nat", "-A", "SLY_NAT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(DNS_PORT)],
               ["-t", "nat", "-A", "SLY_NAT", "-p", "tcp", "-d", "10.192.0.0/10", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)]]
        nat += [["-t", "nat", "-A", "SLY_NAT", "-d", ep, "-j", "RETURN"] for ep in endpoints]
        if lan:
            nat += [["-t", "nat", "-A", "SLY_NAT", "-d", n, "-j", "RETURN"] for n in LAN_RANGES]
        nat += [["-t", "nat", "-A", "SLY_NAT", "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)],
                ["-t", "nat", "-I", "OUTPUT", "1", "-j", "SLY_NAT"]]
        filt = Firewall._common_out(endpoints, lan)
        filt.insert(3, ["-A", "SLY_OUT", "-m", "owner", "--uid-owner", str(tor_uid), "-j", "ACCEPT"])
        filt += [["-A", "SLY_OUT", "-j", "REJECT"], ["-I", "OUTPUT", "1", "-j", "SLY_OUT"]]
        Firewall._apply(nat + filt)
        Firewall._v6_lock()
        ok("Firewall: transparent Tor routing + DNS capture + IPv6 block active")

    @staticmethod
    def killswitch(iface, endpoints=(), lan=True):
        """VPN kill switch: only the VPN interface (and the VPN endpoint) may carry traffic."""
        Firewall.teardown()
        r = Firewall._common_out(endpoints, lan)
        r.insert(3, ["-A", "SLY_OUT", "-o", iface, "-j", "ACCEPT"])
        r += [["-A", "SLY_OUT", "-j", "DROP"], ["-I", "OUTPUT", "1", "-j", "SLY_OUT"]]
        Firewall._apply(r)
        Firewall._v6_lock()
        ok(f"Firewall: VPN kill switch on {iface} + IPv6 block active")


# --------------------------------------------------------------------------- #
#  Orchestration                                                              #
# --------------------------------------------------------------------------- #
def stop_all(quiet=False):
    st = State.load()
    Firewall.teardown()
    Tor.stop()
    VPN.down(st.get("vpn"))
    if not st.get("vpn"):  # stale interface from a crashed run
        for p in VPN.profiles():
            if p.suffix == ".conf" and Path(f"/sys/class/net/{p.stem}").exists():
                run(["wg-quick", "down", str(p)])
    if RESOLV_BAK.exists():
        try:
            shutil.copy(RESOLV_BAK, "/etc/resolv.conf")
            RESOLV_BAK.unlink()
        except OSError:
            pass
    State.clear()
    if not quiet:
        ok("All anonymisation layers removed - normal networking restored")


def pick_profile(name=None):
    profs = VPN.profiles()
    if name:
        profs = [p for p in profs if name in (p.name, p.stem)]
    return profs[0] if profs else None


def verify(real_ip=None):
    st = State.load()
    via = TOR_SOCKS if (st.get("tor") and not st.get("transparent")) else None
    res = {"time": time.strftime("%F %T")}
    res["exit_ip"] = get_ip(via)
    res["real_ip_hidden"] = bool(res["exit_ip"] and real_ip and res["exit_ip"] != real_ip) if real_ip else None
    try:
        res["is_tor"] = bool(json.loads(http_get(TOR_CHECK, via, 20)[2]).get("IsTor"))
    except Exception:
        res["is_tor"] = None
    res["dns_ok"] = dns_ok()
    res["ipv6_blocked"] = not tcp_ok("2606:4700:4700::1111", 443, 3) if socket.has_ipv6 else True
    res["firewall_active"] = Firewall.active()
    vpn = st.get("vpn")
    res["vpn_iface_up"] = bool(vpn and Path(f"/sys/class/net/{vpn['iface']}").exists())
    rows = [("Exit IP", res["exit_ip"] or "UNKNOWN"),
            ("Real IP hidden", res["real_ip_hidden"]), ("Traffic exits via Tor", res["is_tor"]),
            ("DNS working", res["dns_ok"]), ("IPv6 blocked", res["ipv6_blocked"]),
            ("Firewall / kill switch", res["firewall_active"]), ("VPN interface up", res["vpn_iface_up"])]
    step("Verification")
    for k, v in rows:
        if v is None:
            info(f"{k:<24} n/a")
        elif isinstance(v, bool):
            (ok if v else warn)(f"{k:<24} {'YES' if v else 'NO'}")
        else:
            info(f"{k:<24} {v}")
    return res


def status():
    st = State.load()
    step("Status")
    t = Tor.pid()
    (ok if t else info)(f"Tor              {'running, bootstrap ' + str(Tor.progress()) + '%' if t else 'off'}")
    v = st.get("vpn")
    (ok if v else info)(f"VPN              {v['profile'] + ' on ' + v['iface'] if v else 'off'}")
    (ok if Firewall.active() else info)(f"Firewall         {'active' if Firewall.active() else 'off'}"
                                        + (" (transparent Tor)" if st.get("transparent") else ""))
    (ok if PC_CONF.exists() else info)(f"Proxy chain      {PC_CONF if PC_CONF.exists() else 'not configured'}")
    return {"tor": bool(t), "vpn": v, "firewall": Firewall.active(), "chain": PC_CONF.exists(),
            "transparent": st.get("transparent", False)}


def auto_anonymise(o):
    """The one-button pipeline. Returns the report dict (or None on failure)."""
    ensure_dirs()
    report = {"started": time.strftime("%F %T"), "version": VERSION}
    try:
        step("1/7  Clean slate")
        stop_all(quiet=True)
        step("2/7  Network debug & auto-fix")
        diag = Diagnostics(o.timeout).run_all(fix=True)
        report["diagnostics"] = diag["checks"]
        if not diag["net_ok"]:
            err("No working internet connection - cannot anonymise. Fix connectivity and retry.")
            return None
        real_ip = get_ip(timeout=o.timeout)
        info(f"Current (real) public IP: {real_ip}")
        state = {"started": report["started"], "transparent": False}

        step("3/7  VPN")
        vpn_st = None
        if o.no_vpn:
            info("VPN skipped (--no-vpn)")
        else:
            prof = pick_profile(o.vpn)
            if prof:
                vpn_st = VPN.up(prof, o.timeout)
                if vpn_st:
                    state["vpn"] = vpn_st
                    State.save(state)
            else:
                warn("No VPN profile found. Use --import-vpn FILE or --deploy-vpn user@your-vps to get one.")

        step("4/7  Proxies")
        proxies = Proxies.load()
        if o.fetch_public:
            proxies += Proxies.fetch_public()
        good = Proxies.select(proxies, get_ip(timeout=o.timeout) or real_ip, o.keep, o.timeout) if proxies else []
        if not proxies:
            info("No proxies configured (use --import-proxies FILE or --fetch-public) - chain will be Tor only")
        report["proxies"] = [proxy_str(p) for p in good]

        step("5/7  Tor")
        tor_ok = False
        if o.no_tor:
            info("Tor skipped (--no-tor)")
        else:
            tor_ok = Tor.start(o.exit_country, use_bridges=diag["tor_blocked"])
            if not tor_ok and not diag["tor_blocked"] and Tor.bridges():
                warn("direct bootstrap failed - retrying with bridges")
                tor_ok = Tor.start(o.exit_country, use_bridges=True)
            if not tor_ok:
                Tor.stop()
                if not vpn_st:
                    err("Tor failed and no VPN is active - restoring normal network (nothing was locked down).")
                    stop_all(quiet=True)
                    return None
                warn("Continuing with VPN only")
        state["tor"] = tor_ok
        Chain.write_conf(good, tor=tor_ok, order=o.chain_order, chain_type=o.chain_type)

        step("6/7  Firewall")
        eps = vpn_st["endpoints"] if vpn_st else []
        if tor_ok and not o.no_transparent:
            Firewall.transparent(Tor.user().pw_uid, eps, o.lan)
            state["transparent"] = True
        elif vpn_st and not o.no_killswitch:
            Firewall.killswitch(vpn_st["iface"], eps, o.lan)
        else:
            info("No firewall lock requested (apps must use the proxy chain / SOCKS 127.0.0.1:%d)" % SOCKS_PORT)
        State.save(state)

        step("7/7  Verify")
        res = verify(real_ip)
        report["verification"] = res
        report["mode"] = "+".join(x for x, f in (("vpn", vpn_st), ("tor", tor_ok), ("proxies", good)) if f)
        if good and PC_CONF.exists():
            report["chain_exit_ip"] = Chain.test()
        leaked = res.get("real_ip_hidden") is False
        (err if leaked else ok)("REAL IP STILL VISIBLE - check the log above" if leaked
                                else f"ANONYMISED  ::  {report['mode'] or 'no layers'}  ::  exit {res['exit_ip']}")
        if o.output:
            Path(o.output).write_text(json.dumps(report, indent=2))
            ok(f"Report written to {o.output}")
        return report
    except KeyboardInterrupt:
        warn("Interrupted - rolling back")
        stop_all(quiet=True)
    except Exception as e:  # fail safe: never leave a half-locked network behind
        err(f"Unexpected error: {e} - rolling back")
        stop_all(quiet=True)
    return None


# --------------------------------------------------------------------------- #
#  Terminal UI (DiGIT-Scrape style numbered menu)                              #
# --------------------------------------------------------------------------- #
def ask(msg, default=""):
    try:
        v = input(f"{C.Y}{msg}{C.X} {C.B}›{C.X} ").strip()
    except EOFError:
        v = ""
    return v or default


def submenu(title, items):
    print(f"\n{C.YB}── {title} ──{C.X}")
    for i, t in enumerate(items, 1):
        print(f"  {C.BB}[{i}]{C.X} {t}")
    print(f"  {C.BB}[0]{C.X} Back")
    return ask("Select")


def menu(defaults):
    banner()
    items = [("AUTO-ANON  (debug + fix + VPN + Tor + proxies + verify)", "1"), ("Network debug & auto-fix", "2"),
             ("Tor controls", "3"), ("VPN controls (import / own VPN)", "4"), ("Proxies (import / fetch / test)", "5"),
             ("Proxy chain (build / test / run command)", "6"), ("Status & leak test", "7"),
             ("Kill switch on/off", "8"), ("STOP everything & restore network", "9"), ("Launch GUI", "10")]
    while True:
        print(f"{C.YB}  ┌─ MAIN MENU {'─' * 52}{C.X}")
        for t, n in items:
            print(f"{C.YB}  │{C.X} {C.BB}[{n:>2}]{C.X} {t}")
        print(f"{C.YB}  │{C.X} {C.BB}[ 0]{C.X} Exit\n{C.YB}  └{'─' * 64}{C.X}")
        c = ask("Select option")
        try:
            if c == "1":
                auto_anonymise(defaults)
            elif c == "2":
                Diagnostics(defaults.timeout).run_all(fix=True)
            elif c == "3":
                s = submenu("TOR", ["Start Tor only (SOCKS 127.0.0.1:%d)" % SOCKS_PORT, "Stop Tor", "New identity"])
                if s == "1":
                    cc = ask("Exit country code (blank = any)")
                    Tor.start(cc or None)
                elif s == "2":
                    Tor.stop()
                elif s == "3":
                    Tor.new_identity()
            elif c == "4":
                s = submenu("VPN", ["Connect", "Disconnect", "Import profile (.conf/.ovpn)",
                                    "Deploy YOUR OWN WireGuard VPN on a VPS (ssh)", "List profiles"])
                if s == "1":
                    p = pick_profile(ask("Profile name (blank = first)") or None)
                    st = VPN.up(p, defaults.timeout) if p else None
                    if p is None:
                        err("no profiles - import one first")
                    if st:
                        d = State.load()
                        d["vpn"] = st
                        State.save(d)
                elif s == "2":
                    VPN.down(State.load().get("vpn"))
                elif s == "3":
                    VPN.import_profile(ask("Path to profile"))
                elif s == "4":
                    VPN.deploy_own(ask("ssh target (e.g. root@1.2.3.4)"))
                elif s == "5":
                    for p in VPN.profiles():
                        info(p.name)
            elif c == "5":
                s = submenu("PROXIES", ["Import list file", "Fetch public lists (untrusted!) & test",
                                        "Test stored proxies"])
                if s == "1":
                    Proxies.import_file(ask("Path to list"))
                elif s == "2":
                    Proxies.select(Proxies.fetch_public(), get_ip() or "", defaults.keep, defaults.timeout)
                elif s == "3":
                    Proxies.select(Proxies.load(), get_ip() or "", defaults.keep, defaults.timeout)
            elif c == "6":
                s = submenu("PROXY CHAIN", ["Build chain from tested proxies (+Tor)", "Test chain",
                                            "Run a command through the chain"])
                if s == "1":
                    good = json.loads(GOOD_FILE.read_text()) if GOOD_FILE.exists() else []
                    Chain.write_conf(good, tor=bool(Tor.pid()), order=defaults.chain_order,
                                     chain_type=defaults.chain_type)
                elif s == "2":
                    Chain.test()
                elif s == "3":
                    rc, out = Chain.exec(ask("Command"))
                    print(out)
            elif c == "7":
                status()
                verify()
            elif c == "8":
                st = State.load()
                if Firewall.active():
                    Firewall.teardown()
                    ok("Firewall rules removed")
                elif st.get("vpn"):
                    Firewall.killswitch(st["vpn"]["iface"], st["vpn"]["endpoints"], defaults.lan)
                else:
                    err("Kill switch needs an active VPN (or run AUTO with Tor for transparent mode)")
            elif c == "9":
                stop_all()
            elif c == "10":
                launch_gui(defaults)
            elif c == "0":
                break
        except KeyboardInterrupt:
            print()
        except Exception as e:
            err(str(e))
        print()


# --------------------------------------------------------------------------- #
#  GUI                                                                        #
# --------------------------------------------------------------------------- #
def launch_gui(defaults):
    try:
        import tkinter as tk
        from tkinter import filedialog, scrolledtext, simpledialog
    except ImportError:
        if apt_install(["python3-tk"]):
            os.execv(sys.executable, [sys.executable] + sys.argv)
        err("python3-tk missing")
        return
    import queue
    q = queue.Queue()
    root = tk.Tk()
    root.title(f"{APP} v{VERSION}")
    root.configure(bg=NAVY)
    root.geometry("1100x720")
    mono = ("DejaVu Sans Mono", 10)

    head = tk.Canvas(root, height=92, bg=NAVY, highlightthickness=0)
    head.pack(fill="x")
    pts = [(x * 0.42 + 18, y * 0.42 + 8) for x, y in JACKAL]
    head.create_polygon(pts, fill=YELLOW, outline=BLUE, width=3)
    head.create_polygon([(70 * .42 + 18, 92 * .42 + 8), (88 * .42 + 18, 100 * .42 + 8), (80 * .42 + 18, 110 * .42 + 8)],
                        fill=NAVY)
    head.create_polygon([(130 * .42 + 18, 92 * .42 + 8), (112 * .42 + 18, 100 * .42 + 8), (120 * .42 + 18, 110 * .42 + 8)],
                        fill=NAVY)
    head.create_text(120, 30, anchor="w", text="SLY-J4CK4L", fill=YELLOW, font=("DejaVu Sans Mono", 28, "bold"))
    head.create_text(122, 66, anchor="w", text="AUTOMATED ANONYMISATION :: TOR · VPN · PROXIES · CHAINS",
                     fill=CYAN, font=("DejaVu Sans Mono", 10, "bold"))
    head.create_line(0, 90, 4000, 90, fill=BLUE, width=3)

    body = tk.Frame(root, bg=NAVY)
    body.pack(fill="both", expand=True, padx=12, pady=10)
    left = tk.Frame(body, bg=NAVY, width=340)
    left.pack(side="left", fill="y")
    right = tk.Frame(body, bg=NAVY)
    right.pack(side="left", fill="both", expand=True, padx=(12, 0))

    opts = {k: tk.BooleanVar(value=v) for k, v in
            {"VPN": True, "Tor": True, "System-wide (transparent) Tor": True, "VPN kill switch": True,
             "Fetch PUBLIC proxies (untrusted)": False, "Allow LAN access": True}.items()}
    for k, v in opts.items():
        tk.Checkbutton(left, text=k, variable=v, bg=NAVY, fg=YELLOW, selectcolor=NAVY, activebackground=NAVY,
                       activeforeground=GOLD, font=mono, anchor="w").pack(fill="x")
    row = tk.Frame(left, bg=NAVY)
    row.pack(fill="x", pady=4)
    tk.Label(row, text="Exit country:", bg=NAVY, fg=CYAN, font=mono).pack(side="left")
    cc = tk.Entry(row, width=4, bg="#101a3a", fg=YELLOW, insertbackground=YELLOW, font=mono)
    cc.pack(side="left", padx=6)

    buttons = []

    def mkbtn(parent, text, cmd, bg=BLUE, fg="white", font=mono, **kw):
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=GOLD, activeforeground=NAVY,
                      relief="flat", font=font, bd=0, pady=kw.pop("pady", 6), **kw)
        b.pack(fill="x", pady=3)
        buttons.append(b)
        return b

    busy = threading.Lock()

    def bg_task(fn):
        def wrapper():
            if not busy.acquire(blocking=False):
                return
            try:
                fn()
            except Exception as e:
                err(str(e))
            finally:
                busy.release()
        threading.Thread(target=wrapper, daemon=True).start()

    def build_opts():
        o = argparse.Namespace(**vars(defaults))
        o.no_vpn, o.no_tor = not opts["VPN"].get(), not opts["Tor"].get()
        o.no_transparent = not opts["System-wide (transparent) Tor"].get()
        o.no_killswitch = not opts["VPN kill switch"].get()
        o.fetch_public, o.lan = opts["Fetch PUBLIC proxies (untrusted)"].get(), opts["Allow LAN access"].get()
        o.exit_country = cc.get().strip() or None
        return o

    mkbtn(left, "▶  ENGAGE  (auto everything)", lambda: bg_task(lambda: refresh((auto_anonymise(build_opts()) or {}).get("verification"))),
          bg=YELLOW, fg=NAVY, font=("DejaVu Sans Mono", 14, "bold"), pady=16)
    mkbtn(left, "■  DISENGAGE  (restore network)", lambda: bg_task(stop_all), bg=BLUE, pady=10)
    mkbtn(left, "Debug & auto-fix network", lambda: bg_task(lambda: Diagnostics(defaults.timeout).run_all(True)))
    mkbtn(left, "Verify / leak test", lambda: bg_task(lambda: refresh(verify())))
    mkbtn(left, "New Tor identity", lambda: bg_task(Tor.new_identity))

    def imp_vpn():
        f = filedialog.askopenfilename(title="VPN profile", filetypes=[("VPN", "*.conf *.ovpn"), ("All", "*")])
        if f:
            bg_task(lambda: VPN.import_profile(f))

    def imp_px():
        f = filedialog.askopenfilename(title="Proxy list")
        if f:
            bg_task(lambda: Proxies.import_file(f))

    def own_vpn():
        t = simpledialog.askstring("Own VPN", "ssh target (e.g. root@1.2.3.4):")
        if t:
            bg_task(lambda: VPN.deploy_own(t))

    mkbtn(left, "Import VPN profile…", imp_vpn)
    mkbtn(left, "Import proxy list…", imp_px)
    mkbtn(left, "Deploy MY OWN VPN (ssh)…", own_vpn)

    stat = tk.Frame(left, bg=NAVY)
    stat.pack(fill="x", pady=8)
    dots = {}
    for name in ("TOR", "VPN", "FIREWALL", "CHAIN"):
        r = tk.Frame(stat, bg=NAVY)
        r.pack(fill="x")
        c = tk.Canvas(r, width=16, height=16, bg=NAVY, highlightthickness=0)
        c.pack(side="left")
        d = c.create_oval(2, 2, 14, 14, fill="#333b5c", outline=BLUE)
        tk.Label(r, text=name, bg=NAVY, fg=YELLOW, font=mono).pack(side="left", padx=6)
        dots[name] = (c, d)
    exit_lbl = tk.Label(stat, text="exit IP: –", bg=NAVY, fg=CYAN, font=mono, anchor="w")
    exit_lbl.pack(fill="x", pady=(4, 0))

    logbox = scrolledtext.ScrolledText(right, bg="#070b17", fg="#cfe0ff", insertbackground=YELLOW, font=mono,
                                       relief="flat", wrap="word")
    logbox.pack(fill="both", expand=True)
    for tag, col in (("info", CYAN), ("ok", "#3dff7a"), ("warn", YELLOW), ("err", "#ff4d4d"),
                     ("step", GOLD), ("debug", "#5a6a9a")):
        logbox.tag_config(tag, foreground=col)
    logbox.tag_config("step", font=("DejaVu Sans Mono", 10, "bold"))

    sink = lambda level, msg: q.put((level, msg))
    Log.sinks[:] = [sink]

    def pump():
        while not q.empty():
            lvl, msg = q.get()
            logbox.insert("end", ("\n" if lvl == "step" else "") + f"{msg}\n", lvl)
            logbox.see("end")
        root.after(120, pump)

    last = {"ip": None}

    def refresh(res=None):
        if res and res.get("exit_ip"):
            last["ip"] = res["exit_ip"]

    def poll_status():
        st = State.load()
        flags = {"TOR": bool(Tor.pid()), "VPN": bool(st.get("vpn")), "FIREWALL": Firewall.active(),
                 "CHAIN": PC_CONF.exists()}
        for k, (c, d) in dots.items():
            c.itemconfig(d, fill=YELLOW if flags[k] else "#333b5c")
        if last["ip"]:
            exit_lbl.config(text=f"exit IP: {last['ip']}")
        root.after(4000, poll_status)

    def tick():
        for b in buttons:
            b.config(state="disabled" if busy.locked() else "normal")
        root.after(400, tick)

    pump()
    poll_status()
    tick()
    info(f"{APP} ready. Press ENGAGE for one-button anonymisation.")
    root.mainloop()


# --------------------------------------------------------------------------- #
#  CLI                                                                        #
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(
        prog="sly_j4ck4l.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{APP} v{VERSION} - automated anonymisation (Tor / VPN / proxies / chain).",
        epilog="Run with no arguments for the numbered menu. Needs root (auto-sudo).")
    a = p.add_argument_group("actions")
    a.add_argument("--auto", action="store_true", help="one-shot: debug, fix, anonymise, verify")
    a.add_argument("--gui", action="store_true", help="launch the graphical interface")
    a.add_argument("--debug", action="store_true", help="network diagnostics + auto-fix only")
    a.add_argument("--status", action="store_true", help="show active layers")
    a.add_argument("--verify", action="store_true", help="exit IP / Tor / leak checks")
    a.add_argument("--stop", action="store_true", help="disengage everything and restore the network")
    a.add_argument("--new-identity", action="store_true", help="request a new Tor circuit")
    a.add_argument("--import-vpn", metavar="FILE", help="import a WireGuard .conf or OpenVPN .ovpn profile")
    a.add_argument("--import-proxies", metavar="FILE", help="import proxy list (scheme://[user:pass@]host:port)")
    a.add_argument("--deploy-vpn", metavar="USER@HOST", help="build your own WireGuard VPN on a VPS you control")
    a.add_argument("--run", metavar="CMD", help="run a command through the proxy chain")
    o = p.add_argument_group("options")
    o.add_argument("--no-vpn", action="store_true", help="skip VPN layer")
    o.add_argument("--no-tor", action="store_true", help="skip Tor layer")
    o.add_argument("--vpn", metavar="NAME", help="VPN profile to use (default: first)")
    o.add_argument("--fetch-public", action="store_true", help="also test public proxy lists (UNTRUSTED)")
    o.add_argument("--keep", type=int, default=5, help="number of proxies to keep in the chain (default 5)")
    o.add_argument("--exit-country", metavar="CC", help="Tor exit country code, e.g. de")
    o.add_argument("--chain-type", choices=["dynamic", "strict", "random"], default="dynamic")
    o.add_argument("--chain-order", choices=["tor-first", "proxies-first"], default="tor-first")
    o.add_argument("--no-transparent", action="store_true", help="Tor as SOCKS only (no system-wide redirect)")
    o.add_argument("--no-killswitch", action="store_true", help="do not lock the firewall in VPN-only mode")
    o.add_argument("--no-lan", dest="lan", action="store_false", help="block LAN access while anonymised")
    o.add_argument("--output", metavar="FILE", help="write a JSON report")
    o.add_argument("--timeout", type=int, default=20, help="network timeout in seconds (default 20)")
    o.add_argument("-v", "--verbose", action="store_true", help="debug output")
    return p


def elevate(args):
    if os.geteuid() == 0:
        return
    if not shutil.which("sudo"):
        sys.exit("root required and sudo not found")
    if args.gui and shutil.which("xhost"):  # let root talk to the user's X/XWayland session
        subprocess.run(["xhost", "+SI:localuser:root"], capture_output=True)
    print(f"{C.B}[*]{C.X} root required - re-launching with sudo")
    os.execvp("sudo", ["sudo", "-E", sys.executable] + sys.argv)


def main():
    args = build_parser().parse_args()
    Log.verbose = args.verbose
    elevate(args)
    ensure_dirs()
    try:
        if args.gui:
            launch_gui(args)
        elif args.import_vpn:
            VPN.import_profile(args.import_vpn)
        elif args.import_proxies:
            Proxies.import_file(args.import_proxies)
        elif args.deploy_vpn:
            VPN.deploy_own(args.deploy_vpn)
        elif args.auto:
            banner()
            sys.exit(0 if auto_anonymise(args) else 1)
        elif args.debug:
            banner()
            Diagnostics(args.timeout).run_all(fix=True)
        elif args.status:
            status()
        elif args.verify:
            verify()
        elif args.stop:
            stop_all()
        elif args.new_identity:
            sys.exit(0 if Tor.new_identity() else 1)
        elif args.run:
            rc, out = Chain.exec(args.run, args.timeout * 3)
            print(out)
            sys.exit(rc)
        else:
            menu(args)
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    main()
