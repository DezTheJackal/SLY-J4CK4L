#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SLY-J4CK4L v2.1  -  one-button anonymisation suite for investigators (VPN -> Tor -> proxy chain)
Author  : DezTheJackal
License : Apache-2.0

Platforms : Linux (full) | Windows (admin) | macOS (root) | Termux (user mode)
Python    : 3.8+, standard library only (WireGuard keys use a built-in X25519 implementation)

Usage
    python3 sly_j4ck4l.py                 # numbered menu (GUI if started without a terminal)
    python3 sly_j4ck4l.py --auto          # ONE COMMAND: preflight + fix + VPN + Tor + proxies + lock + verify
    python3 sly_j4ck4l.py --gui           # ONE CLICK:   big ENGAGE button
    python3 sly_j4ck4l.py --stop          # disengage and restore the network
    python3 sly_j4ck4l.py --debug         # diagnostics + auto-fix only (add --output bundle.json for a support bundle)
    python3 sly_j4ck4l.py --status | --verify | --new-identity
    python3 sly_j4ck4l.py --selftest      # offline self-test (no root, no network)
    python3 sly_j4ck4l.py --auto --case ACME-0042 --rotate 30   # tamper-evident case log + new Tor identity every 30 min
    python3 sly_j4ck4l.py --browser       # disposable hardened browser (Tor Browser if installed) wiped on exit
    python3 sly_j4ck4l.py --opsec         # read-only OPSEC audit (timezone, hostname, MAC, disk encryption, ...)
    python3 sly_j4ck4l.py --case-report r.md   # connectivity timeline + hash-chain proof for your client report
    python3 sly_j4ck4l.py --panic         # burn: tear everything down, kill + wipe private browsers
    python3 sly_j4ck4l.py --auto --exit-country de,nl --save-defaults   # remember your options
    python3 sly_j4ck4l.py --import-vpn FILE | --import-proxies FILE | --deploy-vpn user@vps
    python3 sly_j4ck4l.py --run "curl https://api.ipify.org"   # run a command through the chain
    python3 sly_j4ck4l.py --auto --vpn-provider warp --exit-country de --output report.json

Layering (best practice, fixed order)
    you -> VPN -> Tor -> [proxies] -> destination
    * VPN first : hides Tor use from your ISP/LAN. The VPN provider sees your real IP, so Tor is
                  what provides anonymity; prefer your own VPN (--deploy-vpn) for a trusted hop.
    * Tor second: the anonymity layer (system-wide on Linux, system proxy + fail-closed firewall
                  on Windows/macOS, SOCKS on Termux).
    * Proxies last: only ever AFTER Tor (they see the exit, never you). Untrusted proxies are never
                  placed before Tor and are tested THROUGH Tor so your IP never reaches them.

Capabilities
    Linux   : transparent system-wide Tor + DNS capture + IPv6 block, VPN kill switch, WireGuard/OpenVPN
    Windows : Tor + system proxy + fail-closed Windows Firewall, WireGuard/OpenVPN (needs Administrator)
    macOS   : Tor + system SOCKS proxy, pf kill switch while a VPN is up, WireGuard/OpenVPN (needs sudo)
    Termux  : Tor + local chain proxy only (Android does not allow VPN/firewall control without root)
"""

import argparse
import base64
import concurrent.futures as cf
import csv
import hashlib
import json
import os
import platform
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

try:
    import pwd
except ImportError:  # Windows
    pwd = None

APP, VERSION, AUTHOR = "SLY-J4CK4L", "2.1.0", "DezTheJackal"

# --------------------------------------------------------------------------- #
#  Platform detection + capabilities                                          #
# --------------------------------------------------------------------------- #
IS_WIN = os.name == "nt"
IS_TERMUX = "com.termux" in os.environ.get("PREFIX", "") or "TERMUX_VERSION" in os.environ
IS_MAC = sys.platform == "darwin"
OS = "termux" if IS_TERMUX else "windows" if IS_WIN else "macos" if IS_MAC else "linux"
CAPS = {"linux": {"vpn": True}, "macos": {"vpn": True}, "windows": {"vpn": True}, "termux": {"vpn": False}}[OS]
DETACH = 0x00000008 | 0x00000200 | 0x08000000  # Windows: DETACHED | NEW_PROCESS_GROUP | NO_WINDOW

if not IS_WIN:  # sudo/su often drop sbin dirs; Homebrew is not on root's PATH
    os.environ["PATH"] = os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin"
else:
    os.system("")  # enables ANSI escape processing in the Windows console

SOCKS_PORT, CTRL_PORT, DNS_PORT, TRANS_PORT, CHAIN_PORT = 9250, 9251, 9253, 9240, 9150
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
TOR_SOCKS = {"scheme": "socks5", "host": "127.0.0.1", "port": SOCKS_PORT, "user": None, "pw": ""}
CHAIN_HOP = {"scheme": "socks5", "host": "127.0.0.1", "port": CHAIN_PORT, "user": None, "pw": ""}

# paths are (re)assigned by init_paths() so the self-test can run in a temp dir
STATE_DIR = VPN_DIR = TOR_DIR = STATE_FILE = PROXY_FILE = GOOD_FILE = BRIDGE_FILE = None
CHAIN_FILE = PC_CONF = DNS_BAK = LOG_FILE = None
CASES_DIR = CONFIG_FILE = CASE_FILE = None


def init_paths(base=None):
    global STATE_DIR, VPN_DIR, TOR_DIR, STATE_FILE, PROXY_FILE, GOOD_FILE, BRIDGE_FILE, CHAIN_FILE, PC_CONF, DNS_BAK, LOG_FILE, CASES_DIR, CONFIG_FILE, CASE_FILE
    if base is None:
        if os.environ.get("SLY_HOME"):
            base = os.environ["SLY_HOME"]
        elif IS_WIN:
            base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "sly-j4ck4l"
        elif IS_TERMUX:
            base = Path.home() / ".sly-j4ck4l"
        elif IS_MAC:
            base = "/usr/local/var/sly-j4ck4l"
        else:
            base = "/var/lib/sly-j4ck4l"
    STATE_DIR = Path(base)
    VPN_DIR, TOR_DIR = STATE_DIR / "vpn", STATE_DIR / "tor"
    STATE_FILE, PROXY_FILE, GOOD_FILE = STATE_DIR / "state.json", STATE_DIR / "proxies.txt", STATE_DIR / "proxies.good.json"
    BRIDGE_FILE, CHAIN_FILE, PC_CONF = STATE_DIR / "bridges.txt", STATE_DIR / "chain.json", STATE_DIR / "proxychains.conf"
    DNS_BAK, LOG_FILE = STATE_DIR / "resolv.bak.json", STATE_DIR / "sly.log"
    CASES_DIR, CONFIG_FILE, CASE_FILE = STATE_DIR / "cases", STATE_DIR / "config.json", STATE_DIR / "current-case"


init_paths()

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
    logo = "\n".join("".join((C.YB + ch + C.B) if ch in "▄▀█" else ch for ch in line) for line in LOGO.splitlines())
    print(f"{C.B}{logo}{C.X}")
    print(f"{C.YB}{TITLE}{C.X}")
    l1 = f"  VPN > TOR > PROXIES  ::  one-button anonymisation   v{VERSION}"
    l2 = f"  by {AUTHOR}  ::  {OS.upper()}  ::  authorised investigations only"
    print(f"{C.BB}  ╔{'═' * 72}╗{C.X}")
    print(f"{C.BB}  ║{C.Y}{l1.ljust(72)}{C.BB}║{C.X}")
    print(f"{C.BB}  ║{C.B}{l2.ljust(72)}{C.BB}║{C.X}")
    print(f"{C.BB}  ╚{'═' * 72}╝{C.X}\n")


# --------------------------------------------------------------------------- #
#  Logging                                                                    #
# --------------------------------------------------------------------------- #
class Log:
    sinks, verbose, history = [], False, []

    @classmethod
    def emit(cls, level, msg):
        cls.history = (cls.history + [f"{time.strftime('%T')} [{level}] {msg}"])[-400:]
        if level == "debug" and not cls.verbose:
            return
        for s in cls.sinks:
            try:
                s(level, msg)
            except Exception:
                pass
        try:
            if STATE_DIR.exists():
                with open(LOG_FILE, "a", encoding="utf-8") as fh:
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


# --------------------------------------------------------------------------- #
#  System helpers                                                             #
# --------------------------------------------------------------------------- #
def run(cmd, timeout=30, input_=None):
    """Run a command (list; or str on Windows). Returns (rc, combined output). Never raises."""
    kw = {"creationflags": 0x08000000} if IS_WIN else {}
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, input=input_, **kw)
        out = (p.stdout + p.stderr).strip()
        dbg(f"$ {cmd if isinstance(cmd, str) else ' '.join(cmd)} -> rc={p.returncode} {out[:160]!r}")
        return p.returncode, out
    except FileNotFoundError:
        return 127, "command not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as e:
        return 126, str(e)


def is_admin():
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return True if IS_TERMUX else os.geteuid() == 0


def pid_alive(pid):
    """Cross-platform liveness check (os.kill(pid, 0) would TERMINATE the process on Windows)."""
    if not pid:
        return False
    if IS_WIN:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, int(pid))
        if not h:
            return False
        code = ctypes.c_ulong()
        k.GetExitCodeProcess(h, ctypes.byref(code))
        k.CloseHandle(h)
        return code.value == 259
    try:
        os.kill(int(pid), 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def read_pid(path):
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return None


def kill_pid(pid, wait=5):
    if not pid_alive(pid):
        return
    if IS_WIN:
        run(["taskkill", "/PID", str(pid), "/T", "/F"])
        return
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(int(wait * 4)):
            time.sleep(0.25)
            if not pid_alive(pid):
                return
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def secure_file(p):
    try:
        if IS_WIN:
            run(["icacls", str(p), "/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F"])
        else:
            os.chmod(p, 0o600)
    except OSError:
        pass


CMD = {"tor": "tor", "wireguard": "wireguard" if IS_WIN else "wg-quick", "openvpn": "openvpn",
       "iptables": "iptables", "iproute": "ip", "ssh": "ssh"}


def find_bin(name):
    p = shutil.which(name)
    if p or not IS_WIN:
        return p
    n = re.sub(r"\.exe$", "", name.lower())
    c = []
    for key in ("ProgramFiles", "ProgramFiles(x86)"):
        b = os.environ.get(key)
        if b:
            c += [Path(b) / "WireGuard" / "wireguard.exe", Path(b) / "OpenVPN" / "bin" / "openvpn.exe",
                  Path(b) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe"]
    la = os.environ.get("LOCALAPPDATA", "")
    c += [Path(la) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
          Path.home() / "Desktop" / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
          STATE_DIR / "tor-bundle" / "tor" / "tor.exe", Path(r"C:\ProgramData\chocolatey\bin\tor.exe"),
          Path.home() / "scoop" / "shims" / "tor.exe"]
    for x in c:
        if x.name.lower() == n + ".exe" and x.exists():
            return str(x)
    return None


def have(logical):
    return find_bin(CMD[logical]) is not None


PKGS = {
    "tor": {"apt": ["tor", "tor-geoipdb"], "dnf": ["tor"], "pacman": ["tor"], "zypper": ["tor"], "apk": ["tor"],
            "brew": ["tor"], "pkg": ["tor"], "winget": ["TorProject.TorBrowser"], "choco": ["tor"], "scoop": ["tor"]},
    "wireguard": {"apt": ["wireguard-tools"], "dnf": ["wireguard-tools"], "pacman": ["wireguard-tools"],
                  "zypper": ["wireguard-tools"], "apk": ["wireguard-tools"], "brew": ["wireguard-tools"],
                  "winget": ["WireGuard.WireGuard"], "choco": ["wireguard"]},
    "openvpn": {"apt": ["openvpn"], "dnf": ["openvpn"], "pacman": ["openvpn"], "zypper": ["openvpn"], "apk": ["openvpn"],
                "brew": ["openvpn"], "winget": ["OpenVPN.OpenVPN"], "choco": ["openvpn"]},
    "iptables": {"apt": ["iptables"], "dnf": ["iptables"], "pacman": ["iptables"], "zypper": ["iptables"], "apk": ["iptables"]},
    "iproute": {"apt": ["iproute2"], "dnf": ["iproute"], "pacman": ["iproute2"], "zypper": ["iproute2"], "apk": ["iproute2"]},
    "ssh": {"apt": ["openssh-client"], "dnf": ["openssh-clients"], "pacman": ["openssh"], "pkg": ["openssh"]},
    "obfs4": {"apt": ["obfs4proxy"], "pacman": ["obfs4proxy"], "brew": ["obfs4proxy"], "pkg": ["obfs4proxy"]},
    "tk": {"apt": ["python3-tk"], "dnf": ["python3-tkinter"], "pacman": ["tk"], "zypper": ["python3-tk"], "brew": ["python-tk"]},
}


def pm_name():
    if IS_TERMUX:
        return "pkg" if shutil.which("pkg") else None
    cands = ("winget", "choco", "scoop") if IS_WIN else ("brew",) if IS_MAC else ("apt-get", "dnf", "pacman", "zypper", "apk")
    return next((m for m in cands if shutil.which(m)), None)


_apt_updated = False


def pm_install(logicals):
    global _apt_updated
    pm = pm_name()
    if not pm:
        warn(f"no package manager found - install manually: {', '.join(logicals)}")
        return False
    key = {"apt-get": "apt"}.get(pm, pm)
    names = list(dict.fromkeys(n for l in logicals for n in PKGS.get(l, {}).get(key, [])))
    if not names:
        warn(f"don't know the {pm} package name for: {', '.join(logicals)}")
        return False
    info(f"Installing via {pm}: {' '.join(names)}")
    good = True
    if pm == "apt-get":
        if not _apt_updated:
            run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-qq"], 300)
            _apt_updated = True
        rc, out = run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-qq",
                       "--no-install-recommends"] + names, 900)
        good = rc == 0
    elif pm in ("dnf", "pacman", "zypper", "apk", "pkg"):
        cmds = {"dnf": ["dnf", "install", "-y"], "pacman": ["pacman", "-S", "--noconfirm", "--needed"],
                "zypper": ["zypper", "--non-interactive", "install"], "apk": ["apk", "add"], "pkg": ["pkg", "install", "-y"]}
        rc, out = run(cmds[pm] + names, 900)
        good = rc == 0
    elif pm == "brew":
        user = os.environ.get("SUDO_USER")
        for n in names:  # brew refuses to run as root
            cmd = (["sudo", "-u", user, shutil.which("brew"), "install", n] if os.geteuid() == 0 and user
                   else ["brew", "install", n])
            rc, out = run(cmd, 900)
            good = good and rc == 0
    elif pm == "winget":
        for n in names:
            rc, out = run(["winget", "install", "-e", "--id", n, "--silent", "--accept-package-agreements",
                           "--accept-source-agreements"], 900)
            good = good and (rc == 0 or "already installed" in out.lower())
    elif pm == "choco":
        for n in names:
            good = run(["choco", "install", "-y", n], 900)[0] == 0 and good
    elif pm == "scoop":
        for n in names:
            good = run(["scoop", "install", n], 900)[0] == 0 and good
    if not good:
        err(f"{pm} install failed for {', '.join(names)}")
    return good


def elevate(args):
    if is_admin():
        return
    if IS_WIN:
        import ctypes
        params = subprocess.list2cmdline(sys.argv + ["--elevated"])
        print(f"{C.B}[*]{C.X} Administrator rights required - requesting UAC elevation")
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        sys.exit(0 if rc > 32 else "elevation was refused")
    if not shutil.which("sudo"):
        sys.exit("root required and sudo not found - run as root")
    if getattr(args, "gui", False) and shutil.which("xhost"):  # let root use the user's X/XWayland session
        subprocess.run(["xhost", "+SI:localuser:root"], capture_output=True)
    print(f"{C.B}[*]{C.X} root required - re-launching with sudo")
    os.execvp("sudo", ["sudo", "-E", sys.executable] + sys.argv)


def norm_countries(spec):
    """'de, NL;us' -> ['de', 'nl', 'us'] (invalid codes dropped)."""
    return [c.lower() for c in re.split(r"[,\s;]+", spec or "") if re.fullmatch(r"[A-Za-z]{2}", c)]


def user_home():
    """Home of the human behind sudo (reports/bundles belong to them, not root)."""
    u = os.environ.get("SUDO_USER")
    if u and not IS_WIN:
        return Path(os.path.expanduser("~" + u))
    return Path.home()


def ensure_dirs():
    for d in (STATE_DIR, VPN_DIR, TOR_DIR, CASES_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if not IS_WIN:
        os.chmod(STATE_DIR, 0o755)


# --------------------------------------------------------------------------- #
#  Network client: direct / SOCKS5 / HTTP-CONNECT, arbitrary hop chains        #
# --------------------------------------------------------------------------- #
def parse_proxy(spec, default_scheme="socks5"):
    spec = (spec or "").strip()
    if not spec or spec.startswith("#"):
        return None
    if "://" not in spec:
        spec = f"{default_scheme}://{spec}"
    try:
        u = urlparse(spec)
        scheme = {"socks5h": "socks5", "https": "http"}.get(u.scheme, u.scheme)
        if scheme not in ("socks5", "http") or not u.hostname or not u.port:
            return None
        return {"scheme": scheme, "host": u.hostname, "port": u.port, "user": u.username, "pw": u.password or ""}
    except ValueError:
        return None


def proxy_str(p, mask=True):
    auth = f"{p['user']}:{'***' if mask else p['pw']}@" if p.get("user") else ""
    return f"{p['scheme']}://{auth}{p['host']}:{p['port']}"


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise OSError("connection closed")
        buf += d
    return buf


def _addr_bytes(host):
    if IP_RE.match(host):
        return b"\x01" + socket.inet_aton(host)
    if ":" in host:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    h = host.encode()
    return b"\x03" + bytes([len(h)]) + h


def hop_handshake(s, hop, host, port):
    """Over the already-open socket `s`, ask `hop` to connect onward to host:port."""
    if hop["scheme"] == "socks5":
        methods = b"\x00\x02" if hop.get("user") else b"\x00"
        s.sendall(b"\x05" + bytes([len(methods)]) + methods)
        r = _recv_exact(s, 2)
        if r[0] != 5:
            raise OSError("not a SOCKS5 server")
        if r[1] == 2:
            u, pw = hop["user"].encode(), hop["pw"].encode()
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
            if _recv_exact(s, 2)[1] != 0:
                raise OSError("SOCKS5 authentication failed")
        elif r[1] != 0:
            raise OSError("no acceptable SOCKS5 auth method")
        s.sendall(b"\x05\x01\x00" + _addr_bytes(host) + struct.pack(">H", port))
        rep = _recv_exact(s, 4)
        if rep[1] != 0:
            raise OSError(f"SOCKS5 connect failed (code {rep[1]})")
        _recv_exact(s, {1: 6, 4: 18}.get(rep[3]) or (_recv_exact(s, 1)[0] + 2))
    elif hop["scheme"] == "http":
        auth = ""
        if hop.get("user"):
            tok = base64.b64encode(f"{hop['user']}:{hop['pw']}".encode()).decode()
            auth = f"Proxy-Authorization: Basic {tok}\r\n"
        tgt = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        s.sendall(f"CONNECT {tgt} HTTP/1.1\r\nHost: {tgt}\r\n{auth}\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            d = s.recv(1)
            if not d:
                raise OSError("proxy closed during CONNECT")
            head += d
        if b" 200" not in head.split(b"\r\n")[0]:
            raise OSError("proxy refused CONNECT: " + head.split(b"\r\n")[0].decode(errors="replace"))
    else:
        raise OSError(f"unsupported hop type {hop['scheme']}")


def chain_connect(hops, host, port, timeout=15):
    hops = [hops] if isinstance(hops, dict) else list(hops or [])
    if not hops:
        return socket.create_connection((host, port), timeout=timeout)
    s = socket.create_connection((hops[0]["host"], hops[0]["port"]), timeout=timeout)
    try:
        s.settimeout(timeout)
        for i, hop in enumerate(hops):
            nxt = (hops[i + 1]["host"], hops[i + 1]["port"]) if i + 1 < len(hops) else (host, port)
            hop_handshake(s, hop, nxt[0], nxt[1])
        return s
    except Exception:
        s.close()
        raise


def http_get(url, via=None, timeout=15):
    """GET over direct / chain of hops. Returns (status, header_text, body_text)."""
    u = urlparse(url)
    https = u.scheme == "https"
    host, port = u.hostname, u.port or (443 if https else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    s = chain_connect(via, host, port, timeout)
    s.settimeout(timeout)
    if https:
        s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    try:
        s.sendall((f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\n"
                   "Connection: close\r\n\r\n").encode())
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
            if st == 200 and IP_RE.match(body.strip()):
                return body.strip()
        except Exception as e:
            dbg(f"ip echo {url}: {e}")
    return None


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
#  Pure-Python X25519 (WireGuard keys without needing the `wg` tool)           #
# --------------------------------------------------------------------------- #
_P25519 = 2 ** 255 - 19


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    kn, x1 = int.from_bytes(k, "little"), int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap, P = 1, 0, x1, 1, 0, _P25519
    for t in range(254, -1, -1):
        kt = (kn >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3, z3 = pow(da + cb, 2, P), x1 * pow(da - cb, 2, P) % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def wg_keypair():
    priv = secrets.token_bytes(32)
    pub = x25519(priv, (9).to_bytes(32, "little"))
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()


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


# --------------------------------------------------------------------------- #
#  Diagnostics + auto-fix                                                     #
# --------------------------------------------------------------------------- #
def default_route():
    if IS_TERMUX:
        return "n/a", "n/a"
    if IS_WIN:
        _, out = run(["route", "print", "-4", "0.0.0.0"])
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)\s+(\S+)", out, re.M)
        return (m.group(1), m.group(2)) if m else (None, None)
    if IS_MAC:
        _, out = run(["route", "-n", "get", "default"])
        gw, ifc = re.search(r"gateway:\s*(\S+)", out), re.search(r"interface:\s*(\S+)", out)
        return (gw.group(1) if gw else None, ifc.group(1) if ifc else None)
    _, out = run(["ip", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", out) or re.search(r"default dev (\S+)", out)
    if not m:
        return None, None
    return (m.group(1), m.group(2)) if m.lastindex == 2 else (None, m.group(1))


def restart_network():
    if IS_WIN:
        run(["ipconfig", "/renew"], 60)
        run(["ipconfig", "/flushdns"])
    elif IS_MAC:
        run(["dscacheutil", "-flushcache"])
        run(["killall", "-HUP", "mDNSResponder"])
    elif not IS_TERMUX:
        run(["systemctl", "restart", "NetworkManager"], 40)
    time.sleep(6)


def dns_backup():
    p = Path("/etc/resolv.conf")
    if DNS_BAK.exists():
        return
    if p.is_symlink():
        DNS_BAK.write_text(json.dumps({"link": os.readlink(p)}))
    elif p.exists():
        DNS_BAK.write_text(json.dumps({"text": p.read_text()}))


def dns_restore():
    if not DNS_BAK.exists():
        return
    try:
        d, p = json.loads(DNS_BAK.read_text()), Path("/etc/resolv.conf")
        if p.exists() or p.is_symlink():
            p.unlink()
        if "link" in d:
            os.symlink(d["link"], p)
        else:
            p.write_text(d.get("text", ""))
        DNS_BAK.unlink()
    except (OSError, ValueError) as e:
        dbg(f"dns restore: {e}")


def sync_clock():
    if IS_WIN:
        run(["w32tm", "/resync"], 30)
    elif IS_MAC:
        run(["sntp", "-sS", "time.apple.com"], 30)
    elif not IS_TERMUX:
        run(["timedatectl", "set-ntp", "true"])
        run(["systemctl", "restart", "systemd-timesyncd"], 20)
    time.sleep(4)


class Diagnostics:
    def __init__(self, o=None):
        self.o = o
        self.timeout = getattr(o, "timeout", 20)
        self.checks = []
        self.ctx = {"net_ok": False, "tor_blocked": False, "iface": None}

    def need(self):
        o, n = self.o, []
        if not getattr(o, "no_tor", False):
            n.append("tor")
        if CAPS["vpn"] and not getattr(o, "no_vpn", False) and getattr(o, "vpn_provider", "auto") != "none":
            prov = getattr(o, "vpn_provider", "auto")
            if prov in ("auto", "warp", "own"):
                n.append("wireguard")
            if prov in ("auto", "vpngate"):
                n.append("openvpn")
        if OS == "linux":
            n += ["iptables", "iproute"]
        return n

    def add(self, name, good, detail, fixed=False, hint=""):
        self.checks.append({"name": name, "ok": good, "detail": detail, "fixed": fixed, "hint": hint})
        (ok if good else warn)(f"{name:<22} {detail}" + ("  [auto-fixed]" if fixed else ""))
        if not good and hint:
            info(f"   ↳ {hint}")
        return good

    def run_all(self, fix=True):
        step_names = []
        self.add("platform", True, f"{OS} ({platform.platform()}) python {platform.python_version()}")
        self.add("privileges", is_admin(), "admin/root" if is_admin() else "NOT elevated",
                 hint="re-run with sudo / as Administrator")
        if sys.version_info < (3, 8):
            self.add("python", False, "need 3.8+")
        # route
        gw, iface = default_route()
        fixed = False
        if not iface and fix:
            restart_network()
            gw, iface = default_route()
            fixed = bool(iface)
        self.ctx["iface"] = iface
        self.add("default route", bool(iface), f"via {gw} dev {iface}" if iface else "none", fixed,
                 "connect to a network (Wi-Fi/Ethernet) first")
        # connectivity
        probe = lambda: any(tcp_ok(h, 443, 4) for h in ("1.1.1.1", "9.9.9.9", "8.8.8.8"))
        conn, fixed = probe(), False
        if not conn and fix:
            restart_network()
            conn = fixed = probe()
        self.add("internet (IP)", conn, "reachable" if conn else "no connectivity", fixed,
                 "check cable/Wi-Fi, captive portal login, or a stale VPN/firewall from another tool")
        self.ctx["net_ok"] = conn
        if not conn:
            return self.finish()
        # DNS
        good, fixed = dns_ok(), False
        if not good and fix:
            if OS == "linux":
                for svc in ("systemd-resolved", "NetworkManager"):
                    run(["systemctl", "restart", svc], 40)
                time.sleep(3)
                good = dns_ok()
                if not good:
                    try:
                        ensure_dirs()
                        dns_backup()
                        p = Path("/etc/resolv.conf")
                        if p.is_symlink() or p.exists():
                            p.unlink()
                        p.write_text("nameserver 9.9.9.9\nnameserver 1.1.1.1\n")
                        good = dns_ok()
                    except OSError as e:
                        dbg(f"resolv.conf: {e}")
            else:
                restart_network()
                good = dns_ok()
            fixed = good
        self.add("DNS resolution", good, "working" if good else "broken", fixed, "set a public resolver (9.9.9.9)")
        # clock + captive portal
        try:
            st, head, body = http_get(PORTAL_URL, timeout=self.timeout)
            m = re.search(r"(?im)^date:\s*(.+)$", head)
            skew = abs(time.time() - parsedate_to_datetime(m.group(1).strip()).timestamp()) if m else 0
            fixed = False
            if skew > 120 and fix:
                sync_clock()
                st, head, body = http_get(PORTAL_URL, timeout=self.timeout)
                m = re.search(r"(?im)^date:\s*(.+)$", head)
                if m:
                    epoch = int(parsedate_to_datetime(m.group(1).strip()).timestamp())
                    if abs(time.time() - epoch) > 120 and OS in ("linux", "macos"):
                        run(["date", "-u", "-s", f"@{epoch}"] if OS == "linux" else
                            ["date", "-u", time.strftime("%m%d%H%M%y", time.gmtime(epoch))])
                    skew = abs(time.time() - epoch)
                    fixed = skew <= 120
            self.add("system clock", skew <= 120, f"skew {skew:.0f}s (Tor/TLS need < 2 min)", fixed,
                     "enable automatic time sync in system settings")
            portal = body.strip() == "success"
            self.add("captive portal", portal, "none" if portal else "captive portal / HTTP interception suspected",
                     hint="open a browser and complete the portal login, then retry")
        except Exception as e:
            self.add("clock/portal probe", False, f"failed: {e}")
        # tools
        need = self.need()
        missing = [l for l in need if not have(l)]
        fixed = False
        if missing and fix:
            fixed = pm_install(missing)
            missing = [l for l in need if not have(l)]
        self.add("dependencies", not missing, "all present" if not missing else f"missing: {', '.join(missing)}",
                 fixed and not missing, "install the listed tools manually, then re-run")
        # AppArmor (Debian/Ubuntu confine /usr/bin/tor to /var/lib/tor)
        aa_on = Path("/sys/module/apparmor/parameters/enabled").exists() and \
            Path("/sys/module/apparmor/parameters/enabled").read_text().strip() == "Y"
        if OS == "linux" and aa_on and Path("/etc/apparmor.d/system_tor").exists():
            patched = "SLY-J4CK4L" in (Path("/etc/apparmor.d/local/system_tor").read_text()
                                       if Path("/etc/apparmor.d/local/system_tor").exists() else "")
            if not patched and fix:
                patched = Tor.fix_apparmor()
                self.add("AppArmor (tor)", patched, "profile extended for SLY data dir" if patched else "could not patch profile", patched,
                         "add the SLY state dir to /etc/apparmor.d/local/system_tor manually")
            else:
                self.add("AppArmor (tor)", patched, "profile extended" if patched else "tor may be confined",
                         hint="run with --debug as root to patch /etc/apparmor.d/local/system_tor")
        # ports
        busy = []
        for port in (SOCKS_PORT, CTRL_PORT, TRANS_PORT, CHAIN_PORT):
            s = socket.socket()
            try:
                if not IS_WIN:  # TIME_WAIT leftovers are not "in use" (on Windows this flag would allow hijacking)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", port))
            except OSError:
                busy.append(port)
            finally:
                s.close()
        self.add("local ports", not busy, "free" if not busy else f"in use: {busy}",
                 hint="a previous SLY session or another Tor may be running - use Stop")
        # Tor reachability
        reach = any(tcp_ok(h, p, 5) for h, p in TOR_AUTHORITIES)
        self.ctx["tor_blocked"] = not reach
        self.add("Tor reachability", reach, "directory authorities reachable" if reach
                 else "Tor looks BLOCKED here", hint="add obfs4 bridges to " + str(BRIDGE_FILE) + " (one per line)")
        # misc
        if OS == "linux":
            _, v6 = run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"])
            self.add("IPv6", True, "disabled" if v6 == "1" else "enabled (SLY firewall blocks it)")
        if Lock.active():
            self.add("previous session", False, "SLY lock-down still active", hint="use Stop to clear it")
        try:
            recent = time.time() - (TOR_DIR / "tor.log").stat().st_mtime < 6 * 3600
        except OSError:
            recent = False
        for cause, fix in (explain_log(Tor.log_tail(4000), TOR_PATTERNS, True) if recent else []):
            self.add("Tor log analysis", False, cause, hint=fix)
        return self.finish()

    def finish(self):
        bad = [c for c in self.checks if not c["ok"]]
        (ok if not bad else warn)(f"diagnostics: {len(self.checks) - len(bad)}/{len(self.checks)} OK")
        return {"checks": self.checks, **self.ctx}


# --------------------------------------------------------------------------- #
#  Tor                                                                        #
# --------------------------------------------------------------------------- #
class Tor:
    last_failure = None

    @staticmethod
    def identity():
        """(name, uid, gid) Tor should run as, or None."""
        if IS_WIN or IS_TERMUX or pwd is None:
            return None
        if IS_MAC:
            n = os.environ.get("SUDO_USER")
            if n and os.geteuid() == 0:
                u = pwd.getpwnam(n)
                return u.pw_name, u.pw_uid, u.pw_gid
            return None
        for n in ("debian-tor", "tor", "_tor", "toranon"):
            try:
                u = pwd.getpwnam(n)
                return u.pw_name, u.pw_uid, u.pw_gid
            except KeyError:
                continue
        return None

    @staticmethod
    def bridges():
        if not BRIDGE_FILE.exists():
            return []
        return [re.sub(r"^bridge\s+", "", l.strip(), flags=re.I) for l in BRIDGE_FILE.read_text().splitlines()
                if l.strip() and not l.strip().startswith("#")]

    @staticmethod
    def geoip_files():
        exe = find_bin("tor")
        c = [Path(os.environ.get("PREFIX", "/nonexistent")) / "share/tor", Path("/usr/share/tor"),
             Path("/opt/homebrew/share/tor"), Path("/usr/local/share/tor")]
        if exe:
            e = Path(exe).resolve()
            c += [e.parent.parent / "Data" / "Tor", e.parent.parent / "data", e.parent / "data", e.parent.parent.parent / "Data" / "Tor"]
        for d in c:
            if (d / "geoip").exists():
                return [d / "geoip"] + ([d / "geoip6"] if (d / "geoip6").exists() else [])
        return []

    @staticmethod
    def build_torrc(data, log, pid, ident=None, exit_country=None, bridges=None, obfs=None,
                    entry_proxy=None, geoip=(), os_name=OS):
        q = lambda p: f'"{Path(p).as_posix()}"'
        L = [f"DataDirectory {q(data)}", f"PidFile {q(pid)}", f"Log notice file {Path(log).as_posix()}",  # Log does not unquote its value
             f"SocksPort 127.0.0.1:{SOCKS_PORT}", f"ControlPort 127.0.0.1:{CTRL_PORT}", "CookieAuthentication 1",
             f"DNSPort 127.0.0.1:{DNS_PORT}", "AutomapHostsOnResolve 1", "VirtualAddrNetworkIPv4 10.192.0.0/10",
             "AvoidDiskWrites 1"]
        if os_name == "linux":
            L.append(f"TransPort 127.0.0.1:{TRANS_PORT}")
        if os_name != "windows":
            L.append("RunAsDaemon 1")
        if ident:
            L.append(f"User {ident[0]}")
        for g, key in zip(geoip, ("GeoIPFile", "GeoIPv6File")):
            L.append(f"{key} {q(g)}")
        codes = norm_countries(exit_country)
        if codes:
            L += ["ExitNodes " + ",".join("{%s}" % c for c in codes), "StrictNodes 1"]
        if bridges and obfs:
            L += ["UseBridges 1", f"ClientTransportPlugin obfs4 exec {Path(obfs).as_posix()}"] + [f"Bridge {b}" for b in bridges]
        if entry_proxy:
            p = parse_proxy(entry_proxy)
            if p and p["scheme"] == "socks5":
                L.append(f"Socks5Proxy {p['host']}:{p['port']}")
                if p["user"]:
                    L += [f"Socks5ProxyUsername {p['user']}", f"Socks5ProxyPassword {p['pw']}"]
            elif p:
                L.append(f"HTTPSProxy {p['host']}:{p['port']}")
                if p["user"]:
                    L.append(f"HTTPSProxyAuthenticator {p['user']}:{p['pw']}")
        return "\n".join(L) + "\n"

    @staticmethod
    def write_torrc(exit_country=None, use_bridges=False, entry_proxy=None):
        ident, data, log = Tor.identity(), TOR_DIR / "data", TOR_DIR / "tor.log"
        data.mkdir(parents=True, exist_ok=True)
        log.touch()
        if ident:
            for p in (TOR_DIR, data, log):
                os.chown(p, ident[1], ident[2])
            os.chmod(TOR_DIR, 0o755)
        if not IS_WIN:
            os.chmod(data, 0o700)
        obfs = None
        if use_bridges:
            obfs = find_bin("obfs4proxy") or (pm_install(["obfs4"]) and find_bin("obfs4proxy")) or None
            if not (Tor.bridges() and obfs):
                warn("bridges requested but bridges.txt / obfs4proxy unavailable - trying direct")
        text = Tor.build_torrc(data, log, TOR_DIR / "tor.pid", ident, exit_country,
                               Tor.bridges() if obfs else None, obfs, entry_proxy, Tor.geoip_files())
        path = TOR_DIR / "torrc"
        path.write_text(text)
        return path

    @staticmethod
    def fix_apparmor():
        prof, local = Path("/etc/apparmor.d/system_tor"), Path("/etc/apparmor.d/local/system_tor")
        if not prof.exists() or not shutil.which("apparmor_parser") or \
                not Path("/sys/module/apparmor/parameters/enabled").exists():
            return False
        try:
            txt = local.read_text() if local.exists() else ""
            if "SLY-J4CK4L" not in txt:
                local.parent.mkdir(parents=True, exist_ok=True)
                local.write_text(txt + f"\n# SLY-J4CK4L\n{STATE_DIR}/ r,\n{STATE_DIR}/** rwkl,\n")
            return run(["apparmor_parser", "-r", str(prof)])[0] == 0
        except OSError as e:
            dbg(f"apparmor: {e}")
            return False

    @staticmethod
    def pid():
        p = read_pid(TOR_DIR / "tor.pid")
        return p if pid_alive(p) else None

    @staticmethod
    def log_tail(n=600):
        try:
            return (TOR_DIR / "tor.log").read_text(errors="replace")[-n:]
        except OSError:
            return ""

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
    def _classify_exit():
        log = Tor.log_tail(2000).lower()
        if "permission denied" in log or "couldn't open" in log or "denied" in log:
            return "perm"
        if "address already in use" in log:
            return "port"
        return "exited"

    @staticmethod
    def start(exit_country=None, use_bridges=False, entry_proxy=None, wait=150, fresh=False):
        Tor.stop()
        Tor.last_failure = None
        exe = find_bin("tor")
        if not exe:
            Tor.last_failure = "missing"
            err("tor binary not found")
            return False
        if exit_country and not norm_countries(exit_country):
            warn(f"ignoring invalid exit country {exit_country!r}")
            exit_country = None
        data = TOR_DIR / "data"
        if fresh and data.exists():
            for f in list(data.glob("cached-*")) + [data / "state"]:
                try:
                    f.unlink()
                except OSError:
                    pass
        torrc = Tor.write_torrc(exit_country, use_bridges, entry_proxy)
        rc, out = run([exe, "-f", str(torrc), "--verify-config"], 30)
        if rc != 0:
            Tor.last_failure = "config"
            err(f"torrc invalid: {out[-300:]}")
            return False
        if IS_WIN:
            subprocess.Popen([exe, "-f", str(torrc)], creationflags=DETACH, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            rc, out = run([exe, "-f", str(torrc)], 40)
            if rc != 0:
                Tor.last_failure = "perm" if re.search(r"ermission|denied", out) else "exited"
                err(f"tor failed to start: {out[-300:]}")
                return False
        info("Tor started - bootstrapping" + (" via bridges" if use_bridges else ""))
        t0, last = time.time(), -1
        while time.time() - t0 < wait:
            if not Tor.pid() and time.time() - t0 > 3:
                Tor.last_failure = Tor._classify_exit()
                err("tor exited: " + Tor.log_tail(300).strip())
                return False
            p = Tor.progress()
            if p is not None and p != last and (p % 10 == 0 or p == 100):
                info(f"Tor bootstrap {p}%")
                last = p
            if p == 100:
                ok("Tor circuit ready")
                return True
            if time.time() - t0 > 60 and (p is None or p < 10):
                Tor.last_failure = "stalled"
                err("Tor is stuck at the start - the network probably blocks it")
                return False
            time.sleep(1.5)
        Tor.last_failure = "timeout"
        err("Tor bootstrap timed out")
        return False

    @staticmethod
    def stop():
        pid = Tor.pid()
        if pid:
            kill_pid(pid)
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


def tor_with_recovery(o, blocked):
    """Start Tor; on failure escalate: AppArmor patch -> fresh state -> bridges -> drop exit country.
    Returns the Tor.start() arguments that worked (so the watchdog can restart identically), or None."""
    base = dict(exit_country=getattr(o, "exit_country", None), use_bridges=blocked,
                entry_proxy=getattr(o, "entry_proxy", None))
    if blocked and not base["entry_proxy"] and not Tor.bridges():
        up = detect_upstream_proxy()
        if up:
            info("Tor looks blocked but a system proxy is configured - using it as Tor's upstream")
            base["entry_proxy"] = up

    def go(**over):
        a = {**base, **over}
        if not Tor.start(**a):
            return None
        a.pop("fresh", None)
        return a

    a = go()
    if a:
        return a
    if Tor.last_failure in ("perm", "exited") and OS == "linux" and Tor.fix_apparmor():
        info("AppArmor profile patched - retrying")
        a = go()
        if a:
            return a
    if Tor.last_failure in ("stalled", "timeout"):
        info("retrying with a fresh Tor state")
        a = go(fresh=True)
        if a:
            return a
    if Tor.bridges() and not base["use_bridges"]:
        warn("retrying through bridges")
        a = go(use_bridges=True)
        if a:
            return a
    if base["exit_country"]:
        warn("the requested exit country may be unavailable - retrying with any exit")
        a = go(exit_country=None)
        if a:
            return a
    step("Why did Tor fail?")
    if not log_explain(Tor.log_tail(4000), TOR_PATTERNS, True):
        info("   no specific cause found - see " + str(TOR_DIR / "tor.log"))
    return None


# --------------------------------------------------------------------------- #
#  VPN: profiles, zero-setup providers (WARP / VPN Gate), own VPS              #
# --------------------------------------------------------------------------- #
def warp_conf(data, priv):
    cfg, peer = data["config"], data["config"]["peers"][0]
    addr = cfg["interface"]["addresses"]["v4"]
    host_port = peer["endpoint"].get("host") or "engage.cloudflareclient.com:2408"
    port = host_port.rsplit(":", 1)[-1] if ":" in host_port else "2408"
    ip = (peer["endpoint"].get("v4") or "").split(":")[0] or host_port.rsplit(":", 1)[0]
    return (f"[Interface]\nPrivateKey = {priv}\nAddress = {addr}/32\nDNS = 1.1.1.1\nMTU = 1280\n\n"
            f"[Peer]\nPublicKey = {peer['public_key']}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {ip}:{port}\n"
            "PersistentKeepalive = 25\n")


def parse_vpngate(raw):
    lines = [l for l in raw.splitlines() if l.strip() and not l.startswith("*")]
    if lines and lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    out = []
    for r in csv.DictReader(lines):
        try:
            cfg = base64.b64decode(r["OpenVPN_ConfigData_Base64"]).decode("utf-8", "replace")
            if not re.search(r"(?m)^remote\s+\S+\s+\d+", cfg):
                continue
            out.append({"host": r["HostName"], "ip": r["IP"], "score": int(r.get("Score") or 0),
                        "ping": int(r.get("Ping") or 9999) if str(r.get("Ping", "")).isdigit() else 9999,
                        "country": r.get("CountryShort", "XX"), "cfg": cfg})
        except (KeyError, ValueError, TypeError):
            continue
    return sorted(out, key=lambda x: (-x["score"], x["ping"]))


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
        secure_file(dst)
        ok(f"VPN profile imported: {dst.name}")
        return dst

    @staticmethod
    def endpoints(profile):
        txt = Path(profile).read_text(errors="replace")
        hosts = re.findall(r"(?im)^\s*Endpoint\s*=\s*\[?([^\]\s:]+|[0-9a-f:]+)\]?:\d+", txt)
        hosts += re.findall(r"(?im)^\s*remote\s+(\S+)\s+\d+", txt)
        ips = set()
        for h in hosts:
            if IP_RE.match(h):
                ips.add(h)
                continue
            try:
                ips.update(a[4][0] for a in socket.getaddrinfo(h, None, socket.AF_INET))
            except OSError:
                warn(f"cannot resolve VPN endpoint {h}")
        return sorted(ips)

    # -- zero-setup providers -------------------------------------------------
    @staticmethod
    def provision_warp():
        path = VPN_DIR / "sly-warp.conf"
        if path.exists():
            return [path]
        info("Registering a free Cloudflare WARP WireGuard profile (keys are generated locally)...")
        priv, pub = wg_keypair()
        body = json.dumps({"key": pub, "install_id": "", "fcm_token": "", "model": "PC", "type": "Android",
                           "locale": "en_US", "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())}).encode()
        req = urllib.request.Request("https://api.cloudflareclient.com/v0a2158/reg", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "okhttp/3.12.1",
                                              "CF-Client-Version": "a-6.3-1922"})
        with urllib.request.urlopen(req, timeout=25) as r:
            data = json.loads(r.read())
        ensure_dirs()
        path.write_text(warp_conf(data, priv))
        secure_file(path)
        ok("WARP profile created: sly-warp.conf")
        return [path]

    @staticmethod
    def provision_vpngate(country=None, limit=5):
        info("Fetching public VPN Gate relays (volunteer-run, untrusted - Tor still protects your traffic)...")
        req = urllib.request.Request("https://www.vpngate.net/api/iphone/", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=40) as r:
            rows = parse_vpngate(r.read().decode("utf-8", "replace"))
        if country:
            rows = [x for x in rows if x["country"].upper() == country.upper()] or rows
        for old in VPN_DIR.glob("vpngate-*.ovpn"):
            old.unlink()
        _, ver = run(["openvpn", "--version"])
        m = re.search(r"OpenVPN (\d+)\.(\d+)", ver)
        modern = bool(m and (int(m.group(1)), int(m.group(2))) >= (2, 5))
        paths = []
        for i, x in enumerate(rows[:limit]):
            cfg = x["cfg"] + ("\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC\n"
                              "data-ciphers-fallback AES-128-CBC\n" if modern else "")
            p = VPN_DIR / f"vpngate-{i}-{x['country']}.ovpn"
            p.write_text(cfg)
            secure_file(p)
            paths.append(p)
        info(f"{len(paths)} VPN Gate relays prepared")
        return paths

    @staticmethod
    def candidates(o):
        """Ordered profile list: user's own profiles -> WARP -> VPN Gate (per --vpn-provider)."""
        prov, name = getattr(o, "vpn_provider", "auto"), getattr(o, "vpn", None)
        if prov == "none":
            return []
        mine = [p for p in VPN.profiles() if not p.name.startswith(("sly-warp", "vpngate-"))]
        if name:
            return [p for p in VPN.profiles() if name in (p.name, p.stem)]
        if mine and prov in ("auto", "own"):
            return mine
        out = []
        if prov in ("auto", "warp") and have("wireguard"):
            try:
                out += VPN.provision_warp()
            except Exception as e:
                warn(f"WARP provisioning failed: {e}")
        if prov in ("auto", "vpngate") and have("openvpn"):
            try:
                out += VPN.provision_vpngate(getattr(o, "vpn_country", None))
            except Exception as e:
                warn(f"VPN Gate fetch failed: {e}")
        return out

    @staticmethod
    def connect_best(o):
        cands = VPN.candidates(o)
        if not cands:
            warn("No VPN available (none provisioned/imported) - continuing without one.")
            return None
        for prof in cands:
            info(f"Trying VPN profile {prof.name}")
            st = VPN.up(prof, min(o.timeout * 2, 45))
            if st:
                return st
        warn("All VPN candidates failed - continuing without a VPN.")
        return None

    # -- bring up / down ------------------------------------------------------
    @staticmethod
    def up(profile, timeout=45, _retry=False):
        profile = Path(profile)
        eps = VPN.endpoints(profile)
        if profile.suffix == ".conf":
            name = profile.stem
            if IS_WIN:
                wg = find_bin("wireguard")
                rc, out = run([wg, "/installtunnelservice", str(profile)], 40)
                path = profile
            else:
                rc, out = run(["wg-quick", "up", str(profile)], 40)
                path = profile
                if rc != 0 and re.search(r"resolvconf|resolvectl", out):
                    warn("no resolvconf - retrying without DNS= line")
                    nodns = VPN_DIR / ".nodns"
                    nodns.mkdir(exist_ok=True)
                    path = nodns / profile.name
                    path.write_text(re.sub(r"(?im)^\s*DNS\s*=.*$", "", profile.read_text()))
                    secure_file(path)
                    run(["wg-quick", "down", str(path)])
                    rc, out = run(["wg-quick", "up", str(path)], 40)
            if rc != 0:
                err(f"WireGuard failed: {out[-300:]}")
                log_explain(out, VPN_PATTERNS)
                return None
            iface = name
            if IS_MAC:  # wg-quick maps the name to a utunN device
                try:
                    iface = Path(f"/var/run/wireguard/{name}.name").read_text().strip() or name
                except OSError:
                    pass
            st = {"type": "wg", "iface": iface, "path": str(path), "name": name, "endpoints": eps, "profile": profile.name}
        else:
            ovpn = find_bin("openvpn")
            if not ovpn:
                err("openvpn not installed")
                return None
            auth, log = VPN_DIR / (profile.stem + ".auth"), VPN_DIR / "ovpn.log"
            cmd = [ovpn, "--config", str(profile), "--log", str(log), "--writepid", str(VPN_DIR / "ovpn.pid"), "--verb", "3"]
            if auth.exists():
                cmd += ["--auth-user-pass", str(auth)]
            log.write_text("")
            kw = {"creationflags": DETACH} if IS_WIN else {"start_new_session": True}
            subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
            iface, t0, up = "tun0", time.time(), False
            while time.time() - t0 < timeout:
                txt = log.read_text(errors="replace")
                m = re.search(r"(?:TUN/TAP device|device) (\S+) opened", txt)
                iface = m.group(1) if m else iface
                if "Initialization Sequence Completed" in txt:
                    up = True
                    break
                if "AUTH_FAILED" in txt or "Exiting due to fatal error" in txt:
                    break
                time.sleep(1)
            if not up:
                err("OpenVPN did not connect")
                log_explain(log.read_text(errors="replace")[-3000:], VPN_PATTERNS)
                VPN.down({"type": "ovpn"})
                return None
            st = {"type": "ovpn", "iface": iface, "endpoints": eps, "profile": profile.name}
        t0 = time.time()  # a handshake only happens once traffic flows -> probe until we get through
        while time.time() - t0 < timeout:
            if get_ip(timeout=5):
                ok(f"VPN up ({st['profile']} on {st['iface']})")
                return st
            time.sleep(2)
        err("VPN interface is up but no traffic passes (blocked endpoint / bad keys)")
        VPN.down(st)
        if st["type"] == "wg" and not _retry:  # path-MTU trouble is the usual cause of a silent tunnel
            info("retrying WireGuard with MTU 1200")
            alt = VPN_DIR / ".mtu"
            alt.mkdir(exist_ok=True)
            p2 = alt / profile.name
            p2.write_text(with_mtu(profile.read_text(), 1200))
            secure_file(p2)
            return VPN.up(p2, timeout, True)
        return None

    @staticmethod
    def down(st):
        if not st:
            return
        if st.get("type") == "wg":
            if IS_WIN:
                run([find_bin("wireguard") or "wireguard.exe", "/uninstalltunnelservice", st.get("name", "")], 30)
            else:
                run(["wg-quick", "down", st["path"]], 30)
        else:
            kill_pid(read_pid(VPN_DIR / "ovpn.pid"))
        info("VPN down")

    @staticmethod
    def down_stale():
        for p in VPN.profiles():
            if p.suffix == ".conf" and not IS_WIN and Path(f"/sys/class/net/{p.stem}").exists():
                run(["wg-quick", "down", str(p)])

    # -- your own VPN on a VPS ------------------------------------------------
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
        """Provision a private WireGuard server on a VPS you control; import the client profile."""
        if not have("ssh") and not pm_install(["ssh"]):
            err("ssh client not available")
            return None
        spriv, spub = wg_keypair()
        cpriv, cpub = wg_keypair()
        ip = socket.gethostbyname(target.split("@")[-1])
        script = VPN.SERVER_SCRIPT.replace("@PORT@", str(port)).replace("@SPRIV@", spriv).replace("@CPUB@", cpub)
        remote = "bash -s" if target.startswith("root@") else "sudo bash -s"
        info(f"Provisioning WireGuard on {target} (about a minute)...")
        rc, out = run(["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15", target, remote],
                      timeout=300, input_=script.replace("\r\n", "\n"))
        if rc != 0 or "SLY_DEPLOY_OK" not in out:
            err(f"deployment failed: {out[-300:]}")
            return None
        ensure_dirs()
        dst = VPN_DIR / "sly-own.conf"
        dst.write_text(f"[Interface]\nPrivateKey = {cpriv}\nAddress = 10.66.66.2/24\nDNS = 9.9.9.9\n\n"
                       f"[Peer]\nPublicKey = {spub}\nEndpoint = {ip}:{port}\nAllowedIPs = 0.0.0.0/0\n"
                       "PersistentKeepalive = 25\n")
        secure_file(dst)
        ok(f"Your own VPN is live on {ip}:{port} -> profile sly-own.conf (used first by AUTO)")
        return dst


# --------------------------------------------------------------------------- #
#  Proxies + built-in chain proxy (works identically on every OS)              #
# --------------------------------------------------------------------------- #
class Proxies:
    @staticmethod
    def load():
        out = []
        if PROXY_FILE.exists():
            for ln in PROXY_FILE.read_text().splitlines():
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                if "://" in ln:
                    out += [p for p in (parse_proxy(ln),) if p]
                else:
                    out += [p for p in (parse_proxy(ln, "socks5"), parse_proxy(ln, "http")) if p]
        return out

    @staticmethod
    def import_file(src):
        ensure_dirs()
        lines = [l.strip() for l in Path(src).expanduser().read_text().splitlines() if l.strip()]
        old = PROXY_FILE.read_text().splitlines() if PROXY_FILE.exists() else []
        merged = list(dict.fromkeys(old + lines))
        PROXY_FILE.write_text("\n".join(merged) + "\n")
        secure_file(PROXY_FILE)
        ok(f"{len(merged)} proxies stored ({len(lines)} from {src})")

    @staticmethod
    def fetch_public(sample=200, timeout=15, via=None):
        warn("PUBLIC proxies are untrusted: they can log or tamper with cleartext traffic. Use only after Tor.")
        found = []
        for scheme, url in PUBLIC_PROXY_LISTS:
            try:
                _, _, body = http_get(url, via=via, timeout=timeout)
                found += [p for p in (parse_proxy(l, scheme) for l in body.splitlines()) if p]
            except Exception as e:
                warn(f"proxy list fetch failed: {e}")
        random.shuffle(found)
        info(f"{len(found)} public proxies fetched (testing {min(sample, len(found))})")
        return found[:sample]

    @staticmethod
    def _test(p, via, timeout):
        t = time.time()
        try:  # HTTPS target: end-to-end TLS means a tampering/MITM proxy fails certificate validation
            st, _, body = http_get("https://api.ipify.org", via=list(via) + [p], timeout=timeout)
            if st == 200 and IP_RE.match(body.strip()):
                return {**p, "latency": round(time.time() - t, 2), "exit_ip": body.strip()}
        except Exception:
            pass
        return None

    @staticmethod
    def select(candidates, via, keep=5, timeout=12, workers=40):
        """Test proxies THROUGH `via` (Tor) so the proxy never learns your real IP."""
        if not candidates:
            return []
        if not via:
            warn("Testing proxies WITHOUT Tor in front - they will see your current IP")
        info(f"Testing {len(candidates)} proxies via {'Tor' if via else 'direct'} ({workers} threads)...")
        good = []
        with cf.ThreadPoolExecutor(workers) as ex:
            good = [r for r in ex.map(lambda p: Proxies._test(p, via or [], timeout), candidates) if r]
        good.sort(key=lambda p: p["latency"])
        good = good[:keep]
        GOOD_FILE.write_text(json.dumps(good, indent=2))
        secure_file(GOOD_FILE)
        (ok if good else warn)(f"{len(good)} working proxies selected")
        return good


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def open_chain(cfg, host, port, timeout=20):
    """strict: exactly the configured hops. dynamic: drop trailing proxies until a connection works."""
    hops = cfg.get("hops", [])
    floor = 1 if hops else 0
    lengths = [len(hops)] if cfg.get("type") == "strict" else range(len(hops), floor - 1, -1)
    last = OSError("no hops")
    for n in lengths:
        try:
            return chain_connect(hops[:n], host, port, timeout)
        except Exception as e:
            last = e
    raise last


class ChainServer:
    """Local SOCKS5 proxy (127.0.0.1:9150) that forwards through Tor -> proxy -> proxy ... on any OS."""

    @staticmethod
    def make_socket(port=CHAIN_PORT):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(128)
        return srv

    @staticmethod
    def loop(srv, cfg_func):
        while True:
            c, _ = srv.accept()
            threading.Thread(target=ChainServer._client, args=(c, cfg_func), daemon=True).start()

    @staticmethod
    def _client(c, cfg_func):
        up = None
        try:
            c.settimeout(25)
            _, n = _recv_exact(c, 2)
            _recv_exact(c, n)
            c.sendall(b"\x05\x00")
            _, cmd, _, atyp = _recv_exact(c, 4)
            if cmd != 1:
                c.sendall(b"\x05\x07\x00\x01" + bytes(6))
                return
            if atyp == 1:
                host = socket.inet_ntoa(_recv_exact(c, 4))
            elif atyp == 3:
                host = _recv_exact(c, _recv_exact(c, 1)[0]).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(c, 16))
            port = struct.unpack(">H", _recv_exact(c, 2))[0]
            try:
                up = open_chain(cfg_func(), host, port)
            except Exception as e:
                dbg(f"chain connect {host}:{port} failed: {e}")
                c.sendall(b"\x05\x05\x00\x01" + bytes(6))
                return
            c.sendall(b"\x05\x00\x00\x01" + bytes(6))
            c.settimeout(None)
            up.settimeout(None)
            t = threading.Thread(target=pipe, args=(up, c), daemon=True)
            t.start()
            pipe(c, up)
            t.join(2)
        except Exception:
            pass
        finally:
            for s in (c, up):
                try:
                    if s:
                        s.close()
                except OSError:
                    pass

    @staticmethod
    def serve_forever():
        def cfg():
            try:
                return json.loads(CHAIN_FILE.read_text())
            except (OSError, ValueError):
                return {"hops": [TOR_SOCKS], "type": "dynamic"}
        threading.Thread(target=Watchdog.run_forever, daemon=True).start()
        ChainServer.loop(ChainServer.make_socket(), cfg)

    @staticmethod
    def running():
        return pid_alive(read_pid(STATE_DIR / "chain.pid")) and tcp_ok("127.0.0.1", CHAIN_PORT, 1)

    @staticmethod
    def start():
        ChainServer.stop()
        cmd = [sys.executable, os.path.abspath(__file__), "--chain-server", "--state-dir", str(STATE_DIR)]
        kw = {"creationflags": DETACH} if IS_WIN else {"start_new_session": True}
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=open(STATE_DIR / "chain.log", "a"),
                             stderr=subprocess.STDOUT, **kw)
        (STATE_DIR / "chain.pid").write_text(str(p.pid))
        for _ in range(40):
            if tcp_ok("127.0.0.1", CHAIN_PORT, 1):
                ok(f"Chain proxy listening on socks5://127.0.0.1:{CHAIN_PORT}")
                return True
            time.sleep(0.25)
        err("chain proxy did not start (see chain.log)")
        return False

    @staticmethod
    def stop():
        kill_pid(read_pid(STATE_DIR / "chain.pid"), 2)
        try:
            (STATE_DIR / "chain.pid").unlink()
        except OSError:
            pass


class Chain:
    @staticmethod
    def write(proxies, tor=True, chain_type="dynamic", case=None, rotate_min=0):
        ensure_dirs()
        # SOCKS auth makes Tor give this case its own circuits (IsolateSOCKSAuth), separate from other apps/cases
        tor_hop = {**TOR_SOCKS, "user": f"sly-{case}", "pw": "x"} if case else TOR_SOCKS
        hops = ([tor_hop] if tor else []) + list(proxies)
        if not hops:
            return False
        CHAIN_FILE.write_text(json.dumps({"hops": hops, "type": chain_type, "tor": tor, "rotate_min": rotate_min,
                                          "case": case}, indent=2))
        secure_file(CHAIN_FILE)
        pc = shutil.which("proxychains4") or shutil.which("proxychains")
        if pc:  # convenience for `proxychains4 <cmd>` users: one hop -> our chain proxy
            PC_CONF.write_text(f"strict_chain\nproxy_dns\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 {CHAIN_PORT}\n")
        names = ["Tor" if h["host"] == "127.0.0.1" and h["port"] == SOCKS_PORT else proxy_str(h) for h in hops]
        ok(f"Chain: {' -> '.join(['you'] + names)}  ({chain_type})")
        return True

    @staticmethod
    def test():
        try:
            ip = get_ip([CHAIN_HOP], 30)
        except Exception:
            ip = None
        (ok if ip else err)(f"chain exit IP: {ip}" if ip else "chain test failed (is the chain proxy running?)")
        return ip

    @staticmethod
    def run_cmd(cmdline, timeout=120):
        if not ChainServer.running():
            err("chain proxy is not running - run AUTO first")
            return 1
        url = f"socks5h://127.0.0.1:{CHAIN_PORT}"
        env = dict(os.environ)
        for k in ("ALL_PROXY", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[k] = url
        cmd = shlex.split(cmdline, posix=not IS_WIN)
        pc = shutil.which("proxychains4")
        if pc and PC_CONF.exists():
            cmd = [pc, "-q", "-f", str(PC_CONF)] + cmd
        try:
            return subprocess.run(cmd, env=env, timeout=timeout).returncode
        except (OSError, subprocess.TimeoutExpired) as e:
            err(str(e))
            return 1


# --------------------------------------------------------------------------- #
#  Lock-down layers (per platform)                                            #
# --------------------------------------------------------------------------- #
class LinuxFw:
    @staticmethod
    def _ipt(args, v6=False):
        return run(["ip6tables" if v6 else "iptables", "-w", "5"] + args)

    @staticmethod
    def active():
        return OS == "linux" and shutil.which("iptables") is not None and LinuxFw._ipt(["-S", "SLY_OUT"])[0] == 0

    @staticmethod
    def teardown():
        for v6 in (False, True):
            if not shutil.which("ip6tables" if v6 else "iptables"):
                continue
            for table, chain in (("nat", "SLY_NAT"), ("filter", "SLY_OUT")):
                for _ in range(20):
                    if LinuxFw._ipt(["-t", table, "-D", "OUTPUT", "-j", chain], v6)[0] != 0:
                        break
                LinuxFw._ipt(["-t", table, "-F", chain], v6)
                LinuxFw._ipt(["-t", table, "-X", chain], v6)

    @staticmethod
    def _apply(rules, v6=False):
        for args in rules:
            rc, out = LinuxFw._ipt(args, v6)
            if rc != 0:
                LinuxFw.teardown()
                raise RuntimeError(f"iptables {' '.join(args)}: {out[-200:]}")

    @staticmethod
    def _common(endpoints, lan):
        r = [["-N", "SLY_OUT"], ["-A", "SLY_OUT", "-o", "lo", "-j", "ACCEPT"],
             ["-A", "SLY_OUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
             ["-A", "SLY_OUT", "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]]
        r += [["-A", "SLY_OUT", "-d", ep, "-j", "ACCEPT"] for ep in endpoints]
        if lan:
            r += [["-A", "SLY_OUT", "-d", n, "-j", "ACCEPT"] for n in LAN_RANGES]
        return r

    @staticmethod
    def transparent_rules(uid, endpoints=(), lan=True):
        nat = [["-t", "nat", "-N", "SLY_NAT"],
               ["-t", "nat", "-A", "SLY_NAT", "-m", "owner", "--uid-owner", str(uid), "-j", "RETURN"],
               # DNS is captured BEFORE the loopback exemption so the systemd-resolved stub (127.0.0.53) is covered too
               ["-t", "nat", "-A", "SLY_NAT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(DNS_PORT)],
               ["-t", "nat", "-A", "SLY_NAT", "-o", "lo", "-j", "RETURN"],
               ["-t", "nat", "-A", "SLY_NAT", "-p", "tcp", "-d", "10.192.0.0/10", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)]]
        nat += [["-t", "nat", "-A", "SLY_NAT", "-d", ep, "-j", "RETURN"] for ep in endpoints]
        if lan:
            nat += [["-t", "nat", "-A", "SLY_NAT", "-d", n, "-j", "RETURN"] for n in LAN_RANGES]
        nat += [["-t", "nat", "-A", "SLY_NAT", "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)],
                ["-t", "nat", "-I", "OUTPUT", "1", "-j", "SLY_NAT"]]
        filt = LinuxFw._common(endpoints, lan)
        filt.insert(3, ["-A", "SLY_OUT", "-m", "owner", "--uid-owner", str(uid), "-j", "ACCEPT"])
        filt += [["-A", "SLY_OUT", "-j", "REJECT"], ["-I", "OUTPUT", "1", "-j", "SLY_OUT"]]
        return nat, filt

    @staticmethod
    def killswitch_rules(iface, endpoints=(), lan=True):
        r = LinuxFw._common(endpoints, lan)
        r.insert(3, ["-A", "SLY_OUT", "-o", iface, "-j", "ACCEPT"])
        return r + [["-A", "SLY_OUT", "-j", "DROP"], ["-I", "OUTPUT", "1", "-j", "SLY_OUT"]]

    @staticmethod
    def _v6_lock():
        if not shutil.which("ip6tables"):
            warn("ip6tables missing - IPv6 NOT blocked")
            return
        LinuxFw._apply([["-N", "SLY_OUT"], ["-A", "SLY_OUT", "-o", "lo", "-j", "ACCEPT"],
                        ["-A", "SLY_OUT", "-j", "DROP"], ["-I", "OUTPUT", "1", "-j", "SLY_OUT"]], v6=True)

    @staticmethod
    def transparent(uid, endpoints=(), lan=True):
        LinuxFw.teardown()
        nat, filt = LinuxFw.transparent_rules(uid, endpoints, lan)
        LinuxFw._apply(nat + filt)
        LinuxFw._v6_lock()
        ok("Firewall: transparent Tor routing + DNS capture + IPv6 block active")

    @staticmethod
    def killswitch(iface, endpoints=(), lan=True):
        LinuxFw.teardown()
        LinuxFw._apply(LinuxFw.killswitch_rules(iface, endpoints, lan))
        LinuxFw._v6_lock()
        ok(f"Firewall: VPN kill switch on {iface} + IPv6 block active")


class MacNet:
    PF = lambda: STATE_DIR / "pf.conf"

    @staticmethod
    def pf_rules(iface, endpoints=(), lan=True):
        r = ["block drop out all", "pass out quick on lo0 all", f"pass out quick on {iface} all",
             "pass out quick proto udp from any port 68 to any port 67"]
        r += [f"pass out quick inet to {ep}" for ep in endpoints]
        if lan:
            r.append("pass out quick inet to { " + " ".join(LAN_RANGES) + " }")
        return "\n".join(r) + "\n"

    @staticmethod
    def killswitch(iface, endpoints=(), lan=True):
        MacNet.PF().write_text(MacNet.pf_rules(iface, endpoints, lan))
        rc, out = run(["pfctl", "-E"])
        m = re.search(r"Token\s*:\s*(\d+)", out)
        rc2, out2 = run(["pfctl", "-f", str(MacNet.PF())])
        if rc2 != 0:
            raise RuntimeError(f"pfctl: {out2[-200:]}")
        st = State.load()
        st["pf_token"] = m.group(1) if m else None
        State.save(st)
        ok(f"pf kill switch active on {iface}")

    @staticmethod
    def teardown():
        if not MacNet.PF().exists():
            return
        run(["pfctl", "-f", "/etc/pf.conf"])
        tok = State.load().get("pf_token")
        run(["pfctl", "-X", tok] if tok else ["pfctl", "-d"])
        try:
            MacNet.PF().unlink()
        except OSError:
            pass

    @staticmethod
    def active():
        return MacNet.PF().exists()


class WinNet:
    NAME = "SLY-J4CK4L"

    @staticmethod
    def rule_cmds(tor_exe, endpoints=(), lan=True):
        base = f"netsh advfirewall firewall add rule name={WinNet.NAME} dir=out action=allow enable=yes"
        cmds = [f'{base} program="{tor_exe}"', f"{base} protocol=UDP localport=68 remoteport=67"]
        cmds += [f"{base} remoteip={ep}" for ep in endpoints]
        if lan:
            cmds.append(f"{base} remoteip={','.join(LAN_RANGES)}")
        return cmds

    @staticmethod
    def engage(tor_exe, endpoints=(), lan=True):
        backup = STATE_DIR / "fw-backup.wfw"
        if not backup.exists():
            rc, out = run(f'netsh advfirewall export "{backup}"')
            if rc != 0:
                raise RuntimeError(f"cannot back up firewall: {out[-200:]}")
        for cmd in WinNet.rule_cmds(tor_exe, endpoints, lan):
            rc, out = run(cmd)
            if rc != 0:
                WinNet.teardown()
                raise RuntimeError(f"netsh: {out[-200:]}")
        run("netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound")
        ok("Windows Firewall: fail-closed (only Tor/VPN endpoint may leave this PC)")

    @staticmethod
    def teardown():
        backup = STATE_DIR / "fw-backup.wfw"
        run(f"netsh advfirewall firewall delete rule name={WinNet.NAME}")
        if backup.exists():
            run(f'netsh advfirewall import "{backup}"')
            try:
                backup.unlink()
            except OSError:
                pass

    @staticmethod
    def active():
        return (STATE_DIR / "fw-backup.wfw").exists()


class SysProxy:
    REG = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    FILE = lambda: STATE_DIR / "sysproxy.json"

    @staticmethod
    def _notify():
        try:
            import ctypes
            for opt in (39, 37):
                ctypes.windll.wininet.InternetSetOptionW(None, opt, None, 0)
        except Exception:
            pass

    @staticmethod
    def set():
        server = f"127.0.0.1:{CHAIN_PORT}"
        if IS_WIN:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, SysProxy.REG, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
            if not SysProxy.FILE().exists():
                old = {}
                for n in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
                    try:
                        old[n] = list(winreg.QueryValueEx(k, n))
                    except FileNotFoundError:
                        old[n] = None
                SysProxy.FILE().write_text(json.dumps(old))
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, f"socks={server}")
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "<local>")
            winreg.CloseKey(k)
            SysProxy._notify()
        elif IS_MAC:
            _, out = run(["networksetup", "-listallnetworkservices"])
            svcs = [s for s in out.splitlines()[1:] if s and not s.startswith("*")]
            if not SysProxy.FILE().exists():
                old = {}
                for s in svcs:
                    _, o = run(["networksetup", "-getsocksfirewallproxy", s])
                    old[s] = {"on": "Enabled: Yes" in o, "server": (re.search(r"Server: (.*)", o) or [0, ""])[1],
                              "port": (re.search(r"Port: (\d+)", o) or [0, "0"])[1]}
                SysProxy.FILE().write_text(json.dumps(old))
            for s in svcs:
                run(["networksetup", "-setsocksfirewallproxy", s, "127.0.0.1", str(CHAIN_PORT)])
                run(["networksetup", "-setsocksfirewallproxystate", s, "on"])
        else:
            return
        ok(f"System SOCKS proxy -> socks5://{server} (apps that ignore system proxy settings stay blocked on Windows)")

    @staticmethod
    def clear():
        f = SysProxy.FILE()
        if not f.exists():
            return
        try:
            old = json.loads(f.read_text())
            if IS_WIN:
                import winreg
                k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, SysProxy.REG, 0, winreg.KEY_SET_VALUE)
                for n, v in old.items():
                    if v is None:
                        try:
                            winreg.DeleteValue(k, n)
                        except FileNotFoundError:
                            pass
                    else:
                        winreg.SetValueEx(k, n, 0, v[1], v[0])
                winreg.CloseKey(k)
                SysProxy._notify()
            elif IS_MAC:
                for s, v in old.items():
                    if v["on"]:
                        run(["networksetup", "-setsocksfirewallproxy", s, v["server"], v["port"]])
                    else:
                        run(["networksetup", "-setsocksfirewallproxystate", s, "off"])
            f.unlink()
        except Exception as e:
            dbg(f"sysproxy restore: {e}")


class Lock:
    """Dispatches to the right lock-down implementation for this OS."""

    @staticmethod
    def choose(o, tor_ok, vpn_st):
        if OS == "linux":
            if tor_ok and not o.no_transparent:
                return "transparent"
            if vpn_st and not o.no_killswitch:
                return "killswitch"
        elif OS == "windows" and tor_ok and not o.no_killswitch:
            return "failclosed"
        elif OS == "macos" and vpn_st and not o.no_killswitch:
            return "killswitch"
        return "none"

    @staticmethod
    def engage(mode, vpn_st, o):
        eps = vpn_st["endpoints"] if vpn_st else []
        if mode == "transparent":
            ident = Tor.identity()
            if not ident:
                warn("no dedicated Tor user found - Tor runs as root, so ALL root processes bypass the Tor redirect")
            LinuxFw.transparent(ident[1] if ident else 0, eps, o.lan)
        elif mode == "killswitch" and OS == "linux":
            LinuxFw.killswitch(vpn_st["iface"], eps, o.lan)
        elif mode == "killswitch" and OS == "macos":
            MacNet.killswitch(vpn_st["iface"], eps, o.lan)
        elif mode == "failclosed":
            WinNet.engage(find_bin("tor"), eps, o.lan)

    @staticmethod
    def teardown():
        if OS == "linux":
            LinuxFw.teardown()
        elif OS == "macos":
            MacNet.teardown()
        elif OS == "windows":
            WinNet.teardown()

    @staticmethod
    def active():
        return {"linux": LinuxFw.active, "macos": MacNet.active, "windows": WinNet.active}.get(OS, lambda: False)()


# --------------------------------------------------------------------------- #
#  Troubleshooting engine                                                     #
# --------------------------------------------------------------------------- #
TOR_PATTERNS = [
    (r"clock|skew|not yet valid|has expired", "the system clock is wrong",
     "sync the clock (AUTO tries this); Tor and TLS need less than 2 minutes of skew"),
    (r"permission denied|couldn.t open|can.t open", "Tor cannot read/write its files",
     "AppArmor/SELinux or ownership: run --debug as root to patch the AppArmor profile"),
    (r"address already in use", "a local port is taken", "stop the other Tor/proxy (or run --stop) and retry"),
    (r"noroute|no route to host|network is unreachable", "no route to the Tor relays",
     "another firewall/VPN is dropping traffic: check the default route and other kill switches"),
    (r"connectrefused|connection refused", "relay connections are refused",
     "the network actively blocks Tor: put obfs4 bridges into bridges.txt"),
    (r"timeout|timed out|resource limit", "connections to relays time out",
     "slow or filtered network: bridges help; otherwise retry on another network"),
    (r"tls|ssl|handshake|certificate", "TLS handshake problems",
     "possible DPI/interception (captive portal, corporate proxy): use bridges or --entry-proxy"),
    (r"bridge", "bridge problem", "check the lines in bridges.txt (obfs4 ...) and that obfs4proxy is installed"),
]
VPN_PATTERNS = [
    (r"handshake did not complete|no traffic|timed out|timeout", "the VPN endpoint is unreachable",
     "UDP may be blocked: AUTO falls through to the next relay (OpenVPN/TCP via VPN Gate)"),
    (r"operation not permitted|rtnetlink|protocol not supported|module", "kernel WireGuard module missing",
     "install wireguard/wireguard-tools or use --vpn-provider vpngate (OpenVPN)"),
    (r"auth_failed|authentication failed", "VPN credentials rejected",
     "put 'user' and 'pass' on two lines in vpn/<profile>.auth"),
    (r"resolvconf|resolvectl", "no resolvconf for the DNS= line", "handled automatically (profile retried without DNS)"),
    (r"tls error|tls handshake failed", "TLS handshake with the relay failed", "relay offline or filtered: trying the next one"),
    (r"tun/tap|/dev/net/tun|wintun|cannot allocate tun", "no TUN device",
     "load the tun module (modprobe tun) or enable TUN in your container/VM"),
]


def explain_log(text, patterns=None, only_problems=False):
    """Map raw tool output to [(cause, fix)]. only_problems restricts matching to warn/err lines (Tor notices are noisy)."""
    patterns = patterns or TOR_PATTERNS
    lines = text.splitlines()
    if only_problems:
        lines = [l for l in lines if re.search(r"\[(warn|err)\]", l, re.I)]
    t = "\n".join(lines).lower()
    return [(c, f) for pat, c, f in patterns if re.search(pat, t)]


def log_explain(text, patterns=None, only_problems=False):
    found = explain_log(text, patterns, only_problems)
    for cause, fix in found:
        info(f"   ↳ {cause}: {fix}")
    return found


def with_mtu(text, mtu):
    """Set the WireGuard interface MTU in a profile."""
    t = re.sub(r"(?im)^\s*MTU\s*=.*\n?", "", text)
    return t.replace("[Interface]", f"[Interface]\nMTU = {mtu}", 1)


def detect_upstream_proxy(env=None):
    """A corporate/system proxy from the environment (never our own local one) that Tor can tunnel through."""
    env = os.environ if env is None else env
    for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        v = env.get(k)
        p = parse_proxy(v, "http") if v else None
        if p and p["host"] not in ("127.0.0.1", "localhost", "::1"):
            return v if "://" in v else f"http://{v}"
    return None


def notify(title, msg):
    """Best-effort desktop notification (never raises)."""
    try:
        user = os.environ.get("SUDO_USER")
        if OS == "linux" and shutil.which("notify-send"):
            cmd = ["notify-send", "-u", "critical", title, msg]
            if os.geteuid() == 0 and user:
                uid = pwd.getpwnam(user).pw_uid
                cmd = ["sudo", "-u", user, "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"] + cmd
            run(cmd, 10)
        elif OS == "macos":
            cmd = ["osascript", "-e", f'display notification "{msg}" with title "{title}"']
            run((["sudo", "-u", user] + cmd) if user and os.geteuid() == 0 else cmd, 10)
        elif IS_WIN:
            run(f'msg * /TIME:20 "{title}: {msg}"', 10)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
#  Investigator toolkit                                                       #
# --------------------------------------------------------------------------- #
class Case:
    """Per-investigation, hash-chained audit trail (what was anonymised, when, through which exit)."""

    @staticmethod
    def slug(name):
        return re.sub(r"[^A-Za-z0-9_.-]+", "-", (name or "").strip())[:40].strip("-")

    @staticmethod
    def current():
        try:
            return Case.slug(CASE_FILE.read_text()) or None
        except OSError:
            return None

    @staticmethod
    def set(name):
        s = Case.slug(name)
        if not s:
            raise ValueError("invalid case name")
        ensure_dirs()
        (CASES_DIR / s).mkdir(parents=True, exist_ok=True)
        CASE_FILE.write_text(s)
        return s

    @staticmethod
    def _hash(rec):
        body = {k: rec[k] for k in ("ts", "event", "data", "prev")}
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    @staticmethod
    def log(event, **data):
        name = Case.current()
        if not name:
            return
        f = CASES_DIR / name / "audit.jsonl"
        try:
            prev = "0" * 64
            if f.exists():
                lines = f.read_text().splitlines()
                if lines:
                    prev = json.loads(lines[-1])["hash"]
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, "data": data, "prev": prev}
            rec["hash"] = Case._hash(rec)
            with open(f, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
        except (OSError, ValueError, KeyError) as e:
            dbg(f"case log: {e}")

    @staticmethod
    def verify_chain(name=None):
        """-> (intact, entries, head_hash, first_bad_index)"""
        name = name or Case.current()
        prev, n = "0" * 64, 0
        f = CASES_DIR / name / "audit.jsonl" if name else None
        if not f or not f.exists():
            return True, 0, prev, None
        for i, line in enumerate(f.read_text().splitlines()):
            try:
                rec = json.loads(line)
                if rec.get("prev") != prev or rec.get("hash") != Case._hash(rec):
                    return False, n, prev, i
            except (ValueError, KeyError):
                return False, n, prev, i
            prev, n = rec["hash"], n + 1
        return True, n, prev, None

    @staticmethod
    def report(name=None):
        name = name or Case.current()
        f = CASES_DIR / name / "audit.jsonl" if name else None
        recs = [json.loads(l) for l in f.read_text().splitlines()] if f and f.exists() else []
        good, n, head, bad = Case.verify_chain(name)
        exits = sorted({r["data"].get("exit_ip") for r in recs if r["data"].get("exit_ip")})
        L = [f"# Connectivity log - case {name}", "", f"- Tool: {APP} v{VERSION} on {OS}", f"- Entries: {n}",
             f"- Hash chain: {'INTACT' if good else 'BROKEN at entry %s' % bad}", f"- Chain head (SHA-256): `{head}`",
             f"- Exit IPs observed: {', '.join(exits) or 'none'}", "", "| UTC time | Event | Details |", "|---|---|---|"]
        for r in recs:
            L.append(f"| {r['ts']} | {r['event']} | " + ", ".join(f"{k}={v}" for k, v in r["data"].items()) + " |")
        L += ["", "> Anchor the chain-head hash somewhere independent (e.g. email it to the client). The chain exposes",
              "> edits to past entries, but anyone with root on this machine could rebuild it from scratch.", ""]
        return "\n".join(L)


class Browser:
    """Disposable private browser: Tor Browser if installed, otherwise a hardened throw-away Firefox profile."""
    PREFS = {
        "network.proxy.type": 1, "network.proxy.socks": "127.0.0.1", "network.proxy.socks_port": CHAIN_PORT,
        "network.proxy.socks_version": 5, "network.proxy.socks_remote_dns": True, "network.proxy.no_proxies_on": "",
        "media.peerconnection.enabled": False, "privacy.resistFingerprinting": True, "privacy.firstparty.isolate": True,
        "network.dns.disableIPv6": True, "geo.enabled": False, "webgl.disabled": True, "browser.send_pings": False,
        "network.prefetch-next": False, "network.dns.disablePrefetch": True, "network.predictor.enabled": False,
        "network.http.speculative-parallel-limit": 0, "toolkit.telemetry.enabled": False,
        "datareporting.healthreport.uploadEnabled": False, "browser.safebrowsing.downloads.remote.enabled": False,
        "browser.startup.homepage": "about:blank", "signon.rememberSignons": False, "browser.shell.checkDefaultBrowser": False,
        "privacy.sanitize.sanitizeOnShutdown": True, "extensions.pocket.enabled": False,
    }

    @staticmethod
    def userjs(port=CHAIN_PORT):
        prefs = dict(Browser.PREFS)
        prefs["network.proxy.socks_port"] = port
        return "".join(f'user_pref("{k}", {json.dumps(v)});\n' for k, v in prefs.items())

    @staticmethod
    def find(prefer="auto"):
        home, tb, fx = user_home(), [], []
        if OS == "linux":
            tb = [home / ".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/start-tor-browser",
                  Path("/opt/tor-browser/Browser/start-tor-browser")]
            tb += list(home.glob("tor-browser*/Browser/start-tor-browser")) + list(home.glob("Downloads/tor-browser*/Browser/start-tor-browser"))
        elif IS_MAC:
            tb = [Path("/Applications/Tor Browser.app/Contents/MacOS/firefox")]
            fx = ["/Applications/Firefox.app/Contents/MacOS/firefox"]
        elif IS_WIN:
            t = find_bin("tor")
            tb = [Path(t).resolve().parent.parent.parent / "firefox.exe"] if t else []
            fx = [str(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Mozilla Firefox" / "firefox.exe")]
        fx = [shutil.which(n) for n in ("firefox", "firefox-esr")] + fx
        if prefer in ("auto", "tor", "torbrowser"):
            for p in tb:
                if Path(p).exists():
                    return "torbrowser", str(p)
        if prefer in ("auto", "firefox"):
            for p in fx:
                if p and Path(p).exists():
                    return "firefox", str(p)
        return None, None

    @staticmethod
    def launch(prefer="auto"):
        kind, exe = Browser.find(prefer)
        if not exe:
            err("No browser found. Install Tor Browser (best fingerprint resistance) or Firefox.")
            return False
        if not Tor.pid():
            err("Tor is not running - run AUTO first")
            return False
        env, prof = {"TZ": "UTC"}, None
        if kind == "torbrowser":  # use OUR Tor (behind the VPN) instead of the bundled one
            env.update({"TOR_SKIP_LAUNCH": "1", "TOR_SOCKS_HOST": "127.0.0.1", "TOR_SOCKS_PORT": str(SOCKS_PORT),
                        "TOR_SKIP_CONTROLPORTTEST": "1", "TOR_NO_DISPLAY_NETWORK_SETTINGS": "1"})
            cmd = [exe]
        else:
            if not ChainServer.running():
                err("chain proxy is not running - run AUTO first")
                return False
            prof = Path(tempfile.mkdtemp(prefix="sly-ff-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None))
            (prof / "user.js").write_text(Browser.userjs())
            cmd = [exe, "-no-remote", "-profile", str(prof)]
        user = os.environ.get("SUDO_USER")
        if not IS_WIN and user and os.geteuid() == 0:  # never browse as root
            pw = pwd.getpwnam(user)
            if prof:
                for p in [prof] + list(prof.iterdir()):
                    os.chown(p, pw.pw_uid, pw.pw_gid)
            e = {**env, "HOME": pw.pw_dir, "DISPLAY": os.environ.get("DISPLAY", ":0"),
                 "XAUTHORITY": os.environ.get("XAUTHORITY", str(Path(pw.pw_dir) / ".Xauthority")),
                 "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}"}
            if os.environ.get("WAYLAND_DISPLAY"):
                e["WAYLAND_DISPLAY"] = os.environ["WAYLAND_DISPLAY"]
            cmd = ["sudo", "-u", user, "env"] + [f"{k}={v}" for k, v in e.items()] + cmd
            if IS_MAC:
                cmd = ["launchctl", "asuser", str(pw.pw_uid)] + cmd
            proc_env = None
        elif IS_WIN and is_admin():  # best effort: start unelevated
            sets = "&& ".join(f"set {k}={v}" for k, v in env.items())
            inner = f'cmd /c {sets}&& {subprocess.list2cmdline(cmd)}'.replace('"', '\\"')
            cmd, proc_env = f'runas /trustlevel:0x20000 "{inner}"', None
        else:
            proc_env = {**os.environ, **env}
        info(f"Launching {kind} through " + ("Tor" if kind == "torbrowser" else "the chain proxy") + " (private, wiped on exit)")
        Case.log("browser", kind=kind)
        try:
            subprocess.Popen(cmd, env=proc_env).wait()
        finally:
            if prof:
                shutil.rmtree(prof, ignore_errors=True)
        ok("Browser closed" + (" - profile wiped" if prof else ""))
        return True


class Watchdog:
    """Runs inside the chain daemon: heals Tor, reports VPN drops, rotates the Tor identity on a timer."""
    MSG = {"tor_down": "Tor stopped - restarting (traffic stays blocked meanwhile)", "tor_restarted": "Tor restarted",
           "tor_restart_failed": "Tor could not be restarted - run --auto", "rotated": "New Tor identity",
           "vpn_down": "VPN dropped - the kill switch is holding; run --auto to reconnect"}

    def __init__(self, expect_tor, tor_alive, restart_tor, newnym, vpn_up, notify_fn, rotate_min=0, clock=time.time):
        self.expect_tor, self.tor_alive, self.restart_tor, self.newnym = expect_tor, tor_alive, restart_tor, newnym
        self.vpn_up, self.notify_fn, self.rotate_min, self.clock = vpn_up, notify_fn, rotate_min, clock
        self.last_rotate, self.vpn_reported = clock(), False

    def step(self):
        ev, now = [], self.clock()
        if self.expect_tor and not self.tor_alive():
            ev.append("tor_down")
            ev.append("tor_restarted" if self.restart_tor() else "tor_restart_failed")
            self.last_rotate = now
        if self.vpn_up is not None:
            if not self.vpn_up():
                if not self.vpn_reported:
                    ev.append("vpn_down")
                    self.vpn_reported = True
            else:
                self.vpn_reported = False
        if self.expect_tor and self.rotate_min and now - self.last_rotate >= self.rotate_min * 60:
            if self.newnym():
                ev.append("rotated")
            self.last_rotate = now
        for e in ev:
            self.notify_fn(e)
        return ev

    @staticmethod
    def from_state():
        st = State.load()
        try:
            cfg = json.loads(CHAIN_FILE.read_text())
        except (OSError, ValueError):
            cfg = {}
        vpn, args = st.get("vpn"), st.get("tor_args") or {}
        vpn_check = (lambda: Path(f"/sys/class/net/{vpn['iface']}").exists()) if vpn and OS == "linux" else None

        def notify_fn(e):
            Case.log("watchdog", event=e)
            notify(APP, Watchdog.MSG.get(e, e))
        return Watchdog(bool(st.get("tor")), lambda: Tor.pid() is not None, lambda: Tor.start(**args),
                        Tor.new_identity, vpn_check, notify_fn, int(cfg.get("rotate_min") or 0))

    @staticmethod
    def run_forever(interval=15):
        wd = Watchdog.from_state()
        while True:
            time.sleep(interval)
            try:
                wd.step()
            except Exception as e:
                dbg(f"watchdog: {e}")


def detect_timezone():
    try:
        if IS_WIN:
            return run(["tzutil", "/g"])[1]
        if IS_MAC:
            m = re.search(r"zoneinfo/(.+)$", os.path.realpath("/etc/localtime"))
            return m.group(1) if m else ""
        rc, out = run(["timedatectl", "show", "-p", "Timezone", "--value"])
        if rc == 0 and out:
            return out
        if Path("/etc/timezone").exists():
            return Path("/etc/timezone").read_text().strip()
    except Exception:
        pass
    return time.tzname[0]


def parse_ss(out):
    """`ss -ltnH` output -> sorted list of ports listening on all interfaces."""
    ports = set()
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 4 and ":" in parts[3]:
            addr, port = parts[3].rsplit(":", 1)
            if addr in ("0.0.0.0", "*", "[::]", "::") and port.isdigit():
                ports.add(int(port))
    return sorted(ports)


def opsec_audit():
    """Read-only checklist of what could deanonymise you outside the network path."""
    res = []
    add = lambda name, good, detail, fix="": res.append({"name": name, "ok": good, "detail": detail, "fix": fix})
    tz = detect_timezone()
    add("timezone", tz in ("UTC", "Etc/UTC", "GMT", "Etc/GMT", "Coordinated Universal Time"), tz or "unknown",
        "sites can read it; the private browser forces UTC and Tor Browser reports UTC itself")
    lang = os.environ.get("LANG") or os.environ.get("LC_ALL") or ""
    add("locale / language", lang == "" or lang.startswith(("en_US", "C", "POSIX")), lang or "unset",
        "a rare locale narrows you down: use English (US) in the investigation browser")
    host = socket.gethostname()
    user = (os.environ.get("SUDO_USER") or os.environ.get("USER") or os.environ.get("USERNAME") or "").lower()
    names = {user} if len(user) >= 3 else set()
    if pwd and user:
        try:
            names |= {t.lower() for t in re.split(r"[\s,]+", pwd.getpwnam(user).pw_gecos) if len(t) >= 3}
        except KeyError:
            pass
    leak = [n for n in names if n in host.lower()]
    add("hostname", not leak, host + (f" (contains {leak[0]!r})" if leak else ""),
        "hostnames are broadcast on local networks (DHCP/mDNS): use a neutral one")
    if OS == "linux":
        if shutil.which("nmcli"):
            _, o = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show", "--active"])
            for name in [l.rsplit(":", 1)[0] for l in o.splitlines() if "wireless" in l]:
                _, v = run(["nmcli", "-g", "802-11-wireless.cloned-mac-address", "connection", "show", name])
                add(f"Wi-Fi MAC ({name})", v.strip() in ("random", "stable", "stable-ssid"), v.strip() or "hardware MAC",
                    "nmcli connection modify <name> 802-11-wireless.cloned-mac-address random")
        rc, o = run(["ss", "-ltnH"])
        if rc == 0:
            ports = parse_ss(o)
            add("services exposed to the network", not ports, f"listening on all interfaces: {ports}" if ports else "none",
                "bind them to 127.0.0.1 or firewall them on untrusted networks")
        rc, o = run(["lsblk", "-rno", "TYPE"])
        if rc == 0:
            add("disk encryption", "crypt" in o.split(), "LUKS volume present" if "crypt" in o.split() else "no encrypted volume",
                "case data should live on an encrypted disk (LUKS)")
    elif IS_MAC:
        _, o = run(["fdesetup", "status"])
        add("disk encryption", "On" in o, o.strip()[:60], "enable FileVault")
    elif IS_WIN:
        _, o = run("manage-bde -status C:")
        add("disk encryption", "Protection On" in o, "BitLocker on" if "Protection On" in o else "BitLocker off/unknown",
            "enable BitLocker")
    up = detect_upstream_proxy()
    add("proxy environment", True, f"system proxy {up}" if up else "none")
    return res


def print_opsec(findings=None):
    findings = findings if findings is not None else opsec_audit()
    step("OPSEC audit (read-only)")
    for f in findings:
        (ok if f["ok"] else warn)(f"{f['name']:<28} {f['detail']}")
        if not f["ok"] and f["fix"]:
            info(f"   ↳ {f['fix']}")
    bad = sum(1 for f in findings if not f["ok"])
    (ok if not bad else warn)(f"{len(findings) - bad}/{len(findings)} checks clean")
    return findings


def wipe_private_browsers():
    n = 0
    if not IS_WIN:
        run(["pkill", "-f", "sly-ff-"])
    for base in {Path("/dev/shm"), Path(tempfile.gettempdir())}:
        if base.exists():
            for d in base.glob("sly-ff-*"):
                shutil.rmtree(d, ignore_errors=True)
                n += 1
    return n


def panic():
    """Burn: tear every layer down, kill and wipe private browsers."""
    step("PANIC")
    Case.log("panic")
    stop_all(quiet=True)
    n = wipe_private_browsers()
    ok(f"All layers removed, {n} private browser profile(s) wiped")


CONFIG_KEYS = ("vpn_provider", "vpn_country", "exit_country", "entry_proxy", "chain_type", "keep", "rotate",
               "fetch_public", "no_vpn", "no_tor", "no_transparent", "no_killswitch", "lan", "timeout", "keep_locked")


def load_config():
    try:
        d = json.loads(CONFIG_FILE.read_text())
        return {k: v for k, v in d.items() if k in CONFIG_KEYS}
    except (OSError, ValueError, AttributeError):
        return {}


def save_config(args):
    ensure_dirs()
    CONFIG_FILE.write_text(json.dumps({k: getattr(args, k) for k in CONFIG_KEYS if hasattr(args, k)}, indent=2))
    ok(f"Defaults saved to {CONFIG_FILE} (use --reset-defaults to forget them)")


# --------------------------------------------------------------------------- #
#  Orchestration                                                              #
# --------------------------------------------------------------------------- #
def stop_all(quiet=False):
    st = State.load()
    ChainServer.stop()
    Lock.teardown()
    SysProxy.clear()
    Tor.stop()
    VPN.down(st.get("vpn"))
    if not st.get("vpn"):
        VPN.down_stale()
    dns_restore()
    State.clear()
    if not quiet:
        Case.log("disengage")
        ok("All anonymisation layers removed - normal networking restored")


def verify(real_ip=None):
    st = State.load()
    lock, tor_on = st.get("lock", "none"), bool(st.get("tor"))
    via = [CHAIN_HOP] if (tor_on and lock != "transparent" and ChainServer.running()) else None
    res = {"time": time.strftime("%F %T"), "lock": lock}
    res["exit_ip"] = get_ip(via)
    res["real_ip_hidden"] = bool(res["exit_ip"] and real_ip and res["exit_ip"] != real_ip) if real_ip else None
    if tor_on:
        try:
            res["is_tor"] = bool(json.loads(http_get(TOR_CHECK, via, 20)[2]).get("IsTor"))
        except Exception:
            res["is_tor"] = None
    res["dns_ok"] = dns_ok()
    res["ipv6_blocked"] = (not tcp_ok("2606:4700:4700::1111", 443, 3)) if socket.has_ipv6 else True
    res["lock_active"] = Lock.active()
    if lock == "failclosed":  # a direct connection from this process must now be impossible
        res["direct_blocked"] = not tcp_ok("1.1.1.1", 443, 3)
    vpn = st.get("vpn")
    if vpn and not IS_WIN:
        res["vpn_iface_up"] = Path(f"/sys/class/net/{vpn['iface']}").exists() if OS == "linux" else True
    rows = [("Exit IP", res["exit_ip"] or "UNKNOWN"), ("Real IP hidden", res["real_ip_hidden"]),
            ("Traffic exits via Tor", res.get("is_tor")), ("DNS working", res["dns_ok"]),
            ("IPv6 blocked", res["ipv6_blocked"]), (f"Lock-down ({lock})", res["lock_active"] or lock == "none"),
            ("Direct traffic blocked", res.get("direct_blocked")), ("VPN interface up", res.get("vpn_iface_up"))]
    step("Verification")
    for k, v in rows:
        if v is None:
            continue
        if isinstance(v, bool):
            (ok if v else warn)(f"{k:<26} {'YES' if v else 'NO'}")
        else:
            info(f"{k:<26} {v}")
    return res


def status():
    st = State.load()
    step(f"Status ({OS})")
    t = Tor.pid()
    (ok if t else info)(f"Tor              {'running, bootstrap ' + str(Tor.progress()) + '%' if t else 'off'}")
    v = st.get("vpn")
    (ok if v else info)(f"VPN              {v['profile'] + ' on ' + v['iface'] if v else 'off'}")
    (ok if Lock.active() else info)(f"Lock-down        {st.get('lock', 'none') if Lock.active() else 'off'}")
    run_ = ChainServer.running()
    (ok if run_ else info)(f"Chain proxy      {'socks5://127.0.0.1:%d' % CHAIN_PORT if run_ else 'off'}")
    return {"tor": bool(t), "vpn": v, "lock": st.get("lock", "none"), "chain": run_}


def support_bundle(path):
    d = Diagnostics(argparse.Namespace(timeout=15, no_tor=False, no_vpn=False, vpn_provider="auto"))
    res = d.run_all(fix=False)
    bundle = {"version": VERSION, "os": OS, "platform": platform.platform(), "python": sys.version,
              "diagnostics": res["checks"], "state": State.load(), "tor_log_tail": Tor.log_tail(1500), "tor_log_analysis": explain_log(Tor.log_tail(4000), TOR_PATTERNS, True),
              "opsec": opsec_audit(),
              "recent_log": Log.history[-120:]}
    Path(path).write_text(json.dumps(bundle, indent=2))
    ok(f"Support bundle written to {path} (contains no keys or proxy passwords)")


def recover_connectivity(state, real_ip):
    """After lock-down but no verified traffic: new circuit, then a full Tor restart."""
    info("Trying a new Tor circuit...")
    Tor.new_identity()
    time.sleep(8)
    res = verify(real_ip)
    if not res.get("exit_ip") and state.get("tor_args") is not None:
        info("Restarting Tor...")
        if Tor.start(**state["tor_args"], wait=90):
            res = verify(real_ip)
    return res


def auto_anonymise(o):
    """The one-button pipeline. Returns the report dict (or None on failure)."""
    ensure_dirs()
    case = Case.current()
    report = {"started": time.strftime("%F %T"), "version": VERSION, "os": OS, "case": case}
    try:
        step("1/7  Clean slate")
        stop_all(quiet=True)
        step("2/7  Preflight: debug + auto-fix + auto-install")
        diag = Diagnostics(o).run_all(fix=True)
        report["diagnostics"] = diag["checks"]
        if not diag["net_ok"]:
            err("No working internet connection - cannot anonymise. Fix connectivity and retry (see hints above).")
            Case.log("engage_failed", reason="no connectivity")
            return None
        real_ip = get_ip(timeout=o.timeout)
        info(f"Current (real) public IP: {real_ip}")
        state = {"started": report["started"], "os": OS, "tor": False, "lock": "none", "case": case}

        step("3/7  VPN  (layer 1 - hides Tor from your ISP/LAN)")
        vpn_st = None
        if o.no_vpn or not CAPS["vpn"]:
            info("VPN skipped" + ("" if o.no_vpn else f" (not supported on {OS})"))
        else:
            vpn_st = VPN.connect_best(o)
            if vpn_st:
                state["vpn"] = vpn_st
                State.save(state)

        step("4/7  Tor  (layer 2 - the anonymity layer)")
        tor_ok = False
        if o.no_tor:
            info("Tor skipped (--no-tor)")
        else:
            args = tor_with_recovery(o, diag["tor_blocked"])
            tor_ok = bool(args)
            state["tor_args"] = args
            if not tor_ok:
                Tor.stop()
                if not vpn_st:
                    err("Tor failed and no VPN is active - restoring normal network (nothing was locked down).")
                    stop_all(quiet=True)
                    Case.log("engage_failed", reason="tor", cause=(Tor.last_failure or "unknown"))
                    return None
                warn("Continuing with VPN only (NOT anonymous - Tor failed)")
        state["tor"] = tor_ok

        step("5/7  Proxies  (layer 3 - always AFTER Tor, tested through Tor)")
        proxies = Proxies.load()
        via = [TOR_SOCKS] if tor_ok else None
        if o.fetch_public:
            proxies += Proxies.fetch_public(via=via)
        good = Proxies.select(proxies, via, o.keep, o.timeout) if proxies else []
        if not proxies:
            info("No proxies configured (use --import-proxies FILE or --fetch-public) - chain = Tor only")
        report["proxies"] = [proxy_str(p) for p in good]
        State.save(state)
        if Chain.write(good, tor=tor_ok, chain_type=o.chain_type, case=case, rotate_min=getattr(o, "rotate", 0)):
            ChainServer.start()

        step("6/7  Lock-down")
        mode = Lock.choose(o, tor_ok, vpn_st)
        if mode != "none":
            Lock.engage(mode, vpn_st, o)
        else:
            info(f"No system lock-down on {OS} for this combination - route apps via socks5://127.0.0.1:{CHAIN_PORT}")
        if tor_ok and OS in ("windows", "macos"):
            SysProxy.set()
        state["lock"] = mode
        State.save(state)

        step("7/7  Verify")
        res = verify(real_ip)
        if tor_ok and mode != "none" and not res.get("exit_ip"):
            warn("No verified traffic through the lock-down - attempting recovery")
            res = recover_connectivity(state, real_ip)
            if not res.get("exit_ip"):
                log_explain(Tor.log_tail(3000), TOR_PATTERNS, True)
                if getattr(o, "keep_locked", False):
                    err("Still no connectivity - staying locked as requested (--keep-locked). Use --stop to release.")
                else:
                    err("Could not verify connectivity - rolling back so you are not stranded.")
                    stop_all(quiet=True)
                    Case.log("engage_failed", reason="no verified traffic after lock-down")
                    return None
        report["verification"] = res
        report["mode"] = "+".join(x for x, f in (("vpn", vpn_st), ("tor", tor_ok), ("proxies", good)) if f)
        if ChainServer.running():
            report["chain_exit_ip"] = Chain.test()
        leaked = res.get("real_ip_hidden") is False
        (err if leaked else ok)("REAL IP STILL VISIBLE - check the log above" if leaked
                                else f"ANONYMISED  ::  {report['mode'] or 'no layers'}  ::  exit {res['exit_ip']}")
        Case.log("engage", mode=report["mode"], lock=mode, exit_ip=res.get("exit_ip"), vpn=(vpn_st or {}).get("profile"),
                 proxies=len(good), os=OS, tor_is_exit=res.get("is_tor"))
        step("Next")
        info(f"Private browser : python3 {Path(__file__).name} --browser")
        info(f"Apps / scripts  : socks5h://127.0.0.1:{CHAIN_PORT}   (or --run \"<command>\")")
        info(f"New identity    : --new-identity" + (f"   (auto every {o.rotate} min)" if getattr(o, "rotate", 0) else ""))
        info(f"Case log        : {case or 'none - use --case NAME for a tamper-evident audit trail'}")
        info("Disengage       : --stop      Emergency: --panic")
        if o.output:
            Path(o.output).write_text(json.dumps(report, indent=2))
            ok(f"Report written to {o.output}")
        return report
    except KeyboardInterrupt:
        warn("Interrupted - rolling back")
        stop_all(quiet=True)
        Case.log("engage_failed", reason="interrupted")
    except Exception as e:  # fail safe: never leave a half-locked network behind
        err(f"Unexpected error: {e} - rolling back")
        stop_all(quiet=True)
        Case.log("engage_failed", reason=f"error: {e}")
    return None


# --------------------------------------------------------------------------- #
#  Self-test (offline, no root)                                               #
# --------------------------------------------------------------------------- #
def run_selftest():
    import http.server
    import socketserver
    results = []

    def check(name, cond):
        results.append(bool(cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    def fake_proxy(kind):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(20)

        def handle(c):
            try:
                if kind == "socks5":
                    _, n = _recv_exact(c, 2)
                    _recv_exact(c, n)
                    c.sendall(b"\x05\x00")
                    _, _, _, atyp = _recv_exact(c, 4)
                    host = socket.inet_ntoa(_recv_exact(c, 4)) if atyp == 1 else _recv_exact(c, _recv_exact(c, 1)[0]).decode()
                    port = struct.unpack(">H", _recv_exact(c, 2))[0]
                    up = socket.create_connection((host, port), timeout=5)
                    c.sendall(b"\x05\x00\x00\x01" + bytes(6))
                else:
                    head = b""
                    while b"\r\n\r\n" not in head:
                        head += c.recv(1)
                    host, port = head.split(b" ")[1].decode().rsplit(":", 1)
                    up = socket.create_connection((host, int(port)), timeout=5)
                    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                t = threading.Thread(target=pipe, args=(up, c), daemon=True)
                t.start()
                pipe(c, up)
            except Exception:
                pass
        threading.Thread(target=lambda: [threading.Thread(target=handle, args=(srv.accept()[0],), daemon=True).start()
                                         for _ in iter(int, 1)], daemon=True).start()
        return srv.getsockname()[1]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"203.0.113.7")

        def log_message(self, *a):
            pass

    httpd = socketserver.TCPServer(("127.0.0.1", 0), H)
    hp = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    hop = lambda scheme, port: {"scheme": scheme, "host": "127.0.0.1", "port": port, "user": None, "pw": ""}

    print(f"{APP} self-test on {OS}")
    # crypto
    vec = x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                 bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
    check("X25519 RFC 7748 test vector", vec.hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    a, apub = wg_keypair()
    b, bpub = wg_keypair()
    dh1 = x25519(base64.b64decode(a), base64.b64decode(bpub))
    dh2 = x25519(base64.b64decode(b), base64.b64decode(apub))
    check("WireGuard keypairs: Diffie-Hellman agrees", dh1 == dh2 and len(base64.b64decode(apub)) == 32)
    # parsing
    check("parse_proxy variants", parse_proxy("1.2.3.4:8080", "http")["scheme"] == "http"
          and parse_proxy("socks5://u:p@h:1080")["user"] == "u" and parse_proxy("junk") is None and parse_proxy("#c") is None)
    # chain
    s5, hc = fake_proxy("socks5"), fake_proxy("http")
    st, _, body = http_get(f"http://127.0.0.1:{hp}/", via=[hop("socks5", s5), hop("http", hc)], timeout=6)
    check("2-hop chain (SOCKS5 -> HTTP CONNECT) end to end", st == 200 and body == "203.0.113.7")
    dead = hop("socks5", 1)
    cfg = {"hops": [hop("socks5", s5), dead], "type": "dynamic"}
    srv = ChainServer.make_socket(0)
    cport = srv.getsockname()[1]
    threading.Thread(target=ChainServer.loop, args=(srv, lambda: cfg), daemon=True).start()
    st, _, body = http_get(f"http://127.0.0.1:{hp}/", via=[hop("socks5", cport)], timeout=8)
    check("chain proxy: dynamic mode drops a dead hop", st == 200 and body == "203.0.113.7")
    cfg["type"] = "strict"
    try:
        http_get(f"http://127.0.0.1:{hp}/", via=[hop("socks5", cport)], timeout=4)
        check("chain proxy: strict mode fails on a dead hop", False)
    except Exception:
        check("chain proxy: strict mode fails on a dead hop", True)
    # providers
    sample = ("*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,"
              "TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
              "a,1.2.3.4,100,10,1,Japan,JP,1,1,1,1,x,y,z," + base64.b64encode(b"proto udp\nremote 1.2.3.4 1194\n").decode() +
              "\nb,5.6.7.8,900,5,1,Korea,KR,1,1,1,1,x,y,z," + base64.b64encode(b"remote 5.6.7.8 443\n").decode() + "\n*\n")
    rows = parse_vpngate(sample)
    check("VPN Gate CSV parser (sorted by score)", len(rows) == 2 and rows[0]["country"] == "KR")
    conf = warp_conf({"config": {"interface": {"addresses": {"v4": "172.16.0.2"}}, "peers": [
        {"public_key": "PUB=", "endpoint": {"host": "engage.cloudflareclient.com:2408", "v4": "162.159.192.1:0"}}]}}, "PRIV=")
    check("WARP config builder", "Endpoint = 162.159.192.1:2408" in conf and "Address = 172.16.0.2/32" in conf)
    # rule builders
    nat, filt = LinuxFw.transparent_rules(105, ["9.9.9.9"], True)
    flat = [" ".join(r) for r in nat + filt]
    dns_i = next(i for i, r in enumerate(flat) if "--dport 53" in r)
    lo_i = next(i for i, r in enumerate(flat) if "-o lo -j RETURN" in r)
    check("Linux rules: DNS captured before loopback exemption", dns_i < lo_i)
    check("Linux rules: tor uid exempt + TCP redirected", any("--uid-owner 105 -j RETURN" in r for r in flat)
          and any(f"--to-ports {TRANS_PORT}" in r for r in flat))
    check("Linux kill switch allows only VPN iface/endpoint",
          any("-o wg0 -j ACCEPT" in " ".join(r) for r in LinuxFw.killswitch_rules("wg0", ["1.1.1.1"], False)))
    check("macOS pf rules", "pass out quick on utun3 all" in MacNet.pf_rules("utun3", ["1.2.3.4"], True))
    cmds = WinNet.rule_cmds(r"C:\Tor Browser\tor.exe", ["1.2.3.4"], True)
    check("Windows netsh rules quote program path", 'program="C:\\Tor Browser\\tor.exe"' in cmds[0])
    torrc = Tor.build_torrc("/d", "/l", "/p", ("debian-tor", 1, 1), "de", ["obfs4 1.2.3.4:1 AA cert=x"], "/usr/bin/obfs4proxy",
                            "socks5://u:p@5.5.5.5:1080", ["/usr/share/tor/geoip"], "linux")
    check("torrc: user, exit country, bridges, entry proxy, TransPort", all(s in torrc for s in (
        "User debian-tor", "ExitNodes {de}", "UseBridges 1", "Socks5Proxy 5.5.5.5:1080", f"TransPort 127.0.0.1:{TRANS_PORT}")))
    check("torrc: Windows has no RunAsDaemon/TransPort", "RunAsDaemon" not in Tor.build_torrc("C:/d", "C:/l", "C:/p", os_name="windows"))
    # state/files (temp dir)
    old = STATE_DIR
    tmp = tempfile.mkdtemp()
    try:
        init_paths(tmp)
        ensure_dirs()
        State.save({"x": 1})
        (VPN_DIR / "a.conf").write_text("[Peer]\nEndpoint = 127.0.0.1:51820\n")
        (VPN_DIR / "b.ovpn").write_text("remote 8.8.8.8 1194\n")
        PROXY_FILE.write_text("1.2.3.4:80\nsocks5://u:p@5.5.5.5:1080\n# c\n")
        check("state round-trip", State.load() == {"x": 1})
        check("VPN endpoint parsing (wg + ovpn)", VPN.endpoints(VPN_DIR / "a.conf") == ["127.0.0.1"]
              and VPN.endpoints(VPN_DIR / "b.ovpn") == ["8.8.8.8"])
        check("proxy file: bare entries expand to socks5+http", len(Proxies.load()) == 3)
        Chain.write([hop("socks5", 1)], True, "dynamic")
        check("chain.json written (Tor first)", json.loads(CHAIN_FILE.read_text())["hops"][0]["port"] == SOCKS_PORT)
    finally:
        init_paths(old)
        shutil.rmtree(tmp, ignore_errors=True)
    check("pid_alive(self) / dead pid", pid_alive(os.getpid()) and not pid_alive(2 ** 22 + 12345))
    # troubleshooting engine
    tor_log = ("Dec 13 [notice] Bootstrapped 5% (conn_dir): Connecting\nDec 13 [warn] Problem bootstrapping. Stuck at 10%: "
               "Finishing handshake with directory server. (DONE; NOROUTE; count 1)\nDec 13 [warn] Our clock is 5 hours behind")
    causes = [c for c, _ in explain_log(tor_log, TOR_PATTERNS, True)]
    check("explain_log: NOROUTE + clock skew found", any("route" in c for c in causes) and any("clock" in c for c in causes))
    check("explain_log: ignores noisy notices", explain_log("[notice] Opened Socks listener, timeout 30 seconds", TOR_PATTERNS, True) == [])
    check("explain_log: VPN RTNETLINK", any("kernel" in c for c, _ in explain_log("RTNETLINK answers: Operation not permitted", VPN_PATTERNS)))
    check("with_mtu rewrites/inserts MTU", "MTU = 1200" in with_mtu("[Interface]\nMTU = 1420\nAddress = 1.2.3.4/32\n", 1200)
          and "1420" not in with_mtu("[Interface]\nMTU = 1420\n", 1200))
    check("norm_countries + torrc ExitNodes list", norm_countries("de, NL;usa;x1") == ["de", "nl"]
          and "ExitNodes {de},{nl}" in Tor.build_torrc("/d", "/l", "/p", exit_country="de,nl"))
    check("detect_upstream_proxy ignores our own localhost proxy",
          detect_upstream_proxy({"HTTPS_PROXY": "http://10.1.1.1:3128"}) == "http://10.1.1.1:3128"
          and detect_upstream_proxy({"ALL_PROXY": "socks5h://127.0.0.1:9150"}) is None)
    check("parse_ss exposed ports", parse_ss("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 5 127.0.0.1:631 0.0.0.0:*\nLISTEN 0 5 [::]:8080 [::]:*") == [22, 8080])
    check("Browser user.js: SOCKS remote DNS, WebRTC off, RFP",
          all(x in Browser.userjs(9150) for x in ('"network.proxy.socks_remote_dns", true', '"media.peerconnection.enabled", false',
                                                  '"privacy.resistFingerprinting", true', '"network.proxy.socks_port", 9150')))
    # watchdog (fakes)
    clock, alive, vpn, calls = {"t": 0}, {"v": False}, {"v": True}, {"restart": 0, "nym": 0, "ev": []}

    def restart():
        calls["restart"] += 1
        alive["v"] = True
        return True

    def nym():
        calls["nym"] += 1
        return True
    wd = Watchdog(True, lambda: alive["v"], restart, nym, lambda: vpn["v"], calls["ev"].append, 1, lambda: clock["t"])
    e1, e2 = wd.step(), wd.step()
    vpn["v"] = False
    e3, e4 = wd.step(), wd.step()
    clock["t"] = 61
    e5 = wd.step()
    check("watchdog: restarts dead Tor once", e1 == ["tor_down", "tor_restarted"] and e2 == [] and calls["restart"] == 1)
    check("watchdog: reports VPN drop once", e3 == ["vpn_down"] and e4 == [])
    check("watchdog: rotates identity on schedule", "rotated" in e5 and calls["nym"] == 1)
    # cases, config, chain isolation (temp dir)
    old, tmp = STATE_DIR, tempfile.mkdtemp()
    try:
        init_paths(tmp)
        ensure_dirs()
        Case.set("ACME 0042!")
        Case.log("engage", exit_ip="203.0.113.5", mode="tor")
        Case.log("rotated")
        Case.log("disengage")
        good, n, head, bad = Case.verify_chain()
        check("case audit log: hash chain intact", Case.current() == "ACME-0042" and good and n == 3 and len(head) == 64)
        f = CASES_DIR / "ACME-0042" / "audit.jsonl"
        lines = f.read_text().splitlines()
        lines[1] = lines[1].replace("rotated", "nothing-to-see")
        f.write_text("\n".join(lines) + "\n")
        good2, _, _, bad2 = Case.verify_chain()
        check("case audit log: tampering detected", not good2 and bad2 == 1)
        check("case report mentions exit IP and BROKEN chain", "203.0.113.5" in Case.report() and "BROKEN" in Case.report())
        Chain.write([], True, "dynamic", case="ACME-0042", rotate_min=30)
        cfgj = json.loads(CHAIN_FILE.read_text())
        check("chain.json: per-case Tor stream isolation + rotation", cfgj["hops"][0]["user"] == "sly-ACME-0042" and cfgj["rotate_min"] == 30)
        save_config(argparse.Namespace(exit_country="de", keep=7, lan=False, bogus=1))
        check("config save/load round-trip", load_config() == {"exit_country": "de", "keep": 7, "lan": False})
    finally:
        init_paths(old)
        shutil.rmtree(tmp, ignore_errors=True)
    check("opsec audit runs and returns findings", len(opsec_audit()) >= 3)
    bad = results.count(False)
    print(f"\n{len(results) - bad}/{len(results)} passed")
    return bad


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


def menu(d):
    banner()
    items = [("AUTO-ANON  (preflight + fix + VPN + Tor + proxies + lock + verify)", "1"), ("Network debug & auto-fix", "2"),
             ("Tor controls", "3"), ("VPN controls (auto / import / own VPS)", "4"), ("Proxies (import / fetch / test)", "5"),
             ("Chain proxy (test / run a command through it)", "6"), ("Status & leak test", "7"),
             ("Export support bundle", "8"), ("STOP everything & restore network", "9"), ("Launch GUI", "10"),
             ("Offline self-test", "11"),
             ("Case: name / report / verify audit log", "12"), ("Private browser (disposable)", "13"),
             ("OPSEC audit", "14"), ("PANIC - burn everything", "15")]
    while True:
        print(f"{C.YB}  ┌─ MAIN MENU {'─' * 52}{C.X}")
        for t, n in items:
            print(f"{C.YB}  │{C.X} {C.BB}[{n:>2}]{C.X} {t}")
        print(f"{C.YB}  │{C.X} {C.BB}[ 0]{C.X} Exit\n{C.YB}  └{'─' * 64}{C.X}")
        c = ask("Select option")
        try:
            if c == "1":
                auto_anonymise(d)
            elif c == "2":
                Diagnostics(d).run_all(fix=True)
            elif c == "3":
                s = submenu("TOR", ["Start Tor only (SOCKS 127.0.0.1:%d)" % SOCKS_PORT, "Stop Tor", "New identity"])
                if s == "1":
                    tor_with_recovery(argparse.Namespace(**{**vars(d), "exit_country": ask("Exit country code (blank = any)") or None}), False)
                elif s == "2":
                    Tor.stop()
                elif s == "3":
                    Tor.new_identity()
            elif c == "4":
                s = submenu("VPN", ["Connect best available (auto)", "Disconnect", "Import profile (.conf/.ovpn)",
                                    "Deploy YOUR OWN WireGuard VPN on a VPS (ssh)", "List profiles"])
                if s == "1":
                    stt = VPN.connect_best(d)
                    if stt:
                        x = State.load()
                        x["vpn"] = stt
                        State.save(x)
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
                s = submenu("PROXIES", ["Import list file", "Fetch public lists (untrusted!) & test via Tor",
                                        "Test stored proxies via Tor"])
                via = [TOR_SOCKS] if Tor.pid() else None
                if s == "1":
                    Proxies.import_file(ask("Path to list"))
                elif s == "2":
                    Proxies.select(Proxies.fetch_public(via=via), via, d.keep, d.timeout)
                elif s == "3":
                    Proxies.select(Proxies.load(), via, d.keep, d.timeout)
            elif c == "6":
                s = submenu("CHAIN PROXY", ["Test chain", "Run a command through the chain"])
                if s == "1":
                    Chain.test()
                elif s == "2":
                    Chain.run_cmd(ask("Command"))
            elif c == "7":
                status()
                verify()
            elif c == "8":
                support_bundle(ask("Output file", "sly-bundle.json"))
            elif c == "9":
                stop_all()
            elif c == "10":
                launch_gui(d)
            elif c == "11":
                run_selftest()
            elif c == "12":
                s = submenu("CASE", ["Set / create case", "Write report", "Verify audit-log chain"])
                if s == "1":
                    ok(f"Current case: {Case.set(ask('Case name'))}")
                elif s == "2":
                    out = ask("Output file", str(user_home() / f"{Case.current() or 'case'}-report.md"))
                    Path(out).write_text(Case.report())
                    ok(f"Report written to {out}")
                elif s == "3":
                    good, n, head, bad = Case.verify_chain()
                    (ok if good else err)(f"{n} entries, head {head}" if good else f"chain BROKEN at entry {bad}")
            elif c == "13":
                Browser.launch()
            elif c == "14":
                print_opsec()
            elif c == "15":
                panic()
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
        if pm_install(["tk"]):
            os.execv(sys.executable, [sys.executable] + sys.argv)
        err("tkinter is missing (Linux: python3-tk, macOS: brew install python-tk)")
        return
    import queue
    q = queue.Queue()
    root = tk.Tk()
    root.title(f"{APP} v{VERSION}")
    root.configure(bg=NAVY)
    root.geometry("1100x740")
    mono = ("Consolas" if IS_WIN else "DejaVu Sans Mono", 10)
    big = (mono[0], 14, "bold")

    head = tk.Canvas(root, height=92, bg=NAVY, highlightthickness=0)
    head.pack(fill="x")
    sc = lambda pts: [(x * 0.42 + 18, y * 0.42 + 8) for x, y in pts]
    head.create_polygon(sc(JACKAL), fill=YELLOW, outline=BLUE, width=3)
    head.create_polygon(sc([(70, 92), (88, 100), (80, 110)]), fill=NAVY)
    head.create_polygon(sc([(130, 92), (112, 100), (120, 110)]), fill=NAVY)
    head.create_text(120, 30, anchor="w", text="SLY-J4CK4L", fill=YELLOW, font=(mono[0], 28, "bold"))
    head.create_text(122, 66, anchor="w", text=f"VPN → TOR → PROXIES  ::  {OS.upper()}  ::  v{VERSION}",
                     fill=CYAN, font=(mono[0], 10, "bold"))
    head.create_line(0, 90, 4000, 90, fill=BLUE, width=3)

    body = tk.Frame(root, bg=NAVY)
    body.pack(fill="both", expand=True, padx=12, pady=10)
    left = tk.Frame(body, bg=NAVY, width=350)
    left.pack(side="left", fill="y")
    right = tk.Frame(body, bg=NAVY)
    right.pack(side="left", fill="both", expand=True, padx=(12, 0))

    opts = {k: tk.BooleanVar(value=v) for k, v in {"VPN layer": CAPS["vpn"], "Tor layer": True,
            "System-wide lock-down": True, "Fetch PUBLIC proxies (untrusted)": False, "Allow LAN access": True}.items()}
    for k, v in opts.items():
        tk.Checkbutton(left, text=k, variable=v, bg=NAVY, fg=YELLOW, selectcolor=NAVY, activebackground=NAVY,
                       activeforeground=GOLD, font=mono, anchor="w").pack(fill="x")
    row = tk.Frame(left, bg=NAVY)
    row.pack(fill="x", pady=4)
    tk.Label(row, text="VPN:", bg=NAVY, fg=CYAN, font=mono).pack(side="left")
    prov = tk.StringVar(value="auto")
    tk.OptionMenu(row, prov, "auto", "warp", "vpngate", "own", "none").pack(side="left", padx=4)
    tk.Label(row, text="Exit:", bg=NAVY, fg=CYAN, font=mono).pack(side="left")
    cc = tk.Entry(row, width=4, bg="#101a3a", fg=YELLOW, insertbackground=YELLOW, font=mono)
    cc.pack(side="left", padx=4)
    row2 = tk.Frame(left, bg=NAVY)
    row2.pack(fill="x", pady=2)
    tk.Label(row2, text="Case:", bg=NAVY, fg=CYAN, font=mono).pack(side="left")
    case_e = tk.Entry(row2, width=13, bg="#101a3a", fg=YELLOW, insertbackground=YELLOW, font=mono)
    case_e.insert(0, Case.current() or "")
    case_e.pack(side="left", padx=4)
    tk.Label(row2, text="Rotate min:", bg=NAVY, fg=CYAN, font=mono).pack(side="left")
    rot_e = tk.Entry(row2, width=3, bg="#101a3a", fg=YELLOW, insertbackground=YELLOW, font=mono)
    rot_e.insert(0, "0")
    rot_e.pack(side="left", padx=4)

    buttons = []

    def mkbtn(text, cmd, bg=BLUE, fg="white", font=mono, pady=6):
        b = tk.Button(left, text=text, command=cmd, bg=bg, fg=fg, activebackground=GOLD, activeforeground=NAVY,
                      relief="flat", font=font, bd=0, pady=pady)
        b.pack(fill="x", pady=3)
        buttons.append(b)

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

    last = {"ip": None}

    def build_opts():
        o = argparse.Namespace(**vars(defaults))
        o.no_vpn, o.no_tor = not opts["VPN layer"].get(), not opts["Tor layer"].get()
        o.no_transparent = o.no_killswitch = not opts["System-wide lock-down"].get()
        o.fetch_public, o.lan = opts["Fetch PUBLIC proxies (untrusted)"].get(), opts["Allow LAN access"].get()
        o.vpn_provider, o.exit_country = prov.get(), cc.get().strip() or None
        try:
            o.rotate = int(rot_e.get() or 0)
        except ValueError:
            o.rotate = 0
        if case_e.get().strip():
            Case.set(case_e.get())
        return o

    def engage():
        rep = auto_anonymise(build_opts())
        if rep:
            last["ip"] = rep["verification"].get("exit_ip")

    def do_verify():
        last["ip"] = verify().get("exit_ip")

    mkbtn("▶  ENGAGE  (one click, everything)", lambda: bg_task(engage), YELLOW, NAVY, big, 16)
    mkbtn("■  DISENGAGE  (restore network)", lambda: bg_task(stop_all), BLUE, pady=10)
    mkbtn("Debug & auto-fix network", lambda: bg_task(lambda: Diagnostics(defaults).run_all(True)))
    mkbtn("Verify / leak test", lambda: bg_task(do_verify))
    mkbtn("New Tor identity", lambda: bg_task(Tor.new_identity))

    def pick(title, fn, types=(("All", "*"),)):
        f = filedialog.askopenfilename(title=title, filetypes=types)
        if f:
            bg_task(lambda: fn(f))

    mkbtn("Import VPN profile…", lambda: pick("VPN profile", VPN.import_profile, (("VPN", "*.conf *.ovpn"), ("All", "*"))))
    mkbtn("Import proxy list…", lambda: pick("Proxy list", Proxies.import_file))
    mkbtn("Deploy MY OWN VPN (ssh)…", lambda: (lambda t: t and bg_task(lambda: VPN.deploy_own(t)))(
        simpledialog.askstring("Own VPN", "ssh target (e.g. root@1.2.3.4):")))
    mkbtn("Export support bundle…", lambda: bg_task(lambda: support_bundle(str(user_home() / "sly-bundle.json"))))
    mkbtn("Private browser (disposable)", lambda: bg_task(Browser.launch))
    mkbtn("OPSEC audit", lambda: bg_task(print_opsec))
    mkbtn("Case report → home folder", lambda: bg_task(lambda: (lambda p: (p.write_text(Case.report()), ok(f"Report written to {p}")))(
        user_home() / f"{Case.current() or 'case'}-report.md")))
    mkbtn("PANIC (burn everything)", lambda: bg_task(panic), "#b00020", "white")

    stat = tk.Frame(left, bg=NAVY)
    stat.pack(fill="x", pady=8)
    dots = {}
    for name in ("TOR", "VPN", "LOCK", "CHAIN"):
        r = tk.Frame(stat, bg=NAVY)
        r.pack(fill="x")
        c = tk.Canvas(r, width=16, height=16, bg=NAVY, highlightthickness=0)
        c.pack(side="left")
        dots[name] = (c, c.create_oval(2, 2, 14, 14, fill="#333b5c", outline=BLUE))
        tk.Label(r, text=name, bg=NAVY, fg=YELLOW, font=mono).pack(side="left", padx=6)
    exit_lbl = tk.Label(stat, text="exit IP: –", bg=NAVY, fg=CYAN, font=mono, anchor="w")
    exit_lbl.pack(fill="x", pady=(4, 0))

    logbox = scrolledtext.ScrolledText(right, bg="#070b17", fg="#cfe0ff", insertbackground=YELLOW, font=mono,
                                       relief="flat", wrap="word")
    logbox.pack(fill="both", expand=True)
    for tag, col in (("info", CYAN), ("ok", "#3dff7a"), ("warn", YELLOW), ("err", "#ff4d4d"), ("step", GOLD), ("debug", "#5a6a9a")):
        logbox.tag_config(tag, foreground=col)
    Log.sinks[:] = [lambda level, msg: q.put((level, msg))]

    def pump():
        while not q.empty():
            lvl, msg = q.get()
            logbox.insert("end", ("\n" if lvl == "step" else "") + f"{msg}\n", lvl)
            logbox.see("end")
        root.after(120, pump)

    def poll():
        st = State.load()
        flags = {"TOR": bool(Tor.pid()), "VPN": bool(st.get("vpn")), "LOCK": Lock.active(), "CHAIN": ChainServer.running()}
        for k, (c, d) in dots.items():
            c.itemconfig(d, fill=YELLOW if flags[k] else "#333b5c")
        if last["ip"]:
            exit_lbl.config(text=f"exit IP: {last['ip']}")
        for b in buttons:
            b.config(state="disabled" if busy.locked() else "normal")
        root.after(1500, poll)

    pump()
    poll()
    info(f"{APP} ready on {OS}. Press ENGAGE for one-click anonymisation.")
    root.mainloop()


# --------------------------------------------------------------------------- #
#  CLI                                                                        #
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(
        prog="sly_j4ck4l.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{APP} v{VERSION} - one-button anonymisation: you -> VPN -> Tor -> proxies.",
        epilog="No arguments: numbered menu (GUI when started without a terminal). Elevates automatically.")
    a = p.add_argument_group("actions")
    a.add_argument("--auto", action="store_true", help="ONE COMMAND: preflight, fix, VPN, Tor, proxies, lock-down, verify")
    a.add_argument("--gui", action="store_true", help="graphical interface (ONE CLICK: ENGAGE)")
    a.add_argument("--debug", action="store_true", help="diagnostics + auto-fix only (--output FILE = support bundle)")
    a.add_argument("--status", action="store_true", help="show active layers")
    a.add_argument("--verify", action="store_true", help="exit IP / Tor / leak checks")
    a.add_argument("--stop", action="store_true", help="disengage everything and restore the network")
    a.add_argument("--new-identity", action="store_true", help="request a new Tor circuit")
    a.add_argument("--selftest", action="store_true", help="offline self-test (no root, no network)")
    a.add_argument("--import-vpn", metavar="FILE", help="import a WireGuard .conf or OpenVPN .ovpn profile")
    a.add_argument("--import-proxies", metavar="FILE", help="import proxy list (scheme://[user:pass@]host:port)")
    a.add_argument("--deploy-vpn", metavar="USER@HOST", help="build your own WireGuard VPN on a VPS you control")
    a.add_argument("--run", metavar="CMD", help="run a command through the chain proxy")
    a.add_argument("--browser", nargs="?", const="auto", metavar="KIND", help="disposable private browser (auto|tor|firefox)")
    a.add_argument("--opsec", action="store_true", help="read-only OPSEC audit")
    a.add_argument("--panic", action="store_true", help="tear everything down and wipe private browsers")
    a.add_argument("--case-report", nargs="?", const="-", metavar="FILE", help="write the case timeline (default: stdout)")
    a.add_argument("--case-verify", action="store_true", help="verify the audit-log hash chain")
    a.add_argument("--save-defaults", action="store_true", help="remember the options given on this command line")
    a.add_argument("--reset-defaults", action="store_true", help="forget saved defaults")
    o = p.add_argument_group("options")
    o.add_argument("--no-vpn", action="store_true", help="skip VPN layer")
    o.add_argument("--no-tor", action="store_true", help="skip Tor layer")
    o.add_argument("--vpn", metavar="NAME", help="use this VPN profile")
    o.add_argument("--vpn-provider", choices=["auto", "warp", "vpngate", "own", "none"], default="auto",
                   help="zero-setup VPN source when you have no profile (default auto: own > WARP > VPN Gate)")
    o.add_argument("--vpn-country", metavar="CC", help="preferred VPN Gate country code")
    o.add_argument("--fetch-public", action="store_true", help="also test public proxy lists (UNTRUSTED, via Tor)")
    o.add_argument("--keep", type=int, default=5, help="proxies to keep in the chain (default 5)")
    o.add_argument("--exit-country", metavar="CC", help="Tor exit country code(s), e.g. de or de,nl")
    o.add_argument("--entry-proxy", metavar="URL", help="TRUSTED proxy placed BEFORE Tor (Tor's Socks5Proxy/HTTPSProxy)")
    o.add_argument("--chain-type", choices=["dynamic", "strict"], default="dynamic")
    o.add_argument("--case", metavar="NAME", help="investigation/case name for the tamper-evident audit log")
    o.add_argument("--rotate", type=int, default=0, metavar="MIN", help="new Tor identity every MIN minutes (0 = off)")
    o.add_argument("--keep-locked", action="store_true", help="stay locked down even if connectivity cannot be verified")
    o.add_argument("--no-transparent", action="store_true", help="Linux: Tor as SOCKS only (no system-wide redirect)")
    o.add_argument("--no-killswitch", action="store_true", help="do not lock the firewall")
    o.add_argument("--no-lan", dest="lan", action="store_false", help="block LAN access while anonymised")
    o.add_argument("--output", metavar="FILE", help="write a JSON report / support bundle")
    o.add_argument("--timeout", type=int, default=20, help="network timeout in seconds (default 20)")
    o.add_argument("--state-dir", metavar="DIR", help=argparse.SUPPRESS)
    o.add_argument("--chain-server", action="store_true", help=argparse.SUPPRESS)
    o.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)
    o.add_argument("-v", "--verbose", action="store_true", help="debug output")
    return p


def main():
    pre = build_parser().parse_known_args()[0]
    if pre.state_dir:
        init_paths(pre.state_dir)
    parser = build_parser()
    parser.set_defaults(**load_config())
    args = parser.parse_args()
    Log.verbose = args.verbose
    if args.selftest:
        sys.exit(1 if run_selftest() else 0)
    if args.chain_server:
        Log.sinks[:] = []
        ChainServer.serve_forever()
        return
    if len(sys.argv) == 1 and not sys.stdin.isatty():
        args.gui = True
    elevate(args)
    ensure_dirs()
    if args.reset_defaults:
        try:
            CONFIG_FILE.unlink()
        except OSError:
            pass
        ok("Saved defaults removed")
        return
    if args.case:
        ok(f"Case: {Case.set(args.case)}")
    if args.save_defaults:
        save_config(args)
        if not (args.auto or args.gui):
            return
    try:
        if args.gui:
            launch_gui(args)
        elif args.panic:
            panic()
        elif args.opsec:
            print_opsec()
        elif args.browser:
            sys.exit(0 if Browser.launch(args.browser) else 1)
        elif args.case_report is not None:
            text = Case.report()
            if args.case_report == "-":
                print(text)
            else:
                Path(args.case_report).write_text(text)
                ok(f"Case report written to {args.case_report}")
        elif args.case_verify:
            good, n, head, bad = Case.verify_chain()
            (ok if good else err)(f"audit log intact: {n} entries, head {head}" if good else f"audit log BROKEN at entry {bad}")
            sys.exit(0 if good else 1)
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
            if args.output:
                support_bundle(args.output)
            else:
                Diagnostics(args).run_all(fix=True)
        elif args.status:
            status()
        elif args.verify:
            verify()
        elif args.stop:
            stop_all()
        elif args.new_identity:
            sys.exit(0 if Tor.new_identity() else 1)
        elif args.run:
            sys.exit(Chain.run_cmd(args.run, args.timeout * 6))
        else:
            menu(args)
    except KeyboardInterrupt:
        print()
    finally:
        if args.elevated and not args.gui:  # the UAC-spawned console would close before you can read it
            try:
                input("\nPress Enter to close...")
            except EOFError:
                pass


if __name__ == "__main__":
    main()
