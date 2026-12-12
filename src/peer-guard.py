#!/usr/bin/env python3
"""peer-guard: keep bad peers off your Bitcoin Core and Bitcoin Cash Node.

Every few minutes (peer-guard.timer) it looks at each node's peers, bans the
ones that break a rule through the node's own ban list (setban), keeps a
record of who was banned and why, and can also block whole banned networks
at the firewall (ufw, opt-in).

  peer-guard status [--json]          nodes, active bans, recent decisions
  peer-guard run [--dry-run] [-v]     one pass now (the timer does this)
  peer-guard ban ADDR [--node KEY|all] [--days N] [--reason TEXT]
  peer-guard unban ADDR|all [--node KEY|all]
  peer-guard allow ADDR|NET           never ban it (and lift bans covering it)
  peer-guard disallow ADDR|NET        take it off the allow list
  peer-guard peers [--node KEY]       who is connected right now
  peer-guard rules                    the rules, on or off, and their settings
  peer-guard firewall [--clear]       the firewall blocks (ufw), or remove them
  peer-guard detect [--json]          find Bitcoin Core / Bitcoin Cash Node
  peer-guard doctor                   check that everything can reach what it needs
  peer-guard export FILE | import FILE   move the record between machines
  peer-guard dash                     open the desktop dashboard
  peer-guard version

ADDR is an IPv4 or IPv6 address or a network (1.2.3.0/24, 2001:db8::/48).
Settings: /etc/peer-guard/peer-guard.conf. Record: /var/lib/peer-guard.
"""

import argparse
import base64
import configparser
import datetime
import fcntl
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"

CONF_PATH = os.environ.get("PEER_GUARD_CONF", "/etc/peer-guard/peer-guard.conf")
STATE_DIR = os.environ.get("PEER_GUARD_STATE", "/var/lib/peer-guard")
FW_HELPER = os.environ.get("PEER_GUARD_FW", "/usr/local/sbin/peer-guard-fw")
FW_CONF = os.environ.get("PEER_GUARD_FW_CONF", "/etc/peer-guard/firewall.conf")
UFW_CHANGES = os.environ.get("PEER_GUARD_UFW_CHANGES", "/etc/peer-guard/ufw-changes.json")
UFW = os.environ.get("PEER_GUARD_UFW", "/usr/sbin/ufw")
DASH = os.environ.get("PEER_GUARD_DASH", "/opt/peer-guard/src/peer-guard-dash.py")

RECORD = "record.json"     # bans, offenders, allow list, decisions
STATE = "state.json"       # tracking between passes
REPORT = "report.json"     # what the dashboard and `status` read

DAY = 86400

# rule: (first ban in days, what it catches). Order is priority: a peer gets
# the first rule it breaks.
RULES = {
    "misbehaving":  (7,   "the node itself flagged the peer (invalid headers or blocks, ban score)"),
    "wrong_chain":  (30,  "another chain's software on this node's port (eCash, BSV, BCH on Core)"),
    "watch_subnet": (365, "connected from a watched surveillance range (LinkingLion)"),
    "conn_flood":   (1,   "opened connections faster than the firewall's limit allows (ufw only)"),
    "churn":        (1,   "connected, dropped and reconnected over and over"),
    "silent":       (1,   "incoming, hours without sending one header, block or transaction (Core)"),
    "listener":     (1,   "incoming for an hour, took 10x more than it gave and almost nothing back"),
    "subnet":       (30,  "3 or more banned addresses in one /24 (IPv6: /48): the whole network"),
    "stale_out":    (0,   "outgoing peer stuck far behind the tip: disconnected, never banned"),
}
RULE_ORDER = list(RULES)

TUNING = {
    "silent_hours": 4,
    "listener_min_hours": 1,
    "listener_max_recv_kb": 50,
    "listener_ratio": 10,
    "churn_connections": 6,
    "churn_window_minutes": 60,
    "conn_flood_hits": 1,
    "subnet_threshold": 3,
    "subnet_window_days": 30,
    "subnet_prefix_v4": 24,
    "subnet_prefix_v6": 48,
    "bch_banscore": 50,
    "stale_blocks_btc": 6,
    "stale_blocks_bch": 12,
    "stale_minutes": 60,
    "stale_max_per_pass": 2,
    "stale_min_outbound": 4,
    "repeat_factor": 4,
    "max_ban_days": 365,
}

LINKINGLION = "162.218.65.0/24 209.222.252.0/24 91.198.115.0/24 2604:d500::/32"

# Software from another chain, by the node kind it shows up on.
WRONG_AGENT = {
    "bch": re.compile(r"bitcoin ?abc|ecash|bitcoin ?sv|/sv:|lotus|bitcoin ?xec|satoshi:", re.I),
    "btc": re.compile(r"bitcoin ?cash|bitcoin ?abc|ecash|bitcoin ?sv|bch ?unlimited|bchd|flowee|knuth|verde", re.I),
}
LIGHT_WALLET = re.compile(r"bitcoinj|electrum|electron ?cash|bread|neutrino|btcwallet|lnd|wasabi|"
                          r"spv|bitpay|bcoin|cashshuffle|stack ?wallet|bitcoin\.com", re.I)

KINDS = {"btc": "Bitcoin", "bch": "Bitcoin Cash"}
CHAIN_DIR = {"main": "", "test": "testnet3", "testnet4": "testnet4", "signet": "signet",
             "regtest": "regtest", "scalenet": "scalenet", "chipnet": "chipnet"}
RPC_PORT = {
    "btc": {"main": 8332, "test": 18332, "testnet4": 48332, "signet": 38332, "regtest": 18443},
    "bch": {"main": 8332, "test": 18332, "testnet4": 28332, "scalenet": 38332, "chipnet": 48332, "regtest": 18443},
}
P2P_PORT = {
    "btc": {"main": 8333, "test": 18333, "testnet4": 48333, "signet": 38333, "regtest": 18444},
    "bch": {"main": 8333, "test": 18333, "testnet4": 28333, "scalenet": 38333, "chipnet": 48333, "regtest": 18444},
}
# Options a node applies only to mainnet when they sit outside a [section].
NETWORK_ONLY = {"port", "rpcport", "bind", "rpcbind", "addnode", "connect", "wallet", "seednode", "whitebind"}

VERBOSE = False


# ── small helpers ────────────────────────────────────────────────────────────

def now_s():
    return int(time.time())


def iso(ts):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def today(ts=None):
    return datetime.datetime.fromtimestamp(ts or now_s(), datetime.timezone.utc).strftime("%Y-%m-%d")


def say(msg):
    print(msg, flush=True)


def debug(msg):
    if VERBOSE:
        print("  · " + msg, flush=True)


def die(msg, code=1):
    print(f"peer-guard: {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as e:
        die(f"can't read {path}: {e}")


def save_json(path, data, mode=0o640):
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def human_days(d):
    if d >= 365:
        return f"{d // 365} y" if d % 365 == 0 else f"{d} d"
    return f"{d} d"


def ago(ts):
    s = max(0, now_s() - int(ts))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{s // 60} min"
    if s < 2 * DAY:
        return f"{s // 3600} h"
    return f"{s // DAY} d"


# ── addresses ────────────────────────────────────────────────────────────────

def split_hostport(s):
    s = (s or "").strip()
    if s.startswith("["):
        host = s[1:s.index("]")] if "]" in s else s[1:]
        rest = s[s.index("]") + 1:] if "]" in s else ""
        return host, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        return host, int(port) if port.isdigit() else None
    return s, None


def to_ip(host):
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def parse_target(text):
    """An address or a network from the user or a record: an ip_network."""
    t = text.strip()
    if "/" not in t:
        host, _ = split_hostport(t)
        ip = to_ip(host)
        if ip is None:
            raise ValueError(f"not an IP address or network: {text!r}")
        return ipaddress.ip_network(ip)
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        raise ValueError(f"not an IP address or network: {text!r}")
    if net.version == 6 and net.network_address.ipv4_mapped and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}", strict=False)
    return net


def key_of(net):
    """How a ban is written everywhere: 1.2.3.4 for one address, 1.2.3.0/24 for a network."""
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def is_network(key):
    return "/" in key


def subnet_of(ip, tun):
    p = tun["subnet_prefix_v4"] if ip.version == 4 else tun["subnet_prefix_v6"]
    return ipaddress.ip_network(f"{ip}/{p}", strict=False)


def peer_network(p):
    """'ipv4', 'ipv6', 'onion', 'i2p', 'cjdns' or 'other' for a getpeerinfo entry."""
    n = p.get("network")
    if n:
        return n
    host, _ = split_hostport(p.get("addr", ""))
    if host.endswith(".onion"):
        return "onion"
    if host.endswith(".i2p"):
        return "i2p"
    ip = to_ip(host)
    if ip is None:
        return "other"
    if ip.version == 6 and ip in ipaddress.ip_network("fc00::/8"):
        return "cjdns"
    return f"ipv{ip.version}"


def local_networks():
    """This machine's own networks, from its interfaces. Never banned."""
    nets = []
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=10)
        for iface in json.loads(out.stdout or "[]"):
            for a in iface.get("addr_info", []):
                try:
                    nets.append(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False))
                except (KeyError, ValueError):
                    pass
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return nets


def word_list(text):
    return [w for w in re.split(r"[\s,]+", text or "") if w]


# ── configuration ────────────────────────────────────────────────────────────

class Config:
    def __init__(self, path=CONF_PATH):
        self.path = path
        cp = configparser.ConfigParser(interpolation=None, default_section="__none__")
        cp.optionxform = str.lower
        self.exists = bool(cp.read(path))
        self.cp = cp
        g = cp["peer-guard"] if cp.has_section("peer-guard") else {}
        self.user = g.get("user", "") or ""
        self.dry_run = self._bool(g.get("dry_run", "no"))
        self.max_per_pass = int(g.get("max_new_bans_per_pass", 20))
        self.max_per_day = int(g.get("max_new_bans_per_day", 200))
        self.history_days = int(g.get("history_days", 30))
        self.light_wallets_ok = self._bool(g.get("light_wallets_ok", "yes"))
        f = cp["firewall"] if cp.has_section("firewall") else {}
        self.fw_enabled = self._bool(f.get("enabled", "no"))
        self.fw_scope = (f.get("scope", "networks") or "networks").strip()
        if self.fw_scope not in ("networks", "all"):
            self.fw_scope = "networks"
        self.fw_max = int(f.get("max_rules", 64))
        r = cp["rules"] if cp.has_section("rules") else {}
        self.rules = {k: self._bool(r.get(k, "yes")) for k in RULES}
        t = cp["tuning"] if cp.has_section("tuning") else {}
        self.tun = dict(TUNING)
        for k in TUNING:
            if k in t:
                try:
                    self.tun[k] = float(t[k]) if "." in t[k] else int(t[k])
                except ValueError:
                    die(f"{path}: [tuning] {k} = {t[k]!r} is not a number")
        n = cp["never_ban"] if cp.has_section("never_ban") else {}
        self.never_ban = []
        for w in word_list(n.get("addresses", "")):
            try:
                self.never_ban.append(parse_target(w))
            except ValueError as e:
                die(f"{path}: [never_ban] {e}")
        w = cp["watch"] if cp.has_section("watch") else {}
        self.watch = []
        for x in word_list(w.get("linkinglion", LINKINGLION)) + word_list(w.get("extra", "")):
            try:
                self.watch.append(parse_target(x))
            except ValueError as e:
                die(f"{path}: [watch] {e}")
        self.nodes = []
        for sec in cp.sections():
            if sec.startswith("node:"):
                self.nodes.append(Node(sec[5:].strip(), cp[sec]))

    @staticmethod
    def _bool(v):
        return str(v).strip().lower() in ("1", "yes", "true", "on")

    def node(self, key):
        for n in self.nodes:
            if n.key == key:
                return n
        return None

    def pick_nodes(self, which):
        if which in (None, "", "all"):
            return list(self.nodes)
        n = self.node(which)
        if not n:
            die(f"no node called {which!r} (have: {', '.join(x.key for x in self.nodes) or 'none'})")
        return [n]


# ── nodes ────────────────────────────────────────────────────────────────────

class RpcError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never via a proxy


def rpc_call(url, auth, method, params=(), timeout=30):
    body = json.dumps({"jsonrpc": "1.0", "id": "peer-guard", "method": method, "params": list(params)}).encode()
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    req = urllib.request.Request(url, body, headers)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            data = json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise RpcError(-401, "RPC login refused (wrong cookie or password)")
        try:
            data = json.loads(e.read().decode() or "{}")
        except ValueError:
            raise RpcError(-e.code, f"HTTP {e.code} from {url}")
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise RpcError(-1, f"can't reach {url}: {reason}")
    except ValueError:
        raise RpcError(-2, f"{url} didn't answer with JSON")
    err = data.get("error")
    if err:
        raise RpcError(err.get("code", 0), err.get("message", str(err)))
    return data.get("result")


def read_node_conf(path, chain):
    """A node's bitcoin.conf as it applies to `chain`: {key: [values]}."""
    sec_name = {"main": "main", "test": "test"}.get(chain, chain)
    top, sect = {}, {}
    cur = top
    in_wanted = False
    try:
        with open(path, errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line[0] in "#;":
                    continue
                if line.startswith("[") and line.endswith("]"):
                    in_wanted = line[1:-1].strip() == sec_name
                    cur = sect if in_wanted else None
                    continue
                if cur is None or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip().lower()
                v = v.split("#", 1)[0].strip() if k not in ("rpcpassword",) else v.strip()
                cur.setdefault(k, []).append(v)
    except OSError:
        return {}
    out = {}
    for k, v in top.items():
        if chain != "main" and k in NETWORK_ONLY:
            continue
        out[k] = v
    for k, v in sect.items():
        out[k] = v
    return out


def conf_last(conf, key, default=None):
    v = conf.get(key)
    return v[-1] if v else default


def conf_chain(conf):
    c = conf_last(conf, "chain")
    if c:
        return c
    for k in ("regtest", "testnet4", "signet", "scalenet", "chipnet"):
        if conf_last(conf, k, "0") == "1":
            return k
    if conf_last(conf, "testnet", "0") == "1":
        return "test"
    return "main"


class Node:
    """One node from peer-guard.conf ([node:KEY])."""

    def __init__(self, key, sec):
        self.key = key
        self.kind = (sec.get("kind", "btc") or "btc").strip()
        if self.kind not in KINDS:
            die(f"[node:{key}] kind must be btc or bch, not {self.kind!r}")
        self.name = sec.get("name", "") or ("Bitcoin Core" if self.kind == "btc" else "Bitcoin Cash Node")
        self.datadir = os.path.expanduser(sec.get("datadir", "") or "")
        self.conf_path = sec.get("conf", "") or (os.path.join(self.datadir, "bitcoin.conf") if self.datadir else "")
        self.chain = sec.get("chain", "") or ""
        self.o_url = sec.get("rpc_url", "") or ""
        self.o_user = sec.get("rpc_user", "") or ""
        self.o_pass = sec.get("rpc_password", "") or ""
        self.o_cookie = sec.get("rpc_cookie", "") or ""
        self.o_port = sec.get("p2p_port", "") or ""
        self.o_log = sec.get("debug_log", "") or ""
        self._conf = None

    @property
    def conf(self):
        if self._conf is None:
            c = read_node_conf(self.conf_path, "main") if self.conf_path else {}
            chain = self.chain or conf_chain(c)
            self.chain = chain
            self._conf = read_node_conf(self.conf_path, chain) if (self.conf_path and chain != "main") else c
        return self._conf

    @property
    def netdir(self):
        return os.path.join(self.datadir, CHAIN_DIR.get(self.chain or "main", self.chain)) if self.datadir else ""

    def rpc_url(self):
        if self.o_url:
            return self.o_url
        c = self.conf
        port = conf_last(c, "rpcport") or RPC_PORT[self.kind].get(self.chain or "main", 8332)
        host = "127.0.0.1"
        for b in c.get("rpcbind", []):
            h, p = split_hostport(b)
            if h in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::", ""):
                host = "127.0.0.1" if h in ("0.0.0.0", "", "localhost") else ("[::1]" if h in ("::1", "::") else h)
                break
            host = f"[{h}]" if ":" in h else h
            if p:
                port = p
        return f"http://{host}:{port}/"

    def auth(self):
        if self.o_user:
            return f"{self.o_user}:{self.o_pass}"
        c = self.conf
        cookie = self.o_cookie or conf_last(c, "rpccookiefile") or ".cookie"
        if not os.path.isabs(cookie):
            cookie = os.path.join(self.netdir, cookie)
        try:
            with open(cookie) as f:
                v = f.read().strip()
            if v:
                return v
        except OSError:
            pass
        u, p = conf_last(c, "rpcuser"), conf_last(c, "rpcpassword")
        if u and p:
            return f"{u}:{p}"
        return None

    def call(self, method, *params, timeout=30):
        return rpc_call(self.rpc_url(), self.auth(), method, params, timeout)

    def p2p_port(self):
        if self.o_port:
            return int(self.o_port)
        return int(conf_last(self.conf, "port") or P2P_PORT[self.kind].get(self.chain or "main", 8333))

    def debug_log(self):
        if self.o_log:
            return None if self.o_log.lower() in ("none", "off", "no") else self.o_log
        c = self.conf
        if conf_last(c, "nodebuglogfile", "0") == "1" or conf_last(c, "debuglogfile") in ("0", "none"):
            return None
        p = conf_last(c, "debuglogfile") or "debug.log"
        return p if os.path.isabs(p) else os.path.join(self.netdir, p)

    def label(self):
        return f"{self.name} ({self.key})"


# ── node detection ───────────────────────────────────────────────────────────

NODE_EXES = ("bitcoind", "bitcoin-qt", "bitcoin-node", "bitcoin-gui")


def node_processes():
    found = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                argv = [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
            if not argv or os.path.basename(argv[0]) not in NODE_EXES:
                continue
            uid = os.stat(f"/proc/{pid}").st_uid
            home = None
            try:
                with open(f"/proc/{pid}/environ", "rb") as f:
                    for kv in f.read().split(b"\0"):
                        if kv.startswith(b"HOME="):
                            home = kv[5:].decode(errors="replace")
            except OSError:
                pass
            try:
                pw = pwd.getpwuid(uid)
                user, home = pw.pw_name, home or pw.pw_dir
            except KeyError:
                user = str(uid)
            found.append({"pid": int(pid), "argv": argv, "user": user, "home": home or "/root"})
        except OSError:
            continue
    return found


def args_of(argv):
    a = {}
    for x in argv[1:]:
        x = x.lstrip("-")
        if "=" in x:
            k, v = x.split("=", 1)
            a[k.lower()] = v
        else:
            a[x.lower()] = "1"
    return a


def listening_ports():
    ports = set()
    for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(fn) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) > 3 and parts[3] == "0A":
                        ports.add(int(parts[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return ports


def classify(subver):
    s = (subver or "").lower()
    if "bitcoin cash node" in s:
        return "bch", "Bitcoin Cash Node"
    if "bch unlimited" in s or "bitcoin unlimited" in s:
        return "bch", "BCH Unlimited"
    if "bitcoin abc" in s or "ecash" in s:
        return None, "Bitcoin ABC (eCash) - not supported"
    if "bitcoin sv" in s:
        return None, "Bitcoin SV - not supported"
    if "satoshi" in s and "knots" in s:
        return "btc", "Bitcoin Knots"
    if "satoshi" in s:
        return "btc", "Bitcoin Core"
    return None, f"unknown software {subver!r}"


def detect_nodes():
    cands = []
    for pr in node_processes():
        a = args_of(pr["argv"])
        datadir = os.path.expanduser(a.get("datadir", os.path.join(pr["home"], ".bitcoin")))
        if not os.path.isabs(datadir):
            datadir = os.path.join(pr["home"], datadir)
        conf = a.get("conf", "bitcoin.conf")
        if not os.path.isabs(conf):
            conf = os.path.join(datadir, conf)
        chain = a.get("chain") or next((k for k in ("regtest", "testnet4", "signet", "scalenet", "chipnet") if a.get(k) == "1"), None) \
            or ("test" if a.get("testnet") == "1" else None)
        cands.append({"datadir": datadir, "conf": conf, "chain": chain, "user": pr["user"], "pid": pr["pid"],
                      "rpcport": a.get("rpcport"), "port": a.get("port")})
    for d in word_list(os.environ.get("PEER_GUARD_DATADIRS", "").replace(":", " ")):
        if not any(c["datadir"] == d for c in cands):
            try:
                user = pwd.getpwuid(os.stat(d).st_uid).pw_name
            except (OSError, KeyError):
                user = "root"
            cands.append({"datadir": d, "conf": os.path.join(d, "bitcoin.conf"), "chain": None, "user": user,
                          "pid": None, "rpcport": None, "port": None})
    listening = listening_ports()
    nodes, seen = [], set()
    for c in cands:
        base = read_node_conf(c["conf"], "main")
        chain = c["chain"] or conf_chain(base)
        res = {"datadir": c["datadir"], "conf": c["conf"] if os.path.exists(c["conf"]) else "", "chain": chain,
               "user": c["user"], "pid": c["pid"], "kind": None, "software": "", "subversion": "", "error": ""}
        last_err = ""
        for kind in ("btc", "bch"):
            sec = {"kind": kind, "datadir": c["datadir"], "conf": c["conf"], "chain": chain}
            if c["rpcport"]:
                sec["rpc_url"] = f"http://127.0.0.1:{c['rpcport']}/"
            if c["port"]:
                sec["p2p_port"] = c["port"]
            n = Node("probe", sec)
            url = n.rpc_url()
            if url in seen:
                res = None
                break
            try:
                info = n.call("getnetworkinfo", timeout=10)
                k, software = classify(info.get("subversion"))
                bc = n.call("getblockchaininfo", timeout=20)
            except RpcError as e:
                last_err = str(e)
                if kind == "bch" and RPC_PORT["bch"].get(chain) == RPC_PORT["btc"].get(chain):
                    break
                continue
            seen.add(url)
            res.update(kind=k, software=software, subversion=info.get("subversion", ""),
                       version=info.get("version"), chain=bc.get("chain", chain), rpc_url=url,
                       rpc_url_override=bool(c["rpcport"]), p2p_port=n.p2p_port(),
                       listening=n.p2p_port() in listening, blocks=bc.get("blocks"),
                       pruned=bool(bc.get("pruned")), debug_log=n.debug_log() or "",
                       has_auth=bool(n.auth()))
            if k is None:
                res["error"] = software
            break
        else:
            res["error"] = last_err or "the node didn't answer RPC"
        if res is not None:
            nodes.append(res)
    used = {}
    for r in nodes:
        if r.get("kind"):
            base = r["kind"] if r["chain"] in ("main", None) else f"{r['kind']}-{r['chain']}"
            used[base] = used.get(base, 0) + 1
            r["key"] = base if used[base] == 1 else f"{base}{used[base]}"
    return nodes


# ── record and state ─────────────────────────────────────────────────────────

class Store:
    """record.json and state.json under one lock."""

    def __init__(self, state_dir=STATE_DIR, write=True):
        self.dir = state_dir
        self.write = write
        self.lockf = None
        if write:
            os.makedirs(state_dir, exist_ok=True)
            self.lockf = open(os.path.join(state_dir, "lock"), "a")
            deadline = time.time() + 90
            while True:
                try:
                    fcntl.flock(self.lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.time() > deadline:
                        die("another peer-guard is still running (lock busy for 90 s)")
                    time.sleep(1)
        self.rec = load_json(os.path.join(state_dir, RECORD), {})
        self.rec.setdefault("about", "peer-guard's record: active bans, repeat offenders, allow list, decisions")
        for k, d in (("bans", {}), ("offenders", {}), ("allow", []), ("lifted", {}), ("events", [])):
            self.rec.setdefault(k, d)
        self.st = load_json(os.path.join(state_dir, STATE), {})
        for k, d in (("logs", {}), ("seen", {}), ("stale", {}), ("daily", {}), ("history", []),
                     ("good", {}), ("fw_errors", {}), ("last_pass", 0), ("node_notes", {})):
            self.st.setdefault(k, d)

    def save(self):
        if not self.write:
            return
        save_json(os.path.join(self.dir, RECORD), self.rec, 0o640)
        save_json(os.path.join(self.dir, STATE), self.st, 0o640)

    def close(self):
        if self.lockf:
            self.lockf.close()
            self.lockf = None

    # bans are keyed "NODE|ADDR"
    def active(self, node=None):
        t = now_s()
        for k, e in self.rec["bans"].items():
            if e["until"] > t and (node is None or e["node"] == node):
                yield k, e

    def banned(self, node, key):
        e = self.rec["bans"].get(f"{node}|{key}")
        return e is not None and e["until"] > now_s()

    def event(self, node, addr, action, rule="", days=0, reason=""):
        self.rec["events"].append({"t": now_s(), "node": node, "addr": addr, "action": action,
                                   "rule": rule, "days": days, "reason": reason[:300]})

    def allow_nets(self):
        out = []
        for a in self.rec["allow"]:
            try:
                out.append(parse_target(a))
            except ValueError:
                pass
        return out

    def trim(self, history_days):
        t = now_s()
        cut = t - max(history_days, 31) * DAY
        self.rec["events"] = [e for e in self.rec["events"] if e["t"] >= cut][-20000:]
        self.rec["offenders"] = {k: v for k, v in self.rec["offenders"].items() if v.get("last", 0) >= t - 400 * DAY}
        self.st["daily"] = {d: n for d, n in self.st["daily"].items() if d >= today(t - 40 * DAY)}
        self.st["history"] = [h for h in self.st["history"] if h["t"] >= t - 7 * DAY]
        for node, peers in list(self.st["good"].items()):
            keep = sorted(peers.items(), key=lambda kv: -kv[1].get("last", 0))[:300]
            self.st["good"][node] = {k: v for k, v in keep if v.get("last", 0) >= t - 30 * DAY}


# ── the firewall (through the root helper) ───────────────────────────────────

def fw_run(*args, timeout=120):
    cmd = [FW_HELPER, *args]
    if os.geteuid() != 0:
        cmd = ["sudo", "-n", *cmd]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, (p.stderr or p.stdout).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 127, "", str(e)


def fw_available():
    return os.path.exists(FW_HELPER)


def fw_list():
    rc, out, err = fw_run("list")
    if rc != 0:
        return None, err
    rules = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            rules.add((parts[0], int(parts[1])))
    return rules, ""


def fw_floods(seconds):
    rc, out, err = fw_run("floods", str(int(seconds)))
    hits = {}
    if rc != 0:
        return None, err
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            hits[(parts[0], int(parts[1]))] = int(parts[2])
    return hits, ""


def fw_wanted(cfg, store, port_of):
    want = []
    for k, e in store.active():
        addr = e["addr"]
        if cfg.fw_scope == "networks" and not is_network(addr):
            continue
        port = port_of.get(e["node"])
        if not port:
            continue
        try:
            net = parse_target(addr)
        except ValueError:
            continue
        lo = 16 if net.version == 4 else 32
        if net.prefixlen < lo or not net.network_address.is_global:
            continue
        want.append((0 if is_network(addr) else 1, -e.get("at", 0), str(net), port))
    want.sort()
    return [(n, p) for _, _, n, p in want[:cfg.fw_max]]


def fw_sync(cfg, store, port_of, dry, out):
    """Make the firewall's peer-guard rules match the active bans."""
    if not cfg.fw_enabled:
        return
    if not fw_available():
        out.append(f"firewall: enabled in {CONF_PATH} but {FW_HELPER} is missing (sudo /opt/peer-guard/install.sh --ufw)")
        return
    have, err = fw_list()
    if have is None:
        msg = f"firewall: {err or 'the helper failed'}"
        if store.st["fw_errors"].get("list") != msg:
            out.append(msg)
            store.st["fw_errors"]["list"] = msg
        return
    store.st["fw_errors"].pop("list", None)
    want = set(fw_wanted(cfg, store, port_of))
    for net, port in sorted(have - want):
        if dry:
            out.append(f"WOULD UNBLOCK {net} on port {port}")
            continue
        rc, _, err = fw_run("remove", net, str(port))
        if rc == 0:
            out.append(f"firewall: unblocked {net} on port {port}")
            store.event("firewall", net, "unblock", reason=f"port {port}")
        else:
            out.append(f"ERROR firewall unblock {net} port {port}: {err}")
    for net, port in sorted(want - have):
        if dry:
            out.append(f"WOULD BLOCK {net} on port {port}")
            continue
        rc, _, err = fw_run("add", net, str(port))
        key = f"{net} {port}"
        if rc == 0:
            out.append(f"firewall: blocked {net} on port {port}")
            store.event("firewall", net, "block", reason=f"port {port}")
            store.st["fw_errors"].pop(key, None)
        elif store.st["fw_errors"].get(key) != err:
            out.append(f"ERROR firewall block {net} port {port}: {err}")
            store.st["fw_errors"][key] = err


# ── one pass ─────────────────────────────────────────────────────────────────

def read_new_log(path, track):
    """New lines of a node's debug.log since the last pass."""
    try:
        st = os.stat(path)
    except OSError as e:
        return None, str(e)
    prev = track.get(path)
    if prev and prev.get("ino") == st.st_ino and prev.get("off", 0) <= st.st_size:
        off, skip_partial = prev["off"], False
    elif prev:
        off, skip_partial = 0, False                    # rotated or replaced
    else:
        off, skip_partial = max(0, st.st_size - (1 << 20)), True   # first look: the last MiB
    try:
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(8 << 20)
    except OSError as e:
        return None, str(e)
    end = data.rfind(b"\n")
    if end < 0:
        track[path] = {"ino": st.st_ino, "off": off}
        return [], ""
    chunk = data[:end + 1]
    track[path] = {"ino": st.st_ino, "off": off + len(chunk)}
    lines = chunk.decode(errors="replace").splitlines()
    if skip_partial and off > 0 and lines:
        lines = lines[1:]
    return lines, ""


MISB = re.compile(r"misbehav|discourag|ban threshold|banning|ban score", re.I)
SCORE = re.compile(r"\((\d+)\s*->\s*(\d+)\)")
IPV4 = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?![\w.])")
IPV6 = re.compile(r"\[([0-9a-fA-F:.]+)\]:\d{1,5}")


def misbehaving_from_log(lines, threshold):
    found = {}
    for line in lines:
        if not MISB.search(line) or "noban" in line.lower():
            continue
        m = SCORE.search(line)
        if m and int(m.group(2)) < threshold and not re.search(r"threshold|discourag", line, re.I):
            continue
        for rx in (IPV4, IPV6):
            for host in rx.findall(line):
                ip = to_ip(host)
                if ip is not None:
                    found.setdefault(str(ip), line.strip()[-220:])
    return found


def conntype(p):
    t = p.get("connection_type")
    if t:
        return t
    if p.get("inbound"):
        return "inbound"
    if p.get("addnode"):
        return "manual"
    return "outbound-full-relay"


def block_bytes(p):
    m = p.get("bytesrecv_per_msg") or {}
    return sum(int(m.get(k, 0)) for k in ("block", "cmpctblock", "blocktxn"))


def escalate(store, cfg, node, key, rule, base_days=None):
    base = RULES[rule][0] if base_days is None else base_days
    prev = store.rec["offenders"].get(f"{node}|{key}", {}).get("count", 0)
    days = int(min(cfg.tun["max_ban_days"], base * (cfg.tun["repeat_factor"] ** prev)))
    return max(1, days), prev


def do_ban(cfg, store, node, key, rule, reason, detail, days, dry, out, manual=False):
    t = now_s()
    until = t + days * DAY
    tag = "WOULD BAN" if dry else "BAN"
    out.append(f"{tag} {key} on {node.key} for {human_days(days)} ({rule}): {reason}")
    if dry:
        return True
    try:
        node.call("setban", key, "add", until, True)
    except RpcError as e:
        if "already banned" not in str(e).lower():
            out.append(f"ERROR setban {key} on {node.key}: {e}")
            return False
    store.rec["bans"][f"{node.key}|{key}"] = {"node": node.key, "addr": key, "rule": rule, "reason": reason,
                                              "detail": (detail or "")[:300], "at": t, "until": until,
                                              "days": days, "manual": manual}
    off = store.rec["offenders"].setdefault(f"{node.key}|{key}", {"count": 0, "first": t})
    off["count"] += 1
    off["last"] = t
    off["rule"] = rule
    store.event(node.key, key, "ban", rule, days, reason)
    return True


def run_pass(cfg, dry=False):
    dry = dry or cfg.dry_run
    out = []
    store = Store(write=not dry)
    try:
        _run_pass(cfg, store, dry, out)
        store.trim(cfg.history_days)
        if not dry:
            store.st["last_pass"] = now_s()
            store.save()
            write_report(cfg, store)
    finally:
        store.close()
    for line in out:
        say(line)
    return out


def _run_pass(cfg, store, dry, out):
    t = now_s()
    tun = cfg.tun
    day = today(t)
    used_today = store.st["daily"].get(day, 0)
    used_pass = 0
    deferred = 0
    local = local_networks()
    allow = cfg.never_ban + store.allow_nets()
    protect = local + allow
    store.st["node_notes"] = {}
    port_of = {n.key: n.p2p_port() for n in cfg.nodes}
    summary = {"bans": 0, "rebans": 0, "drops": 0, "expired": 0}

    # Bans that ran out: the node lifts its own; the record lets them go.
    for k, e in list(store.rec["bans"].items()):
        if e["until"] <= t:
            if not dry:
                del store.rec["bans"][k]
                store.event(e["node"], e["addr"], "expire", e.get("rule", ""), 0, "ban ran out")
            summary["expired"] += 1

    floods = {}
    if cfg.fw_enabled and cfg.rules["conn_flood"] and fw_available():
        since = min(3600, max(300, t - int(store.st.get("last_pass") or 0) + 30))
        f, err = fw_floods(since)
        if f is None:
            debug(f"firewall floods: {err}")
        else:
            floods = f

    def banable(net, extra=()):
        if not (net.network_address.is_global and net.broadcast_address.is_global):
            return False, "not a public address"
        for p in list(protect) + list(extra):
            if net.overlaps(p):
                return False, f"protected ({p})"
        return True, ""

    def budget_ok():
        return used_pass < cfg.max_per_pass and used_today < cfg.max_per_day

    history = {"t": t, "nodes": {}}
    for node in cfg.nodes:
        notes = store.st["node_notes"].setdefault(node.key, [])
        try:
            info = node.call("getnetworkinfo")
            tip = node.call("getblockcount")
            peers = node.call("getpeerinfo")
            listed = node.call("listbanned")
        except RpcError as e:
            out.append(f"{node.label()}: not answering: {e}")
            notes.append(f"not answering: {e}")
            history["nodes"][node.key] = {"ok": False}
            continue
        try:
            added = node.call("getaddednodeinfo")
        except RpcError:
            added = []
        node_bans = set()
        for b in listed:
            try:
                node_bans.add(key_of(parse_target(b.get("address", ""))))
            except ValueError:
                pass
        manual = []
        for a in added:
            ip = to_ip(split_hostport(a.get("addednode", ""))[0])
            if ip is not None:
                manual.append(ipaddress.ip_network(ip))

        # Put back bans the node lost (a wiped banlist.json, a reinstall).
        for k, e in list(store.active(node.key)):
            if e["addr"] not in node_bans and e["until"] - t > 60:
                out.append(f"{'WOULD RE-BAN' if dry else 'RE-BAN'} {e['addr']} on {node.key} (the node had lost it)")
                summary["rebans"] += 1
                if not dry:
                    try:
                        node.call("setban", e["addr"], "add", e["until"], True)
                        store.event(node.key, e["addr"], "reban", e["rule"], 0, "the node had lost the ban")
                    except RpcError as err:
                        if "already banned" not in str(err).lower():
                            out.append(f"ERROR re-ban {e['addr']} on {node.key}: {err}")

        cands = {}   # key -> (rule, reason, detail)

        def propose(ip, rule, reason, detail="", extra=()):
            if not cfg.rules.get(rule, True):
                return
            net = ipaddress.ip_network(ip)
            key = key_of(net)
            if key in cands or store.banned(node.key, key) or key in node_bans:
                return
            if any(net.subnet_of(parse_target(e["addr"])) for _, e in store.active(node.key)
                   if is_network(e["addr"]) and parse_target(e["addr"]).version == net.version):
                return
            ok, why = banable(net, tuple(manual) + tuple(extra))
            if not ok:
                debug(f"{node.key}: {key} breaks {rule} but is {why}; left alone")
                return
            if key in store.st["good"].get(node.key, {}) and rule not in ("misbehaving", "wrong_chain"):
                debug(f"{node.key}: {key} breaks {rule} but delivered blocks lately; left alone")
                return
            cands[key] = (rule, reason, detail)

        # misbehaving: the node's own verdicts (debug.log and ban score)
        lp = node.debug_log()
        if lp and cfg.rules["misbehaving"]:
            lines, err = read_new_log(lp, store.st["logs"])
            if lines is None:
                notes.append(f"debug.log not readable ({err})")
            else:
                for ip, line in misbehaving_from_log(lines, tun["bch_banscore"]).items():
                    propose(to_ip(ip), "misbehaving", "the node flagged it in debug.log", line)

        seen = store.st["seen"].setdefault(node.key, {})
        good = store.st["good"].setdefault(node.key, {})
        win = tun["churn_window_minutes"] * 60
        n_in = n_out = 0
        for p in peers:
            ct = conntype(p)
            inbound = bool(p.get("inbound"))
            n_in += inbound
            n_out += not inbound
            net = peer_network(p)
            ip = to_ip(split_hostport(p.get("addr", ""))[0]) if net in ("ipv4", "ipv6") else None
            if ip is None:
                continue
            perms = p.get("permissions") or []
            if ct == "manual" or "noban" in perms or p.get("whitelisted"):
                continue
            agent = p.get("subver", "") or ""
            age = t - int(p.get("conntime") or t)
            key = str(ip)
            light = cfg.light_wallets_ok and bool(LIGHT_WALLET.search(agent))
            last_block = int(p.get("last_block") or 0)
            if age >= 3600 and (last_block > t - DAY or block_bytes(p) > 0) and not inbound:
                good[key] = {"agent": agent, "last": t, "since": int(p.get("conntime") or t)}
            elif last_block > t - DAY:
                good[key] = {"agent": agent, "last": t, "since": int(p.get("conntime") or t)}

            score = p.get("banscore")
            if isinstance(score, int) and score >= tun["bch_banscore"]:
                propose(ip, "misbehaving", f"ban score {score}", agent)
            if WRONG_AGENT[node.kind].search(agent):
                propose(ip, "wrong_chain", f"another chain's software: {agent}", agent)
            if any(ip in w for w in cfg.watch):
                propose(ip, "watch_subnet", "connected from a watched range (LinkingLion)", agent)
            if inbound:
                ids = [x for x in seen.get(key, []) if x[1] >= t - win]
                if not any(x[0] == p.get("id") for x in ids):
                    ids.append([p.get("id"), t])
                seen[key] = ids
                if len({x[0] for x in ids}) >= tun["churn_connections"]:
                    propose(ip, "churn", f"{len(ids)} connections within {tun['churn_window_minutes']} min", agent)
                recv, sent = int(p.get("bytesrecv") or 0), int(p.get("bytessent") or 0)
                rm = p.get("bytesrecv_per_msg") or {}
                if node.kind == "btc" and not light and age >= tun["silent_hours"] * 3600 \
                        and "last_block" in p and last_block == 0 and int(p.get("last_transaction") or 0) == 0 \
                        and int(rm.get("headers", 0)) == 0:
                    propose(ip, "silent", f"connected {age // 3600} h without a header, block or transaction", agent)
                if not light and age >= tun["listener_min_hours"] * 3600 and p.get("relaytxes", True) \
                        and recv < tun["listener_max_recv_kb"] * 1024 and sent >= tun["listener_ratio"] * max(recv, 1):
                    propose(ip, "listener", f"took {sent // 1024} KB, gave {recv // 1024} KB in {age // 3600} h", agent)
        for k in list(seen):
            seen[k] = [x for x in seen[k] if x[1] >= t - win]
            if not seen[k]:
                del seen[k]

        for (src, port), hits in floods.items():
            ip = to_ip(src)
            if ip is not None and port == port_of[node.key] and hits >= tun["conn_flood_hits"]:
                propose(ip, "conn_flood", f"the firewall's connection limit stopped it {hits}x", f"port {port}")

        # Apply, most serious first.
        for key in sorted(cands, key=lambda k: RULE_ORDER.index(cands[k][0])):
            rule, reason, detail = cands[key]
            if not budget_ok():
                deferred += 1
                continue
            days, prev = escalate(store, cfg, node.key, key, rule)
            if prev:
                reason = f"{reason} (repeat #{prev + 1})"
            if do_ban(cfg, store, node, key, rule, reason, detail, days, dry, out):
                used_pass += 1
                used_today += 1
                summary["bans"] += 1

        # subnet: three banned addresses in one /24 (/48) and the network goes.
        if cfg.rules["subnet"]:
            cut = t - tun["subnet_window_days"] * DAY
            members = {}
            lifted_by_hand = {ev["addr"] for ev in store.rec["events"]
                              if ev["node"] == node.key and ev["action"] == "unban"}
            for k, e in store.active(node.key):
                if not is_network(e["addr"]):
                    members.setdefault(e["addr"], 1)
            for ev in store.rec["events"]:
                if ev["node"] == node.key and ev["action"] == "ban" and ev["t"] >= cut and not is_network(ev["addr"]) \
                        and ev["addr"] not in lifted_by_hand:
                    members.setdefault(ev["addr"], 1)
            if dry:
                for key, (rule, _, _) in cands.items():
                    members.setdefault(key, 1)
            groups = {}
            for a in members:
                ip = to_ip(a)
                if ip is not None:
                    groups.setdefault(key_of(subnet_of(ip, tun)), set()).add(a)
            for netkey, addrs in sorted(groups.items()):
                if len(addrs) < tun["subnet_threshold"] or store.banned(node.key, netkey) or netkey in node_bans:
                    continue
                if f"{node.key}|{netkey}" in store.rec["lifted"]:
                    continue
                ok, why = banable(parse_target(netkey), tuple(manual))
                if not ok:
                    debug(f"{node.key}: {netkey} has {len(addrs)} bans but is {why}")
                    continue
                if not budget_ok():
                    deferred += 1
                    continue
                days, prev = escalate(store, cfg, node.key, netkey, "subnet")
                reason = f"{len(addrs)} banned addresses in it: {', '.join(sorted(addrs)[:5])}"
                if do_ban(cfg, store, node, netkey, "subnet", reason, "", days, dry, out):
                    used_pass += 1
                    used_today += 1
                    summary["bans"] += 1

        # stale_out: outgoing peers stuck behind get dropped, not banned.
        if cfg.rules["stale_out"]:
            lag_max = tun["stale_blocks_btc"] if node.kind == "btc" else tun["stale_blocks_bch"]
            track = store.st["stale"].get(node.key, {})
            new_track, stale = {}, []
            outs = [p for p in peers if not p.get("inbound") and conntype(p) in ("outbound-full-relay", "block-relay-only")]
            for p in outs:
                hdr = max(int(p.get("synced_headers", -1) if p.get("synced_headers") is not None else -1),
                          int(p.get("synced_blocks", -1) if p.get("synced_blocks") is not None else -1))
                if hdr < 0 or tip - hdr <= lag_max:
                    continue
                pid = str(p.get("id"))
                tr = track.get(pid)
                if not tr or tr.get("addr") != p.get("addr"):
                    tr = {"addr": p.get("addr"), "since": t, "blk": block_bytes(p)}
                new_track[pid] = tr
                if t - tr["since"] >= tun["stale_minutes"] * 60 and block_bytes(p) == tr["blk"]:
                    stale.append((p, tip - hdr))
            store.st["stale"][node.key] = new_track
            left = len(outs)
            for p, lag in stale[:tun["stale_max_per_pass"]]:
                if left - 1 < tun["stale_min_outbound"]:
                    break
                out.append(f"{'WOULD DROP' if dry else 'DROP'} outgoing {p.get('addr')} on {node.key}: "
                           f"{lag} blocks behind for {tun['stale_minutes']} min (not banned)")
                if not dry:
                    try:
                        node.call("disconnectnode", "", p.get("id"))
                        store.event(node.key, split_hostport(p.get("addr", ""))[0], "drop", "stale_out", 0,
                                    f"{lag} blocks behind, agent {p.get('subver', '')}")
                    except RpcError as e:
                        out.append(f"ERROR disconnect {p.get('addr')} on {node.key}: {e}")
                left -= 1
                summary["drops"] += 1

        n_active = sum(1 for _ in store.active(node.key))
        history["nodes"][node.key] = {"ok": True, "in": n_in, "out": n_out, "bans": n_active, "tip": tip}
        store.st.setdefault("live", {})[node.key] = {
            "t": t, "tip": tip, "subversion": info.get("subversion", ""), "version": info.get("version"),
            "connections_in": n_in, "connections_out": n_out, "node_bans": len(node_bans),
            "peers": [peer_row(p, t) for p in peers[:400]],
        }

    if deferred:
        out.append(f"limit reached ({cfg.max_per_pass} a pass, {cfg.max_per_day} a day): {deferred} more waiting for the next pass")
    if not dry:
        store.st["daily"][day] = used_today
        store.st["history"].append(history)
    fw_sync(cfg, store, port_of, dry, out)
    done = (f"done: {summary['bans']} banned, {summary['rebans']} put back, {summary['drops']} dropped, "
            f"{summary['expired']} expired, {sum(1 for _ in store.active())} active"
            + (" (dry run: nothing changed)" if dry else ""))
    out.append(done)


def peer_row(p, t):
    return {"id": p.get("id"), "addr": p.get("addr", ""), "network": peer_network(p),
            "dir": "in" if p.get("inbound") else "out", "type": conntype(p), "agent": p.get("subver", ""),
            "age": t - int(p.get("conntime") or t), "recv": int(p.get("bytesrecv") or 0),
            "sent": int(p.get("bytessent") or 0), "ping": p.get("pingtime"),
            "headers": p.get("synced_headers"), "last_block": int(p.get("last_block") or 0)}


# ── report (status and the dashboard read it) ────────────────────────────────

def write_report(cfg, store):
    t = now_s()
    days = {}
    by_rule = {}
    for e in store.rec["events"]:
        if e["action"] in ("ban", "drop") and e["t"] >= t - 30 * DAY:
            d = today(e["t"])
            days.setdefault(d, {}).setdefault(e["rule"] or "manual", 0)
            days[d][e["rule"] or "manual"] += 1
    for _, e in store.active():
        by_rule[e["rule"]] = by_rule.get(e["rule"], 0) + 1
    fw = {"enabled": cfg.fw_enabled, "scope": cfg.fw_scope, "max_rules": cfg.fw_max, "rules": [], "error": ""}
    if cfg.fw_enabled and fw_available():
        rules, err = fw_list()
        fw["rules"] = sorted([list(r) for r in rules]) if rules is not None else []
        fw["error"] = err
    rep = {
        "version": VERSION, "generated": t, "last_pass": store.st.get("last_pass", 0),
        "dry_run": cfg.dry_run, "limits": {"per_pass": cfg.max_per_pass, "per_day": cfg.max_per_day},
        "bans_today": store.st["daily"].get(today(t), 0),
        "rules": {k: {"on": cfg.rules[k], "days": RULES[k][0], "what": RULES[k][1]} for k in RULES},
        "nodes": [], "bans": [], "events": store.rec["events"][-300:], "per_day": days,
        "active_by_rule": by_rule, "firewall": fw, "allow": store.rec["allow"] + [str(n) for n in cfg.never_ban],
        "history": store.st["history"][-600:],
        "good": sorted(([k, n, v] for n, d in store.st["good"].items() for k, v in d.items()),
                       key=lambda x: -x[2].get("last", 0))[:200],
    }
    for n in cfg.nodes:
        live = store.st.get("live", {}).get(n.key, {})
        rep["nodes"].append({"key": n.key, "kind": n.kind, "name": n.name, "chain": n.chain or "main",
                             "p2p_port": n.p2p_port(), "notes": store.st["node_notes"].get(n.key, []),
                             "ok": not any(x.startswith("not answering") for x in store.st["node_notes"].get(n.key, [])),
                             **{k: v for k, v in live.items()}})
    for k, e in sorted(store.active(), key=lambda kv: -kv[1].get("at", 0)):
        rep["bans"].append(dict(e, repeat=store.rec["offenders"].get(k, {}).get("count", 1)))
    save_json(os.path.join(store.dir, REPORT), rep, 0o644)
    return rep


# ── privileges ───────────────────────────────────────────────────────────────

def as_service_user(cfg):
    """Commands that change the record run as peer-guard's service user, so its
    files keep one owner. Root (sudo, pkexec) drops to that user first."""
    if os.geteuid() != 0 or not cfg.user or cfg.user == "root":
        return
    try:
        pw = pwd.getpwnam(cfg.user)
    except KeyError:
        die(f"service user {cfg.user!r} in {CONF_PATH} doesn't exist")
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ["HOME"] = pw.pw_dir


def need_root(what):
    if os.geteuid() != 0:
        die(f"{what} needs root: sudo peer-guard ...")


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_run(cfg, a):
    if not cfg.nodes:
        die(f"no nodes in {CONF_PATH} (start your node, then: sudo /opt/peer-guard/install.sh)")
    as_service_user(cfg)
    run_pass(cfg, dry=a.dry_run)


def lift(cfg, store, node, key, out, dry=False, note=""):
    if dry:
        out.append(f"WOULD UNBAN {key} on {node.key}")
        return
    try:
        node.call("setban", key, "remove")
    except RpcError as e:
        if "not previously" not in str(e).lower() and "unban failed" not in str(e).lower():
            out.append(f"{node.key}: {e}")
    store.rec["bans"].pop(f"{node.key}|{key}", None)
    if is_network(key):
        store.rec["lifted"][f"{node.key}|{key}"] = now_s()
    store.event(node.key, key, "unban", reason=note or "lifted by hand")
    out.append(f"unbanned {key} on {node.key}")


def cmd_ban(cfg, a):
    as_service_user(cfg)
    try:
        net = parse_target(a.addr)
    except ValueError as e:
        die(str(e))
    key = key_of(net)
    store = Store()
    try:
        if any(net.overlaps(x) for x in store.allow_nets() + cfg.never_ban):
            die(f"{key} is on the allow list (peer-guard disallow {key} first)")
        if not net.network_address.is_global or any(net.overlaps(x) for x in local_networks()):
            die(f"{key} is a private or local address; peer-guard won't ban it")
        out = []
        for node in cfg.pick_nodes(a.node):
            store.rec["lifted"].pop(f"{node.key}|{key}", None)
            do_ban(cfg, store, node, key, "manual", a.reason or "banned by hand", "", a.days, False, out, manual=True)
        fw_sync(cfg, store, {n.key: n.p2p_port() for n in cfg.nodes}, False, out)
        store.save()
        write_report(cfg, store)
    finally:
        store.close()
    for line in out:
        say(line)


def cmd_unban(cfg, a):
    as_service_user(cfg)
    store = Store()
    out = []
    try:
        nodes = cfg.pick_nodes(a.node)
        if a.addr == "all":
            for k, e in list(store.active()):
                n = cfg.node(e["node"])
                if n and n in nodes:
                    lift(cfg, store, n, e["addr"], out, note="unban all")
        else:
            try:
                net = parse_target(a.addr)
            except ValueError as e:
                die(str(e))
            key = key_of(net)
            hit = False
            for node in nodes:
                if store.banned(node.key, key) or key in node_bans_of(node):
                    lift(cfg, store, node, key, out)
                    hit = True
            if not hit:
                cover = [f"{e['addr']} on {e['node']}" for _, e in store.active()
                         if is_network(e["addr"]) and parse_target(e["addr"]).version == net.version
                         and net.subnet_of(parse_target(e["addr"]))]
                out.append(f"{key} isn't banned" + (f"; it's inside {', '.join(cover)} (unban that)" if cover else ""))
        fw_sync(cfg, store, {n.key: n.p2p_port() for n in cfg.nodes}, False, out)
        store.save()
        write_report(cfg, store)
    finally:
        store.close()
    for line in out:
        say(line)


def node_bans_of(node):
    try:
        return {key_of(parse_target(b["address"])) for b in node.call("listbanned")}
    except (RpcError, ValueError, KeyError):
        return set()


def cmd_allow(cfg, a):
    as_service_user(cfg)
    try:
        net = parse_target(a.addr)
    except ValueError as e:
        die(str(e))
    key = key_of(net)
    store = Store()
    out = []
    try:
        if a.cmd == "allow":
            if key not in store.rec["allow"]:
                store.rec["allow"].append(key)
            out.append(f"{key} is on the allow list: never banned by a rule")
            for _, e in list(store.active()):
                if parse_target(e["addr"]).version == net.version and parse_target(e["addr"]).overlaps(net):
                    n = cfg.node(e["node"])
                    if n:
                        lift(cfg, store, n, e["addr"], out, note=f"allowed {key}")
        else:
            if key in store.rec["allow"]:
                store.rec["allow"].remove(key)
                out.append(f"{key} is off the allow list")
            elif any(str(n) == key or key_of(n) == key for n in cfg.never_ban):
                out.append(f"{key} is in [never_ban] in {CONF_PATH}; remove it there")
            else:
                out.append(f"{key} wasn't on the allow list")
        fw_sync(cfg, store, {n.key: n.p2p_port() for n in cfg.nodes}, False, out)
        store.save()
        write_report(cfg, store)
    finally:
        store.close()
    for line in out:
        say(line)


def read_report():
    p = os.path.join(STATE_DIR, REPORT)
    try:
        with open(p) as f:
            return json.load(f)
    except FileNotFoundError:
        die(f"no report yet ({p}); has peer-guard run? (systemctl status peer-guard.timer)")
    except (OSError, ValueError) as e:
        die(f"can't read {p}: {e}")


def cmd_status(cfg, a):
    rep = read_report()
    if a.json:
        print(json.dumps(rep, indent=1))
        return
    t = now_s()
    lp = rep.get("last_pass") or 0
    say(f"peer-guard {rep.get('version')}  last pass {ago(lp)} ago ({iso(lp)})" if lp else "peer-guard: no pass yet")
    if rep.get("dry_run"):
        say("  OBSERVE MODE (dry_run = yes): it reports what it would ban and changes nothing")
    fw = rep.get("firewall", {})
    say(f"  firewall: {'on, ' + fw.get('scope', '') + ', ' + str(len(fw.get('rules', []))) + ' blocks' if fw.get('enabled') else 'off (bans live in the nodes only)'}"
        + (f"  [{fw['error']}]" if fw.get("error") else ""))
    say(f"  bans today: {rep.get('bans_today', 0)} of {rep['limits']['per_day']} allowed")
    say("")
    for n in rep.get("nodes", []):
        state = "ok" if n.get("ok") else "NOT ANSWERING"
        say(f"{n['name']} ({n['key']}, {n.get('chain')}, port {n.get('p2p_port')}): {state}")
        if n.get("ok"):
            say(f"  {n.get('subversion', '')}  tip {n.get('tip')}  peers in {n.get('connections_in')} / out {n.get('connections_out')}")
        for x in n.get("notes", []):
            say(f"  ! {x}")
        bans = [b for b in rep["bans"] if b["node"] == n["key"]]
        say(f"  active bans: {len(bans)}")
        for b in bans[:a.limit]:
            say(f"    {b['addr']:<22} {b['rule']:<12} until {iso(b['until'])[:10]}  x{b.get('repeat', 1)}  {b['reason'][:60]}")
        if len(bans) > a.limit:
            say(f"    ... {len(bans) - a.limit} more (peer-guard status --limit 500)")
    ev = [e for e in rep.get("events", []) if e["action"] in ("ban", "unban", "drop", "block", "unblock", "reban")]
    if ev:
        say("\nlatest decisions:")
        for e in ev[-12:]:
            say(f"  {iso(e['t'])[5:16]}  {e['node']:<8} {e['action']:<7} {e['addr']:<22} {e.get('rule', ''):<12} {e.get('reason', '')[:50]}")
    if rep.get("allow"):
        say(f"\nallow list: {', '.join(rep['allow'])}")
    say(f"\ngood peers (delivered blocks lately): {len(rep.get('good', []))}")


def cmd_peers(cfg, a):
    rep = read_report()
    for n in rep.get("nodes", []):
        if a.node and n["key"] != a.node:
            continue
        say(f"{n['name']} ({n['key']}): {len(n.get('peers', []))} peers, as of {ago(n.get('t', 0))} ago")
        for p in sorted(n.get("peers", []), key=lambda p: (p["dir"], -p["age"])):
            say(f"  {p['dir']:<3} {p['addr']:<28} {p['agent'][:34]:<34} {ago(now_s() - p['age']):>6}  "
                f"recv {p['recv'] // 1024:>7} KB  sent {p['sent'] // 1024:>7} KB")


def cmd_rules(cfg, a):
    say(f"rules ({CONF_PATH}, [rules] RULE = yes|no):")
    for k, (days, what) in RULES.items():
        on = "on " if cfg.rules[k] else "OFF"
        b = "no ban" if days == 0 else f"{human_days(days)} first ban"
        say(f"  {on} {k:<13} {b:<15} {what}")
    say(f"\nrepeat offenders: each ban {cfg.tun['repeat_factor']}x longer, up to {cfg.tun['max_ban_days']} days")
    say(f"limits: {cfg.max_per_pass} new bans a pass, {cfg.max_per_day} a day")
    say(f"light wallets exempt from silent/listener: {'yes' if cfg.light_wallets_ok else 'no'}")
    say("\n[tuning]:")
    for k, v in cfg.tun.items():
        say(f"  {k} = {v}" + ("" if v == TUNING[k] else f"   (default {TUNING[k]})"))
    say(f"\nwatched ranges: {', '.join(str(w) for w in cfg.watch)}")


def cmd_firewall(cfg, a):
    if not cfg.fw_enabled:
        say("the firewall part is off. To turn it on: sudo /opt/peer-guard/install.sh --ufw")
        if not a.clear:
            return
    if not fw_available():
        die(f"{FW_HELPER} isn't installed")
    if a.clear:
        rc, out, err = fw_run("clear")
        say(out.strip() or err or ("removed" if rc == 0 else "failed"))
        sys.exit(0 if rc == 0 else 1)
    rules, err = fw_list()
    if rules is None:
        die(err)
    if not rules:
        say(f"no blocks (scope: {cfg.fw_scope}; " + ("whole-network bans" if cfg.fw_scope == "networks" else "every ban") + " become blocks)")
    for net, port in sorted(rules):
        say(f"  {net:<24} port {port}")


def cmd_detect(cfg, a):
    nodes = detect_nodes()
    if a.json:
        print(json.dumps(nodes, indent=1))
        return
    if not nodes:
        say("no running Bitcoin Core or Bitcoin Cash Node found")
        say("  (start your node, or point at its data folder: PEER_GUARD_DATADIRS=/path sudo peer-guard detect)")
        sys.exit(1)
    for n in nodes:
        if n.get("kind"):
            say(f"{n['key']}: {n['software']} {n['subversion']} on {n['chain']}, data {n['datadir']}, "
                f"RPC {n['rpc_url']}, P2P port {n['p2p_port']} ({'listening' if n['listening'] else 'not listening'}), user {n['user']}")
        else:
            say(f"skipped {n['datadir']}: {n['error']}")


def cmd_doctor(cfg, a):
    bad = 0
    say(f"config: {CONF_PATH} {'found' if cfg.exists else 'MISSING'}")
    say(f"service user: {cfg.user or '(not set)'}; running as {pwd.getpwuid(os.geteuid()).pw_name}")
    for n in cfg.nodes:
        try:
            info = n.call("getnetworkinfo", timeout=10)
            say(f"  ok   {n.label()}: {info.get('subversion')} at {n.rpc_url()}")
        except RpcError as e:
            bad += 1
            say(f"  FAIL {n.label()}: {e}" + ("" if n.auth() else " (no readable cookie or rpcuser/rpcpassword)"))
        lp = n.debug_log()
        if lp:
            ok = os.access(lp, os.R_OK)
            bad += not ok
            say(f"  {'ok  ' if ok else 'FAIL'} debug.log {lp}" + ("" if ok else " not readable (misbehaving rule can't see the node's verdicts)"))
    if cfg.fw_enabled:
        if fw_available():
            r, err = fw_list()
            say(f"  {'ok  ' if r is not None else 'FAIL'} firewall helper: " + (f"{len(r)} blocks" if r is not None else err))
            bad += r is None
        else:
            bad += 1
            say(f"  FAIL firewall on but {FW_HELPER} missing")
    p = subprocess.run(["systemctl", "is-active", "peer-guard.timer"], capture_output=True, text=True)
    say(f"  {'ok  ' if p.stdout.strip() == 'active' else 'FAIL'} peer-guard.timer: {p.stdout.strip() or p.stderr.strip()}")
    bad += p.stdout.strip() != "active"
    sys.exit(1 if bad else 0)


def cmd_export(cfg, a):
    store = Store(write=False)
    data = {"peer_guard_export": 1, "version": VERSION, "made": now_s(),
            "bans": [e for _, e in store.active()], "allow": store.rec["allow"]}
    with open(a.file, "w") as f:
        json.dump(data, f, indent=1)
    say(f"wrote {len(data['bans'])} active bans and {len(data['allow'])} allowed to {a.file}")


def cmd_import(cfg, a):
    as_service_user(cfg)
    try:
        with open(a.file) as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        die(f"can't read {a.file}: {e}")
    if data.get("peer_guard_export") != 1:
        die(f"{a.file} isn't a peer-guard export (peer-guard export FILE makes one)")
    store = Store()
    out = []
    try:
        for x in data.get("allow", []):
            if x not in store.rec["allow"]:
                store.rec["allow"].append(x)
        allow = store.allow_nets() + cfg.never_ban + local_networks()
        t = now_s()
        by_kind = {}
        for n in cfg.nodes:
            by_kind.setdefault(n.kind, []).append(n)
        n_new = 0
        for e in data.get("bans", []):
            if e.get("until", 0) <= t:
                continue
            try:
                net = parse_target(e["addr"])
            except (KeyError, ValueError):
                continue
            if any(net.overlaps(x) for x in allow):
                continue
            targets = [cfg.node(e.get("node"))] if cfg.node(e.get("node")) else by_kind.get(
                "bch" if str(e.get("node", "")).startswith("bch") else "btc", [])
            for node in targets:
                if store.banned(node.key, key_of(net)):
                    continue
                days = max(1, (e["until"] - t) // DAY)
                if do_ban(cfg, store, node, key_of(net), e.get("rule", "manual") if e.get("rule") in RULES else "manual",
                          f"imported: {e.get('reason', '')}"[:200], e.get("detail", ""), days, False, out):
                    n_new += 1
        fw_sync(cfg, store, {n.key: n.p2p_port() for n in cfg.nodes}, False, out)
        store.save()
        write_report(cfg, store)
    finally:
        store.close()
    for line in out[-20:]:
        say(line)
    say(f"imported {n_new} bans")


def cmd_dash(cfg, a):
    if not os.path.exists(DASH):
        die(f"the dashboard isn't installed ({DASH}); sudo /opt/peer-guard/install.sh --dashboard")
    os.execvp("python3", ["python3", DASH])


# ── installer-side commands (root) ───────────────────────────────────────────

def ufw_rules():
    """`ufw status` as a list of (to, action, from, comment); None if inactive."""
    try:
        p = subprocess.run([UFW, "status"], capture_output=True, text=True, timeout=60)
    except OSError:
        return None
    if not p.stdout.startswith("Status: active"):
        return None
    rules = []
    for line in p.stdout.splitlines():
        m = re.match(r"^(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?: (?:IN|OUT|FWD))?\s{2,}(.+?)(?:\s+#\s*(.*))?$", line.rstrip())
        if m and not line.startswith("To "):
            rules.append((m.group(1).strip(), m.group(2), m.group(3).strip(), (m.group(4) or "").strip()))
    return rules


def ufw(*args):
    p = subprocess.run([UFW, *args], capture_output=True, text=True, timeout=120)
    return p.returncode, (p.stdout + p.stderr).strip()


def cmd_ufw_limit(cfg, a):
    """Rate-limit the given P2P ports where they're open to the internet."""
    need_root("ufw-limit")
    rules = ufw_rules()
    if rules is None:
        die("ufw isn't active")
    changes = load_json(UFW_CHANGES, {"limit": []})
    for port in a.ports:
        mine = [r for r in rules if r[0] in (f"{port}/tcp", str(port)) and r[2] == "Anywhere"]
        acts = {r[1] for r in mine}
        if "LIMIT" in acts and any(r[0] == f"{port}/tcp" for r in mine if r[1] == "LIMIT"):
            say(f"  port {port}: already rate-limited")
            continue
        if not mine or "ALLOW" not in acts:
            say(f"  port {port}: not open to the internet in ufw; left as it is (peer-guard never opens a port)")
            continue
        bare = any(r[0] == str(port) and r[1] == "ALLOW" for r in mine)
        rc, msg = ufw("limit", f"{port}/tcp")
        if rc != 0:
            die(f"ufw limit {port}/tcp failed: {msg}")
        if bare:
            ufw("delete", "allow", str(port))
        changes["limit"] = [c for c in changes["limit"] if c["port"] != port] + [{"port": port, "was": "allow" if bare else "allow/tcp"}]
        say(f"  port {port}: open to all, now rate-limited (ufw limit: 6 connections in 30 s per address)")
    save_json(UFW_CHANGES, changes, 0o644)


def cmd_ufw_revert(cfg, a):
    need_root("ufw-revert")
    changes = load_json(UFW_CHANGES, {"limit": []})
    for c in changes.get("limit", []):
        port = c["port"]
        if c["was"] == "allow":
            ufw("allow", str(port))
            ufw("delete", "limit", f"{port}/tcp")
        else:
            ufw("allow", f"{port}/tcp")
        say(f"  port {port}: back to allow (no rate limit)")
    try:
        os.remove(UFW_CHANGES)
    except FileNotFoundError:
        pass


def listening_sockets():
    socks = set()
    for fn, proto, state in (("/proc/net/tcp", "tcp", "0A"), ("/proc/net/tcp6", "tcp", "0A"),
                             ("/proc/net/udp", "udp", "07"), ("/proc/net/udp6", "udp", "07")):
        try:
            with open(fn) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != state:
                        continue
                    hexip, hexport = parts[1].rsplit(":", 1)
                    port = int(hexport, 16)
                    raw = bytes.fromhex(hexip)
                    if len(raw) == 4:
                        ip = ipaddress.ip_address(raw[::-1])
                    else:
                        ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
                        if ip.ipv4_mapped:
                            ip = ip.ipv4_mapped
                    if ip.is_loopback:
                        continue
                    socks.add((proto, port))
        except OSError:
            pass
    return socks


def ssh_ports():
    ports = {22}
    try:
        p = subprocess.run(["ss", "-Hltnp"], capture_output=True, text=True, timeout=10)
        for line in p.stdout.splitlines():
            if "sshd" in line:
                m = re.search(r":(\d+)\s", line)
                if m:
                    ports.add(int(m.group(1)))
    except OSError:
        pass
    return ports


def cmd_ufw_enable_plan(cfg, a):
    """The rules that turn ufw on without cutting anything off (and, with --apply, do it)."""
    need_root("ufw-enable-plan")
    lans = [n for n in local_networks() if n.is_private and not n.is_loopback and not n.is_link_local]
    socks = listening_sockets()
    sshp = ssh_ports() & {p for pr, p in socks if pr == "tcp"}
    p2p = set(a.p2p or [])
    plan = []
    for p in sorted(sshp):
        plan.append((["allow", f"{p}/tcp"], f"SSH: open, so you can't be locked out"))
    for p in sorted(p2p):
        plan.append((["limit", f"{p}/tcp"], "node P2P: open to all, rate-limited"))
    others = sorted({(pr, p) for pr, p in socks if p not in sshp and p not in p2p and not (pr == "udp" and (p in (68, 5353) or p >= 32768))})
    for pr, p in others:
        for lan in lans:
            plan.append((["allow", "from", str(lan), "to", "any", "port", str(p), "proto", pr], f"listening now: LAN only"))
    for args, why in plan:
        say(f"  ufw {' '.join(args):<58} # {why}")
    if others and not lans:
        say(f"  ! no private LAN found: {', '.join(f'{p}/{pr}' for pr, p in others)} would be closed to everyone")
    say("  then: ufw default deny incoming, ufw default allow outgoing, ufw enable")
    if not a.apply:
        return
    for args, _ in plan:
        rc, msg = ufw(*args)
        if rc != 0:
            die(f"ufw {' '.join(args)} failed: {msg}")
    ufw("default", "deny", "incoming")
    ufw("default", "allow", "outgoing")
    rc, msg = ufw("--force", "enable")
    if rc != 0:
        die(f"ufw enable failed: {msg}")
    say("  ufw is on")


def set_key(text, section, key, value):
    """Set `key = value` in [section] of an ini text, keeping comments."""
    lines = text.splitlines()
    start = None
    for i, l in enumerate(lines):
        if l.strip() == f"[{section}]":
            start = i
            break
    if start is None:
        return text.rstrip("\n") + f"\n\n[{section}]\n{key} = {value}\n"
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].strip().startswith("[") and lines[j].strip().endswith("]"):
            end = j
            break
    for j in range(start + 1, end):
        if re.match(rf"^\s*{re.escape(key)}\s*=", lines[j]):
            lines[j] = f"{key} = {value}"
            return "\n".join(lines) + "\n"
    ins = end
    while ins > start + 1 and not lines[ins - 1].strip():
        ins -= 1
    lines.insert(ins, f"{key} = {value}")
    return "\n".join(lines) + "\n"


CONF_TEMPLATE = """\
# peer-guard settings. After a change: sudo systemctl start peer-guard
# (or wait for the next pass). Full explanations: README.md.

[peer-guard]
# The account peer-guard runs as (it must be able to read each node's
# RPC cookie and debug.log). The installer sets this.
user = {user}
# yes = observe only: log what would be banned, change nothing.
dry_run = {dry}
# Safety limits on new automatic bans (re-applied bans don't count).
max_new_bans_per_pass = 20
max_new_bans_per_day = 200
# How long decisions are kept for the record, status and the dashboard.
history_days = 30
# yes = light wallets (bitcoinj, Electron Cash, ...) are never banned by
# the silent or listener rules.
light_wallets_ok = yes

[firewall]
# yes = also block bans at the firewall (ufw), through the root helper
# /usr/local/sbin/peer-guard-fw. Set by the installer (--ufw / --no-ufw).
enabled = {fw}
# networks = only whole-network bans become firewall blocks (the node's
#            own ban list already stops single addresses)
# all      = every ban becomes a block
scope = {scope}
max_rules = 64

[rules]
# Turn a rule off with: RULE = no
misbehaving = yes
wrong_chain = yes
watch_subnet = yes
conn_flood = yes
churn = yes
silent = yes
listener = yes
subnet = yes
stale_out = yes

[tuning]
# Uncomment to change. Defaults shown.
# silent_hours = 4
# listener_min_hours = 1
# listener_max_recv_kb = 50
# listener_ratio = 10
# churn_connections = 6
# churn_window_minutes = 60
# conn_flood_hits = 1
# subnet_threshold = 3
# subnet_window_days = 30
# bch_banscore = 50
# stale_blocks_btc = 6
# stale_blocks_bch = 12
# stale_minutes = 60
# repeat_factor = 4
# max_ban_days = 365

[never_ban]
# Addresses and networks never banned by any rule, separated by spaces
# or commas. Your own LAN and private ranges are always safe already.
addresses =

[watch]
# Ranges whose connecting addresses are banned (watch_subnet rule).
# linkinglion = {ll}
extra =
"""


def node_section(n):
    lines = [f"[node:{n['key']}]", f"# {n['software']} {n['subversion']}, found by the installer",
             f"kind = {n['kind']}", f"name = {n['software']}", f"datadir = {n['datadir']}"]
    if n.get("conf"):
        lines.append(f"conf = {n['conf']}")
    lines.append(f"chain = {n['chain']}")
    if n.get("rpc_url_override"):
        lines.append(f"rpc_url = {n['rpc_url']}")
    lines += ["# rpc_url = http://127.0.0.1:8332/   (only if it isn't found on its own)",
              "# rpc_user = / rpc_password =       (only if there is no cookie)",
              f"# p2p_port = {n['p2p_port']}", ""]
    return "\n".join(lines)


def cmd_node_ports(cfg, a):
    ports = sorted({n.p2p_port() for n in cfg.nodes})
    if a.listening:
        lp = listening_ports()
        ports = [p for p in ports if p in lp]
    print(" ".join(str(p) for p in ports))


def cmd_write_config(cfg, a):
    need_root("write-config")
    nodes = [n for n in load_json(a.nodes, []) if n.get("kind")] if a.nodes else []
    if os.path.exists(CONF_PATH) and not a.fresh:
        text = open(CONF_PATH).read()
    else:
        text = CONF_TEMPLATE.format(user=a.user, dry="no", fw="no", scope="networks", ll=LINKINGLION)
        for n in nodes:
            text += "\n" + node_section(n)
        nodes = []
    if a.user:
        text = set_key(text, "peer-guard", "user", a.user)
    if a.firewall in ("yes", "no"):
        text = set_key(text, "firewall", "enabled", a.firewall)
    if a.scope:
        text = set_key(text, "firewall", "scope", a.scope)
    if a.dry_run in ("yes", "no"):
        text = set_key(text, "peer-guard", "dry_run", a.dry_run)
    cp = configparser.ConfigParser(interpolation=None, default_section="__none__")
    cp.read_string(text)
    known_dirs = {os.path.normpath(cp[s].get("datadir", "")) for s in cp.sections() if s.startswith("node:")}
    known_keys = {s[5:] for s in cp.sections() if s.startswith("node:")}
    for n in nodes:
        if os.path.normpath(n["datadir"]) in known_dirs:
            continue
        k, i = n["key"], 2
        while k in known_keys:
            k, i = f"{n['key']}{i}", i + 1
        n["key"] = k
        known_keys.add(k)
        text = text.rstrip("\n") + "\n\n" + node_section(n)
        say(f"  added node {k} to {CONF_PATH}")
    os.makedirs(os.path.dirname(CONF_PATH), exist_ok=True)
    tmp = CONF_PATH + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, CONF_PATH)


# ── main ─────────────────────────────────────────────────────────────────────

def main(argv=None):
    global VERBOSE
    ap = argparse.ArgumentParser(prog="peer-guard", description="Keep bad peers off Bitcoin Core and Bitcoin Cash Node.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 2)[1])
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("run", help="one pass now")
    p.add_argument("--dry-run", action="store_true", help="show what it would do; change nothing")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sub.add_parser("status", help="nodes, active bans, latest decisions")
    p.add_argument("--json", action="store_true")
    p.add_argument("--limit", type=int, default=15)
    p = sub.add_parser("ban", help="ban an address or network by hand")
    p.add_argument("addr")
    p.add_argument("--node", default="all")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--reason", default="")
    p = sub.add_parser("unban", help="lift a ban (or: unban all)")
    p.add_argument("addr")
    p.add_argument("--node", default="all")
    for c in ("allow", "disallow"):
        p = sub.add_parser(c, help="never ban it" if c == "allow" else "take it off the allow list")
        p.add_argument("addr")
    p = sub.add_parser("peers", help="who is connected (as of the last pass)")
    p.add_argument("--node")
    sub.add_parser("rules", help="the rules and their settings")
    p = sub.add_parser("firewall", help="list the firewall blocks")
    p.add_argument("--clear", action="store_true", help="remove every peer-guard firewall rule")
    p = sub.add_parser("detect", help="find running Bitcoin Core / Bitcoin Cash Node")
    p.add_argument("--json", action="store_true")
    sub.add_parser("doctor", help="check access to nodes, logs, firewall and timer")
    p = sub.add_parser("export", help="write active bans and the allow list to a file")
    p.add_argument("file")
    p = sub.add_parser("import", help="take in another machine's export")
    p.add_argument("file")
    sub.add_parser("dash", help="open the desktop dashboard")
    sub.add_parser("version")
    # installer-side (root)
    p = sub.add_parser("write-config")
    p.add_argument("--nodes")
    p.add_argument("--user", default="")
    p.add_argument("--firewall", default="")
    p.add_argument("--scope", default="")
    p.add_argument("--dry-run", default="")
    p.add_argument("--fresh", action="store_true")
    p = sub.add_parser("node-ports")
    p.add_argument("--listening", action="store_true")
    p = sub.add_parser("ufw-limit")
    p.add_argument("ports", type=int, nargs="+")
    sub.add_parser("ufw-revert")
    p = sub.add_parser("ufw-enable-plan")
    p.add_argument("--p2p", type=int, nargs="*")
    p.add_argument("--apply", action="store_true")
    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return
    if a.cmd == "version":
        say(f"peer-guard {VERSION}")
        return
    VERBOSE = getattr(a, "verbose", False)
    cfg = Config()
    if not cfg.exists and a.cmd not in ("detect", "write-config", "ufw-enable-plan", "ufw-limit", "ufw-revert",
                                        "status", "peers", "node-ports"):
        die(f"{CONF_PATH} not found; install peer-guard first (sudo bash install-peer-guard.sh)")
    {"run": cmd_run, "status": cmd_status, "ban": cmd_ban, "unban": cmd_unban, "allow": cmd_allow,
     "disallow": cmd_allow, "peers": cmd_peers, "rules": cmd_rules, "firewall": cmd_firewall,
     "detect": cmd_detect, "doctor": cmd_doctor, "export": cmd_export, "import": cmd_import, "dash": cmd_dash,
     "write-config": cmd_write_config, "ufw-limit": cmd_ufw_limit, "ufw-revert": cmd_ufw_revert,
     "ufw-enable-plan": cmd_ufw_enable_plan, "node-ports": cmd_node_ports}[a.cmd](cfg, a)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
