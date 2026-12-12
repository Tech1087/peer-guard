#!/usr/bin/env python3
"""A stand-in node for testing peer-guard: JSON-RPC over HTTP with cookie auth.

Run as:  exec -a bitcoind python3 mocknode.py -datadir=DIR
Reads DIR/mock.json (kind, peers, ...) on every call, so tests can edit it.
"""
import base64, json, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

args = dict(a.lstrip("-").split("=", 1) for a in sys.argv[1:] if "=" in a)
D = args["datadir"]
CONF = {}
for line in open(os.path.join(D, "bitcoin.conf")):
    if "=" in line and not line.startswith("#"):
        k, v = line.strip().split("=", 1)
        CONF[k] = v
PORT = int(CONF.get("rpcport", 8332))
COOKIE = "__cookie__:" + os.urandom(8).hex()
with open(os.path.join(D, ".cookie"), "w") as f:
    f.write(COOKIE)
os.chmod(os.path.join(D, ".cookie"), 0o600)
MOCK = os.path.join(D, "mock.json")


def load():
    with open(MOCK) as f:
        return json.load(f)


def save(m):
    with open(MOCK + ".tmp", "w") as f:
        json.dump(m, f, indent=1)
    os.replace(MOCK + ".tmp", MOCK)


def norm(a):
    return a if "/" in a else (a + ("/128" if ":" in a else "/32"))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        if auth != "Basic " + base64.b64encode(COOKIE.encode()).decode():
            self.send_response(401); self.end_headers(); return
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        m = load()
        meth, p = req["method"], req.get("params", [])
        err, res = None, None
        now = int(time.time())
        m.setdefault("calls", []).append([meth, p])
        if meth == "getnetworkinfo":
            res = {"version": m.get("version", 280100), "subversion": m["subversion"]}
        elif meth == "getblockchaininfo":
            res = {"chain": m.get("chain", "main"), "blocks": m["tip"], "pruned": True}
        elif meth == "getblockcount":
            res = m["tip"]
        elif meth == "getpeerinfo":
            res = m["peers"]
        elif meth == "getaddednodeinfo":
            res = [{"addednode": a} for a in m.get("added", [])]
        elif meth == "listbanned":
            res = [{"address": norm(b), "banned_until": u} for b, u in m.get("banned", {}).items() if u > now]
        elif meth == "setban":
            addr, cmd = p[0], p[1]
            b = m.setdefault("banned", {})
            if cmd == "add":
                if addr in b and b[addr] > now:
                    err = {"code": -23, "message": "Error: IP/Subnet already banned"}
                else:
                    until = p[2] if len(p) > 3 and p[3] else now + (p[2] if len(p) > 2 else 86400)
                    b[addr] = until
                    m["peers"] = [x for x in m["peers"] if x["addr"].rsplit(":", 1)[0].strip("[]") != addr]
            else:
                if addr in b:
                    del b[addr]
                else:
                    err = {"code": -30, "message": "Error: Unban failed. Requested address/subnet was not previously manually banned."}
        elif meth == "disconnectnode":
            m["peers"] = [x for x in m["peers"] if x["id"] != p[1]]
            m.setdefault("dropped", []).append(p[1])
        else:
            err = {"code": -32601, "message": "Method not found"}
        save(m)
        body = json.dumps({"result": res, "error": err, "id": req.get("id")}).encode()
        self.send_response(500 if err else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
