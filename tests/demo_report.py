#!/usr/bin/env python3
"""A made-up but realistic report.json, to look at the dashboard with data in it."""
import datetime, ipaddress, json, math, random, sys, time

random.seed(7)
now = int(time.time())
out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/pgtest/demo-report.json"
rules = ["wrong_chain", "listener", "silent", "misbehaving", "churn", "watch_subnet", "subnet", "conn_flood", "manual"]
weights = [9, 7, 6, 3, 2, 1, 1, 2, 1]
history = []
for i in range(576):
    t = now - (575 - i) * 300
    ph = i / 40.0
    history.append({"t": t, "nodes": {
        "btc": {"ok": True, "in": int(22 + 9 * math.sin(ph) + 4 * math.sin(ph * 2.7) + random.random() * 3), "out": 10 - (random.random() < 0.08), "bans": 40},
        "bch": {"ok": True, "in": int(9 + 4 * math.sin(ph * 0.8 + 1) + random.random() * 2), "out": 8 - (random.random() < 0.1), "bans": 12},
    }})
per_day, events, bans = {}, [], []
for d in range(14):
    day = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=d)).isoformat()
    n = random.randint(2, 19) if d else 7
    per_day[day] = {}
    for _ in range(n):
        r = random.choices(rules, weights)[0]
        per_day[day][r] = per_day[day].get(r, 0) + 1
for i in range(70):
    r = random.choices(rules, weights)[0]
    node = random.choice(["btc", "btc", "bch"])
    while True:
        addr = f"{random.randint(5, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        if ipaddress.ip_address(addr).is_global:
            break
    if r == "subnet":
        addr = addr.rsplit(".", 1)[0] + ".0/24"
    t = now - random.randint(0, 47 * 3600)
    days = {"wrong_chain": 30, "listener": 1, "silent": 1, "misbehaving": 7, "churn": 1, "watch_subnet": 365, "subnet": 30, "conn_flood": 1, "manual": 30}[r]
    reason = {"wrong_chain": "another chain's software: /Bitcoin SV:1.1.0/", "listener": "took 912 KB, gave 14 KB in 2 h",
              "silent": "connected 4 h without a header, block or transaction", "misbehaving": "the node flagged it in debug.log",
              "churn": "7 connections within 60 min", "watch_subnet": "connected from a watched range (LinkingLion)",
              "subnet": "3 banned addresses in it", "conn_flood": "the firewall's connection limit stopped it 3x", "manual": "banned by hand"}[r]
    events.append({"t": t, "node": node, "addr": addr, "action": "ban", "rule": r, "days": days, "reason": reason})
    if t + days * 86400 > now and len(bans) < 52:
        bans.append({"node": node, "addr": addr, "rule": r, "reason": reason, "at": t, "until": t + days * 86400, "days": days, "repeat": random.choice([1, 1, 1, 2, 3])})
events.sort(key=lambda e: e["t"])
by_rule = {}
for b in bans:
    by_rule[b["rule"]] = by_rule.get(b["rule"], 0) + 1


def peers(n, kind):
    ag = ["/Satoshi:28.1.0/", "/Satoshi:27.0.0/", "/Satoshi:28.0.0/Knots:20250305/"] if kind == "btc" else ["/Bitcoin Cash Node:29.2.0(EB32.0)/", "/BCH Unlimited:2.1.0(EB32; AD12)/", "/Electron Cash:4.4.1/"]
    return [{"id": i, "addr": f"{random.randint(5, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}:8333",
             "network": "ipv4", "dir": "in" if i >= 10 else "out", "type": "inbound" if i >= 10 else "outbound-full-relay",
             "agent": random.choice(ag), "age": random.randint(60, 90000), "recv": random.randint(10000, 90000000),
             "sent": random.randint(10000, 60000000), "ping": random.random() * 0.3, "headers": 875000, "last_block": 0} for i in range(n)]


rep = {"version": "1.0.0", "generated": now, "last_pass": now - 95, "dry_run": False,
       "limits": {"per_pass": 20, "per_day": 200}, "bans_today": sum(per_day[datetime.datetime.now(datetime.timezone.utc).date().isoformat()].values()),
       "rules": {}, "per_day": per_day, "active_by_rule": by_rule, "events": events, "bans": sorted(bans, key=lambda b: -b["at"]),
       "firewall": {"enabled": True, "scope": "networks", "max_rules": 64, "error": "",
                    "rules": [[b["addr"], 8333 if b["node"] == "btc" else 8343] for b in bans if "/" in b["addr"]]},
       "allow": ["203.0.113.7", "46.4.0.0/16"], "history": history,
       "good": [[f"88.198.1.{i}", "btc", {"agent": "/Satoshi:28.1.0/", "last": now - 300, "since": now - 86400}] for i in range(8)],
       "nodes": [
           {"key": "btc", "kind": "btc", "name": "Bitcoin Core", "chain": "main", "p2p_port": 8333, "notes": [], "ok": True, "t": now - 95,
            "tip": 927114, "subversion": "/Satoshi:30.0.0/", "connections_in": 27, "connections_out": 10, "node_bans": 41, "peers": peers(37, "btc")},
           {"key": "bch", "kind": "bch", "name": "Bitcoin Cash Node", "chain": "main", "p2p_port": 8343, "notes": [], "ok": True, "t": now - 95,
            "tip": 927020, "subversion": "/Bitcoin Cash Node:29.2.0(EB32.0)/", "connections_in": 11, "connections_out": 8, "node_bans": 12, "peers": peers(19, "bch")}]}
json.dump(rep, open(out, "w"))
print(out)
