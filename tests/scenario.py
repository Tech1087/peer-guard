#!/usr/bin/env python3
"""Build two stand-in nodes (Bitcoin Core and Bitcoin Cash Node) whose peers
break every peer-guard rule, under /tmp/pgtest."""
import json, os, sys, time

R = sys.argv[1] if len(sys.argv) > 1 else "/tmp/pgtest"
now = int(time.time())
TIP = 875000


def peer(i, addr, agent, inbound, age, **kw):
    p = {"id": i, "addr": addr, "subver": agent, "inbound": inbound, "conntime": now - age,
         "bytesrecv": 400000, "bytessent": 300000, "relaytxes": True, "synced_headers": TIP, "synced_blocks": TIP,
         "pingtime": 0.08, "bytesrecv_per_msg": {"headers": 2000, "tx": 50000, "inv": 9000}}
    p.update(kw)
    return p


def core_peer(i, addr, agent, inbound, age, **kw):
    kw.setdefault("connection_type", "inbound" if inbound else "outbound-full-relay")
    kw.setdefault("last_block", now - 900 if not inbound else 0)
    kw.setdefault("last_transaction", now - 30)
    kw.setdefault("network", "onion" if ".onion" in addr else ("ipv6" if addr.startswith("[") else "ipv4"))
    return peer(i, addr, agent, inbound, age, **kw)


btc_peers = [
    core_peer(1, "88.198.1.10:8333", "/Satoshi:28.1.0/", False, 7200, bytesrecv_per_msg={"block": 900000, "headers": 3000}),
    core_peer(2, "88.198.1.11:8333", "/Satoshi:28.0.0/", False, 7200),
    core_peer(3, "88.198.1.12:8333", "/Satoshi:27.1.0/", False, 7200),
    core_peer(4, "88.198.1.13:8333", "/Satoshi:28.1.0/", False, 7200),
    core_peer(5, "88.198.1.14:8333", "/Satoshi:28.1.0/", False, 7200),
    core_peer(6, "77.1.1.1:8333", "/Satoshi:25.0.0/", False, 9000, synced_headers=TIP - 20, synced_blocks=TIP - 20,
              last_block=0, bytesrecv_per_msg={"headers": 100}),
    core_peer(10, "45.33.1.1:51234", "/Bitcoin Cash Node:29.2.0(EB32.0)/", True, 300),
    core_peer(11, "162.218.65.77:40000", "/Satoshi:27.0.0/", True, 120),
    core_peer(12, "51.15.2.2:40001", "/Satoshi:26.0.0/", True, 5 * 3600, last_block=0, last_transaction=0,
              bytesrecv=3000, bytessent=2000, bytesrecv_per_msg={"ping": 3000}),
    core_peer(13, "51.15.3.3:40002", "/Satoshi:27.0.0/", True, 2 * 3600, bytesrecv=20000, bytessent=900000),
    core_peer(14, "51.15.4.4:40003", "/bitcoinj:0.16.2/", True, 2 * 3600, bytesrecv=2000, bytessent=900000,
              last_transaction=0, bytesrecv_per_msg={}),
    core_peer(15, "192.168.1.50:40004", "/Satoshi:28.1.0/", True, 6 * 3600, last_transaction=0,
              bytesrecv_per_msg={}),
    core_peer(16, "abcdefghijklmnop.onion:8333", "/Satoshi:28.1.0/", True, 6 * 3600, last_transaction=0, bytesrecv_per_msg={}),
    core_peer(17, "99.1.1.1:8333", "/Satoshi:28.1.0/", False, 6 * 3600, connection_type="manual",
              synced_headers=TIP - 50, last_block=0),
    core_peer(18, "185.220.5.1:40005", "/Bitcoin SV:1.1.0/", True, 60),
    core_peer(19, "185.220.5.2:40006", "/Bitcoin SV:1.1.0/", True, 60),
    core_peer(20, "185.220.5.3:40007", "/Bitcoin SV:1.1.0/", True, 60),
    core_peer(21, "95.1.1.1:40008", "/Satoshi:28.1.0/", True, 30),
    core_peer(22, "[2a01:4f8:1:2::5]:8333", "/Satoshi:28.1.0/", True, 3 * 3600, bytesrecv=10000, bytessent=500000),
]

bch_peers = [
    peer(1, "46.4.1.1:8333", "/Bitcoin ABC:0.30.1(EB32.0; ecash)/", True, 300),
    peer(2, "46.4.2.2:8333", "/Bitcoin Cash Node:28.0.0(EB32.0)/", True, 300, banscore=100),
    peer(3, "62.1.1.1:41000", "/Bitcoin Cash Node:29.0.0(EB32.0)/", True, 2 * 3600, bytesrecv=8000, bytessent=600000),
    peer(4, "62.1.1.2:41001", "/Electron Cash:4.4.1/", True, 2 * 3600, bytesrecv=8000, bytessent=600000),
    peer(5, "88.99.1.1:8333", "/Bitcoin Cash Node:29.2.0(EB32.0)/", False, 7200, addnode=False),
    peer(6, "88.99.1.2:8333", "/BCH Unlimited:2.1.0(EB32; AD12)/", False, 7200, addnode=True, synced_headers=1),
]

nodes = {
    "btc": {"rpcport": 18501, "port": 8333, "subversion": "/Satoshi:28.1.0/", "peers": btc_peers, "log": []},
    "bch": {"rpcport": 18502, "port": 8343, "subversion": "/Bitcoin Cash Node:29.2.0(EB32.0)/", "peers": bch_peers,
            "log": [
                "2026-12-12T06:00:00Z Misbehaving: 37.9.9.9:8333 peer=12 (0 -> 100) reason: bad-header-diff BAN THRESHOLD EXCEEDED",
                "2026-12-12T06:01:00Z Misbehaving: 37.9.9.8:8333 peer=13 (0 -> 10) reason: unconnecting headers",
                "2026-12-12T06:02:00Z Misbehaving: 192.168.1.7:8333 peer=14 (0 -> 100) reason: x BAN THRESHOLD EXCEEDED",
                "2026-12-12T06:03:00Z UpdateTip: new best=0000 height=875000 version=0x20000000",
            ]},
}
for k, n in nodes.items():
    d = os.path.join(R, k)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "bitcoin.conf"), "w") as f:
        f.write(f"server=1\nrpcport={n['rpcport']}\nport={n['port']}\nprune=10000\n")
    with open(os.path.join(d, "debug.log"), "w") as f:
        f.write("\n".join(["2026-12-12T05:00:00Z startup"] * 50 + n["log"]) + "\n")
    with open(os.path.join(d, "mock.json"), "w") as f:
        json.dump({"kind": k, "subversion": n["subversion"], "tip": TIP, "peers": n["peers"], "banned": {},
                   "added": ["99.1.1.1:8333"] if k == "btc" else []}, f, indent=1)
print("ok")
