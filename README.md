# peer-guard

**Keep bad peers off your Bitcoin Core and Bitcoin Cash Node.**

peer-guard is a small watchman for a home or server node. Every five minutes it
looks at who your node is talking to, bans the peers that break a clear rule
(another chain's software on your port, surveillance ranges, peers that only
take, peers your own node flagged as misbehaving, connection floods), keeps a
record of every decision and why, and puts bans back if your node forgets them.
It can also block banned networks at the firewall (ufw), and it comes with a
desktop dashboard.

![peer-guard dashboard (sample data)](docs/dashboard.png)

- Works with **Bitcoin Core**, **Bitcoin Knots**, **Bitcoin Cash Node** and
  **BCH Unlimited**, on mainnet and the test networks. One machine can run
  several nodes; peer-guard watches all of them.
- Bans through **each node's own ban list** (`setban`), so a ban stops the
  peer both ways: it can't connect in and your node won't dial it.
- **Firewall blocks are opt-in.** Say no and peer-guard never touches your
  firewall. Say yes and it adds only its own tagged rules, through a tiny root
  helper that can do nothing else.
- **Dashboard is a local desktop app** (GTK 4), not a web page: no web server,
  no open port.
- Plain Python 3 standard library for the service. No pip, no daemons, no
  internet access of its own: it talks to your nodes over local RPC.

> **Tested on:** Ubuntu 24.04 desktop only, so far. It should work on other
> systemd-based Linux systems with Python 3.8+, and the installer warns and
> asks before installing anywhere else. Reports from other systems are welcome.

---

## Contents

1. [How it works](#how-it-works)
2. [The rules](#the-rules)
3. [Safety: what it never does](#safety-what-it-never-does)
4. [The firewall part (ufw, optional)](#the-firewall-part-ufw-optional)
5. [The dashboard](#the-dashboard)
6. [Install](#install)
7. [Configure](#configure)
8. [Run and use it](#run-and-use-it)
9. [Files it installs](#files-it-installs)
10. [Update and uninstall](#update-and-uninstall)
11. [Troubleshooting](#troubleshooting)
12. [Security notes](#security-notes)
13. [Background and credits](#background-and-credits)
14. [Support](#support)

---

## How it works

A systemd timer runs one **pass** every 5 minutes. The installer enables it, so
it starts with the system: the first pass runs 3 minutes after every boot or
restart (time for your nodes to come up), then every 5 minutes. A pass is short (a second or
two) and does this, for each node in `/etc/peer-guard/peer-guard.conf`:

1. **Reads the node over RPC**: `getnetworkinfo`, `getblockcount`,
   `getpeerinfo`, `listbanned`, `getaddednodeinfo`. It logs in with the node's
   own `.cookie` file (or `rpcuser`/`rpcpassword` from its `bitcoin.conf`),
   read fresh every pass, so a node restart that writes a new cookie is fine.
2. **Lets expired bans go** from its record. The node lifts them by itself.
3. **Puts back lost bans.** If the node's ban list no longer has a ban that
   peer-guard's record says is still running (a deleted `banlist.json`, a
   reinstall, a resync), it sets it again with the same end time. These don't
   count against the daily limit.
4. **Reads new lines of the node's `debug.log`** since the last pass, looking
   for the node's own *Misbehaving* verdicts.
5. **Checks every connected peer against the rules** (next section). A peer
   gets the first rule it breaks, in a fixed order of seriousness.
6. **Bans** through `setban ADDRESS add UNTIL absolute`, most serious first,
   within the safety limits (20 new bans a pass, 200 a day).
7. **Bans whole networks** when three or more addresses from one /24 (IPv6:
   /48) have been banned on that node within 30 days.
8. **Drops stuck outgoing peers** (disconnects, never bans) so the node dials
   fresh ones.
9. **Syncs the firewall** if you turned that part on: one ufw deny rule per
   banned network (or per ban), removed when the ban ends.
10. **Writes the record and a report** to `/var/lib/peer-guard`. The `status`
    command and the dashboard read the report.

Everything it does is logged to the journal (`journalctl -u peer-guard`) and
kept in the record for 30 days (`history_days`).

**Repeat offenders** get longer bans: each new ban of the same address on the
same node is 4 times longer than the last (`repeat_factor`), up to a year. A
listener's first ban is 1 day, the second 4 days, the third 16, then 64.

---

## The rules

| Rule | What it catches | First ban | Nodes |
|---|---|---|---|
| `misbehaving` | The node itself flagged the peer: *Misbehaving* lines in `debug.log` that reach the ban threshold, or a Bitcoin Cash Node ban score of 50+ | 7 days | both |
| `wrong_chain` | Another chain's software on your port: eCash, BSV, Lotus on Bitcoin Cash; Bitcoin Cash, BSV, eCash and friends on Bitcoin | 30 days | both |
| `watch_subnet` | An address from a watched range that connects. By default the LinkingLion ranges (see [Background](#background-and-credits)) | 1 year | both |
| `conn_flood` | An address ufw's rate limit stopped on a node port (6+ connections in 30 s). Needs the firewall part | 1 day | both |
| `churn` | One address opening 6 or more separate incoming connections within an hour | 1 day | both |
| `silent` | An incoming peer connected 4+ hours that never sent one header, block or transaction | 1 day | Bitcoin Core / Knots |
| `listener` | An incoming peer connected 1+ hour that sent under 50 KB while taking 10 times more (it asked for transactions and gave nothing back) | 1 day | both |
| `subnet` | 3 or more banned addresses in one /24 (IPv6 /48) within 30 days: the whole network | 30 days | both |
| `stale_out` | An automatic outgoing peer stuck 6+ blocks behind (Bitcoin Cash: 12+) for an hour with no block from it: **disconnected, not banned** | none | both |

More about each:

- **misbehaving.** Your node already drops peers that send invalid headers or
  blocks, but it forgets them when it restarts. peer-guard makes the ban
  stick. On Bitcoin Cash Node it also reads `banscore` from `getpeerinfo`.
  Bitcoin Core no longer keeps ban scores and doesn't log a dropped peer's
  address unless you run it with `-logips=1`, so on Core this rule mostly
  works through the log when `logips` is on; the other rules cover the rest.
- **wrong_chain.** Bitcoin Cash shares its network magic with BSV and eCash,
  so their nodes do connect to a Bitcoin Cash Node and waste slots.
  Recognized by the user agent (`/Bitcoin ABC:.../`, `/Bitcoin SV:.../`, ...).
- **watch_subnet.** Only an address that actually connects is banned, never a
  whole range up front. Add your own ranges under `[watch] extra`.
- **conn_flood.** With the firewall part on, ufw's `limit` action drops an
  address that opens more than 6 connections in 30 seconds and logs
  `[UFW LIMIT BLOCK]`. The firewall's block lasts seconds; peer-guard turns it
  into a day's ban.
- **churn.** peer-guard sees peers every 5 minutes, so it counts distinct
  connection IDs per address over the last hour.
- **silent.** Uses Core's `last_block`, `last_transaction` and the headers
  byte counter. Bitcoin Cash Node doesn't report the fields this needs, and
  its silent incoming peers are usually light wallets and indexers.
- **listener.** Catches crawlers and spies that sit on a connection to
  collect what you relay. Peers that asked for no transactions
  (`relaytxes = false`) are left alone.
- **Light wallets** (bitcoinj, Electrum, Electron Cash, Neutrino, ...) are
  never banned by `silent` or `listener` (`light_wallets_ok = yes`). Set it
  to `no` if you don't want to serve them.
- **subnet.** A network you unban yourself is never banned again by this
  rule; an address you unban no longer counts toward it.
- **stale_out.** At most 2 a pass, and never when that would leave fewer than
  4 outgoing peers. A peer whose header count is `-1` is not counted as behind:
  the node only fills that in after the peer announces a block.

Peers that **delivered blocks** to you lately ("good peers") are exempt from
every rule except `misbehaving` and `wrong_chain`.

Every rule can be turned off in `[rules]`, and every threshold changed in
`[tuning]` ([Configure](#configure)).

---

## Safety: what it never does

peer-guard never bans:

- **your own networks**: every network on this machine's interfaces, read with
  `ip -j addr`, and all private, loopback, link-local and CGNAT ranges;
- **Tor, I2P and CJDNS peers**: they have no address to ban;
- **peers you added yourself** (`addnode`, `connection_type = manual`) or
  gave `noban` permission (`whitelist=` / `whitebind=`);
- **anything on the allow list**: `[never_ban]` in the settings, or
  `peer-guard allow ADDRESS`.

And it limits itself:

- at most **20 new bans a pass** and **200 a day** (re-applied bans don't
  count); the rest wait for the next pass;
- **observe mode** (`dry_run = yes`, or `--observe` at install) logs what it
  would do and changes nothing;
- the installer always shows a **trial pass** (what it would ban right now)
  before it starts anything;
- it never edits your node's `bitcoin.conf`, never restarts your node, and
  never opens a firewall port.

---

## The firewall part (ufw, optional)

The installer asks whether to use ufw. **No** is a fine answer: every ban
still works through the node's own ban list.

With **yes**, three things happen:

1. **Banned networks become firewall blocks.** Each active whole-network ban
   (a /24 from the `subnet` rule, or one you banned by hand) becomes a ufw
   rule `deny tcp from NETWORK to any port NODE_PORT`, inserted at the top so
   it wins over any allow or limit rule, tagged with the comment `peer-guard`.
   Their connections never reach your node. When the ban ends or you lift it,
   the rule goes too. With `scope = all` every ban becomes a block, not just
   networks. At most 64 blocks (`max_rules`).
2. **Open node ports get a rate limit.** If a node port is open to everyone in
   ufw (`ALLOW Anywhere`), the installer changes that rule to
   `LIMIT` (6 connections in 30 seconds per address), which feeds the
   `conn_flood` rule. A port that isn't open stays closed: **peer-guard never
   opens a port.** The change is recorded in `/etc/peer-guard/ufw-changes.json`
   and undone when you turn the firewall part off or uninstall.
3. **A root helper** is installed: `/usr/local/sbin/peer-guard-fw`. peer-guard
   itself runs as an ordinary account, and the helper is the only thing it may
   run as root (`/etc/sudoers.d/peer-guard` allows exactly that file). The
   helper checks every argument itself: only public networks (IPv4 /16 to /32,
   IPv6 /32 to /128), only the node ports listed in the root-owned
   `/etc/peer-guard/firewall.conf`, only its own tagged rules, and no more than
   `max_rules`.

**If ufw is installed but off**, the installer shows a plan that turns it on
without cutting anything off, and asks first (default: no):

- SSH stays open from anywhere (so you can't lock yourself out);
- each listening node port is open from anywhere, rate-limited;
- everything else that's listening now is allowed from your LAN only;
- then `default deny incoming`, `default allow outgoing`, `enable`.

Say no and the firewall part is simply skipped; turn ufw on yourself later and
run `sudo /opt/peer-guard/install.sh --ufw`.

**IPv6** blocks need `IPV6=yes` in `/etc/default/ufw` (the Ubuntu default).

**Docker:** ports published by Docker bypass ufw. If your node runs in a
container with a published P2P port, the node's ban list still works but the
firewall blocks won't.

Turn the firewall part on or off at any time:

```bash
sudo /opt/peer-guard/install.sh --ufw                # on (asks networks or all)
sudo /opt/peer-guard/install.sh --ufw --scope all    # on, every ban becomes a block
sudo /opt/peer-guard/install.sh --no-ufw             # off: removes its rules, the helper, the sudoers entry
```

---

## The dashboard

A desktop window, made with GTK 4, that reads peer-guard's report and refreshes
itself every 10 seconds. Open it from your applications menu ("peer-guard") or
run `peer-guard-dash`.

- **Bans per day** for the last 14 days.
- **Now**: active bans, connected peers, bans today against the daily limit,
  and firewall blocks against `max_rules`.
- **Nodes**: each node's software, tip, incoming and outgoing peers, bans, and
  a 24-hour peer sparkline. A node that isn't answering shows in orange.
- **Peers and bans**: incoming (teal) and outgoing (orange) peers over 48
  hours, with each ban as a tick along the bottom.
- **Active bans by rule**.
- **Tabs**: active bans (with Unban), connected peers (with Ban and Allow),
  every decision, firewall blocks, and the allow list with the good peers.
- **The bar at the bottom** bans, unbans or allows any address or network, on
  one node or all of them, for the number of days you pick.

Viewing needs no special rights. **Changes ask for your password** through
your desktop's normal prompt (polkit, `pkexec`); it's remembered for a few
minutes. The window itself never runs as root and opens no network port.

It needs `python3-gi`, `python3-gi-cairo` and `gir1.2-gtk-4.0`, which Ubuntu
24.04 desktop mostly has already; the installer offers to add what's missing.
On a server without a desktop, skip it (`--no-dashboard`): `peer-guard status`
and `peer-guard peers` show the same in a terminal.

---

## Install

### Before you start

- A **running** Bitcoin Core, Bitcoin Knots, Bitcoin Cash Node or BCH Unlimited
  on this machine, with its RPC server on (the default for `bitcoind`; for
  `bitcoin-qt` add `server=1` to `bitcoin.conf`).
- `sudo` rights.
- Ubuntu 24.04 is the tested system (see the note at the top).

### Get it and run the installer

Download `install-peer-guard.sh` from the
[latest release](https://github.com/Tech1087/peer-guard/releases/latest) and
run it:

```bash
curl -LO https://github.com/Tech1087/peer-guard/releases/latest/download/install-peer-guard.sh
sudo bash install-peer-guard.sh
```

It's one file with everything packed in, and it checks each file's SHA-256
before installing. Or from a clone of this repository:

```bash
git clone https://github.com/Tech1087/peer-guard.git
cd peer-guard
sudo bash install.sh
```

It walks through these steps and tells you what it did at each one:

1. **Checks the files** against their SHA-256 sums. Nothing is installed if
   one doesn't match.
2. **Checks the machine**: systemd, Python 3.8+, and whether it's Ubuntu 24.04
   (anything else: a warning and a question).
3. **Finds your nodes.** It looks for running `bitcoind`/`bitcoin-qt`
   processes, reads each one's `-datadir`, `-conf` and `bitcoin.conf` (ports,
   chain, cookie), asks it over RPC what it is, and lists what it found:
   ```
   ✓ btc: Bitcoin Core /Satoshi:28.1.0/ (main), data in /home/alice/.bitcoin, P2P port 8333 (listening), runs as alice
   ✓ bch: Bitcoin Cash Node /Bitcoin Cash Node:29.2.0(EB32.0)/ (main), data in /home/alice/.bitcoin-cash, P2P port 8343 (listening), runs as alice
   ```
   Software it doesn't support (eCash, BSV) is skipped with a note.
4. **Asks** about the firewall part and the dashboard, and picks the account to
   run as: the nodes' owner (it can read their cookies), or root if the nodes
   run as different accounts.
5. **Installs** the program to `/opt/peer-guard`, the `peer-guard` command, the
   settings file and the record folder.
6. **Sets up the firewall part**, or removes it if you said no.
7. **Installs the service and the timer.** Without the firewall part the
   service runs in a tight systemd sandbox (read-only system, no new
   privileges, write access only to `/var/lib/peer-guard`).
8. **Installs the dashboard**, if you asked for it.
9. **Shows a trial pass** (what it would ban right now; nothing is changed),
   then asks to start. Started, it also starts on every boot from then on.
10. **Cleans up**: its temporary folder, and the installer file itself (the
    same script stays at `/opt/peer-guard/install.sh`; `--keep-installer`
    keeps the downloaded file).

### Installer options

| Option | What it does |
|---|---|
| `--ufw` / `--no-ufw` | Firewall part on or off, without asking. `--no-ufw` also removes it if it was on |
| `--scope networks\|all` | Which bans become firewall blocks (default `networks`) |
| `--dashboard` / `--no-dashboard` | Install or remove the dashboard |
| `--observe` | Observe mode: log what it would ban, change nothing |
| `--active` | Leave observe mode |
| `--user NAME` | Run as this account |
| `--yes` | Take the defaults, ask nothing (firewall: off unless `--ufw`) |
| `--keep-installer` | Don't delete the downloaded installer |
| `--uninstall [--purge]` | Remove peer-guard ([below](#update-and-uninstall)) |

A node in an unusual place that the search doesn't find (a data folder given
only in a systemd unit, say) can be pointed at:

```bash
sudo PEER_GUARD_DATADIRS=/srv/bitcoin bash install-peer-guard.sh
```

Running the installer again is safe: it keeps your settings and record, adds
any newly found node, and applies the options you give it.

---

## Configure

Everything lives in **`/etc/peer-guard/peer-guard.conf`**. Edit it with
`sudo nano /etc/peer-guard/peer-guard.conf`; changes apply on the next pass,
or at once with `sudo systemctl start peer-guard`. `peer-guard rules` shows
the settings in effect.

```ini
[peer-guard]
user = alice                  # the account it runs as (set by the installer)
dry_run = no                  # yes = observe only
max_new_bans_per_pass = 20
max_new_bans_per_day = 200
history_days = 30             # how long decisions are kept
light_wallets_ok = yes        # never ban light wallets for silent/listener

[firewall]
enabled = no                  # change with the installer: --ufw / --no-ufw
scope = networks              # networks | all
max_rules = 64

[rules]
misbehaving = yes             # any rule: yes | no
wrong_chain = yes
watch_subnet = yes
conn_flood = yes
churn = yes
silent = yes
listener = yes
subnet = yes
stale_out = yes

[tuning]                      # every threshold, defaults shown in the file

[never_ban]
addresses = 203.0.113.7, 198.51.100.0/24

[watch]
# linkinglion = 162.218.65.0/24 209.222.252.0/24 91.198.115.0/24 2604:d500::/32
extra =

[node:btc]
kind = btc                    # btc (Core, Knots) or bch (BCHN, BCH Unlimited)
name = Bitcoin Core
datadir = /home/alice/.bitcoin
conf = /home/alice/.bitcoin/bitcoin.conf
chain = main
```

Use the installer (`--ufw`, `--no-ufw`) rather than editing `[firewall]
enabled` by hand: turning it on needs the helper and sudoers entry the
installer sets up.

### Tuning

| Key | Default | Meaning |
|---|---|---|
| `silent_hours` | 4 | hours an incoming peer may send nothing useful |
| `listener_min_hours` | 1 | how long before the listener rule looks at a peer |
| `listener_max_recv_kb` | 50 | a listener sent us less than this |
| `listener_ratio` | 10 | ... while taking this many times more |
| `churn_connections` | 6 | separate connections from one address ... |
| `churn_window_minutes` | 60 | ... within this window |
| `conn_flood_hits` | 1 | ufw rate-limit hits that earn a ban |
| `subnet_threshold` | 3 | banned addresses in one network before it goes |
| `subnet_window_days` | 30 | ... counted over this many days |
| `subnet_prefix_v4` / `_v6` | 24 / 48 | the size of "one network" |
| `bch_banscore` | 50 | Bitcoin Cash Node ban score that counts as misbehaving |
| `stale_blocks_btc` / `_bch` | 6 / 12 | blocks behind before an outgoing peer is stuck |
| `stale_minutes` | 60 | ... for this long |
| `stale_max_per_pass` | 2 | drops a pass |
| `stale_min_outbound` | 4 | never go below this many outgoing peers |
| `repeat_factor` | 4 | each repeat ban this many times longer |
| `max_ban_days` | 365 | the longest ban |

### Node sections

The installer writes one `[node:KEY]` per node it finds. peer-guard reads the
node's own `bitcoin.conf` for everything else (RPC port, `rpcbind`, P2P
`port`, cookie location, `debuglogfile`, the chain's subfolder), so usually
`kind`, `datadir` and `chain` are all it needs. To override:

```ini
[node:bch]
kind = bch
datadir = /home/alice/.bitcoin-cash
chain = main
rpc_url = http://127.0.0.1:8342/     # if it isn't found on its own
rpc_cookie = /path/to/.cookie         # or:
rpc_user = me
rpc_password = secret
p2p_port = 8343
debug_log = /home/alice/.bitcoin-cash/debug.log   # or: none
```

The account peer-guard runs as must be able to read the cookie (or the conf
with the password) and `debug.log`. Recent Bitcoin Core writes the cookie
readable by its owner only, which is why peer-guard runs as the nodes' owner.

A node **in a container** or on another machine works as long as its RPC is
reachable: give `rpc_url`, `rpc_user`/`rpc_password` and `p2p_port`, and
`debug_log = none` if its log isn't on this machine.

---

## Run and use it

peer-guard runs by itself every 5 minutes. To see and steer it:

```bash
peer-guard status                 # nodes, active bans, latest decisions
peer-guard status --limit 500     # every active ban
peer-guard peers                  # who is connected (as of the last pass)
peer-guard rules                  # rules on or off, tuning in effect
peer-guard firewall               # firewall blocks (when that part is on)
peer-guard-dash                   # the dashboard

sudo peer-guard run --dry-run -v  # what a pass would do now, with reasons for skips
sudo peer-guard run               # a pass now (or: sudo systemctl start peer-guard)

sudo peer-guard ban 1.2.3.4 --days 30 --reason "spam"        # on every node
sudo peer-guard ban 1.2.3.0/24 --node bch --days 7            # one node, a network
sudo peer-guard unban 1.2.3.4                                 # lift it (everywhere)
sudo peer-guard unban all                                     # lift every ban peer-guard set
sudo peer-guard allow 203.0.113.7                             # never ban it; lifts bans covering it
sudo peer-guard disallow 203.0.113.7                          # take it off the allow list

sudo peer-guard doctor            # can it reach the nodes, logs, firewall, timer?
sudo peer-guard detect            # what nodes are running here

sudo peer-guard export bans.json  # active bans and the allow list ...
sudo peer-guard import bans.json  # ... into another machine running peer-guard
```

The account peer-guard runs as can use the changing commands without `sudo`;
anyone else needs `sudo` (peer-guard then switches to its own account, so its
files keep one owner).

**The log:**

```bash
journalctl -u peer-guard -n 50            # the latest passes
journalctl -u peer-guard -f               # follow along
journalctl -u peer-guard --since today | grep BAN
```

A pass prints one line per action and a summary:

```
BAN 45.33.1.1 on btc for 30 d (wrong_chain): another chain's software: /Bitcoin Cash Node:29.2.0(EB32.0)/
BAN 185.220.5.0/24 on btc for 30 d (subnet): 3 banned addresses in it: 185.220.5.1, 185.220.5.2, 185.220.5.3
firewall: blocked 185.220.5.0/24 on port 8333
DROP outgoing 77.1.1.1:8333 on btc: 20 blocks behind for 60 min (not banned)
done: 2 banned, 0 put back, 1 dropped, 0 expired, 14 active
```

---

## Files it installs

| Path | What |
|---|---|
| `/opt/peer-guard/` | the program, this README, and `install.sh` for later changes |
| `/usr/local/bin/peer-guard` | the command (a link into `/opt/peer-guard/src`) |
| `/usr/local/bin/peer-guard-dash` | the dashboard (if installed) |
| `/etc/peer-guard/peer-guard.conf` | your settings |
| `/etc/peer-guard/firewall.conf` | the ports and limit the firewall helper allows (root-owned; firewall part only) |
| `/etc/peer-guard/ufw-changes.json` | ports it rate-limited, so they can be put back (firewall part only) |
| `/var/lib/peer-guard/record.json` | active bans, repeat offenders, allow list, decisions |
| `/var/lib/peer-guard/state.json` | tracking between passes (log positions, churn, stuck peers) |
| `/var/lib/peer-guard/report.json` | what `status` and the dashboard read (readable by everyone on the machine) |
| `/etc/systemd/system/peer-guard.service`, `.timer` | the service and its 5-minute timer (enabled, so it starts with the system) |
| `/usr/local/sbin/peer-guard-fw` | the root firewall helper (firewall part only) |
| `/etc/sudoers.d/peer-guard` | lets peer-guard's account run that helper, nothing else (firewall part only) |
| `/usr/share/applications/peer-guard.desktop`, icon, polkit policy | the dashboard's menu entry and password prompt (dashboard only) |

---

## Update and uninstall

**Update:** run the newer installer. It keeps your settings and record.

```bash
sudo bash install-peer-guard.sh
```

**Uninstall:**

```bash
sudo /opt/peer-guard/install.sh --uninstall           # keeps settings and record
sudo /opt/peer-guard/install.sh --uninstall --purge   # removes them too
```

It asks whether to lift the bans peer-guard set on your nodes (otherwise they
run out on their own), removes its firewall rules and puts rate-limited ports
back as they were, and removes everything in the table above. ufw itself stays
on if it was on.

---

## Troubleshooting

**"no running Bitcoin Core or Bitcoin Cash Node found".** The node must be
running, with RPC on. `bitcoin-qt` needs `server=1`. For a data folder the
search can't see, use `PEER_GUARD_DATADIRS=/path` ([Install](#installer-options)).

**A node shows "not answering".** `sudo peer-guard doctor` says why. The usual
causes: the node was restarting (it clears on the next pass), the cookie isn't
readable by peer-guard's account, or `rpcport`/`rpcbind` changed. Set
`rpc_url` in the node's section if needed.

**"debug.log not readable".** The `misbehaving` rule can't see the node's
verdicts. Make sure peer-guard runs as the node's owner (`user =` in
`[peer-guard]`, then `sudo /opt/peer-guard/install.sh`).

**It banned something it shouldn't have.**
`sudo peer-guard allow ADDRESS` lifts the ban and keeps it from happening
again. Then turn off or tune the rule that did it: `peer-guard status` shows
which rule it was.

**"limit reached".** More than 20 new bans were due in one pass (common on the
first pass of a busy node). The rest follow on the next passes.

**Firewall: "ufw isn't active".** Someone turned ufw off. The node bans still
work; blocks resume when ufw is back on.

**The dashboard says "no report".** peer-guard hasn't finished a pass yet, or
isn't running: `systemctl status peer-guard.timer`.

**The dashboard's buttons do nothing.** Changes go through `pkexec`. Without a
desktop password prompt (some minimal desktops, SSH with X forwarding) they
can't ask; use the terminal commands instead.

---

## Security notes

- **What runs as root:** only the installer, and, with the firewall part, the
  helper `/usr/local/sbin/peer-guard-fw` through one sudoers line. The service
  runs as the nodes' owner (or root only when the nodes run as different
  accounts and nothing else can read both cookies).
- **The helper** takes no free-form input: it validates the network and port
  itself and only ever adds or removes ufw rules tagged `peer-guard` on the
  node ports in a root-owned file. It never opens anything.
- **Without the firewall part** the service runs in a strict systemd sandbox:
  read-only system, `NoNewPrivileges`, no capabilities, write access only to
  `/var/lib/peer-guard`.
- **Network:** peer-guard talks only to your nodes' RPC (local by default) and
  never through a proxy. It doesn't reach the internet, and the dashboard opens
  no port.
- **The report** (`report.json`) is readable by every account on the machine,
  so the dashboard works without rights. It holds peer addresses, which any
  local account can already see with `ss`. The record and state files are
  readable by peer-guard's account only.
- **Installers are checked**: the one-file installer carries the SHA-256 of
  every file it installs and refuses to install if one differs.

---

## Background and credits

- **LinkingLion** is an entity that opens connections to many Bitcoin nodes,
  apparently to work out where transactions first appear, which can link
  transactions to IP addresses. 0xB10C documented it; see the
  [one-year update on LinkingLion](https://b10c.me/blog/013-one-year-update-on-linkinglion/),
  which links the original write-up. The default watched ranges come from that work. Some ranges have gone quiet
  since; keeping them watched costs nothing.
- peer-guard started as part of a home solo-mining setup running Bitcoin Core
  and Bitcoin Cash Node side by side, and was split out to stand on its own.

## Support

peer-guard is free and always will be. If it keeps your node cleaner and you'd
like to support its development, donations in bitcoin are welcome:

**BTC:** `bc1q8t24zyc6rxspszjxnkkez80r5w4mztxhx49m9tvdglzfhejg69rsn4c4qe`

Bug reports, test results from systems other than Ubuntu 24.04, and pull
requests help just as much: please open an
[issue](https://github.com/Tech1087/peer-guard/issues).

## Development

```bash
bash build.sh        # refresh SHA256SUMS and build dist/install-peer-guard.sh
```

`tests/` has stand-in nodes (`mocknode.py`, `scenario.py`) whose peers break
every rule, and `demo_report.py`, which makes a report full of made-up data
for looking at the dashboard.

## License

MIT, see [LICENSE](LICENSE).
