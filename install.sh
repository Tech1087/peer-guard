#!/usr/bin/env bash
# peer-guard installer: install, reconfigure or remove peer-guard.
#
#   sudo bash install-peer-guard.sh                 install (asks about ufw and the dashboard)
#        --ufw | --no-ufw          firewall blocks on or off, without asking
#        --scope networks|all      which bans become firewall blocks (default: networks)
#        --dashboard | --no-dashboard
#        --observe | --active      observe only (log, change nothing) or act (default)
#        --user NAME               run peer-guard as NAME (default: the nodes' owner)
#        --yes                     take the defaults, ask nothing
#        --keep-installer          don't delete this file after a good install
#   sudo bash install-peer-guard.sh --uninstall [--purge]
#
# After the first install the same script lives at /opt/peer-guard/install.sh,
# so later changes are e.g.: sudo /opt/peer-guard/install.sh --ufw
#
# Every file is checked by SHA-256 before anything is installed. The temporary
# folder is removed at the end, and so is this file after a good install.
set -Eeuo pipefail
# shellcheck disable=SC2154
trap 'rc=$?; printf "\n  ✗ stopped at line %s (exit %s): %s\n" "$LINENO" "$rc" "$BASH_COMMAND" >&2; exit "$rc"' ERR

PREFIX=/opt/peer-guard
ETC=/etc/peer-guard
STATE=/var/lib/peer-guard
HELPER=/usr/local/sbin/peer-guard-fw
SUDOERS=/etc/sudoers.d/peer-guard
UNIT_DIR=/etc/systemd/system
FILES="src/peer-guard.py src/peer-guard-fw src/peer-guard-dash.py systemd/peer-guard.service.in systemd/peer-guard.timer assets/peer-guard.desktop assets/peer-guard.svg assets/io.github.peerguard.policy README.md LICENSE"

c_ok=$'\e[32m'; c_warn=$'\e[33m'; c_bad=$'\e[31m'; c_off=$'\e[0m'
[[ -t 1 ]] || { c_ok=""; c_warn=""; c_bad=""; c_off=""; }
info() { printf '\n%s\n' "$*"; }
ok()   { printf '  %s✓%s %s\n' "$c_ok" "$c_off" "$*"; }
warn() { printf '  %s!%s %s\n' "$c_warn" "$c_off" "$*"; }
die()  { printf '  %s✗%s %s (line %s)\n' "$c_bad" "$c_off" "$1" "${BASH_LINENO[0]}" >&2; exit 1; }

# ── options ─────────────────────────────────────────────────────────────────
ORIG_ARGS=("$@")
UFW_CHOICE=""; SCOPE=""; DASH_CHOICE=""; MODE_CHOICE=""; SVC_USER=""; YES=0; KEEP=0; UNINSTALL=0; PURGE=0
while (( $# )); do
  case "$1" in
    --ufw) UFW_CHOICE=yes ;;
    --no-ufw) UFW_CHOICE=no ;;
    --scope) shift; SCOPE="${1:-}"; [[ "$SCOPE" == networks || "$SCOPE" == all ]] || die "--scope takes networks or all" ;;
    --dashboard) DASH_CHOICE=yes ;;
    --no-dashboard) DASH_CHOICE=no ;;
    --observe) MODE_CHOICE=yes ;;
    --active) MODE_CHOICE=no ;;
    --user) shift; SVC_USER="${1:-}"; [[ -n "$SVC_USER" ]] || die "--user takes an account name" ;;
    --yes|-y) YES=1 ;;
    --keep-installer) KEEP=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (--help lists them)" ;;
  esac
  shift
done

SELF="$(readlink -f "$0")"
if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null || die "run this as root"
  exec sudo bash "$SELF" "${ORIG_ARGS[@]}"
fi

ask() {  # ask "question" default(y|n) -> 0 for yes
  local q="$1" d="$2" a
  if (( YES )) || [[ ! -t 0 ]]; then [[ "$d" == y ]]; return; fi
  local hint="[y/N]"; [[ "$d" == y ]] && hint="[Y/n]"
  read -r -p "  $q $hint " a || a=""
  a="${a:-$d}"
  [[ "${a,,}" == y || "${a,,}" == yes ]]
}

# ── unpack and verify ───────────────────────────────────────────────────────
TMP="$(mktemp -d /tmp/peer-guard-install.XXXXXX)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

MARK="$(awk '/^__PEER_GUARD_PAYLOAD__$/ { print NR; exit }' "$SELF")"
if [[ -n "$MARK" ]]; then
  BUNDLE=1
  SRC="$TMP/src-tree"
  mkdir -p "$SRC"
  tail -n "+$((MARK + 1))" "$SELF" | base64 -d | tar -xz -C "$SRC" || die "the payload in this file is damaged; download it again"
  head -n "$((MARK - 1))" "$SELF" > "$SRC/install.sh"
  cat > "$SRC/SHA256SUMS" <<'PEER_GUARD_SUMS'
@SUMS@
PEER_GUARD_SUMS
else
  BUNDLE=0
  SRC="$(dirname "$SELF")"
  [[ -f "$SRC/src/peer-guard.py" ]] || die "no payload in this file and no src/ folder next to it"
fi

if (( ! UNINSTALL )); then
  info "1. Checking the files"
  [[ -f "$SRC/SHA256SUMS" ]] || die "SHA256SUMS is missing"
  for f in $FILES; do
    awk -v f="$f" '$2 == f { found = 1 } END { exit !found }' "$SRC/SHA256SUMS" || die "SHA256SUMS has no line for $f"
  done
  (cd "$SRC" && sha256sum --strict --quiet -c SHA256SUMS) || die "a file doesn't match its SHA-256 sum; nothing was installed"
  ok "all $(wc -l < "$SRC/SHA256SUMS") files match their SHA-256 sums"
fi
VERSION="$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$SRC/src/peer-guard.py")"
PG="$SRC/src/peer-guard.py"

put() {  # put SRC DST MODE [OWNER]
  local s="$1" d="$2" m="$3" o="${4:-root}"
  [[ "$(readlink -f "$s")" == "$(readlink -f "$d" 2>/dev/null || true)" ]] && { chmod "$m" "$d"; return; }
  install -D -o "$o" -g "$(id -gn "$o")" -m "$m" "$s" "$d"
}

# ── uninstall ───────────────────────────────────────────────────────────────
remove_firewall_part() {
  if [[ -x "$HELPER" ]] && command -v ufw >/dev/null; then
    "$HELPER" clear 2>/dev/null || true
  fi
  if [[ -f "$ETC/ufw-changes.json" ]]; then
    python3 -I "$PG" ufw-revert || warn "couldn't put the rate-limited ports back; check: sudo ufw status"
  fi
  rm -f "$HELPER" "$SUDOERS" "$ETC/firewall.conf"
}

remove_dashboard() {
  rm -f /usr/share/applications/peer-guard.desktop /usr/share/icons/hicolor/scalable/apps/peer-guard.svg \
        /usr/share/polkit-1/actions/io.github.peerguard.policy /usr/local/bin/peer-guard-dash
  command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications 2>/dev/null || true
}

if (( UNINSTALL )); then
  info "Removing peer-guard"
  if [[ -x "$PREFIX/src/peer-guard.py" && -f "$ETC/peer-guard.conf" ]]; then
    if ask "Lift the bans peer-guard set on your nodes too? (No: they run out on their own)" n; then
      python3 -I "$PREFIX/src/peer-guard.py" unban all || warn "couldn't lift every ban; the rest run out on their own"
    fi
  fi
  systemctl disable --now peer-guard.timer >/dev/null 2>&1 || true
  systemctl stop peer-guard.service >/dev/null 2>&1 || true
  rm -f "$UNIT_DIR/peer-guard.service" "$UNIT_DIR/peer-guard.timer"
  systemctl daemon-reload
  ok "timer and service removed"
  [[ -x "$PREFIX/src/peer-guard.py" ]] && PG="$PREFIX/src/peer-guard.py"
  remove_firewall_part
  ok "firewall helper removed (its blocks too; ports it rate-limited are back as they were)"
  remove_dashboard
  rm -f /usr/local/bin/peer-guard
  rm -rf "$PREFIX"
  ok "program files removed"
  if (( PURGE )); then
    rm -rf "$ETC" "$STATE"
    ok "settings ($ETC) and record ($STATE) removed"
  else
    rm -f "$ETC/ufw-changes.json"
    ok "kept your settings ($ETC) and record ($STATE); --purge removes them"
  fi
  info "peer-guard is gone. ufw itself stays as it is (sudo ufw status)."
  exit 0
fi

# ── 2. this machine ─────────────────────────────────────────────────────────
info "2. This machine"
for c in systemctl python3 sudo awk sha256sum tar base64; do command -v "$c" >/dev/null || die "$c is missing"; done
command -v ip >/dev/null || warn "the ip command (iproute2) is missing: private ranges are still never banned, but install iproute2 so this machine's own public networks are protected too"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || die "peer-guard needs Python 3.8 or newer"
OS_ID=""; OS_VER=""
if [[ -r /etc/os-release ]]; then
  OS_ID="$(. /etc/os-release && echo "${ID:-}")"
  OS_VER="$(. /etc/os-release && echo "${VERSION_ID:-}")"
fi
if [[ "$OS_ID" == ubuntu && "$OS_VER" == 24.04 ]]; then
  ok "Ubuntu 24.04 (the tested system)"
else
  warn "${OS_ID:-unknown} ${OS_VER}: peer-guard has only been tested on Ubuntu 24.04. It needs systemd, Python 3.8+, and ufw for the firewall part."
  ask "Install anyway?" y || die "stopped at your request; nothing was installed"
fi
ok "Python $(python3 -c 'import platform; print(platform.python_version())'), peer-guard $VERSION"

# ── 3. find the nodes ───────────────────────────────────────────────────────
info "3. Looking for Bitcoin Core and Bitcoin Cash Node"
python3 -I "$PG" detect --json > "$TMP/nodes.json" || die "node detection failed"
python3 -I - "$TMP/nodes.json" > "$TMP/nodes.txt" <<'PY'
import json, sys
nodes = json.load(open(sys.argv[1]))
for n in nodes:
    if n.get("kind"):
        print(f"OK {n['key']}|{n['software']} {n['subversion']} ({n['chain']})|{n['datadir']}|{n['p2p_port']}|"
              f"{'listening' if n['listening'] else 'not listening'}|{n['user']}")
    else:
        print(f"SKIP {n['datadir']}|{n['error']}")
PY
found=0
while IFS= read -r line; do
  if [[ "$line" == OK* ]]; then
    IFS='|' read -r key sw dd port lis user <<<"${line#OK }"
    ok "$key: $sw, data in $dd, P2P port $port ($lis), runs as $user"
    found=$((found + 1))
  elif [[ -n "$line" ]]; then
    IFS='|' read -r dd err <<<"${line#SKIP }"
    warn "skipped $dd: $err"
  fi
done < "$TMP/nodes.txt"
have_conf_nodes=0
[[ -f "$ETC/peer-guard.conf" ]] && have_conf_nodes="$(awk '/^\[node:/ { n++ } END { print n + 0 }' "$ETC/peer-guard.conf")"
if (( found == 0 && have_conf_nodes == 0 )); then
  die "no running Bitcoin Core or Bitcoin Cash Node found. Start your node and run this again. A node in another data folder: PEER_GUARD_DATADIRS=/path/to/datadir sudo -E bash $0"
fi
(( found == 0 )) && warn "no node answering right now; keeping the $have_conf_nodes already in $ETC/peer-guard.conf"

# ── 4. choices ──────────────────────────────────────────────────────────────
info "4. Settings"
users="$(awk -F'|' '/^OK /{ print $6 }' "$TMP/nodes.txt" | sort -u)"
if [[ -z "$SVC_USER" ]]; then
  if [[ -f "$ETC/peer-guard.conf" ]]; then
    SVC_USER="$(awk -F'=' '/^\[peer-guard\]/{s=1; next} /^\[/{s=0} s && $1 ~ /^[ \t]*user[ \t]*$/ { gsub(/[ \t]/, "", $2); print $2 }' "$ETC/peer-guard.conf")"
  fi
  if [[ -z "$SVC_USER" ]]; then
    if [[ "$(wc -w <<<"$users")" == 1 ]]; then SVC_USER="$users"; else SVC_USER=root; fi
  fi
fi
id "$SVC_USER" >/dev/null 2>&1 || die "account $SVC_USER doesn't exist"
if [[ "$SVC_USER" == root && "$(wc -w <<<"$users")" -gt 1 ]]; then
  warn "the nodes run as different accounts ($(tr '\n' ' ' <<<"$users")), so peer-guard runs as root to read both RPC cookies"
fi
ok "peer-guard runs as: $SVC_USER (the account that can read the nodes' RPC cookies and debug.log)"

prev_fw=no
[[ -f "$ETC/peer-guard.conf" ]] && grep -Eq '^[[:space:]]*enabled[[:space:]]*=[[:space:]]*yes' "$ETC/peer-guard.conf" && prev_fw=yes
if [[ -z "$UFW_CHOICE" ]]; then
  echo
  echo "  Firewall (ufw), optional. peer-guard always bans through each node's own ban list."
  echo "  With ufw on top, banned networks are also blocked at the firewall, so their"
  echo "  connections never reach the node, and the node ports that are open to the"
  echo "  internet get ufw's rate limit (a flood of connections gets an address banned)."
  if ask "Use ufw for firewall blocks?" "${prev_fw:0:1}"; then UFW_CHOICE=yes; else UFW_CHOICE=no; fi
fi
if [[ "$UFW_CHOICE" == yes && -z "$SCOPE" ]]; then
  SCOPE="$(awk -F'=' '/^\[firewall\]/{s=1; next} /^\[/{s=0} s && $1 ~ /^[ \t]*scope[ \t]*$/ { gsub(/[ \t]/, "", $2); print $2 }' "$ETC/peer-guard.conf" 2>/dev/null || true)"
  if [[ -z "$SCOPE" ]]; then
    echo "  Which bans become firewall blocks? 'networks' = only whole-network bans (/24s),"
    echo "  'all' = every ban. The node's ban list already stops single addresses."
    if ask "Block every ban at the firewall (not just networks)?" n; then SCOPE=all; else SCOPE=networks; fi
  fi
fi
SCOPE="${SCOPE:-networks}"
desktop=0
[[ -d /usr/share/xsessions || -d /usr/share/wayland-sessions ]] && desktop=1
if [[ -z "$DASH_CHOICE" ]]; then
  d=n; (( desktop )) && d=y
  [[ -f /usr/share/applications/peer-guard.desktop ]] && d=y
  echo
  echo "  Dashboard, optional: a desktop window (GTK) with charts of bans and peers,"
  echo "  and buttons to ban, unban and allow. It runs on this machine only, no web server."
  if ask "Install the dashboard?" "$d"; then DASH_CHOICE=yes; else DASH_CHOICE=no; fi
fi
ok "firewall blocks: $UFW_CHOICE$([[ $UFW_CHOICE == yes ]] && echo " ($SCOPE)")"
ok "dashboard: $DASH_CHOICE"

# ── 5. install ──────────────────────────────────────────────────────────────
info "5. Installing"
for f in $FILES SHA256SUMS; do put "$SRC/$f" "$PREFIX/$f" 644; done
put "$SRC/install.sh" "$PREFIX/install.sh" 755
chmod 755 "$PREFIX/src/peer-guard.py" "$PREFIX/src/peer-guard-dash.py"
chmod 644 "$PREFIX/src/peer-guard-fw"
echo "$VERSION" > "$PREFIX/VERSION"
ln -sf "$PREFIX/src/peer-guard.py" /usr/local/bin/peer-guard
PG="$PREFIX/src/peer-guard.py"
ok "$PREFIX (program), /usr/local/bin/peer-guard (command)"

install -d -o root -g root -m 755 "$ETC"
wc_args=(--nodes "$TMP/nodes.json" --user "$SVC_USER" --firewall "$UFW_CHOICE" --scope "$SCOPE")
[[ -n "$MODE_CHOICE" ]] && wc_args+=(--dry-run "$MODE_CHOICE")
python3 -I "$PG" write-config "${wc_args[@]}"
ok "$ETC/peer-guard.conf (your settings; kept on reinstall)"

SVC_GROUP="$(id -gn "$SVC_USER")"
install -d -o "$SVC_USER" -g "$SVC_GROUP" -m 755 "$STATE"
find "$STATE" -mindepth 1 -maxdepth 1 -exec chown "$SVC_USER:$SVC_GROUP" {} + 2>/dev/null || true
ok "$STATE (the record, owned by $SVC_USER)"

# ── 6. firewall ─────────────────────────────────────────────────────────────
info "6. Firewall"
if [[ "$UFW_CHOICE" == yes ]]; then
  if ! command -v ufw >/dev/null; then
    if ask "ufw isn't installed. Install it now (apt-get install ufw)?" y; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q ufw >/dev/null || die "apt-get install ufw failed"
      ok "ufw installed"
    else
      warn "no ufw, so no firewall blocks; peer-guard still bans through the nodes"
      UFW_CHOICE=no
    fi
  fi
fi
if [[ "$UFW_CHOICE" == yes ]]; then
  st="$(ufw status 2>/dev/null || true)"
  if ! grep -q '^Status: active' <<<"$st"; then
    echo "  ufw is installed but off. Turning it on blocks everything that isn't allowed."
    echo "  This plan keeps what's reachable now: SSH from anywhere, the node ports from"
    echo "  anywhere (rate-limited), and anything else listening from your LAN only:"
    read -r -a LP <<<"$(python3 -I "$PG" node-ports --listening)"
    python3 -I "$PG" ufw-enable-plan --p2p "${LP[@]}"
    if ask "Turn ufw on with these rules?" n; then
      python3 -I "$PG" ufw-enable-plan --apply --p2p "${LP[@]}" >/dev/null
      ok "ufw is on"
    else
      warn "left ufw off, so no firewall blocks; peer-guard still bans through the nodes"
      warn "turn ufw on yourself later, then: sudo $PREFIX/install.sh --ufw"
      UFW_CHOICE=no
    fi
  fi
fi
if [[ "$UFW_CHOICE" == yes ]]; then
  put "$SRC/src/peer-guard-fw" "$HELPER" 755
  ports="$(python3 -I "$PG" node-ports)"
  [[ -n "$ports" ]] || die "no node ports to protect"
  printf '# written by the peer-guard installer: the only ports peer-guard-fw may block\nports = %s\nmax_rules = %s\n' \
    "$ports" "$(awk -F'=' '/^[ \t]*max_rules/ { gsub(/[ \t]/, "", $2); print $2 }' "$ETC/peer-guard.conf" | tail -n 1 || true)" > "$TMP/fw.conf"
  sed -i 's/^max_rules = $/max_rules = 64/' "$TMP/fw.conf"
  install -o root -g root -m 644 "$TMP/fw.conf" "$ETC/firewall.conf"
  ok "$HELPER (root helper: adds or removes only peer-guard's deny rules, on ports $ports)"
  if [[ "$SVC_USER" != root ]]; then
    printf '%s ALL=(root) NOPASSWD: %s\n' "$SVC_USER" "$HELPER" > "$TMP/sudoers"
    visudo -cqf "$TMP/sudoers" || die "the sudoers entry didn't check out; nothing was changed in sudoers"
    install -o root -g root -m 440 "$TMP/sudoers" "$SUDOERS"
    sudo -k
    runuser -u "$SVC_USER" -- sudo -n "$HELPER" list >/dev/null || die "$SVC_USER can't run the helper through sudo; send: sudo -l -U $SVC_USER"
    ok "$SUDOERS: $SVC_USER may run that one helper as root, nothing else"
  fi
  read -r -a LP <<<"$(python3 -I "$PG" node-ports --listening)"
  if (( ${#LP[@]} )); then
    python3 -I "$PG" ufw-limit "${LP[@]}"
  else
    ok "no node is listening for incoming peers, so there is no port to rate-limit"
  fi
  python3 -I "$PG" write-config --firewall yes --scope "$SCOPE"
else
  if [[ -e "$HELPER" || -e "$SUDOERS" || -e "$ETC/ufw-changes.json" ]]; then
    remove_firewall_part
    ok "firewall part removed (its blocks too; rate-limited ports are back as they were)"
  else
    ok "no firewall part: bans live in the nodes' own ban lists"
  fi
  python3 -I "$PG" write-config --firewall no
fi

# ── 7. service ──────────────────────────────────────────────────────────────
info "7. The service"
if [[ "$UFW_CHOICE" == yes ]]; then
  # sudo and ufw have to work inside the service, so the sandbox is lighter.
  HARD="PrivateTmp=yes
ProtectHome=read-only
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes"
else
  HARD="NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$STATE
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
CapabilityBoundingSet="
fi
awk -v u="$SVC_USER" -v h="$HARD" '{ gsub(/@USER@/, u); if ($0 == "@HARDENING@") print h; else print }' \
  "$SRC/systemd/peer-guard.service.in" > "$TMP/peer-guard.service"
install -o root -g root -m 644 "$TMP/peer-guard.service" "$UNIT_DIR/peer-guard.service"
install -o root -g root -m 644 "$SRC/systemd/peer-guard.timer" "$UNIT_DIR/peer-guard.timer"
systemctl daemon-reload
ok "peer-guard.service (runs one pass as $SVC_USER) and peer-guard.timer (every 5 minutes)"

# ── 8. dashboard ────────────────────────────────────────────────────────────
info "8. Dashboard"
if [[ "$DASH_CHOICE" == yes ]]; then
  gtk_ok() { python3 -c 'import gi; gi.require_version("Gtk", "4.0"); gi.require_version("PangoCairo", "1.0"); from gi.repository import Gtk, PangoCairo; import cairo' >/dev/null 2>&1; }
  if ! gtk_ok; then
    if ask "The dashboard needs GTK 4 for Python. Install it (python3-gi python3-gi-cairo gir1.2-gtk-4.0)?" y; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-gi python3-gi-cairo gir1.2-gtk-4.0 >/dev/null || die "apt-get install of GTK 4 failed"
    fi
  fi
  if gtk_ok; then
    put "$SRC/assets/peer-guard.desktop" /usr/share/applications/peer-guard.desktop 644
    put "$SRC/assets/peer-guard.svg" /usr/share/icons/hicolor/scalable/apps/peer-guard.svg 644
    if [[ -d /usr/share/polkit-1/actions ]]; then
      put "$SRC/assets/io.github.peerguard.policy" /usr/share/polkit-1/actions/io.github.peerguard.policy 644
    fi
    ln -sf "$PREFIX/src/peer-guard-dash.py" /usr/local/bin/peer-guard-dash
    command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t /usr/share/icons/hicolor 2>/dev/null || true
    command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications 2>/dev/null || true
    ok "\"peer-guard\" in your applications menu, or run: peer-guard-dash"
  else
    warn "GTK 4 for Python isn't available, so no dashboard; peer-guard status shows the same in a terminal"
  fi
else
  remove_dashboard
  ok "no dashboard (peer-guard status shows it in a terminal)"
fi

# ── 9. a look first, then start ─────────────────────────────────────────────
info "9. What peer-guard would do right now (nothing is changed by this look)"
run_as() { if [[ "$SVC_USER" == root ]]; then "$@"; else runuser -u "$SVC_USER" -- "$@"; fi; }
if run_as python3 -I "$PG" run --dry-run > "$TMP/dry.txt" 2>&1; then
  n_would="$(grep -c '^WOULD' "$TMP/dry.txt" || true)"
  awk 'NR <= 40 { print "    " $0 } END { if (NR > 40) print "    ... " NR - 40 " more lines" }' "$TMP/dry.txt"
  ok "$n_would actions it would take on its first pass"
else
  awk '{ print "    " $0 }' "$TMP/dry.txt"
  die "the trial pass failed (above); nothing was started. After fixing it: sudo $PREFIX/install.sh"
fi
if grep -Eq '^[[:space:]]*dry_run[[:space:]]*=[[:space:]]*yes' "$ETC/peer-guard.conf"; then
  warn "observe mode (dry_run = yes): it logs what it would ban and changes nothing. sudo $PREFIX/install.sh --active switches it on"
fi
if ask "Start peer-guard now?" y; then
  systemctl enable --now peer-guard.timer >/dev/null 2>&1
  start="$(date +%s)"
  systemctl start peer-guard.service || warn "the first pass failed: journalctl -u peer-guard -n 40"
  journalctl -u peer-guard --since "@$start" -o cat --no-pager 2>/dev/null | awk '!/^(Starting|Finished|peer-guard.service:)/ && NF { print "    " $0 }' || true
  systemctl is-active --quiet peer-guard.timer && ok "peer-guard.timer active: a pass every 5 minutes" || warn "the timer isn't active: systemctl status peer-guard.timer"
else
  systemctl disable --now peer-guard.timer >/dev/null 2>&1 || true
  warn "installed but not started; start it with: sudo systemctl enable --now peer-guard.timer"
fi

# ── 10. clean-up ────────────────────────────────────────────────────────────
info "10. Clean-up"
if (( BUNDLE )) && (( ! KEEP )) && [[ "$SELF" != "$PREFIX/"* ]]; then
  rm -f "$SELF"
  ok "removed this installer ($SELF); the same script is at $PREFIX/install.sh"
else
  ok "nothing to remove"
fi
ok "temporary files removed on exit"

info "Done. peer-guard $VERSION is installed.
  peer-guard status          what it's doing (peer-guard --help for the rest)
  peer-guard-dash            the dashboard (also in your applications menu)
  sudo $PREFIX/install.sh --ufw | --no-ufw | --observe | --active | --uninstall
  Settings: $ETC/peer-guard.conf    Guide: $PREFIX/README.md"
exit 0
