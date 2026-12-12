#!/usr/bin/env bash
# build.sh: refresh SHA256SUMS and make dist/install-peer-guard.sh, the one-file
# installer (this repo's install.sh with every file packed in, checked by SHA-256).
set -Eeuo pipefail
trap 'echo "build.sh: stopped at line $LINENO: $BASH_COMMAND" >&2' ERR
cd "$(dirname "$(readlink -f "$0")")"
FILES="$(sed -n 's/^FILES="\(.*\)"$/\1/p' install.sh)"
for f in $FILES; do [[ -f "$f" ]] || { echo "missing $f" >&2; exit 1; }; done
for f in src/peer-guard.py src/peer-guard-dash.py src/peer-guard-fw; do python3 -c "import ast, sys; ast.parse(open(sys.argv[1]).read(), sys.argv[1])" "$f"; done
bash -n install.sh
# shellcheck disable=SC2086
sha256sum $FILES > SHA256SUMS
mkdir -p dist
out=dist/install-peer-guard.sh
python3 - "$out" <<'PY'
import sys
head = open("install.sh").read()
sums = open("SHA256SUMS").read().strip()
assert head.count("@SUMS@") == 1
open(sys.argv[1], "w").write(head.replace("@SUMS@", sums).rstrip("\n") + "\n__PEER_GUARD_PAYLOAD__\n")
PY
# shellcheck disable=SC2086
tar --owner=0 --group=0 --mtime='2026-12-12 00:00Z' -czf - $FILES SHA256SUMS | base64 -w 76 >> "$out"
chmod 755 "$out"
bash -n "$out"
echo "built $out ($(wc -c < "$out") bytes), peer-guard $(sed -n 's/^VERSION = "\(.*\)"$/\1/p' src/peer-guard.py)"
sha256sum "$out"
