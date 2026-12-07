#!/bin/bash
# All tests of offline_check.py:  bash tests/run_all.sh INDEX.html WORK_DIR [OLD_LIST_DIR REAL_FILE]
# INDEX.html    the built page, whose script is the oracle
# WORK_DIR      a folder for the downloaded list and the files of the tests
# OLD_LIST_DIR REAL_FILE  optional: an older list with its pieces d/, and addresses with the answer each must get from it
# 1. With the network: offline_check.py --download into a new folder. Its SHA-256 is then computed again here, apart from
#    the script, and compared with meta.json and with what the script printed.
# 2. Without the network: every other test, in a new network namespace that has only a loopback device.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); page=$1; work=$2; old=(); [ -n "${3:-}" ] && old=(--old "$3" --real "$4")
live="$work/live_list"; rm -rf "$live"; mkdir -p "$work"
echo "== 1. download, with the network"
python3 -I "$here/../offline_check.py" --download --list "$live" | tee "$work/download.txt"
sum=$(sha256sum "$live/all.bin" | cut -d' ' -f1)
python3 -I - "$live" "$sum" "$work/download.txt" <<'PY'
import json, os, sys
folder, summed, log = sys.argv[1:]
meta = json.load(open(os.path.join(folder, 'meta.json')))
size = os.path.getsize(os.path.join(folder, 'all.bin'))
printed = [line.split()[-1] for line in open(log) if line.startswith('SHA-256 of all.bin:')][0]
print('block %d, count %d, size %d bytes, size = count x 6: %s' % (meta['block'], meta['count'], size, size == meta['count'] * 6))
print('sha256sum %s\nmeta.json %s\nprinted   %s\nall equal: %s' % (summed, meta['sha256'], printed, summed == meta['sha256'] == printed))
print('files in the folder:', sorted(os.listdir(folder)))
sys.exit(0 if summed == meta['sha256'] == printed and size == meta['count'] * 6 else 1)
PY
echo "== 2. everything else, with no network"
up='ip link set lo up && exec "$@"'                     # the loopback device is needed for a test server on this computer
if unshare -rn true 2>/dev/null; then sandbox=(unshare -rn bash -c "$up" _)
else sandbox=(sudo unshare --net -- bash -c "$up" _ setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups -- env HOME="$HOME" PATH="$PATH"); fi
"${sandbox[@]}" python3 -I "$here/test_offline_check.py" --page "$page" "${old[@]}" --live "$live" --work "$work/tests" --no-network
