#!/bin/bash
# Serves the wallet page (scripts/serve.py) in the background, as a service of this user
# that lasts until `scripts/web.sh stop` or a reboot.
set -euo pipefail
cd "$(dirname "$0")/.."
systemctl --user stop p2mr-wallet 2> /dev/null || true
[ "${1:-}" = stop ] && exit
[ -e web/lib/coordinator.wasm ] || { echo "Build web/lib/coordinator.wasm first (see the README)."; exit 1; }
systemd-run --user --quiet --collect --unit p2mr-wallet --working-directory "$PWD" python3 scripts/serve.py "$@"
sleep 2
journalctl --user -u p2mr-wallet -n 5 -o cat --no-pager
