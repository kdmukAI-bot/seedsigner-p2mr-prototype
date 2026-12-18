#!/bin/bash
# Compares the files in native/ that come from pq-sig-bench with a checkout of it, using
# the list and the commit in native/pq-sig-bench-files.txt. It reports:
# - a "same" file that differs from pq-sig-bench's at that commit;
# - a source file that pq-sig-bench changed in a later commit, up to the checkout's HEAD.
#   Take a "same" file's change back by copying the file; review an "adapted" file's
#   change by hand. Then set the list's commit to the one you reviewed up to.
#
# It looks for pq-sig-bench where PQ_SIG_BENCH points, beside this folder by default. It
# exits 1 when anything needs a look.
set -euo pipefail
cd "$(dirname "$0")/.."
PSB=${PQ_SIG_BENCH:-../pq-sig-bench}
LIST=native/pq-sig-bench-files.txt

if [ ! -d "$PSB/.git" ]; then
    echo "No pq-sig-bench checkout at $PSB. Get one with" >&2
    echo "  git clone https://github.com/kdmukAI-bot/pq-sig-bench.git $PSB" >&2
    exit 1
fi
psb() { (cd "$PSB" && git "$@"); }

COMMIT=$(awk '$1 == "commit" { print $2 }' "$LIST")
SHORT=${COMMIT:0:7}
if ! psb cat-file -e "$COMMIT^{commit}" 2>/dev/null; then
    echo "$PSB doesn't have commit $SHORT: fetch it (git fetch origin) and run this again." >&2
    exit 1
fi
HEAD=$(psb rev-parse --short HEAD)

STATUS=0
SAME=0
ADAPTED=0
while read -r MODE OURS THEIRS; do
    case "$MODE" in
        same) SAME=$((SAME + 1)) ;;
        adapted) ADAPTED=$((ADAPTED + 1)) ;;
        *) continue ;;
    esac
    if [ "$MODE" = same ] && ! psb show "$COMMIT:$THEIRS" 2>/dev/null | cmp -s - "$OURS"; then
        echo "$OURS differs from pq-sig-bench's $THEIRS at $SHORT"
        STATUS=1
    fi
    if ! psb diff --quiet "$COMMIT" HEAD -- "$THEIRS"; then
        if [ "$MODE" = same ]; then
            echo "pq-sig-bench changed $THEIRS after $SHORT: copy it to $OURS"
        else
            echo "pq-sig-bench changed $THEIRS after $SHORT: review it for $OURS" \
                "(git diff $SHORT $HEAD -- $THEIRS)"
        fi
        STATUS=1
    fi
done < "$LIST"

if [ "$STATUS" = 0 ]; then
    echo "All $SAME copies match pq-sig-bench at $SHORT. Its HEAD ($HEAD) changes none of" \
        "their sources, nor those of the $ADAPTED adapted files."
fi
exit "$STATUS"
