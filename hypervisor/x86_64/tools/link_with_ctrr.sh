#!/bin/sh
# Iteratively link an ELF image and regenerate the CTRR policy header until
# the embedded hashes and the linked .text bytes reach a fixed point.
# Usage: link_with_ctrr.sh CC CFLAGS LD LDFLAGS OUT SRC OBJ HDR GEN SCRIPT_OBJS...
set -eu
CC="$1"; CFLAGS="$2"; LD="$3"; LDFLAGS="$4"; OUT="$5"; SRC="$6"; OBJ="$7"; HDR="$8"; GEN="$9"
shift 9
TMPH="${HDR}.tmp.$$"
trap 'rm -f "$TMPH"' EXIT
pass=0
while [ "$pass" -lt 4 ]; do
    # shellcheck disable=SC2086
    "$LD" $LDFLAGS -o "$OUT" "$@"
    python3 "$GEN" "$OUT" "$TMPH"
    if [ -f "$HDR" ] && cmp -s "$TMPH" "$HDR"; then
        rm -f "$TMPH"
        python3 "$GEN" --verify "$OUT" "$HDR"
        exit 0
    fi
    cp "$TMPH" "$HDR"
    # shellcheck disable=SC2086
    "$CC" $CFLAGS -c "$SRC" -o "$OBJ"
    pass=$((pass + 1))
done
# One final relink with the last generated header, then verify.
# shellcheck disable=SC2086
"$LD" $LDFLAGS -o "$OUT" "$@"
python3 "$GEN" --verify "$OUT" "$HDR"
