#!/usr/bin/env bash
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export STINT=${STINT:-$(cd "$DIR/.." && pwd)/target/release/stint}
ATTACH_FILE=/run/stint/attach

if [[ $EUID -ne 0 ]]; then
    echo "run as root: sudo $0" >&2
    exit 1
fi

if grep -qs "^bench0 " "$ATTACH_FILE"; then
    "$STINT" down
fi
"$DIR/net.sh" down
