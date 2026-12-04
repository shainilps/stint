#!/usr/bin/env bash
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export STINT=${STINT:-$(cd "$DIR/.." && pwd)/target/release/stint}
MODE=${MODE:-native}
ATTACH_FILE=/run/stint/attach

if [[ $EUID -ne 0 ]]; then
    echo "run as root: sudo $0" >&2
    exit 1
fi
if [[ ! -x $STINT ]]; then
    echo "$STINT not found, run 'cargo build --release' first" >&2
    exit 1
fi
if [[ -e $ATTACH_FILE ]]; then
    echo "stint is already up on $(cut -d' ' -f1 "$ATTACH_FILE"), run 'sudo $STINT down' first" >&2
    exit 1
fi

"$DIR/net.sh" up
echo

if ! "$STINT" up --dev bench0 --mode "$MODE"; then
    echo "attach failed, cleaning up" >&2
    "$DIR/net.sh" down
    exit 1
fi
echo

"$DIR/net.sh" status
