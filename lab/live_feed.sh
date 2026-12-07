#!/usr/bin/env bash
#
# lab/live_feed.sh
#
# Streams the lab capture into a FIFO that the backend reads when IDS_MODE=live
# (docs/RUN_LIVE.md). Run it with sudo, in its own terminal, with the lab up:
#
#     sudo bash lab/live_feed.sh
#
# The backend itself never needs root: only this script does, because capturing
# packets does. tcpdump drops its privileges after opening the interface.
#
# Environment variables (all optional):
#     IDS_FIFO   the FIFO path. Default /tmp/ids-live.fifo
#     NS         namespace to capture in. Default lab-s
#     IFACE      interface. Default veth-s
#
# Same capture filter as lab/capture.sh: IPv4 and ARP, excluding SSH.

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "Run with sudo:  sudo bash $0"
    exit 1
fi

FIFO="${IDS_FIFO:-/tmp/ids-live.fifo}"
NS="${NS-lab-s}"
IFACE="${IFACE:-veth-s}"
REAL_USER="${SUDO_USER:-root}"

in_ns() {
    if [ -n "$NS" ]; then
        ip netns exec "$NS" "$@"
    else
        "$@"
    fi
}

if [ -n "$NS" ] && ! ip netns exec "$NS" true 2> /dev/null; then
    echo "Namespace ${NS} is missing or broken. Rebuild the lab:"
    echo "  sudo bash lab/lab_down.sh && sudo bash lab/lab_up.sh"
    exit 1
fi

rm -f "$FIFO"
mkfifo "$FIFO"
chown "$REAL_USER": "$FIFO"

echo "Streaming ${NS:-<none>}/${IFACE} into ${FIFO}"
echo "Start the backend in another terminal:  IDS_MODE=live uvicorn backend.main:app"
echo "Press Ctrl+C to stop."

# tcpdump blocks here until the backend opens the FIFO for reading.
trap ':' INT
in_ns tcpdump -i "$IFACE" -nn -s 0 -U -Z "$REAL_USER" -w "$FIFO" '(ip or arp) and not port 22' || true

rm -f "$FIFO"
echo "Stopped."
