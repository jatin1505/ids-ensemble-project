#!/usr/bin/env bash
#
# Manually install the fixed, root-owned lab helper used by the admin UI.
# Run only after reviewing this project and preparing the lab:
#     sudo bash lab/install_dashboard_helper.sh

set -Eeuo pipefail

if [[ "$EUID" -ne 0 || -z "${SUDO_USER:-}" || "$SUDO_USER" == "root" ]]; then
    echo "Run as your normal project user: sudo bash lab/install_dashboard_helper.sh" >&2
    exit 1
fi

APP_USER="$SUDO_USER"
if [[ ! "$APP_USER" =~ ^[a-z_][a-z0-9_-]*\$?$ ]]; then
    echo "Unsupported local username for sudoers entry: $APP_USER" >&2
    exit 1
fi

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_DIR="/usr/local/lib/ids-ensemble/lab"
HELPER="/usr/local/sbin/ids-ensemble-labctl"
SUDOERS_FILE="/etc/sudoers.d/ids-ensemble-lab"
SUDOERS_TMP="$(mktemp)"
trap 'rm -f "$SUDOERS_TMP"' EXIT

install -d -o root -g root -m 0755 "$LIB_DIR"
install -o root -g root -m 0755 "$PROJECT_ROOT/lab/lab_up.sh" "$LIB_DIR/lab_up.sh"
install -o root -g root -m 0755 "$PROJECT_ROOT/lab/lab_down.sh" "$LIB_DIR/lab_down.sh"
install -o root -g root -m 0755 "$PROJECT_ROOT/lab/live_feed.sh" "$LIB_DIR/live_feed.sh"
install -o root -g root -m 0755 "$PROJECT_ROOT/lab/dashboard_lab_helper.py" "$HELPER"

printf '%s ALL=(root) NOPASSWD: %s status, %s lab-up, %s lab-down, %s capture-start, %s capture-stop\n' \
    "$APP_USER" "$HELPER" "$HELPER" "$HELPER" "$HELPER" "$HELPER" > "$SUDOERS_TMP"
visudo -cf "$SUDOERS_TMP"
install -o root -g root -m 0440 "$SUDOERS_TMP" "$SUDOERS_FILE"
visudo -c

echo "Installed restricted isolated-lab controls for ${APP_USER}."
echo "Allowed commands: status, lab-up, lab-down, capture-start, capture-stop."
echo "The helper runs only root-owned copies of the fixed lab scripts."
