#!/usr/bin/env bash
# Remove ssh-notifier from this host. Pass --purge to also drop config and user.
set -euo pipefail

SERVICE_USER="sshnotifier"
BIN_PATH="/usr/local/bin/ssh-notifier"
CONF_DIR="/etc/ssh-notifier"
UNIT_PATH="/etc/systemd/system/ssh-notifier.service"
PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1

[[ $EUID -eq 0 ]] || { echo "error: run as root (sudo ./uninstall.sh [--purge])" >&2; exit 1; }

systemctl disable --now ssh-notifier.service 2>/dev/null || true
rm -f "$UNIT_PATH"
systemctl daemon-reload
rm -f "$BIN_PATH"

if [[ $PURGE -eq 1 ]]; then
  rm -rf "$CONF_DIR"
  if getent passwd "$SERVICE_USER" >/dev/null; then userdel "$SERVICE_USER"; fi
  echo "removed binary, unit, config and user $SERVICE_USER"
else
  echo "removed binary and unit; kept $CONF_DIR (use --purge to delete it)"
fi
