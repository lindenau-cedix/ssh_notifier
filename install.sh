#!/usr/bin/env bash
# Install ssh-notifier on this host: binary, dedicated system user, systemd unit.
set -euo pipefail

SERVICE_USER="sshnotifier"
BIN_PATH="/usr/local/bin/ssh-notifier"
CONF_DIR="/etc/ssh-notifier"
CONF_FILE="$CONF_DIR/config.env"
UNIT_PATH="/etc/systemd/system/ssh-notifier.service"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TOKEN=""
CHAT_ID=""
START=1
SETS=()

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

  --token TOKEN      Telegram bot token (from @BotFather)
  --chat-id ID       Telegram chat id to notify
  --set KEY=VALUE    extra config key (repeatable), e.g. --set NOTIFY_NO_AUTH=false
  --no-start         install and enable, but do not start the service yet
  -h, --help         show this help

Run without options to install; you can fill in /etc/ssh-notifier/config.env later.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --token) TOKEN="${2:-}"; shift 2 ;;
    --chat-id) CHAT_ID="${2:-}"; shift 2 ;;
    --set) SETS+=("${2:-}"); shift 2 ;;
    --no-start) START=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "error: run as root (sudo ./install.sh)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 1; }
[[ -f "$SRC_DIR/ssh_notifier.py" ]] || { echo "error: ssh_notifier.py not found in $SRC_DIR" >&2; exit 1; }

JOURNAL_GROUP=""
for group in systemd-journal adm; do
  if getent group "$group" >/dev/null; then JOURNAL_GROUP="$group"; break; fi
done

if ! getent passwd "$SERVICE_USER" >/dev/null; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin \
          --comment "ssh-notifier service" "$SERVICE_USER"
  echo "created system user $SERVICE_USER"
fi
if [[ -n "$JOURNAL_GROUP" ]]; then
  usermod -aG "$JOURNAL_GROUP" "$SERVICE_USER"
else
  echo "warning: no systemd-journal/adm group found - the service will run as root"
fi

install -Dm0755 "$SRC_DIR/ssh_notifier.py" "$BIN_PATH"

mkdir -p "$CONF_DIR"
[[ -f "$CONF_FILE" ]] || cp "$SRC_DIR/config.example.env" "$CONF_FILE"

set_key() {
  python3 - "$1" "$2" "$3" <<'PY'
import sys
path, key, value = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path, encoding="utf-8").read().splitlines()
out, done = [], False
for line in lines:
    stripped = line.strip()
    if stripped.startswith(f"{key}=") or stripped.startswith(f"export {key}="):
        if not done:
            out.append(f"{key}={value}")
            done = True
        continue
    out.append(line)
if not done:
    out.append(f"{key}={value}")
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
}

[[ -n "$TOKEN" ]] && set_key "$CONF_FILE" TELEGRAM_BOT_TOKEN "$TOKEN"
[[ -n "$CHAT_ID" ]] && set_key "$CONF_FILE" TELEGRAM_CHAT_ID "$CHAT_ID"
for pair in ${SETS+"${SETS[@]}"}; do
  [[ "$pair" == *=* ]] || { echo "error: --set expects KEY=VALUE, got '$pair'" >&2; exit 1; }
  set_key "$CONF_FILE" "${pair%%=*}" "${pair#*=}"
done

# the service user must be able to traverse the directory to read the config
chown "root:$SERVICE_USER" "$CONF_DIR"
chmod 0750 "$CONF_DIR"
chown "root:$SERVICE_USER" "$CONF_FILE"
chmod 0640 "$CONF_FILE"

install -Dm0644 "$SRC_DIR/systemd/ssh-notifier.service" "$UNIT_PATH"
if [[ -z "$JOURNAL_GROUP" ]]; then
  sed -i 's/^User=.*/User=root/; s/^Group=.*/Group=root/; /^SupplementaryGroups=/d' "$UNIT_PATH"
fi

systemctl daemon-reload
systemctl enable ssh-notifier.service >/dev/null
if [[ $START -eq 1 ]]; then
  systemctl restart ssh-notifier.service
  for _ in 1 2 3 4 5 6; do
    systemctl is-active --quiet ssh-notifier.service && break
    sleep 1
  done
  if systemctl is-active --quiet ssh-notifier.service; then
    systemctl --no-pager --lines=5 status ssh-notifier.service || true
  else
    echo "error: ssh-notifier failed to start - recent logs:" >&2
    journalctl -u ssh-notifier.service --no-pager -n 20 >&2 || true
    exit 1
  fi
fi

echo
echo "installed: $BIN_PATH"
echo "config:    $CONF_FILE"
if grep -qE '^TELEGRAM_(BOT_TOKEN|CHAT_ID)=$' "$CONF_FILE"; then
  echo
  echo "NEXT: put your bot token and chat id into $CONF_FILE, then:"
  echo "      sudo systemctl restart ssh-notifier"
  echo "      sudo -u $SERVICE_USER $BIN_PATH test --config $CONF_FILE"
elif [[ $START -eq 1 ]]; then
  echo
  echo "verify delivery:"
  echo "      sudo -u $SERVICE_USER $BIN_PATH test --config $CONF_FILE"
fi
echo "logs:      journalctl -u ssh-notifier -f"
