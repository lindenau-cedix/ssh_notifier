# ssh-notifier

Telegram notification for **every SSH connection attempt** on the host it runs on,
including the result of the connection (successful or failed authentication).

One message per connection:

| Outcome | Message |
| --- | --- |
| successful authentication | ✅ user, method (+ key fingerprint), source IP:port |
| failed authentication | 🚫 user, source, number of attempts, methods, reason |
| connection that never authenticated | ⚠️ source, reason (bad banner, protocol error, port scan, dropped) |

```
✅ SSH login successful
Host: vps-9770ade5
User: fedora
Method: publickey (ED25519 SHA256:RuOxcP8CvmG6t+jxm3CZOruBZCto3bfvOva1NiCw/PI)
From: 203.0.113.9:46090
Reason: Accepted publickey for fedora from 203.0.113.9 port 46090 ssh2: ED25519 SHA256:RuOxcP8C...
Time: 2026-12-19 15:44:38 UTC

🚫 SSH authentication failed
Host: vps-9770ade5
User: admin (invalid user)
From: 203.0.113.9:51234
Attempts: 6 (password)
Reason: Maximum authentication attempts exceeded for admin from 203.0.113.9 port 51234 ssh2 [preauth]
Time: 2026-12-19 15:46:02 UTC

⚠️ SSH connection attempt - no authentication
Host: vps-9770ade5
From: 203.0.113.9:46122
Reason: banner exchange: Connection from 203.0.113.9 port 46122: invalid format
Time: 2026-12-19 15:47:10 UTC
```

## How it works

1. Follows sshd's log stream in the systemd journal (or a syslog file), keeping only
   `sshd` / `sshd-session` entries.
2. Groups every log line that belongs to one connection (client IP + source port,
   with a pid fallback for lines that carry no port), so six password attempts in one
   connection produce **one** message, not six.
3. Classifies the outcome, renders an HTML message, and posts it to the Telegram Bot
   API with retries and flood protection.
4. Runs as a dedicated unprivileged system user under a hardened systemd unit.

Post-authentication noise (session opened/closed, `Disconnected from user ...`) is
deliberately silent - you get the authentication result, not the session lifecycle.

## Requirements

* Linux with systemd + journald (or a syslog file such as `/var/log/auth.log`)
* Python 3.8+ (standard library only, no pip packages)
* Outbound HTTPS to `api.telegram.org`
* sshd at its default `LogLevel INFO` (see "Richer failure detail" below for `VERBOSE`)

## Quick start

1. Create a bot: message **@BotFather**, run `/newbot`, copy the token.
2. Send the bot any message, then read your chat id:

   ```bash
   curl -s "https://api.telegram.org/bot<TOKEN>/getUpdates" \
     | python3 -c "import json,sys; print(json.load(sys.stdin)['result'][0]['message']['chat']['id'])"
   ```

   (For a group, add the bot to the group and use the negative `-100...` id.)
3. Install on the server:

   ```bash
   sudo ./install.sh --token <TOKEN> --chat-id <CHAT_ID>
   ```

   Or install first and fill in `/etc/ssh-notifier/config.env` afterwards:

   ```bash
   sudo ./install.sh
   sudo nano /etc/ssh-notifier/config.env
   sudo systemctl restart ssh-notifier
   ```
4. Verify delivery (also sends a startup message on every service start):

   ```bash
   sudo -u sshnotifier ssh-notifier test --config /etc/ssh-notifier/config.env
   ```

The installer creates the `sshnotifier` system user (member of `systemd-journal`),
copies the program to `/usr/local/bin/ssh-notifier`, writes
`/etc/ssh-notifier/config.env` (0640, readable only by root and the service user),
installs and enables `ssh-notifier.service`.

## Commands

```bash
ssh-notifier run                       # daemon (this is what systemd runs)
ssh-notifier run --dry-run             # print notifications instead of sending
ssh-notifier test                      # send a test message
ssh-notifier replay --since "-1h"      # re-parse historic sshd entries (prints only)
ssh-notifier replay --since "-1h" --send   # ...and actually deliver them
```

## Configuration

`/etc/ssh-notifier/config.env` (KEY=VALUE, no inline comments). All keys optional
except the first two.

| Key | Default | Meaning |
| --- | --- | --- |
| `TELEGRAM_BOT_TOKEN` | - | Bot token from @BotFather |
| `TELEGRAM_CHAT_ID` | - | Chat / group / channel id |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Override for a proxy or testing |
| `TELEGRAM_MESSAGE_THREAD_ID` | empty | Forum topic id in a supergroup |
| `TELEGRAM_PARSE_MODE` | `HTML` | `HTML`, `MarkdownV2`, or empty for plain text |
| `HOST_LABEL` | hostname | Name shown in the message header |
| `JOURNAL_UNITS` | empty | Optional `-u` filter, e.g. `sshd.service,ssh.service` |
| `JOURNAL_IDENTIFIERS` | empty | Optional `-t` filter, e.g. `sshd,sshd-session` |
| `SYSLOG_FILE` | empty | Tail a syslog file instead of the journal |
| `STALL_SECONDS` | `300` | Restart the journal follower when it delivered nothing for this long while the journal is active (`0` disables) |
| `NOTIFY_SUCCESS` | `true` | Notify successful logins |
| `NOTIFY_FAILURE` | `true` | Notify failed authentications |
| `NOTIFY_NO_AUTH` | `true` | Notify connections that never authenticated |
| `NOTIFY_STARTUP` | `true` | Message when the service starts |
| `IGNORE_IPS` | empty | Comma separated source IPs to ignore |
| `IGNORE_USERS` | empty | Comma separated usernames to ignore |
| `FLUSH_TIMEOUT` | `20` | Seconds of silence before an unfinished connection is reported |
| `FLOOD_WINDOW_SECONDS` | `60` | Flood-guard window |
| `FLOOD_MAX_ALERTS` | `10` | Max non-success alerts per window (`0` disables); the rest arrive as one digest |
| `DEDUP_TTL` | `60` | Ignore duplicate late log lines for the same connection |
| `SEND_TIMEOUT` | `10` | Telegram request timeout (seconds) |
| `SEND_MAX_ATTEMPTS` | `5` | Retries per message (honours `retry_after`) |
| `QUEUE_SIZE` | `500` | Outbound queue size |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |

### Why `JOURNAL_UNITS` is empty by default

sshd entries are **not** always attributed to the sshd unit: pre-authentication lines
(such as `banner exchange: ...`) can carry no unit at all, and post-authentication
lines land in `session-N.scope`. Filtering with `-u sshd.service` silently drops
those events, so the default follows the journal and filters by process identity
(`sshd` / `sshd-session`). Only set `JOURNAL_UNITS` / `JOURNAL_IDENTIFIERS` if you
know your logging setup and want journald to do the filtering.

## Verification and troubleshooting

```bash
journalctl -u ssh-notifier -f                      # live service log
ssh-notifier replay --since "-10m"                 # what would have been sent
sudo ssh-notifier run --dry-run                    # watch live, send nothing
```

A successful startup logs `watching sshd events in the systemd journal` followed by
`notification sent` for the startup message. If nothing arrives:

* `Telegram API rejected the message: ...` - wrong token, or the bot was never
  started in that chat (send it `/start`, or add it to the group).
* `cannot reach Telegram API` - no egress / DNS.
* `journalctl` permission errors - the service user must be in `systemd-journal`.
* nothing at all while the service is still `active` and no error was logged -
  the follower went silent; see `STALL_SECONDS` below. The watchdog restarts it
  and logs `journal follower delivered nothing for ...`.

## Caveats

* **sshd drops repeat offenders silently.** OpenSSH 9.8+ enables `PerSourcePenalties`
  by default (`authfail:5 noauth:1 ... min:15`): after a few failures from one IP,
  sshd refuses or drops further connections *before logging anything*. Those attempts
  cannot be reported because sshd never logs them. Disable or tune
  `PerSourcePenalties` in `sshd_config` if you want every attempt, at the cost of
  more exposure.
* **Flood protection.** During a brute-force storm you get at most
  `FLOOD_MAX_ALERTS` individual alerts per `FLOOD_WINDOW_SECONDS`; everything else is
  summarized in one digest message with the top source IPs.
* **Successful logins always get through** the flood guard.
* **journalctl --follow can go silent without exiting.** After a journal file
  rotation the process can stay alive, print nothing and never deliver another
  entry - the service looks healthy and reports nothing. `STALL_SECONDS`
  (default 300) notices that the journal is active while nothing is delivered,
  restarts the follower and resumes from its cursor, so no entry is lost.

### Richer failure detail (optional)

At `LogLevel INFO`, sshd does not log individual failed public-key attempts - you get
the connection outcome only. To also see which keys/methods were tried:

```bash
echo 'LogLevel VERBOSE' | sudo tee /etc/ssh/sshd_config.d/10-verbose.conf
sudo sshd -t && sudo systemctl reload sshd
```

The notifier needs no change; messages then include `Attempts:` and `Details:` lines.
(`sshd -t` validates the config before the reload - do not skip it.)

## Uninstall

```bash
sudo ./uninstall.sh            # removes binary + unit, keeps the config
sudo ./uninstall.sh --purge    # also removes /etc/ssh-notifier and the user
```

## Development

```bash
python3 -m unittest discover -s tests    # 53 tests, no network, no journal access
```

Layout:

```
ssh_notifier.py              program (stdlib only)
config.example.env           documented config template
systemd/ssh-notifier.service hardened unit (runs as sshnotifier)
install.sh / uninstall.sh    setup and removal
tests/test_ssh_notifier.py   parser, aggregation, formatting, flood guard, config
```
