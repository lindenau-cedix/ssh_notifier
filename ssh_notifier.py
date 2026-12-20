#!/usr/bin/env python3
"""ssh-notifier - Telegram alerts for SSH connection attempts.

Watches sshd's log stream (systemd journal by default, a syslog file is
supported as a fallback), groups every log line that belongs to one
connection, and sends exactly ONE Telegram message per connection with its
outcome:

  * successful authentication
  * failed authentication
  * connection that never reached authentication (port scan, bad banner, ...)

Standard library only - no third-party dependencies.

Usage:
    ssh-notifier run       [--config FILE] [--dry-run]
    ssh-notifier test      [--config FILE]
    ssh-notifier replay    [--config FILE] [--since TIME] [--lines N] [--send]
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import logging
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

__version__ = "1.0.0"

LOG = logging.getLogger("ssh-notifier")

TELEGRAM_MAX_LEN = 4096
DEFAULT_CONFIG_PATH = "/etc/ssh-notifier/config.env"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ENV_MAP = {
    "TELEGRAM_BOT_TOKEN": "telegram_bot_token",
    "TELEGRAM_CHAT_ID": "telegram_chat_id",
    "TELEGRAM_API_BASE": "telegram_api_base",
    "TELEGRAM_MESSAGE_THREAD_ID": "telegram_message_thread_id",
    "TELEGRAM_PARSE_MODE": "telegram_parse_mode",
    "HOST_LABEL": "host_label",
    "JOURNAL_UNITS": "journal_units",
    "JOURNAL_IDENTIFIERS": "journal_identifiers",
    "SYSLOG_FILE": "syslog_file",
    "STALL_SECONDS": "stall_seconds",
    "NOTIFY_SUCCESS": "notify_success",
    "NOTIFY_FAILURE": "notify_failure",
    "NOTIFY_NO_AUTH": "notify_no_auth",
    "NOTIFY_STARTUP": "notify_startup",
    "IGNORE_IPS": "ignore_ips",
    "IGNORE_USERS": "ignore_users",
    "FLUSH_TIMEOUT": "flush_timeout",
    "FLOOD_WINDOW_SECONDS": "flood_window_seconds",
    "FLOOD_MAX_ALERTS": "flood_max_alerts",
    "DEDUP_TTL": "dedup_ttl",
    "SEND_TIMEOUT": "send_timeout",
    "SEND_MAX_ATTEMPTS": "send_max_attempts",
    "QUEUE_SIZE": "queue_size",
    "LOG_LEVEL": "log_level",
}

_TRUTHY = {"1", "true", "yes", "on"}
_FALSY = {"0", "false", "no", "off"}


def as_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    v = str(value).strip().lower()
    if v in _TRUTHY:
        return True
    if v in _FALSY:
        return False
    return default


def as_int(value, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def as_float(value, default: float) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def as_list(value) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = str(value).replace(";", ",").split(",")
    return [i.strip() for i in items if i and i.strip()]


def read_env_file(path: str) -> Dict[str, str]:
    """Minimal KEY=VALUE reader (systemd EnvironmentFile compatible subset)."""
    values: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export "):].strip()
            if "=" not in line:
                LOG.warning("%s:%d: ignoring malformed line", path, lineno)
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            values[key] = val
    return values


@dataclass
class Config:
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_api_base: str = "https://api.telegram.org"
    telegram_message_thread_id: str = ""
    telegram_parse_mode: str = "HTML"
    host_label: str = ""
    journal_units: List[str] = field(default_factory=list)
    journal_identifiers: List[str] = field(default_factory=list)
    syslog_file: str = ""
    stall_seconds: float = 300.0
    notify_success: bool = True
    notify_failure: bool = True
    notify_no_auth: bool = True
    notify_startup: bool = True
    ignore_ips: List[str] = field(default_factory=list)
    ignore_users: List[str] = field(default_factory=list)
    flush_timeout: float = 20.0
    flood_window_seconds: float = 60.0
    flood_max_alerts: int = 10
    dedup_ttl: float = 60.0
    send_timeout: float = 10.0
    send_max_attempts: int = 5
    queue_size: int = 500
    log_level: str = "INFO"

    @classmethod
    def load(cls, path: Optional[str] = None, require_file: bool = False) -> "Config":
        path = path or os.environ.get("SSH_NOTIFIER_CONFIG") or DEFAULT_CONFIG_PATH
        raw: Dict[str, str] = {}
        if os.path.exists(path):
            try:
                raw = read_env_file(path)
            except OSError as exc:
                raise SystemExit(f"cannot read config {path}: {exc}")
        elif require_file:
            raise SystemExit(f"config file not found: {path}")

        # real environment wins over the file (systemd EnvironmentFile sets env)
        for key in ENV_MAP:
            env_val = os.environ.get(key)
            if env_val is not None and env_val.strip() != "":
                raw[key] = env_val

        cfg = cls()
        cfg.telegram_bot_token = raw.get("TELEGRAM_BOT_TOKEN", cfg.telegram_bot_token).strip()
        cfg.telegram_chat_id = raw.get("TELEGRAM_CHAT_ID", cfg.telegram_chat_id).strip()
        cfg.telegram_api_base = (raw.get("TELEGRAM_API_BASE") or cfg.telegram_api_base).strip()
        cfg.telegram_message_thread_id = raw.get("TELEGRAM_MESSAGE_THREAD_ID", "").strip()
        cfg.telegram_parse_mode = (raw.get("TELEGRAM_PARSE_MODE") or cfg.telegram_parse_mode).strip()
        cfg.host_label = raw.get("HOST_LABEL", cfg.host_label).strip()
        cfg.journal_units = as_list(raw.get("JOURNAL_UNITS"))
        cfg.journal_identifiers = as_list(raw.get("JOURNAL_IDENTIFIERS"))
        cfg.syslog_file = raw.get("SYSLOG_FILE", "").strip()
        cfg.stall_seconds = as_float(raw.get("STALL_SECONDS"), cfg.stall_seconds)
        cfg.notify_success = as_bool(raw.get("NOTIFY_SUCCESS"), True)
        cfg.notify_failure = as_bool(raw.get("NOTIFY_FAILURE"), True)
        cfg.notify_no_auth = as_bool(raw.get("NOTIFY_NO_AUTH"), True)
        cfg.notify_startup = as_bool(raw.get("NOTIFY_STARTUP"), True)
        cfg.ignore_ips = as_list(raw.get("IGNORE_IPS"))
        cfg.ignore_users = as_list(raw.get("IGNORE_USERS"))
        cfg.flush_timeout = as_float(raw.get("FLUSH_TIMEOUT"), cfg.flush_timeout)
        cfg.flood_window_seconds = as_float(raw.get("FLOOD_WINDOW_SECONDS"), cfg.flood_window_seconds)
        cfg.flood_max_alerts = as_int(raw.get("FLOOD_MAX_ALERTS"), cfg.flood_max_alerts)
        cfg.dedup_ttl = as_float(raw.get("DEDUP_TTL"), cfg.dedup_ttl)
        cfg.send_timeout = as_float(raw.get("SEND_TIMEOUT"), cfg.send_timeout)
        cfg.send_max_attempts = as_int(raw.get("SEND_MAX_ATTEMPTS"), cfg.send_max_attempts)
        cfg.queue_size = as_int(raw.get("QUEUE_SIZE"), cfg.queue_size)
        cfg.log_level = (raw.get("LOG_LEVEL") or cfg.log_level).strip().upper()
        return cfg

    def require_telegram(self) -> None:
        missing = [
            name
            for name, val in (
                ("TELEGRAM_BOT_TOKEN", self.telegram_bot_token),
                ("TELEGRAM_CHAT_ID", self.telegram_chat_id),
            )
            if not val
        ]
        if missing:
            raise SystemExit(
                "missing required setting(s): %s - set them in %s or the environment"
                % (", ".join(missing), DEFAULT_CONFIG_PATH)
            )

    @property
    def host(self) -> str:
        return self.host_label or socket.gethostname()


# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------

@dataclass
class SshEvent:
    kind: str               # accepted | failed | invalid_user | preauth_close |
                            # postauth_close | disconnect | no_auth | connect | pam_failure
    raw: str
    ts: float = 0.0
    pid: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None
    user: Optional[str] = None
    method: Optional[str] = None
    detail: Optional[str] = None
    invalid_user: bool = False
    terminal: bool = False  # the connection is over after this line


# sshd prefixes some lines with a syslog severity ("error: kex_exchange_...")
RE_PREFIX = re.compile(r"^(?:fatal|error|warning|info|verbose|debug\d?):\s+", re.I)

RE_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2"
    r"(?::\s*(?P<detail>.*))?$"
)
RE_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) "
    r"port (?P<port>\d+) ssh2(?::\s*(?P<detail>.*?))?\s*(?:\[preauth\])?$"
)
RE_INVALID_USER = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?(?: \[preauth\])?$"
)
RE_CLOSED_BY_USER = re.compile(
    r"^Connection closed by (?P<who>authenticating user|invalid user|user) (?P<user>\S+) "
    r"(?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?(?::\s*(?P<detail>.*))?$"
)
RE_DISCONNECTED_FROM_USER = re.compile(
    r"^Disconnected from (?P<who>authenticating user|invalid user|user) (?P<user>\S+) "
    r"(?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?$"
)
RE_CLOSED_BY_IP = re.compile(
    r"^Connection closed by (?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?(?::\s*(?P<detail>.*))?$"
)
RE_RESET_BY_IP = re.compile(
    r"^Connection reset by (?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?$"
)
RE_RECEIVED_DISCONNECT = re.compile(
    r"^Received disconnect from (?P<ip>\S+) port (?P<port>\d+):(?P<code>\d+):\s*(?P<detail>.*)$"
)
RE_MAX_ATTEMPTS = re.compile(
    r"^(?:Maximum authentication attempts exceeded|Too many authentication failures) "
    r"for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2(?: \[preauth\])?$"
)
RE_BANNER = re.compile(
    r"^banner exchange: Connection from (?P<ip>\S+) port (?P<port>\d+):\s*(?P<detail>.*)$"
)
RE_DISPATCH_FATAL = re.compile(
    r"^ssh_dispatch_run_fatal: Connection from (?P<ip>\S+) port (?P<port>\d+):\s*(?P<detail>.*)$"
)
RE_UNABLE_NEGOTIATE = re.compile(
    r"^Unable to negotiate with (?P<ip>\S+) port (?P<port>\d+):\s*(?P<detail>.*)$"
)
RE_TIMEOUT_PREAUTH = re.compile(
    r"^Timeout before authentication for (?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?$"
)
RE_CONNECTION_FROM = re.compile(
    r"^Connection from (?P<ip>\S+) port (?P<port>\d+) on (?P<local>\S+) port (?P<lport>\d+)$"
)
RE_PAM_AUTH_FAIL = re.compile(
    r"^PAM: Authentication failure for (?P<user>\S+) from (?P<ip>\S+)$"
)
RE_PAM_UNKNOWN_USER = re.compile(
    r"^PAM: User not known to the underlying authentication module for illegal user "
    r"(?P<user>\S+) from (?P<ip>\S+)$"
)
RE_PAM_UNIX_FAIL = re.compile(
    r"^pam_unix\((?:sshd|sshd-session):auth\): authentication failure;.*?\brhost=(?P<ip>\S+)"
    r"(?:.*?\buser=(?P<user>\S+))?$"
)
RE_KEX_GENERIC = re.compile(r"^kex_exchange_identification: (?P<detail>.*)$")


def parse_message(message: str, pid: Optional[str] = None, ts: Optional[float] = None) -> Optional[SshEvent]:
    """Turn one sshd log line into an SshEvent (None when it is not relevant)."""
    if not message:
        return None
    raw = message.strip()
    msg = RE_PREFIX.sub("", raw)
    ts = time.time() if ts is None else ts

    def ev(kind: str, **kw) -> SshEvent:
        return SshEvent(kind=kind, raw=raw, ts=ts, pid=pid, **kw)

    m = RE_ACCEPTED.match(msg)
    if m:
        return ev("accepted", user=m["user"], ip=m["ip"], port=int(m["port"]),
                  method=m["method"], detail=m["detail"])

    m = RE_FAILED.match(msg)
    if m:
        return ev("failed", user=m["user"], ip=m["ip"], port=int(m["port"]),
                  method=m["method"], detail=m["detail"],
                  invalid_user=bool(m["invalid"]))

    m = RE_INVALID_USER.match(msg)
    if m:
        return ev("invalid_user", user=m["user"], ip=m["ip"],
                  port=int(m["port"]) if m["port"] else None, invalid_user=True)

    m = RE_CLOSED_BY_USER.match(msg)
    if m:
        preauth = m["who"] != "user"
        return ev("preauth_close" if preauth else "postauth_close",
                  user=m["user"], ip=m["ip"], port=int(m["port"]),
                  invalid_user=(m["who"] == "invalid user"), terminal=True)

    m = RE_DISCONNECTED_FROM_USER.match(msg)
    if m:
        preauth = m["who"] != "user"
        return ev("preauth_close" if preauth else "postauth_close",
                  user=m["user"], ip=m["ip"], port=int(m["port"]),
                  invalid_user=(m["who"] == "invalid user"), terminal=True)

    m = RE_MAX_ATTEMPTS.match(msg)
    if m:
        return ev("max_attempts", user=m["user"], ip=m["ip"], port=int(m["port"]), terminal=True)

    m = RE_CLOSED_BY_IP.match(msg)
    if m:
        return ev("no_auth", ip=m["ip"], port=int(m["port"]), terminal=True)

    m = RE_RESET_BY_IP.match(msg)
    if m:
        return ev("no_auth", ip=m["ip"], port=int(m["port"]), terminal=True)

    m = RE_RECEIVED_DISCONNECT.match(msg)
    if m:
        return ev("disconnect", ip=m["ip"], port=int(m["port"]), detail=m["detail"], terminal=True)

    m = RE_BANNER.match(msg)
    if m:
        return ev("no_auth", ip=m["ip"], port=int(m["port"]), detail=m["detail"], terminal=True)

    m = RE_DISPATCH_FATAL.match(msg)
    if m:
        return ev("no_auth", ip=m["ip"], port=int(m["port"]), detail=m["detail"], terminal=True)

    m = RE_UNABLE_NEGOTIATE.match(msg)
    if m:
        return ev("no_auth", ip=m["ip"], port=int(m["port"]), detail=m["detail"], terminal=True)

    m = RE_TIMEOUT_PREAUTH.match(msg)
    if m:
        return ev("no_auth", ip=m["ip"], port=int(m["port"]), terminal=True)

    m = RE_CONNECTION_FROM.match(msg)
    if m:
        return ev("connect", ip=m["ip"], port=int(m["port"]))

    m = RE_PAM_AUTH_FAIL.match(msg)
    if m:
        return ev("pam_failure", user=m["user"], ip=m["ip"], method="pam")

    m = RE_PAM_UNKNOWN_USER.match(msg)
    if m:
        return ev("pam_failure", user=m["user"], ip=m["ip"], method="pam", invalid_user=True)

    m = RE_PAM_UNIX_FAIL.match(msg)
    if m:
        return ev("pam_failure", ip=m["ip"], user=m["user"], method="pam")

    m = RE_KEX_GENERIC.match(msg)
    if m:
        return ev("no_auth", detail=m["detail"])

    return None


# ---------------------------------------------------------------------------
# Aggregation: one notification per connection
# ---------------------------------------------------------------------------

@dataclass
class Connection:
    key: Tuple
    first_ts: float
    last_ts: float
    ip: Optional[str] = None
    port: Optional[int] = None
    user: Optional[str] = None
    invalid_user: bool = False
    methods: List[str] = field(default_factory=list)
    details: List[str] = field(default_factory=list)
    attempts: int = 0
    authenticated: bool = False
    notified: bool = False
    event_count: int = 0
    reason: Optional[str] = None
    saw_connect: bool = False

    def update(self, ev: SshEvent) -> None:
        self.last_ts = ev.ts
        self.event_count += 1
        if ev.ip:
            self.ip = ev.ip
        if ev.port:
            self.port = ev.port
        if ev.user:
            self.user = ev.user
        if ev.invalid_user:
            self.invalid_user = True
        if ev.method and ev.method not in self.methods:
            self.methods.append(ev.method)
        if ev.kind in ("failed", "pam_failure"):
            self.attempts += 1
        if ev.detail:
            detail = ev.detail.strip()
            if detail and detail not in self.details:
                self.details.append(detail)
        if ev.kind == "connect":
            self.saw_connect = True
        if ev.terminal or ev.kind == "accepted":
            self.reason = ev.raw

    def absorb(self, other: "Connection") -> None:
        self.first_ts = min(self.first_ts, other.first_ts)
        self.last_ts = max(self.last_ts, other.last_ts)
        self.ip = self.ip or other.ip
        self.port = self.port or other.port
        self.user = self.user or other.user
        self.invalid_user = self.invalid_user or other.invalid_user
        for m in other.methods:
            if m not in self.methods:
                self.methods.append(m)
        for d in other.details:
            if d not in self.details:
                self.details.append(d)
        self.attempts += other.attempts
        self.authenticated = self.authenticated or other.authenticated
        self.saw_connect = self.saw_connect or other.saw_connect
        self.event_count += other.event_count
        self.reason = self.reason or other.reason

    @property
    def source(self) -> str:
        if self.ip and self.port:
            return f"{self.ip}:{self.port}"
        return self.ip or "unknown"

    @property
    def auth_related(self) -> bool:
        return bool(self.attempts or self.user or self.invalid_user)


class Aggregator:
    """Groups sshd log lines into connections and emits one result each.

    Single-threaded: call handle() / sweep() from one loop only.
    """

    MAX_TRACKED = 5000

    def __init__(self, cfg: Config, emit: Callable[[Connection, str], None]):
        self.cfg = cfg
        self.emit = emit
        self.conns: Dict[Tuple, Connection] = {}
        self.by_pid: Dict[str, Tuple[Tuple, float]] = {}
        self.notified: Dict[Tuple, float] = {}

    # -- key resolution ----------------------------------------------------
    def _resolve_key(self, ev: SshEvent) -> Optional[Tuple]:
        if ev.ip and ev.port:
            key = (ev.ip, ev.port)
            if ev.pid:
                previous = self.by_pid.get(ev.pid)
                if previous and previous[0] != key:
                    self._merge(previous[0], key)
                self.by_pid[ev.pid] = (key, ev.ts)
            return key
        if ev.pid:
            previous = self.by_pid.get(ev.pid)
            if previous:
                return previous[0]
            # Remember the pid so a later line from the same process that does
            # carry ip/port (auth result) can be merged into this connection.
            key = ("pid", ev.pid)
            self.by_pid[ev.pid] = (key, ev.ts)
            return key
        if ev.ip:
            return ("ip", ev.ip)
        return None

    def _merge(self, src_key: Tuple, dst_key: Tuple) -> None:
        src = self.conns.pop(src_key, None)
        if src is None:
            return
        for pid, (key, ts) in list(self.by_pid.items()):
            if key == src_key:
                self.by_pid[pid] = (dst_key, ts)
        dst = self.conns.get(dst_key)
        if dst is None:
            src.key = dst_key
            self.conns[dst_key] = src
        else:
            dst.absorb(src)

    # -- event handling ----------------------------------------------------
    def handle(self, ev: Optional[SshEvent]) -> None:
        if ev is None:
            return
        key = self._resolve_key(ev)
        if key is None:
            LOG.debug("event without ip/pid, ignored: %s", ev.raw)
            return
        conn = self.conns.get(key)
        if conn is None:
            conn = Connection(key=key, first_ts=ev.ts, last_ts=ev.ts)
            self.conns[key] = conn
            if len(self.conns) > self.MAX_TRACKED:
                self._evict_oldest()
        conn.update(ev)

        if ev.kind == "accepted":
            conn.authenticated = True
            self._finish(conn, ev.ts)
        elif ev.terminal:
            if conn.authenticated:
                self._drop(key)
            else:
                self._finish(conn, ev.ts)

    def sweep(self, now: float) -> None:
        """Flush connections that went quiet without a terminal log line."""
        timeout = self.cfg.flush_timeout
        for key, conn in list(self.conns.items()):
            if now - conn.last_ts >= timeout:
                if not conn.authenticated:
                    conn.reason = conn.reason or (
                        f"no further activity for {timeout:.0f}s - connection dropped "
                        "before authentication completed"
                    )
                self._finish(conn, now)
        self._prune(now)

    def flush_all(self, now: float) -> None:
        for conn in list(self.conns.values()):
            if not conn.authenticated:
                conn.reason = conn.reason or "connection still open when replay ended"
            self._finish(conn, now)

    # -- internals ---------------------------------------------------------
    def _evict_oldest(self) -> None:
        oldest = min(self.conns.values(), key=lambda c: c.last_ts)
        LOG.warning("too many tracked connections, flushing %s early", oldest.source)
        self._finish(oldest, oldest.last_ts)

    def _drop(self, key: Tuple) -> None:
        self.conns.pop(key, None)

    def _finish(self, conn: Connection, now: float) -> None:
        if not conn.notified:
            category = self._categorize(conn)
            if self._should_notify(conn, category, now):
                conn.notified = True
                self.notified[conn.key] = now
                try:
                    self.emit(conn, category)
                except Exception:  # never let a formatting bug kill the daemon
                    LOG.exception("emit failed for %s", conn.source)
        self._drop(conn.key)

    @staticmethod
    def _categorize(conn: Connection) -> str:
        if conn.authenticated:
            return "success"
        return "failure" if conn.auth_related else "no_auth"

    def _should_notify(self, conn: Connection, category: str, now: float) -> bool:
        if category == "success" and not self.cfg.notify_success:
            return False
        if category == "failure" and not self.cfg.notify_failure:
            return False
        if category == "no_auth" and not self.cfg.notify_no_auth:
            return False
        if conn.ip and conn.ip in self.cfg.ignore_ips:
            LOG.debug("ignoring %s (IGNORE_IPS)", conn.ip)
            return False
        if conn.user and conn.user in self.cfg.ignore_users:
            LOG.debug("ignoring user %s (IGNORE_USERS)", conn.user)
            return False
        if category != "success":
            last = self.notified.get(conn.key)
            if last is not None and now - last < self.cfg.dedup_ttl:
                LOG.debug("duplicate late event for %s suppressed", conn.source)
                return False
        return True

    def _prune(self, now: float) -> None:
        ttl = max(self.cfg.dedup_ttl * 2, 600.0)
        for pid, (key, ts) in list(self.by_pid.items()):
            if now - ts > ttl:
                del self.by_pid[pid]
        for key, ts in list(self.notified.items()):
            if now - ts > ttl:
                del self.notified[key]


# ---------------------------------------------------------------------------
# Message formatting
# ---------------------------------------------------------------------------

def _esc(value) -> str:
    return html.escape(str(value), quote=False)


def _truncate(value: str, limit: int = 200) -> str:
    value = " ".join(str(value).split())
    return value if len(value) <= limit else value[: limit - 1] + "\u2026"


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(ts))


def format_alert(conn: Connection, cfg: Config, category: str) -> str:
    host = _esc(cfg.host)
    lines: List[str] = []
    if category == "success":
        lines.append("\u2705 <b>SSH login successful</b>")
    elif category == "failure":
        lines.append("\U0001f6ab <b>SSH authentication failed</b>")
    else:
        lines.append("\u26a0\ufe0f <b>SSH connection attempt - no authentication</b>")

    lines.append(f"<b>Host:</b> {host}")
    if conn.user:
        user = _esc(conn.user) + (" (invalid user)" if conn.invalid_user else "")
        lines.append(f"<b>User:</b> {user}")
    if category == "success" and conn.methods:
        method = _esc(conn.methods[0])
        if conn.details:
            method += f" ({_truncate(_esc(conn.details[-1]), 90)})"
        lines.append(f"<b>Method:</b> {method}")
    if category == "failure" and conn.attempts:
        methods = ", ".join(_esc(m) for m in conn.methods) or "unknown"
        lines.append(f"<b>Attempts:</b> {conn.attempts} ({methods})")
    lines.append(f"<b>From:</b> {_esc(conn.source)}")
    if category != "success" and conn.details and conn.attempts:
        shown = "; ".join(_truncate(_esc(d), 90) for d in conn.details[-2:])
        lines.append(f"<b>Details:</b> {shown}")
    reason = conn.reason or "connection ended without a final log line"
    lines.append(f"<b>Reason:</b> {_truncate(_esc(reason), 240)}")
    lines.append(f"<b>Time:</b> {_esc(_fmt_ts(conn.first_ts))}")

    text = "\n".join(lines)
    if len(text) > TELEGRAM_MAX_LEN:
        text = text[: TELEGRAM_MAX_LEN - 1] + "\u2026"
    return text


def format_startup(cfg: Config) -> str:
    return "\n".join(
        [
            "\U0001f7e2 <b>ssh-notifier started</b>",
            f"<b>Host:</b> {_esc(cfg.host)}",
            f"<b>Watching:</b> {_esc(cfg.syslog_file or 'sshd events in the systemd journal')}",
            f"<b>Time:</b> {_esc(_fmt_ts(time.time()))}",
        ]
    )


def format_test(cfg: Config) -> str:
    return "\n".join(
        [
            "\U0001f9ea <b>ssh-notifier test</b>",
            f"<b>Host:</b> {_esc(cfg.host)}",
            "If you can read this, Telegram delivery works.",
            f"<b>Time:</b> {_esc(_fmt_ts(time.time()))}",
        ]
    )


# ---------------------------------------------------------------------------
# Telegram delivery
# ---------------------------------------------------------------------------

class TelegramError(Exception):
    def __init__(self, message: str, retry_after: Optional[float] = None):
        super().__init__(message)
        self.retry_after = retry_after


class TelegramClient:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base = cfg.telegram_api_base.rstrip("/")

    def send_message(self, text: str) -> None:
        url = f"{self.base}/bot{self.cfg.telegram_bot_token}/sendMessage"
        payload = {
            "chat_id": self.cfg.telegram_chat_id,
            "text": text,
            "disable_web_page_preview": "true",
        }
        if self.cfg.telegram_parse_mode:
            payload["parse_mode"] = self.cfg.telegram_parse_mode
        if self.cfg.telegram_message_thread_id:
            payload["message_thread_id"] = self.cfg.telegram_message_thread_id
        data = urllib.parse.urlencode(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.send_timeout) as resp:
                body = resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()
            retry_after = None
            description = f"HTTP {exc.code}"
            try:
                parsed = json.loads(body.decode("utf-8", "replace"))
                description = parsed.get("description", description)
                retry_after = (parsed.get("parameters") or {}).get("retry_after")
            except Exception:
                pass
            raise TelegramError(f"Telegram API rejected the message: {description}", retry_after) from exc
        except urllib.error.URLError as exc:
            raise TelegramError(f"cannot reach Telegram API: {exc.reason}") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise TelegramError(f"Telegram API timed out: {exc}") from exc

        try:
            parsed = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            parsed = {}
        if not parsed.get("ok", False):
            raise TelegramError(f"Telegram API returned ok=false: {parsed.get('description', body[:200])}")


class FloodGuard:
    """Caps how many non-success alerts go out per time window."""

    def __init__(self, max_alerts: int, window: float):
        self.max_alerts = max_alerts
        self.window = window
        self.window_start = time.time()
        self.count = 0
        self.suppressed = 0
        self.sources: "collections.Counter[str]" = collections.Counter()
        self.pending: List[Tuple[int, Dict[str, int], float]] = []

    @property
    def enabled(self) -> bool:
        return self.max_alerts > 0 and self.window > 0

    def rotate_if_due(self, now: float) -> None:
        if not self.enabled:
            return
        if now - self.window_start >= self.window:
            if self.suppressed:
                self.pending.append((self.suppressed, dict(self.sources), self.window))
            self.window_start = now
            self.count = 0
            self.suppressed = 0
            self.sources.clear()

    def allow(self, now: float, source: Optional[str] = None) -> bool:
        if not self.enabled:
            return True
        self.rotate_if_due(now)
        if self.count < self.max_alerts:
            self.count += 1
            return True
        self.suppressed += 1
        if source:
            self.sources[source] += 1
        return False

    def take_pending(self) -> List[Tuple[int, Dict[str, int], float]]:
        pending, self.pending = self.pending, []
        return pending


def format_digest(suppressed: int, sources: Dict[str, int], window: float) -> str:
    lines = [
        "\U0001f6e1\ufe0f <b>SSH alert digest</b>",
        f"{suppressed} further failed/aborted SSH attempts in the last {window:.0f}s were suppressed.",
    ]
    if sources:
        top = sorted(sources.items(), key=lambda kv: kv[1], reverse=True)[:5]
        lines.append("<b>Top sources:</b> " + ", ".join(f"{_esc(ip)} ({n})" for ip, n in top))
    return "\n".join(lines)


class Notifier:
    """Queue + worker thread that delivers messages with retries."""

    def __init__(self, cfg: Config, client: Optional[TelegramClient] = None, dry_run: bool = False):
        self.cfg = cfg
        self.client = client
        self.dry_run = dry_run
        self.queue: "queue.Queue[str]" = queue.Queue(maxsize=max(1, cfg.queue_size))
        self.flood = FloodGuard(cfg.flood_max_alerts, cfg.flood_window_seconds)
        self.dropped = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._worker, name="telegram-sender", daemon=True)
        self._thread.start()

    def stop(self, drain_seconds: float = 10.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=drain_seconds)

    def submit(self, category: str, text: str, source: Optional[str] = None) -> None:
        if category == "success" and not self.cfg.notify_success:
            return
        if category == "failure" and not self.cfg.notify_failure:
            return
        if category == "no_auth" and not self.cfg.notify_no_auth:
            return
        if category != "success" and not self.flood.allow(time.time(), source):
            LOG.warning("alert suppressed by flood guard (%s)", category)
            return
        self.enqueue(text)

    def enqueue(self, text: str) -> None:
        try:
            self.queue.put_nowait(text)
        except queue.Full:
            try:
                self.queue.get_nowait()
                self.dropped += 1
                LOG.warning("send queue full, dropped %d message(s)", self.dropped)
                self.queue.put_nowait(text)
            except (queue.Empty, queue.Full):
                pass

    def tick(self) -> None:
        self.flood.rotate_if_due(time.time())
        for suppressed, sources, window in self.flood.take_pending():
            self.enqueue(format_digest(suppressed, sources, window))

    def _worker(self) -> None:
        while not self._stop.is_set() or not self.queue.empty():
            try:
                text = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._deliver(text)
            finally:
                self.queue.task_done()

    def _deliver(self, text: str) -> None:
        if self.dry_run or self.client is None:
            print(text, flush=True)
            return
        delay = 2.0
        attempts = max(1, self.cfg.send_max_attempts)
        for attempt in range(1, attempts + 1):
            try:
                self.client.send_message(text)
                LOG.info("notification sent")
                return
            except TelegramError as exc:
                if attempt == attempts:
                    LOG.error("giving up after %d attempts: %s", attempts, exc)
                    return
                wait = float(exc.retry_after) if exc.retry_after else delay
                LOG.warning("send failed (%d/%d): %s - retrying in %.0fs", attempt, attempts, exc, wait)
                if self._stop.wait(wait):
                    return
                delay = min(delay * 2, 60.0)


# ---------------------------------------------------------------------------
# Log sources
# ---------------------------------------------------------------------------

@dataclass
class LogEntry:
    message: str
    pid: Optional[str] = None
    ts: float = 0.0
    cursor: Optional[str] = None


def _journal_ts(data: dict) -> float:
    for field in ("__REALTIME_TIMESTAMP", "_SOURCE_REALTIME_TIMESTAMP"):
        value = data.get(field)
        if value:
            try:
                return int(value) / 1_000_000.0
            except (TypeError, ValueError):
                continue
    return time.time()


def parse_journal_line(line: str) -> Optional[LogEntry]:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except ValueError:
        return None
    message = data.get("MESSAGE")
    if isinstance(message, list):  # journald encodes non-UTF8 as a byte array
        message = bytes(message).decode("utf-8", "replace")
    if not message:
        return None
    ident = data.get("SYSLOG_IDENTIFIER") or data.get("_COMM") or ""
    exe = os.path.basename(data.get("_EXE") or "")
    if not (ident.startswith("sshd") or exe.startswith("sshd")):
        return None
    return LogEntry(
        message=message,
        pid=str(data.get("_PID") or data.get("SYSLOG_PID") or "") or None,
        ts=_journal_ts(data),
        cursor=data.get("__CURSOR"),
    )


class JournalReader(threading.Thread):
    """Follows sshd entries in the systemd journal, resuming from a cursor."""

    def __init__(self, units: List[str], out: "queue.Queue[LogEntry]",
                 identifiers: Optional[List[str]] = None,
                 stall_seconds: float = 0.0):
        super().__init__(daemon=True, name="journal-reader")
        self.units = list(units or [])
        self.identifiers = list(identifiers or [])
        self.out = out
        self.cursor: Optional[str] = None
        self.stall_seconds = float(stall_seconds or 0.0)
        self.last_line_ts = time.time()
        self._proc: Optional[subprocess.Popen] = None
        self._stall_restart = False
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()
        proc = self._proc
        if proc is not None:
            try:
                proc.terminate()   # unblock the read loop, which waits for a line
            except OSError:
                pass

    def _base_cmd(self) -> List[str]:
        cmd = ["journalctl", "--no-pager", "--output=json"]
        for unit in self.units:
            cmd += ["--unit", unit]
        for ident in self.identifiers:
            cmd += ["--identifier", ident]
        return cmd

    def _last_cursor(self) -> Optional[str]:
        cmd = self._base_cmd() + ["--lines=1"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.warning("could not read the journal: %s", exc)
            return None
        if proc.returncode != 0:
            LOG.warning("journalctl failed (%s): %s", proc.returncode, proc.stderr.strip()[:300])
            return None
        for line in proc.stdout.splitlines():
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if data.get("__CURSOR"):
                return data["__CURSOR"]
        return None

    def _build_cmd(self, use_cursor: bool) -> List[str]:
        cmd = self._base_cmd() + ["--follow", "--lines=0"]
        if use_cursor and self.cursor:
            cmd.append("--after-cursor=" + self.cursor)
        return cmd

    def _newest_entry_ts(self) -> Optional[float]:
        """Timestamp of the newest entry this reader can see, None when unknown."""
        cmd = self._base_cmd() + ["--lines=1"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.warning("stall probe failed: %s", exc)
            return None
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if data.get("__REALTIME_TIMESTAMP") or data.get("_SOURCE_REALTIME_TIMESTAMP"):
                return _journal_ts(data)
        return None

    def _watchdog(self) -> None:
        """Restart the follower when the journal moves on but we receive nothing.

        journalctl --follow can go silent without exiting - after a journal file
        rotation, for example. The process stays alive, prints no error and no new
        entry ever arrives, so nothing in the normal restart path notices it.
        """
        if self.stall_seconds <= 0:
            return
        interval = max(1.0, min(self.stall_seconds / 2.0, 60.0))
        while not self._stop.wait(interval):
            proc = self._proc
            if proc is None or proc.poll() is not None:
                continue
            idle = time.time() - self.last_line_ts
            if idle < self.stall_seconds:
                continue
            newest = self._newest_entry_ts()
            if newest is None or (time.time() - newest) >= self.stall_seconds:
                continue  # the journal itself is idle - there is nothing to read
            LOG.warning(
                "journal follower delivered nothing for %.0fs while the journal is active; restarting it",
                idle,
            )
            self._stall_restart = True
            self.last_line_ts = time.time()
            try:
                proc.terminate()
            except OSError:
                pass

    def _drain_stderr(self, proc: subprocess.Popen) -> None:
        try:
            for line in proc.stderr:
                line = line.strip()
                if line and "Hint:" not in line:
                    LOG.warning("journalctl: %s", line)
        except Exception:
            pass

    def run(self) -> None:
        if self.cursor is None:
            self.cursor = self._last_cursor()
        backoff = 1.0
        use_cursor = True
        if self.stall_seconds > 0:
            threading.Thread(target=self._watchdog, name="journal-watchdog", daemon=True).start()
        while not self._stop.is_set():
            cmd = self._build_cmd(use_cursor)
            LOG.debug("starting %s", " ".join(cmd))
            try:
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, bufsize=1, errors="replace",
                )
            except FileNotFoundError:
                LOG.error("journalctl not found - install systemd or set SYSLOG_FILE")
                return
            self._proc = proc
            threading.Thread(target=self._drain_stderr, args=(proc,), daemon=True).start()
            consumed = 0
            try:
                for line in proc.stdout:
                    self.last_line_ts = time.time()
                    if self._stop.is_set():
                        break
                    entry = parse_journal_line(line)
                    if entry is None:
                        continue
                    consumed += 1
                    if entry.cursor:
                        self.cursor = entry.cursor
                    self.out.put(entry)
            except Exception as exc:  # pragma: no cover - defensive
                LOG.warning("journal reader error: %s", exc)
            finally:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                self._proc = None
            if self._stop.is_set():
                break
            if self._stall_restart:
                # watchdog-initiated: keep the cursor so nothing between the last
                # consumed entry and now is lost
                self._stall_restart = False
                backoff = 1.0
                continue
            if consumed:
                backoff = 1.0
            if proc.returncode not in (0, None) and use_cursor and not consumed:
                LOG.warning("journalctl exited (%s); retrying without cursor", proc.returncode)
                use_cursor = False
                continue
            LOG.warning("journalctl exited (%s); restarting in %.0fs", proc.returncode, backoff)
            self._stop.wait(backoff)
            backoff = min(backoff * 2, 30.0)


RE_SYSLOG_LINE = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?P<bsd>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<ident>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)


def parse_syslog_line(line: str) -> Optional[LogEntry]:
    m = RE_SYSLOG_LINE.match(line.strip())
    if not m:
        return None
    ident = m["ident"]
    if not (ident.startswith("sshd") or "sshd" in ident):
        return None
    ts = time.time()
    if m["iso"]:
        try:
            from datetime import datetime

            iso = m["iso"].replace(" ", "T").replace("Z", "+00:00")
            ts = datetime.fromisoformat(iso).timestamp()
        except ValueError:
            pass
    else:
        try:
            parsed = time.strptime(f"{time.localtime().tm_year} {m['bsd']}", "%Y %b %d %H:%M:%S")
            ts = time.mktime(parsed)
        except ValueError:
            pass
    return LogEntry(message=m["msg"], pid=m["pid"], ts=ts)


class SyslogFileReader(threading.Thread):
    """Tails a syslog file (/var/log/auth.log, /var/log/secure, ...)."""

    def __init__(self, path: str, out: "queue.Queue[LogEntry]"):
        super().__init__(daemon=True, name="syslog-reader")
        self.path = path
        self.out = out
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        fh = None
        inode = None
        try:
            while not self._stop.is_set():
                if fh is None:
                    try:
                        fh = open(self.path, "r", encoding="utf-8", errors="replace")
                        fh.seek(0, os.SEEK_END)
                        inode = os.fstat(fh.fileno()).st_ino
                    except OSError as exc:
                        LOG.warning("cannot open %s: %s", self.path, exc)
                        self._stop.wait(5.0)
                        continue
                line = fh.readline()
                if line:
                    entry = parse_syslog_line(line)
                    if entry:
                        self.out.put(entry)
                    continue
                self._stop.wait(0.5)
                try:
                    stat = os.stat(self.path)
                    if stat.st_ino != inode or stat.st_size < fh.tell():
                        LOG.info("%s rotated, reopening", self.path)
                        fh.close()
                        fh = None
                except OSError:
                    fh.close()
                    fh = None
        finally:
            if fh is not None:
                fh.close()


def read_journal_history(units: List[str], since: Optional[str], lines: Optional[int],
                         identifiers: Optional[List[str]] = None) -> List[LogEntry]:
    cmd = ["journalctl", "--no-pager", "--output=json"]
    for unit in units or []:
        cmd += ["--unit", unit]
    for ident in identifiers or []:
        cmd += ["--identifier", ident]
    if since:
        cmd += ["--since", since]
    if lines:
        cmd += ["--lines", str(lines)]
    if not since and not lines:
        cmd += ["--lines", "200"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"journalctl failed: {exc}")
    if proc.returncode != 0:
        raise SystemExit(f"journalctl failed ({proc.returncode}): {proc.stderr.strip()[:400]}")
    entries = []
    for line in proc.stdout.splitlines():
        entry = parse_journal_line(line)
        if entry:
            entries.append(entry)
    return entries


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


def cmd_run(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config, require_file=bool(args.config))
    setup_logging(cfg.log_level)
    client = None
    if not args.dry_run:
        cfg.require_telegram()
        client = TelegramClient(cfg)

    notifier = Notifier(cfg, client=client, dry_run=args.dry_run)
    notifier.start()
    if cfg.notify_startup and not args.dry_run:
        notifier.enqueue(format_startup(cfg))

    entries: "queue.Queue[LogEntry]" = queue.Queue(maxsize=20000)
    if cfg.syslog_file:
        reader = SyslogFileReader(cfg.syslog_file, entries)
    else:
        reader = JournalReader(cfg.journal_units, entries, cfg.journal_identifiers, cfg.stall_seconds)
    reader.start()
    LOG.info(
        "watching %s as %s (dry_run=%s)",
        cfg.syslog_file or "sshd events in the systemd journal", cfg.host, args.dry_run,
    )

    stop = threading.Event()

    def _handle_signal(signum, _frame):
        LOG.info("received signal %s, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    aggregator = Aggregator(
        cfg,
        emit=lambda conn, category: notifier.submit(
            category, format_alert(conn, cfg, category), source=conn.ip
        ),
    )

    try:
        while not stop.is_set():
            try:
                entry = entries.get(timeout=1.0)
            except queue.Empty:
                entry = None
            if entry is not None:
                event = parse_message(entry.message, entry.pid, entry.ts)
                if event is not None:
                    aggregator.handle(event)
                else:
                    LOG.debug("ignored line: %s", entry.message)
            aggregator.sweep(time.time())
            notifier.tick()
    finally:
        reader.stop()
        aggregator.flush_all(time.time())
        notifier.tick()
        notifier.stop()
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config, require_file=bool(args.config))
    setup_logging(cfg.log_level)
    cfg.require_telegram()
    client = TelegramClient(cfg)
    try:
        client.send_message(format_test(cfg))
    except TelegramError as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1
    print("Test message sent to chat %s." % cfg.telegram_chat_id)
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config, require_file=bool(args.config))
    setup_logging(cfg.log_level)
    client = None
    if args.send:
        cfg.require_telegram()
        client = TelegramClient(cfg)
    notifier = Notifier(cfg, client=client, dry_run=not args.send)
    notifier.start()

    if cfg.syslog_file:
        entries = []
        with open(cfg.syslog_file, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                entry = parse_syslog_line(line)
                if entry:
                    entries.append(entry)
    else:
        entries = read_journal_history(cfg.journal_units, args.since, args.lines, cfg.journal_identifiers)
    LOG.info("replaying %d sshd log entries", len(entries))

    aggregator = Aggregator(
        cfg,
        emit=lambda conn, category: notifier.submit(
            category, format_alert(conn, cfg, category), source=conn.ip
        ),
    )
    for entry in entries:
        event = parse_message(entry.message, entry.pid, entry.ts)
        if event is not None:
            aggregator.handle(event)
    aggregator.flush_all(time.time())
    notifier.tick()
    notifier.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-notifier",
        description="Send a Telegram notification for every SSH connection attempt.",
    )
    parser.add_argument("--version", action="version", version=f"ssh-notifier {__version__}")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="watch sshd and send notifications (default)")
    run.add_argument("--config", help=f"config file (default {DEFAULT_CONFIG_PATH})")
    run.add_argument("--dry-run", action="store_true",
                     help="print notifications instead of sending them to Telegram")
    run.set_defaults(func=cmd_run)

    test = sub.add_parser("test", help="send a test message to verify Telegram delivery")
    test.add_argument("--config", help=f"config file (default {DEFAULT_CONFIG_PATH})")
    test.set_defaults(func=cmd_test)

    replay = sub.add_parser("replay", help="replay historic sshd log entries")
    replay.add_argument("--config", help=f"config file (default {DEFAULT_CONFIG_PATH})")
    replay.add_argument("--since", help='journalctl time, e.g. "-1h" or "2026-01-01 10:00:00"')
    replay.add_argument("--lines", type=int, help="number of historic entries to replay")
    replay.add_argument("--send", action="store_true",
                        help="actually send to Telegram (default: print only)")
    replay.set_defaults(func=cmd_replay)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in ("run", "test", "replay", "-h", "--help", "--version"):
        argv = ["run"] + argv
    args = build_parser().parse_args(argv)
    if not getattr(args, "func", None):
        build_parser().print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
