#!/usr/bin/env python3
"""Unit tests for ssh_notifier (stdlib only, no network, no journal access)."""

import importlib.util
import os
import pathlib
import queue
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("ssh_notifier", ROOT / "ssh_notifier.py")
sn = importlib.util.module_from_spec(_spec)
sys.modules["ssh_notifier"] = sn
_spec.loader.exec_module(sn)

TS = 1_700_000_000.0


def ev(line, pid="100", ts=TS):
    return sn.parse_message(line, pid=pid, ts=ts)


class ParseTests(unittest.TestCase):
    def test_accepted_publickey_with_fingerprint(self):
        e = ev("Accepted publickey for fedora from 127.0.0.1 port 46090 ssh2: "
               "ED25519 SHA256:RuOxcP8CvmG6t+jxm3CZOruBZCto3bfvOva1NiCw/PI")
        self.assertEqual(e.kind, "accepted")
        self.assertEqual((e.user, e.ip, e.port, e.method), ("fedora", "127.0.0.1", 46090, "publickey"))
        self.assertIn("SHA256:", e.detail)
        self.assertFalse(e.terminal)

    def test_accepted_password_without_detail(self):
        e = ev("Accepted password for root from 10.0.0.5 port 22 ssh2")
        self.assertEqual(e.kind, "accepted")
        self.assertEqual(e.method, "password")
        self.assertIsNone(e.detail)

    def test_failed_password_invalid_user(self):
        e = ev("Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2")
        self.assertEqual(e.kind, "failed")
        self.assertTrue(e.invalid_user)
        self.assertEqual((e.user, e.ip, e.port), ("admin", "203.0.113.9", 51234))

    def test_failed_publickey_with_fingerprint(self):
        e = ev("Failed publickey for fedora from 127.0.0.1 port 46108 ssh2: "
               "ED25519 SHA256:abc")
        self.assertEqual(e.kind, "failed")
        self.assertFalse(e.invalid_user)
        self.assertEqual(e.detail, "ED25519 SHA256:abc")

    def test_invalid_user(self):
        e = ev("Invalid user nosuchuser_xyz from 127.0.0.1 port 46104")
        self.assertEqual(e.kind, "invalid_user")
        self.assertTrue(e.invalid_user)

    def test_closed_by_invalid_user_preauth(self):
        e = ev("Connection closed by invalid user nosuchuser_xyz 127.0.0.1 port 46104 [preauth]")
        self.assertEqual(e.kind, "preauth_close")
        self.assertTrue(e.terminal)
        self.assertTrue(e.invalid_user)

    def test_closed_by_authenticating_user_preauth(self):
        e = ev("Connection closed by authenticating user fedora 127.0.0.1 port 46108 [preauth]")
        self.assertEqual(e.kind, "preauth_close")
        self.assertTrue(e.terminal)
        self.assertFalse(e.invalid_user)

    def test_closed_by_user_postauth(self):
        e = ev("Connection closed by user fedora 10.0.0.2 port 40000")
        self.assertEqual(e.kind, "postauth_close")
        self.assertTrue(e.terminal)

    def test_disconnected_from_authenticating_user(self):
        e = ev("Disconnected from authenticating user fedora 127.0.0.1 port 46108 [preauth]")
        self.assertEqual(e.kind, "preauth_close")
        self.assertTrue(e.terminal)

    def test_disconnected_from_user_postauth(self):
        e = ev("Disconnected from user fedora 10.0.0.2 port 40000")
        self.assertEqual(e.kind, "postauth_close")

    def test_maximum_authentication_attempts(self):
        e = ev("Maximum authentication attempts exceeded for root from 203.0.113.9 port 51234 ssh2 [preauth]")
        self.assertEqual(e.kind, "max_attempts")
        self.assertTrue(e.terminal)

    def test_too_many_authentication_failures(self):
        e = ev("Too many authentication failures for root from 203.0.113.9 port 51234 ssh2 [preauth]")
        self.assertEqual(e.kind, "max_attempts")

    def test_received_disconnect_preauth(self):
        e = ev("Received disconnect from 203.0.113.9 port 51234:11: Bye Bye [preauth]")
        self.assertEqual(e.kind, "disconnect")
        self.assertTrue(e.terminal)

    def test_banner_exchange(self):
        e = ev("banner exchange: Connection from 127.0.0.1 port 46122: invalid format", pid="84542")
        self.assertEqual(e.kind, "no_auth")
        self.assertTrue(e.terminal)
        self.assertEqual((e.ip, e.port), ("127.0.0.1", 46122))

    def test_unable_to_negotiate(self):
        e = ev("Unable to negotiate with 203.0.113.9 port 51234: no matching key exchange method found.")
        self.assertEqual(e.kind, "no_auth")
        self.assertTrue(e.terminal)

    def test_connection_closed_by_ip_preauth(self):
        e = ev("Connection closed by 203.0.113.9 port 51234 [preauth]")
        self.assertEqual(e.kind, "no_auth")
        self.assertTrue(e.terminal)

    def test_connection_reset_by_ip(self):
        e = ev("Connection reset by 203.0.113.9 port 51234 [preauth]")
        self.assertEqual(e.kind, "no_auth")
        self.assertTrue(e.terminal)

    def test_timeout_before_authentication(self):
        e = ev("Timeout before authentication for 203.0.113.9 port 51234 [preauth]")
        self.assertEqual(e.kind, "no_auth")

    def test_connection_from_verbose(self):
        e = ev("Connection from 203.0.113.9 port 51234 on 10.0.0.1 port 22")
        self.assertEqual(e.kind, "connect")
        self.assertFalse(e.terminal)

    def test_pam_authentication_failure(self):
        e = ev("error: PAM: Authentication failure for root from 203.0.113.9")
        self.assertEqual(e.kind, "pam_failure")
        self.assertEqual((e.user, e.ip), ("root", "203.0.113.9"))

    def test_pam_unix_authentication_failure(self):
        e = ev("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
               "ruser= rhost=203.0.113.9  user=root")
        self.assertEqual(e.kind, "pam_failure")
        self.assertEqual((e.user, e.ip), ("root", "203.0.113.9"))

    def test_kex_exchange_identification(self):
        e = ev("error: kex_exchange_identification: Connection closed by remote host")
        self.assertEqual(e.kind, "no_auth")
        self.assertFalse(e.terminal)

    def test_ssh_dispatch_run_fatal(self):
        e = ev("ssh_dispatch_run_fatal: Connection from 203.0.113.9 port 51234: invalid format")
        self.assertEqual(e.kind, "no_auth")
        self.assertTrue(e.terminal)

    def test_irrelevant_lines_ignored(self):
        for line in (
            "pam_unix(sshd:session): session opened for user fedora(uid=1000) by fedora(uid=0)",
            "pam_unix(sshd:session): session closed for user fedora",
            "Received signal 15; terminating.",
            "User child is on pid 12345",
            "Starting session: subsystem 'sftp' for fedora from 10.0.0.2 port 40000",
            "Server listening on 0.0.0.0 port 22.",
            "",
        ):
            self.assertIsNone(ev(line), line)


class AggregatorTests(unittest.TestCase):
    def make(self, **overrides):
        cfg = sn.Config(**overrides)
        emitted = []
        agg = sn.Aggregator(cfg, lambda conn, cat: emitted.append((cat, conn)))
        return agg, emitted, cfg

    def test_success_emits_once(self):
        agg, emitted, _ = self.make()
        agg.handle(ev("Accepted publickey for fedora from 127.0.0.1 port 46090 ssh2: ED25519 SHA256:x"))
        agg.handle(ev("pam_unix(sshd:session): session opened for user fedora(uid=1000) by fedora(uid=0)"))
        agg.handle(ev("Disconnected from user fedora 127.0.0.1 port 46090"))
        self.assertEqual([c for c, _ in emitted], ["success"])
        self.assertEqual(emitted[0][1].user, "fedora")
        self.assertEqual(emitted[0][1].source, "127.0.0.1:46090")

    def test_invalid_user_is_failure(self):
        agg, emitted, _ = self.make()
        agg.handle(ev("Invalid user nosuchuser_xyz from 127.0.0.1 port 46104"))
        agg.handle(ev("Connection closed by invalid user nosuchuser_xyz 127.0.0.1 port 46104 [preauth]"))
        self.assertEqual([c for c, _ in emitted], ["failure"])
        conn = emitted[0][1]
        self.assertTrue(conn.invalid_user)
        self.assertEqual(conn.attempts, 0)
        self.assertIn("Connection closed by invalid user", conn.reason)

    def test_many_attempts_produce_one_alert(self):
        agg, emitted, _ = self.make()
        for i in range(6):
            agg.handle(ev("Failed password for invalid user root from 203.0.113.9 port 51234 ssh2", ts=TS + i))
        agg.handle(ev("Maximum authentication attempts exceeded for root from 203.0.113.9 port 51234 ssh2 [preauth]",
                      ts=TS + 6))
        self.assertEqual(len(emitted), 1)
        cat, conn = emitted[0]
        self.assertEqual(cat, "failure")
        self.assertEqual(conn.attempts, 6)
        self.assertEqual(conn.methods, ["password"])

    def test_failed_attempts_then_success_reports_success_only(self):
        agg, emitted, _ = self.make()
        agg.handle(ev("Failed publickey for fedora from 127.0.0.1 port 46108 ssh2: ED25519 SHA256:bad", ts=TS))
        agg.handle(ev("Accepted publickey for fedora from 127.0.0.1 port 46108 ssh2: ED25519 SHA256:good",
                      ts=TS + 1))
        self.assertEqual([c for c, _ in emitted], ["success"])

    def test_banner_error_is_no_auth(self):
        agg, emitted, _ = self.make()
        agg.handle(ev("banner exchange: Connection from 127.0.0.1 port 46122: invalid format", pid="84542"))
        self.assertEqual([c for c, _ in emitted], ["no_auth"])
        self.assertIsNone(emitted[0][1].user)

    def test_late_duplicate_event_suppressed(self):
        agg, emitted, _ = self.make()
        agg.handle(ev("Connection closed by authenticating user fedora 127.0.0.1 port 46108 [preauth]"))
        agg.handle(ev("Received disconnect from 127.0.0.1 port 46108:11: Bye Bye [preauth]", ts=TS + 1))
        self.assertEqual(len(emitted), 1)

    def test_pid_only_event_merges_into_connection(self):
        agg, emitted, _ = self.make()
        agg.handle(ev("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
                      "ruser= rhost=203.0.113.9  user=root", pid="777"))
        agg.handle(ev("Failed password for root from 203.0.113.9 port 51234 ssh2", pid="777", ts=TS + 1))
        agg.handle(ev("Connection closed by authenticating user root 203.0.113.9 port 51234 [preauth]",
                      pid="777", ts=TS + 2))
        self.assertEqual(len(emitted), 1)
        conn = emitted[0][1]
        self.assertEqual(conn.attempts, 2)
        self.assertEqual(conn.source, "203.0.113.9:51234")

    def test_ignore_ip(self):
        agg, emitted, _ = self.make(ignore_ips=["127.0.0.1"])
        agg.handle(ev("Accepted publickey for fedora from 127.0.0.1 port 46090 ssh2"))
        self.assertEqual(emitted, [])

    def test_ignore_user(self):
        agg, emitted, _ = self.make(ignore_users=["backup"])
        agg.handle(ev("Failed password for backup from 203.0.113.9 port 51234 ssh2"))
        agg.handle(ev("Connection closed by authenticating user backup 203.0.113.9 port 51234 [preauth]"))
        self.assertEqual(emitted, [])

    def test_category_toggles(self):
        agg, emitted, _ = self.make(notify_success=False, notify_no_auth=False)
        agg.handle(ev("Accepted publickey for fedora from 127.0.0.1 port 46090 ssh2"))
        agg.handle(ev("banner exchange: Connection from 127.0.0.1 port 46122: invalid format"))
        agg.handle(ev("Connection closed by authenticating user fedora 127.0.0.1 port 46108 [preauth]"))
        self.assertEqual([c for c, _ in emitted], ["failure"])

    def test_sweep_flushes_idle_connection(self):
        agg, emitted, _ = self.make(flush_timeout=20.0)
        agg.handle(ev("Connection from 203.0.113.9 port 51234 on 10.0.0.1 port 22"))
        agg.sweep(TS + 5)
        self.assertEqual(emitted, [])
        agg.sweep(TS + 25)
        self.assertEqual([c for c, _ in emitted], ["no_auth"])
        self.assertIn("no further activity", emitted[0][1].reason)
        self.assertEqual(agg.conns, {})

    def test_sweep_flushes_failed_connection_without_close(self):
        agg, emitted, _ = self.make(flush_timeout=10.0)
        agg.handle(ev("Failed password for root from 203.0.113.9 port 51234 ssh2"))
        agg.sweep(TS + 11)
        self.assertEqual([c for c, _ in emitted], ["failure"])


class FormatTests(unittest.TestCase):
    def setUp(self):
        self.cfg = sn.Config(host_label="test-host")

    def test_success_message(self):
        emitted = []
        agg = sn.Aggregator(self.cfg, lambda c, k: emitted.append((k, c)))
        agg.handle(ev("Accepted publickey for fedora from 127.0.0.1 port 46090 ssh2: ED25519 SHA256:abc"))
        text = sn.format_alert(emitted[0][1], self.cfg, "success")
        self.assertIn("SSH login successful", text)
        self.assertIn("<b>User:</b> fedora", text)
        self.assertIn("<b>Method:</b> publickey (ED25519 SHA256:abc)", text)
        self.assertIn("<b>From:</b> 127.0.0.1:46090", text)
        self.assertIn("test-host", text)

    def test_failure_message(self):
        emitted = []
        agg = sn.Aggregator(self.cfg, lambda c, k: emitted.append((k, c)))
        for i in range(3):
            agg.handle(ev("Failed password for invalid user root from 203.0.113.9 port 51234 ssh2", ts=TS + i))
        agg.handle(ev("Connection closed by invalid user root 203.0.113.9 port 51234 [preauth]", ts=TS + 3))
        text = sn.format_alert(emitted[0][1], self.cfg, "failure")
        self.assertIn("SSH authentication failed", text)
        self.assertIn("root (invalid user)", text)
        self.assertIn("<b>Attempts:</b> 3 (password)", text)
        self.assertIn("Connection closed by invalid user root", text)

    def test_no_auth_message(self):
        emitted = []
        agg = sn.Aggregator(self.cfg, lambda c, k: emitted.append((k, c)))
        agg.handle(ev("banner exchange: Connection from 127.0.0.1 port 46122: invalid format"))
        text = sn.format_alert(emitted[0][1], self.cfg, "no_auth")
        self.assertIn("no authentication", text)
        self.assertIn("127.0.0.1:46122", text)

    def test_hostile_username_is_escaped(self):
        emitted = []
        agg = sn.Aggregator(self.cfg, lambda c, k: emitted.append((k, c)))
        agg.handle(ev("Failed password for invalid user <b>root</b> from 203.0.113.9 port 51234 ssh2"))
        agg.handle(ev("Connection closed by invalid user <b>root</b> 203.0.113.9 port 51234 [preauth]"))
        text = sn.format_alert(emitted[0][1], self.cfg, "failure")
        self.assertNotIn("<b>root</b>", text)
        self.assertIn("&lt;b&gt;root&lt;/b&gt;", text)


class FloodGuardTests(unittest.TestCase):
    def test_limits_and_digest(self):
        guard = sn.FloodGuard(max_alerts=2, window=60.0)
        now = guard.window_start
        self.assertTrue(guard.allow(now, "1.1.1.1"))
        self.assertTrue(guard.allow(now, "1.1.1.1"))
        self.assertFalse(guard.allow(now, "2.2.2.2"))
        self.assertFalse(guard.allow(now, "2.2.2.2"))
        self.assertEqual(guard.take_pending(), [])
        guard.rotate_if_due(now + 61)
        pending = guard.take_pending()
        self.assertEqual(len(pending), 1)
        suppressed, sources, window = pending[0]
        self.assertEqual(suppressed, 2)
        self.assertEqual(sources, {"2.2.2.2": 2})
        self.assertEqual(window, 60.0)
        self.assertIn("2.2.2.2", sn.format_digest(suppressed, sources, window))

    def test_disabled_guard_allows_everything(self):
        guard = sn.FloodGuard(max_alerts=0, window=60.0)
        for _ in range(50):
            self.assertTrue(guard.allow(time.time(), "1.1.1.1"))


class ConfigTests(unittest.TestCase):
    def test_read_env_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("# comment\n"
                     "TELEGRAM_BOT_TOKEN='123:abc'\n"
                     "TELEGRAM_CHAT_ID=\"-100123\"\n"
                     "export NOTIFY_SUCCESS=false\n"
                     "IGNORE_IPS=127.0.0.1, 10.0.0.0/8\n"
                     "broken line\n")
            path = fh.name
        values = sn.read_env_file(path)
        self.assertEqual(values["TELEGRAM_BOT_TOKEN"], "123:abc")
        self.assertEqual(values["TELEGRAM_CHAT_ID"], "-100123")
        self.assertEqual(values["NOTIFY_SUCCESS"], "false")
        self.assertNotIn("broken line", values)

        cfg = sn.Config.load(path, require_file=True)
        self.assertEqual(cfg.telegram_bot_token, "123:abc")
        self.assertEqual(cfg.telegram_chat_id, "-100123")
        self.assertFalse(cfg.notify_success)
        self.assertEqual(cfg.ignore_ips, ["127.0.0.1", "10.0.0.0/8"])

    def test_missing_required_settings(self):
        cfg = sn.Config()
        with self.assertRaises(SystemExit):
            cfg.require_telegram()

    def test_bool_and_number_helpers(self):
        self.assertTrue(sn.as_bool("YES"))
        self.assertFalse(sn.as_bool("off"))
        self.assertTrue(sn.as_bool(None, True))
        self.assertEqual(sn.as_int("x", 7), 7)
        self.assertEqual(sn.as_float("2.5", 1.0), 2.5)


class JournalAndSyslogParsingTests(unittest.TestCase):
    def test_parse_journal_line_sshd(self):
        line = ('{"MESSAGE":"Accepted publickey for fedora from 127.0.0.1 port 1 ssh2",'
                '"SYSLOG_IDENTIFIER":"sshd-session","_PID":"42",'
                '"__REALTIME_TIMESTAMP":"1700000000000000","__CURSOR":"s=abc;i=1"}')
        entry = sn.parse_journal_line(line)
        self.assertEqual(entry.pid, "42")
        self.assertEqual(entry.ts, 1_700_000_000.0)
        self.assertEqual(entry.cursor, "s=abc;i=1")

    def test_parse_journal_line_ignores_systemd(self):
        line = ('{"MESSAGE":"Started OpenSSH server daemon.","SYSLOG_IDENTIFIER":"systemd",'
                '"_EXE":"/usr/lib/systemd/systemd"}')
        self.assertIsNone(sn.parse_journal_line(line))

    def test_parse_journal_line_byte_array_message(self):
        line = '{"MESSAGE":[104,105],"SYSLOG_IDENTIFIER":"sshd"}'
        self.assertEqual(sn.parse_journal_line(line).message, "hi")

    def test_reader_command_has_no_unit_filter_by_default(self):
        reader = sn.JournalReader([], queue.Queue())
        cmd = reader._build_cmd(use_cursor=False)
        self.assertNotIn("--unit", cmd)
        self.assertIn("--follow", cmd)
        self.assertIn("--lines=0", cmd)

    def test_reader_command_with_units_identifiers_and_cursor(self):
        reader = sn.JournalReader(["sshd.service"], queue.Queue(), ["sshd", "sshd-session"])
        cmd = reader._build_cmd(use_cursor=True)
        self.assertIn("--unit", cmd)
        self.assertIn("sshd.service", cmd)
        self.assertIn("--identifier", cmd)
        self.assertIn("sshd-session", cmd)
        reader.cursor = "s=x;i=1"
        self.assertIn("--after-cursor=s=x;i=1", reader._build_cmd(use_cursor=True))

    def test_parse_syslog_line_bsd_and_iso(self):
        bsd = "Dec 19 15:44:37 vps sshd-session[84502]: Invalid user x from 127.0.0.1 port 1"
        entry = sn.parse_syslog_line(bsd)
        self.assertEqual(entry.pid, "84502")
        self.assertEqual(entry.message, "Invalid user x from 127.0.0.1 port 1")

        iso = "2026-12-19T15:44:37.123456+00:00 vps sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2"
        entry = sn.parse_syslog_line(iso)
        self.assertIn("Failed password", entry.message)
        self.assertEqual(entry.pid, "1")

        self.assertIsNone(sn.parse_syslog_line("Dec 19 15:44:37 vps systemd[1]: Started something."))


class NotifierTests(unittest.TestCase):
    def test_dry_run_delivers_to_stdout(self):
        import io
        import contextlib

        cfg = sn.Config()
        notifier = sn.Notifier(cfg, client=None, dry_run=True)
        notifier.start()
        notifier.submit("success", "hello")
        notifier.stop(drain_seconds=5)
        # queue is drained synchronously enough for a single item
        self.assertTrue(notifier.queue.empty())

    def test_submit_respects_category_toggles(self):
        cfg = sn.Config(notify_failure=False)
        notifier = sn.Notifier(cfg, client=None, dry_run=True)
        notifier.submit("failure", "nope")
        self.assertTrue(notifier.queue.empty())


class JournalStallWatchdogTests(unittest.TestCase):
    """journalctl --follow can go silent without exiting; the reader must recover."""

    @staticmethod
    def _calls(marker):
        try:
            with open(marker, encoding="utf-8") as fh:
                return [line.strip() for line in fh if line.strip()]
        except FileNotFoundError:
            return []

    def _install_fake_journalctl(self, tmp, marker, newest_age_seconds):
        script = pathlib.Path(tmp) / "journalctl"
        script.write_text(f"""#!/bin/sh
case " $* " in
  *" --lines=1 "*)
    ts=$(( $(date +%s) - {int(newest_age_seconds)} ))
    printf '{{"__CURSOR":"s=fake;i=1;b=fake;m=1;t=1;x=1","MESSAGE":"probe","SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"%s000000"}}\\n' "$ts"
    exit 0
    ;;
  *)
    echo "$*" >> "{marker}"
    exec sleep 3600
    ;;
esac
""")
        script.chmod(0o755)
        return script

    def _run_reader(self, newest_age_seconds, stall_seconds=1.0, wait=8.0):
        with tempfile.TemporaryDirectory() as tmp:
            marker = str(pathlib.Path(tmp) / "follow-calls")
            self._install_fake_journalctl(tmp, marker, newest_age_seconds)
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = tmp + os.pathsep + old_path
            reader = sn.JournalReader([], queue.Queue(), None, stall_seconds)
            try:
                reader.start()
                deadline = time.time() + wait
                while time.time() < deadline and len(self._calls(marker)) < 2:
                    time.sleep(0.2)
            finally:
                reader.stop()
                reader.join(timeout=5)
                os.environ["PATH"] = old_path
            return self._calls(marker)

    def test_restarts_when_journal_is_active_but_follower_is_silent(self):
        calls = self._run_reader(newest_age_seconds=0)
        self.assertGreaterEqual(len(calls), 2, calls)
        self.assertIn("--after-cursor", calls[1])  # resumes from its cursor

    def test_no_restart_when_the_journal_is_idle(self):
        calls = self._run_reader(newest_age_seconds=3600, wait=4.0)
        self.assertEqual(len(calls), 1, calls)

    def test_config_parses_stall_seconds(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("TELEGRAM_BOT_TOKEN=1:abc\nTELEGRAM_CHAT_ID=1\nSTALL_SECONDS=45\n")
            path = fh.name
        cfg = sn.Config.load(path, require_file=True)
        self.assertEqual(cfg.stall_seconds, 45.0)
        self.assertEqual(sn.Config().stall_seconds, 300.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
