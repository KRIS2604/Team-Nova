"""Tests for the Investigation Agent (TC-A01 to TC-A12).

Run from the repo root:
    python -m unittest discover -s agent/tests -t . -v
"""

import contextlib
import io
import json
import os
import tempfile
import unittest

from ingestion.db import connect
from ingestion.ingest import main as ingest_main
from agent.alerts import load_mock_alerts, get_new_alerts
from agent.correlate import group_alerts, highest_severity
from agent.investigate import investigate, get_incidents, main as agent_main
from agent.report import write_report, template_report, assess_logins, _is_internal

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "..", "ingestion", "sample_logs")


def alert(i, ts, user=None, ip=None, sev="low"):
    return {"id": "a%d" % i, "timestamp": ts, "user": user, "ip": ip, "host": "h1",
            "severity": sev, "reason": "test", "source": "auth", "event_type": "x"}


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "test.db")
        with contextlib.redirect_stdout(io.StringIO()):
            ingest_main([SAMPLES, "--db", self.db])
        self.conn = connect(self.db)
        os.environ.pop("OPENAI_API_KEY", None)

    def tearDown(self):
        self.conn.close()

    def test_a01_mock_alerts_load(self):
        """TC-A01: all 8 mock alerts load and point at real log entries."""
        added, skipped = load_mock_alerts(self.conn)
        self.assertEqual(added, 8)
        self.assertEqual(skipped, [])
        self.assertEqual(len(get_new_alerts(self.conn)), 8)

    def test_a02_no_duplicate_alerts(self):
        """TC-A02: loading mock alerts twice does not add duplicates."""
        load_mock_alerts(self.conn)
        added, _ = load_mock_alerts(self.conn)
        self.assertEqual(added, 0)

    def test_a03_grouping_same_user_or_ip(self):
        """TC-A03: alerts with the same user or IP within 30 min are one incident."""
        alerts = [alert(1, "2026-10-14T10:00:00Z", user="bob"),
                  alert(2, "2026-10-14T10:10:00Z", user="bob", ip="1.1.1.1"),
                  alert(3, "2026-10-14T10:20:00Z", ip="1.1.1.1"),
                  alert(4, "2026-10-14T10:05:00Z", user="amy")]
        groups = group_alerts(alerts)
        self.assertEqual(sorted(len(g) for g in groups), [1, 3])

    def test_a04_grouping_time_window(self):
        """TC-A04: same user but 2 hours apart stays as two incidents."""
        alerts = [alert(1, "2026-10-14T10:00:00Z", user="bob"),
                  alert(2, "2026-10-14T12:00:00Z", user="bob")]
        self.assertEqual(len(group_alerts(alerts)), 2)

    def test_a05_incidents_from_sample_data(self):
        """TC-A05: 8 mock alerts become 5 incidents; 10.0.0.87 alerts are linked."""
        load_mock_alerts(self.conn)
        created = investigate(self.conn, use_llm=False)
        self.assertEqual(len(created), 5)
        scan = [i for i in created if "10.0.0.87" in i["title"]][0]
        self.assertEqual(scan["alert_ids"], ["alert_003", "alert_004", "alert_005"])
        self.assertEqual(scan["severity"], "high")

    def test_a06_forgotten_password_report(self):
        """TC-A06: jsmith (5 slow tries from an internal IP, then success) is judged a
        probable forgotten password: low severity, reasons given, names the host."""
        load_mock_alerts(self.conn)
        inc = [i for i in investigate(self.conn, use_llm=False) if "jsmith" in i["title"]][0]
        self.assertEqual(inc["severity"], "low")
        self.assertNotIn("rute-force", inc["title"])
        self.assertIn("5 failed logins", inc["report"]["summary"])
        self.assertIn("forgot", inc["report"]["summary"])
        self.assertIn("internal IP", inc["report"]["summary"])
        self.assertEqual(inc["report"]["affected_systems"], ["auth-server-01"])

    def _add_alert(self, alert_id, user, event="login_failed", nth=0):
        """Insert a new alert on one of the user's log lines (like Detection would)."""
        row = self.conn.execute(
            "SELECT id, timestamp FROM log_entries WHERE username = ? AND event_type = ? "
            "ORDER BY timestamp LIMIT 1 OFFSET ?", (user, event, nth)).fetchone()
        self.conn.execute("INSERT INTO alerts VALUES (?, ?, NULL, ?, 'medium', 'late alert', NULL)",
                          (alert_id, row["id"], row["timestamp"]))
        self.conn.commit()

    def test_a25_late_alert_joins_open_incident(self):
        """TC-A25: a new alert for jsmith joins the open jsmith incident (no duplicate)."""
        load_mock_alerts(self.conn)
        first = investigate(self.conn, use_llm=False)
        jsmith_id = [i for i in first if "jsmith" in i["title"]][0]["id"]
        self._add_alert("late_001", "jsmith", nth=0)
        again = investigate(self.conn, use_llm=False)
        self.assertEqual(len(again), 1)
        self.assertTrue(again[0]["updated"])
        self.assertEqual(again[0]["id"], jsmith_id)
        self.assertEqual(sorted(again[0]["alert_ids"]), ["alert_001", "alert_002", "late_001"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 5)
        saved = [i for i in get_incidents(self.conn) if i["id"] == jsmith_id][0]
        self.assertIn("late_001", saved["alert_ids"])

    def test_a26_resolved_incident_not_reopened(self):
        """TC-A26: after the jsmith incident is resolved, a new alert makes a new incident."""
        load_mock_alerts(self.conn)
        first = investigate(self.conn, use_llm=False)
        jsmith_id = [i for i in first if "jsmith" in i["title"]][0]["id"]
        self.conn.execute("UPDATE incidents SET status = 'resolved' WHERE id = ?", (jsmith_id,))
        self.conn.commit()
        self._add_alert("late_002", "jsmith", nth=1)
        again = investigate(self.conn, use_llm=False)
        self.assertEqual(len(again), 1)
        self.assertFalse(again[0]["updated"])
        self.assertNotEqual(again[0]["id"], jsmith_id)
        self.assertEqual(again[0]["alert_ids"], ["late_002"])

    def test_a07_saved_in_shared_format(self):
        """TC-A07: incidents are saved and read back in the shared Incident format."""
        load_mock_alerts(self.conn)
        investigate(self.conn, use_llm=False)
        incs = get_incidents(self.conn)
        self.assertEqual(len(incs), 5)
        for inc in incs:
            self.assertEqual(set(inc), {"id", "title", "status", "severity", "created_at", "alert_ids", "report"})
            self.assertEqual(set(inc["report"]), {"summary", "affected_systems", "recommendations"})
        self.assertEqual(investigate(self.conn, use_llm=False), [])  # nothing new the second time

    def test_a08_llm_report_used(self):
        """TC-A08: when an LLM answers, its summary/recommendations are used; the title
        stays the rules' verdict."""
        fake = lambda prompt: ("LLM summary", "LLM recs")
        a = [alert(1, "2026-10-14T10:00:00Z", user="bob")]
        rep = write_report(a, [], llm=fake)
        self.assertEqual(rep["source"], "llm")
        self.assertEqual((rep["summary"], rep["recommendations"]), ("LLM summary", "LLM recs"))
        self.assertEqual(rep["title"], write_report(a, [], use_llm=False)["title"])

    def test_a09_llm_failure_falls_back(self):
        """TC-A09 (error case): if the LLM fails, the template report is used."""
        def broken(prompt):
            raise ConnectionError("no internet")
        rep = write_report([alert(1, "2026-10-14T10:00:00Z", user="bob")], [], llm=broken)
        self.assertEqual(rep["source"], "template")
        self.assertTrue(rep["summary"])

    def test_a10_empty_database(self):
        """TC-A10 (error case): with no logs loaded, the agent stops with a clear message."""
        empty = os.path.join(self.tmp, "empty.db")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(agent_main(["--db", empty, "--mock"]), 1)

    def test_a11_alert_with_missing_log(self):
        """TC-A11 (error case): a mock alert whose log is not in the DB is skipped, not crashed."""
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w") as f:
            json.dump([{"id": "alert_999", "log": {"source": "auth", "timestamp": "2020-01-01T00:00:00Z"},
                        "severity": "low", "reason": "x"}], f)
        added, skipped = load_mock_alerts(self.conn, bad)
        self.assertEqual((added, skipped), (0, ["alert_999"]))

    def test_a12_highest_severity(self):
        """TC-A12: incident severity is the highest of its alerts."""
        self.assertEqual(highest_severity([alert(1, "x", sev="low"), alert(2, "x", sev="critical"),
                                           alert(3, "x", sev="medium")]), "critical")



def login(ts, user, ip, ok=False):
    """One auth log line as the agent sees it (database row)."""
    return {"timestamp": ts, "event_type": "login_success" if ok else "login_failed",
            "username": user, "ip": ip, "host": "auth-server-01", "raw_data": "-"}


class LLMSafetyTest(unittest.TestCase):
    def jsmith_like(self):
        ctx = [login("2026-11-01T09:0%d:00Z" % i, "amy", "10.0.0.15") for i in range(4)]
        ctx.append(login("2026-11-01T09:04:30Z", "amy", "10.0.0.15", ok=True))
        alerts = [{"user": "amy", "ip": "10.0.0.15", "host": "auth-server-01",
                   "timestamp": "2026-11-01T09:04:30Z", "severity": "critical", "reason": "x"}]
        return alerts, ctx

    # TC-A27: the prompt carries the rules' verdict and reasons, and says not to change it
    def test_prompt_has_verdict(self):
        seen = {}
        def fake(prompt):
            seen["prompt"] = prompt
            return "Amy mistyped her password.", "Check with Amy."
        alerts, ctx = self.jsmith_like()
        rep = write_report(alerts, ctx, llm=fake)
        p = seen["prompt"]
        self.assertIn("Do NOT change the conclusion", p)
        self.assertIn("verdict=likely forgotten", p)
        self.assertIn("internal IP", p)
        self.assertIn("Failed logins, then a successful login for amy", p)
        self.assertEqual(rep["severity"], "low")
        self.assertEqual(rep["title"], "Failed logins, then a successful login for amy")

    # TC-A28 (error case): empty or broken LLM answers fall back to the template text
    def test_bad_llm_answers(self):
        alerts, ctx = self.jsmith_like()
        for bad in (lambda p: ("", "recs"), lambda p: (None, None), lambda p: ("ok", 5)):
            with contextlib.redirect_stdout(io.StringIO()):
                rep = write_report(alerts, ctx, llm=bad)
            self.assertEqual(rep["source"], "template")
            self.assertIn("forgot", rep["summary"])


class PortScanReportTest(unittest.TestCase):
    # TC-A20: a port scan with a few open ports is a port scan, not data theft
    def test_scan_with_open_ports(self):
        alerts = [{"user": None, "ip": "203.0.113.77", "host": "fw-01",
                   "timestamp": "2026-11-01T10:40:30Z", "reason": "Port scan"}]
        ctx = [{"event_type": "connection_blocked", "host": "fw-01",
                "timestamp": "2026-11-01T10:40:%02dZ" % i} for i in range(18)]
        ctx += [{"event_type": "connection_allowed", "host": "fw-01",
                 "timestamp": "2026-11-01T10:40:4%dZ" % i} for i in range(2)]
        title, summary, _ = template_report(alerts, ctx)
        self.assertEqual(title, "Port scan from 203.0.113.77")
        self.assertIn("18 were blocked and 2 were open", summary)
        self.assertIn("10:40:00 to 10:40:41", summary)


class LoginJudgementTest(unittest.TestCase):
    def alert(self, ts, user, ip):
        return [{"user": user, "ip": ip, "host": "auth-server-01", "timestamp": ts, "reason": "x"}]

    # TC-A21: 10 fast tries from an outside IP, then success = brute force, critical
    def test_brute_force(self):
        ctx = [login("2026-11-01T06:15:%02dZ" % (i * 6), "rpatel", "198.51.100.23") for i in range(10)]
        ctx.append(login("2026-11-01T06:16:05Z", "rpatel", "198.51.100.23", ok=True))
        a = assess_logins(ctx)
        self.assertEqual((a["verdict"], a["severity"], a["attempts"]), ("brute_force", "critical", 10))
        title, summary, _ = template_report(self.alert("2026-11-01T06:16:05Z", "rpatel", "198.51.100.23"), ctx)
        self.assertEqual(title, "Brute-force login on rpatel")
        self.assertIn("outside IP", summary)

    # TC-A22: 4 slow tries from an internal IP, then success = probably forgot the password, low
    def test_forgotten_password(self):
        ctx = [login("2026-11-01T09:0%d:00Z" % i, "amy", "10.0.0.15") for i in range(4)]
        ctx.append(login("2026-11-01T09:04:30Z", "amy", "10.0.0.15", ok=True))
        a = assess_logins(ctx)
        self.assertEqual((a["verdict"], a["severity"]), ("likely_forgotten", "low"))
        title, summary, recs = template_report(self.alert("2026-11-01T09:04:30Z", "amy", "10.0.0.15"), ctx)
        self.assertIn("forgot", summary)
        self.assertIn("Confirm with amy", recs)

    # TC-A23: one IP trying many usernames (password spraying) = brute force even if slow
    def test_password_spraying(self):
        ctx = [login("2026-11-01T02:%02d:00Z" % i, u, "10.0.0.99") for i, u in enumerate(["amy", "bo", "cy", "di"])]
        a = assess_logins(ctx)
        self.assertEqual(a["verdict"], "brute_force")
        self.assertEqual(a["users_tried"], ["amy", "bo", "cy", "di"])
        self.assertFalse(a["success"])
        self.assertEqual(a["severity"], "high")

    # TC-A24: internal IP ranges, and no failed logins = no judgement
    def test_internal_ip_and_none(self):
        for ip in ("10.1.2.3", "172.16.0.1", "172.31.9.9", "192.168.1.45"):
            self.assertTrue(_is_internal(ip), ip)
        for ip in ("198.51.100.23", "172.32.0.1", "8.8.8.8", "", None):
            self.assertFalse(_is_internal(ip), ip)
        self.assertIsNone(assess_logins([login("2026-11-01T09:00:00Z", "amy", "10.0.0.15", ok=True)]))


if __name__ == "__main__":
    unittest.main()
