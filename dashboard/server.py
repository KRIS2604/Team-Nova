"""Team Nova web app: serves the dashboard and the backend API (R7, R8).

One command runs the whole pipeline and opens it in the browser:
    python -m dashboard.server             # then open http://localhost:8000

On start it makes sure the database has data:
    1. Ingestion loads the log files (Gauri)          -> log_entries
    2. Alerts are loaded (mock until Detection is in)  -> alerts
    3. The Investigation Agent groups them (Kris)      -> incidents
Then it serves the dashboard and these endpoints:
    GET  /api/health                      status + row counts
    GET  /api/alerts                      all alerts, newest first
    GET  /api/incidents                   all incidents with report + timeline
    GET  /api/incidents/<id>              one incident
    GET  /api/logs                        log lines, filtered + paged (see list_logs)
    GET  /api/stats                       counts for the overview charts
    POST /api/alerts/<id>/feedback        {"is_false_positive": true | false | null}
    POST /api/incidents/<id>/status       {"status": "open" | "investigating" | "resolved"}
    POST /api/upload?filename=..&source=auto   upload a log file (body = file text)
    GET  /api/uploads                     upload history
    GET  /samples/<auth|network|system|application>   example file to try uploading

Options:
    --port 8000       (or the PORT environment variable, used by hosting sites)
    --host 127.0.0.1  (use 0.0.0.0 when deployed)
    --db teamnova.db
    --logs ingestion/sample_logs
    --generate 2000   also load this many generated log lines (seed 42, with the
                      planted attacks) so the log pages have realistic volume
    --fresh           delete the database and rebuild it from the logs
Standard Python only, no installs.
"""

import argparse
import json
import mimetypes
import os
import re
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from ingestion import db
from ingestion.ingest import ingest_path
from ingestion.generate_logs import generate
from agent.alerts import load_mock_alerts
from agent.investigate import investigate, get_incidents
from dashboard import uploads

DASHBOARD_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(DASHBOARD_DIR)
DEFAULT_LOGS = os.path.join(REPO_DIR, "ingestion", "sample_logs")
STATIC_FILES = {"/": "index.html", "/index.html": "index.html",
                "/app.js": "app.js", "/style.css": "style.css"}


# ---------- pipeline ----------

def setup_data(db_path, logs=DEFAULT_LOGS, fresh=False, use_llm=None, generate_lines=0):
    """Run ingestion -> alerts -> agent so the dashboard has real data.

    Safe to run again: duplicate log lines and alerts are skipped, and only
    new alerts become incidents. Returns a short summary dict.
    """
    if fresh and os.path.exists(db_path):
        os.remove(db_path)
    if use_llm is None:
        key = os.environ.get("OPENAI_API_KEY", "")
        use_llm = bool(key) and key != "your-key-here"
    conn = db.connect(db_path)
    try:
        results = ingest_path(conn, logs)
        if generate_lines > 0:
            with tempfile.TemporaryDirectory() as tmp:
                generate(tmp, lines=generate_lines, seed=42)
                results += ingest_path(conn, tmp)
        loaded = sum(r["loaded"] for r in results)
        alerts_added, _ = load_mock_alerts(conn)
        created = investigate(conn, use_llm=use_llm)
        return {"logs_loaded": loaded, "alerts_added": alerts_added,
                "incidents_created": len(created)}
    finally:
        conn.close()


# ---------- data for the API ----------

def _alert_dict(row):
    fp = row["is_false_positive"]
    return {
        "id": row["id"],
        "incident_id": row["incident_id"],
        "log_entry_id": row["log_entry_id"],
        "timestamp": row["timestamp"],
        "source": row["source"],
        "severity": row["severity"],
        "reason": row["reason"],
        "is_false_positive": None if fp is None else bool(fp),
        "log": {
            "event_type": row["event_type"],
            "user": row["username"],
            "ip": row["ip"],
            "host": row["host"],
            "raw_data": row["raw_data"],
        },
    }


ALERT_SQL = """SELECT a.*, l.source, l.event_type, l.username, l.ip, l.host, l.raw_data
               FROM alerts a JOIN log_entries l ON l.id = a.log_entry_id"""


def list_alerts(conn):
    rows = conn.execute(ALERT_SQL + " ORDER BY a.timestamp DESC, a.id").fetchall()
    return [_alert_dict(r) for r in rows]


def get_alert(conn, alert_id):
    row = conn.execute(ALERT_SQL + " WHERE a.id = ?", (alert_id,)).fetchone()
    return _alert_dict(row) if row else None


def set_feedback(conn, alert_id, is_false_positive):
    """Save analyst feedback (R8). Returns the updated alert or None if not found."""
    value = None if is_false_positive is None else int(is_false_positive)
    cur = conn.execute("UPDATE alerts SET is_false_positive = ? WHERE id = ?", (value, alert_id))
    conn.commit()
    return get_alert(conn, alert_id) if cur.rowcount else None


STATUSES = ("open", "investigating", "resolved")


def set_incident_status(conn, incident_id, status):
    """Analyst moves an incident along: open -> investigating -> resolved."""
    cur = conn.execute("UPDATE incidents SET status = ? WHERE id = ?", (status, incident_id))
    conn.commit()
    if not cur.rowcount:
        return None
    return [i for i in get_incidents(conn, with_timeline=True) if i["id"] == incident_id][0]


SOURCES = ("auth", "network", "system", "application")


def list_logs(conn, params):
    """Log lines for the log explorer. Filters (all optional):
    source, event_type, user, ip, host (comma-separated lists allowed),
    match=any (user/ip/host filters are joined with OR instead of AND),
    q (text anywhere in the line), start / end (UTC timestamps),
    upload=<id> (only the lines loaded by that upload),
    alerts_only=1, limit (max 200), offset.
    Returns {"total": n, "items": [...]} newest first."""
    where, args = [], []
    one = lambda k: (params.get(k) or [""])[0].strip()
    if one("source"):
        where.append("l.source = ?"); args.append(one("source"))
    if one("event_type"):
        where.append("l.event_type = ?"); args.append(one("event_type"))
    who, who_args = [], []
    for key, col in (("user", "l.username"), ("ip", "l.ip"), ("host", "l.host")):
        values = [v for v in one(key).split(",") if v]
        if values:
            who.append("%s IN (%s)" % (col, ",".join("?" * len(values)))); who_args += values
    if who:
        joiner = " OR " if one("match") == "any" else " AND "
        where.append("(" + joiner.join(who) + ")"); args += who_args
    if one("q"):
        where.append("(l.raw_data LIKE ? OR l.event_type LIKE ?)")
        args += ["%" + one("q") + "%"] * 2
    if one("start"):
        where.append("l.timestamp >= ?"); args.append(one("start"))
    if one("end"):
        where.append("l.timestamp <= ?"); args.append(one("end"))
    if one("upload"):
        try:
            rng = uploads.upload_id_range(conn, int(one("upload")))
        except ValueError:
            raise ValueError("upload must be a number")
        where.append("CAST(substr(l.id, 5) AS INTEGER) BETWEEN ? AND ?")
        args += list(rng) if rng else [0, -1]
    if one("alerts_only") in ("1", "true"):
        where.append("EXISTS (SELECT 1 FROM alerts a WHERE a.log_entry_id = l.id)")
    sql_where = (" WHERE " + " AND ".join(where)) if where else ""
    try:
        limit = max(1, min(200, int(one("limit") or 50)))
        offset = max(0, int(one("offset") or 0))
    except ValueError:
        raise ValueError("limit and offset must be numbers")

    total = conn.execute("SELECT COUNT(*) FROM log_entries l" + sql_where, args).fetchone()[0]
    rows = conn.execute("SELECT l.* FROM log_entries l" + sql_where +
                        " ORDER BY l.timestamp DESC, l.id DESC LIMIT ? OFFSET ?",
                        args + [limit, offset]).fetchall()
    ids = [r["id"] for r in rows]
    alerts = {}
    if ids:
        for a in conn.execute("SELECT id, log_entry_id, severity, incident_id FROM alerts "
                              "WHERE log_entry_id IN (%s)" % ",".join("?" * len(ids)), ids):
            alerts.setdefault(a["log_entry_id"], []).append(
                {"id": a["id"], "severity": a["severity"], "incident_id": a["incident_id"]})
    items = [{
        "id": r["id"], "timestamp": r["timestamp"], "source": r["source"],
        "event_type": r["event_type"], "user": r["username"], "ip": r["ip"],
        "host": r["host"], "raw_data": r["raw_data"], "ingested_at": r["ingested_at"],
        "alerts": alerts.get(r["id"], []),
    } for r in rows]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


def stats(conn):
    """Numbers for the overview page."""
    q = lambda sql: conn.execute(sql).fetchall()
    first_last = conn.execute("SELECT MIN(timestamp), MAX(timestamp) FROM log_entries").fetchone()
    top = lambda col, extra: [dict(r) for r in q(
        "SELECT %s AS value, COUNT(*) AS count, "
        "SUM(CASE WHEN event_type IN (%s) THEN 1 ELSE 0 END) AS bad "
        "FROM log_entries WHERE %s IS NOT NULL AND %s != '' "
        "GROUP BY %s ORDER BY bad DESC, count DESC LIMIT 6" % (col, extra, col, col, col))]
    bad_events = "'login_failed','connection_blocked','http_401','http_403','http_404','http_500'"
    # activity per hour that has logs, e.g. "2026-10-14T14" (hours with no logs are left out)
    by_hour = {}
    for r in q("SELECT substr(timestamp, 1, 13) AS h, COUNT(*) AS n FROM log_entries GROUP BY h"):
        by_hour[r["h"]] = {"hour": r["h"] + ":00Z", "logs": r["n"], "alerts": 0}
    for r in q("SELECT substr(timestamp, 1, 13) AS h, COUNT(*) AS n FROM alerts GROUP BY h"):
        by_hour.setdefault(r["h"], {"hour": r["h"] + ":00Z", "logs": 0, "alerts": 0})["alerts"] = r["n"]
    reviewed = conn.execute("SELECT COUNT(*) FROM alerts WHERE is_false_positive IS NOT NULL").fetchone()[0]
    return {
        "logs_total": conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0],
        "first_log": first_last[0],
        "last_log": first_last[1],
        "logs_by_source": {s: 0 for s in SOURCES} | {r[0]: r[1] for r in q(
            "SELECT source, COUNT(*) FROM log_entries GROUP BY source")},
        "events_by_type": [dict(r) for r in q(
            "SELECT event_type, COUNT(*) AS count FROM log_entries GROUP BY event_type "
            "ORDER BY count DESC")],
        "alerts_by_severity": {s: 0 for s in ("critical", "high", "medium", "low")} | {r[0]: r[1] for r in q(
            "SELECT severity, COUNT(*) FROM alerts GROUP BY severity")},
        "incidents_by_status": {s: 0 for s in STATUSES} | {r[0]: r[1] for r in q(
            "SELECT status, COUNT(*) FROM incidents GROUP BY status")},
        "alerts_reviewed": reviewed,
        "activity_by_hour": [by_hour[h] for h in sorted(by_hour)],
        "top_ips": top("ip", bad_events),
        "top_users": top("username", bad_events),
    }


def health(conn):
    count = lambda t: conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
    return {"status": "ok", "log_entries": count("log_entries"),
            "alerts": count("alerts"), "incidents": count("incidents")}


# ---------- web server ----------

class Handler(BaseHTTPRequestHandler):
    db_path = db.DEFAULT_DB
    quiet = False
    use_llm = False

    def log_message(self, fmt, *args):
        if not self.quiet:
            sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def _send(self, status, body, ctype="application/json; charset=utf-8"):
        if not isinstance(body, bytes):
            body = json.dumps(body, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, message):
        self._send(status, {"error": message})

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in STATIC_FILES:
            name = STATIC_FILES[path]
            with open(os.path.join(DASHBOARD_DIR, name), "rb") as f:
                ctype = mimetypes.guess_type(name)[0] or "text/plain"
                return self._send(200, f.read(), ctype + "; charset=utf-8")
        sample = re.fullmatch(r"/samples/(\w+)", path)
        if sample:
            found = uploads.sample_file(sample.group(1))
            if not found:
                return self._error(404, "No example for '%s'" % sample.group(1))
            name, text = found
            body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if not path.startswith("/api/"):
            return self._error(404, "Page not found")

        conn = db.connect(self.db_path)
        try:
            if path == "/api/health":
                return self._send(200, health(conn))
            if path == "/api/alerts":
                return self._send(200, list_alerts(conn))
            if path == "/api/incidents":
                return self._send(200, get_incidents(conn, with_timeline=True))
            if path == "/api/logs":
                try:
                    return self._send(200, list_logs(conn, parse_qs(query)))
                except ValueError as e:
                    return self._error(400, str(e))
            if path == "/api/stats":
                return self._send(200, stats(conn))
            if path == "/api/uploads":
                return self._send(200, uploads.list_uploads(conn))
            m = re.fullmatch(r"/api/incidents/([\w-]+)", path)
            if m:
                inc = [i for i in get_incidents(conn, with_timeline=True) if i["id"] == m.group(1)]
                if not inc:
                    return self._error(404, "No incident called %s" % m.group(1))
                return self._send(200, inc[0])
            return self._error(404, "Unknown API endpoint")
        finally:
            conn.close()

    def do_POST(self):
        path, _, query = self.path.partition("?")
        if path == "/api/upload":
            return self._post_upload(parse_qs(query))
        feedback = re.fullmatch(r"/api/alerts/([\w-]+)/feedback", path)
        status = re.fullmatch(r"/api/incidents/([\w-]+)/status", path)
        if not (feedback or status):
            return self._error(404, "Unknown API endpoint")
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._error(400, "Body must be JSON")
        if status:
            return self._post_status(status.group(1), body)
        m = feedback
        if not isinstance(body, dict) or "is_false_positive" not in body \
                or body["is_false_positive"] not in (True, False, None):
            return self._error(400, 'Send {"is_false_positive": true, false or null}')

        conn = db.connect(self.db_path)
        try:
            alert = set_feedback(conn, m.group(1), body["is_false_positive"])
        finally:
            conn.close()
        if alert is None:
            return self._error(404, "No alert called %s" % m.group(1))
        return self._send(200, alert)


    def _post_upload(self, params):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > uploads.MAX_BYTES:
            # read and throw away the body (up to 50 MB) so the browser gets the
            # error message instead of a dropped connection
            left = min(length, 50 * 1024 * 1024)
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                left -= len(chunk)
            self.close_connection = True
            return self._error(413, "File is too big (max 5 MB).")
        content = self.rfile.read(length)
        one = lambda k: (params.get(k) or [""])[0]
        conn = db.connect(self.db_path)
        try:
            result = uploads.handle_upload(conn, one("filename"), content, one("source") or "auto",
                                           use_llm=self.use_llm)
        except ValueError as e:
            return self._error(400, str(e))
        finally:
            conn.close()
        return self._send(200, result)

    def _post_status(self, incident_id, body):
        if not isinstance(body, dict) or body.get("status") not in STATUSES:
            return self._error(400, 'Send {"status": "open", "investigating" or "resolved"}')
        conn = db.connect(self.db_path)
        try:
            inc = set_incident_status(conn, incident_id, body["status"])
        finally:
            conn.close()
        if inc is None:
            return self._error(404, "No incident called %s" % incident_id)
        return self._send(200, inc)


def _llm_on():
    key = os.environ.get("OPENAI_API_KEY", "")
    return bool(key) and key != "your-key-here"


def make_server(db_path, host="127.0.0.1", port=8000, quiet=False):
    handler = type("TeamNovaHandler", (Handler,),
                   {"db_path": db_path, "quiet": quiet, "use_llm": _llm_on()})
    return ThreadingHTTPServer((host, port), handler)


def main(argv=None):
    p = argparse.ArgumentParser(description="Team Nova web app (dashboard + API)")
    p.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    p.add_argument("--db", default=db.DEFAULT_DB, help="database file (default teamnova.db)")
    p.add_argument("--logs", default=DEFAULT_LOGS, help="log file or folder to load on start")
    p.add_argument("--generate", type=int, default=0, metavar="N",
                   help="also load N generated log lines with planted attacks (seed 42)")
    p.add_argument("--fresh", action="store_true", help="delete the database and rebuild it")
    args = p.parse_args(argv)

    if not os.path.exists(args.logs):
        print("Error: '%s' not found" % args.logs)
        return 1
    if args.generate < 0:
        print("Error: --generate must be 0 or more")
        return 1
    s = setup_data(args.db, args.logs, fresh=args.fresh, generate_lines=args.generate)
    print("Data ready: %(logs_loaded)d new log lines, %(alerts_added)d new alerts, "
          "%(incidents_created)d new incidents" % s)

    server = make_server(args.db, args.host, args.port)
    shown = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
    print("Dashboard running at http://%s:%d  (Ctrl+C to stop)" % (shown, args.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
