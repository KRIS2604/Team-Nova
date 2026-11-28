"""Upload log files from the web app (R1).

The analyst picks a file in the browser, the server saves it to a temp file and
runs the normal ingestion code on it (same parsers, same duplicate check), then
the investigation agent looks for new alerts. Every upload is kept in the
`uploads` table so the Upload page can show a history.

Used by dashboard/server.py:
    POST /api/upload?filename=auth_new.txt&source=auto   (body = the file's text)
    GET  /api/uploads                                    upload history
    GET  /samples/<type>                                 example file to try
"""

import os
import random
import tempfile
import threading
from datetime import datetime, timezone

from ingestion.ingest import detect_source, ingest_file
from ingestion.generate_logs import generate, FILE_NAMES
from ingestion.parsers import PARSERS
from agent.investigate import investigate

MAX_BYTES = 5 * 1024 * 1024  # 5 MB per file
SHOW_ERRORS = 50             # rejected lines returned to the page
_lock = threading.Lock()     # one upload at a time, so log ids stay in order

UPLOADS_TABLE = """
CREATE TABLE IF NOT EXISTS uploads (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    filename          TEXT NOT NULL,
    source            TEXT NOT NULL,
    uploaded_at       TEXT NOT NULL,
    read              INTEGER NOT NULL,
    loaded            INTEGER NOT NULL,
    duplicates        INTEGER NOT NULL,
    rejected          INTEGER NOT NULL,
    first_log         TEXT,
    last_log          TEXT,
    first_id          INTEGER,                -- log_entries ids of the loaded lines
    last_id           INTEGER,                -- (log_0101 -> 101), NULL if none loaded
    incidents_created INTEGER NOT NULL DEFAULT 0
)"""

# What each type of log looks like, shown on the Upload page and in errors.
FORMATS = {
    "auth": "auth*.txt - SSH login lines, e.g. 2026-10-14T14:03:12Z auth-server-01 sshd[1023]: Failed password for jsmith from 192.168.1.45 port 52211 ssh2",
    "network": "network*.csv - CSV with header timestamp,host,src_ip,dst_ip,dst_port,protocol,action,bytes",
    "system": "system*.jsonl - one JSON object per line with timestamp, host, event, user",
    "application": "app*.txt - web access log, e.g. 10.0.0.33 - tnguyen [12/Oct/2026:09:14:10 +0000] \"GET /admin HTTP/1.1\" 403 512",
}

# Example files: freshly generated lines plus 2 broken lines, so the page can
# show both loading and error handling.
SAMPLE_TYPES = {"auth": "auth", "network": "network", "system": "system", "application": "app"}
BROKEN_LINES = {
    "auth": ["this line is not a log line", "2026-13-45T99:00:00Z auth-server-01 sshd[1]: Failed password for x from 1.2.3.4 port 1 ssh2"],
    "network": ["2026-11-02T10:00:00Z,fw-01,10.0.0.5", "not,a,real,network,line,at,all,ok"],
    "system": ["{this is not json", "{\"host\": \"web-server-02\", \"event\": \"process_start\"}"],
    "application": ["GET /index.html", "10.0.0.9 - bob [99/Zzz/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 10"],
}


def init_uploads(conn):
    conn.execute(UPLOADS_TABLE)
    conn.commit()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def handle_upload(conn, filename, content, source="auto", use_llm=False):
    """Ingest one uploaded file. Returns the result dict for the page.

    Raises ValueError with a message the analyst can understand.
    """
    filename = os.path.basename((filename or "").strip())
    if not filename:
        raise ValueError("The file has no name.")
    if source in (None, "", "auto"):
        source = detect_source(filename)
        if source is None:
            raise ValueError(
                "Can't tell what kind of log '%s' is from its name. Pick the log type, "
                "or name it auth*.txt, network*.csv, system*.jsonl or app*.txt." % filename)
    if source not in PARSERS:
        raise ValueError("Unknown log type '%s'. Use auth, network, system or application." % source)
    text = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else content
    if not text.strip():
        raise ValueError("'%s' is empty." % filename)

    init_uploads(conn)
    with _lock:
        before = conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0]
        started = _now()
        tmp = tempfile.NamedTemporaryFile("w", suffix="_" + filename, delete=False, encoding="utf-8")
        try:
            tmp.write(text)
            tmp.close()
            summary = ingest_file(conn, tmp.name, source)
        finally:
            os.remove(tmp.name)
        after = conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0]

        if summary["read"] == 0:
            raise ValueError("'%s' has no log lines in it (only blank lines or comments)." % filename)

        # ids are log_<count>, so the new lines are exactly before+1 .. after
        first_id, last_id = (before + 1, after) if after > before else (None, None)
        first_last = conn.execute(
            "SELECT MIN(timestamp), MAX(timestamp) FROM log_entries "
            "WHERE CAST(substr(id, 5) AS INTEGER) BETWEEN ? AND ?",
            (first_id or 0, last_id or -1)).fetchone()

        # New alerts (from Detection, when it's connected) become incidents
        created = investigate(conn, use_llm=use_llm)

        cur = conn.execute(
            "INSERT INTO uploads (filename, source, uploaded_at, read, loaded, duplicates, rejected, "
            "first_log, last_log, first_id, last_id, incidents_created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (filename, source, started, summary["read"], summary["loaded"], summary["duplicates"],
             summary["rejected"], first_last[0], first_last[1], first_id, last_id, len(created)))
        conn.commit()

    lines = text.splitlines()
    errors = []
    for e in summary["errors"][:SHOW_ERRORS]:
        # ingest_file gives "line 7: reason"
        head, _, reason = e.partition(": ")
        try:
            n = int(head.replace("line", "").strip())
        except ValueError:
            n = None
        errors.append({"line_no": n, "reason": reason or e,
                       "line": lines[n - 1][:300] if n and n <= len(lines) else ""})


    return {
        "upload_id": cur.lastrowid,
        "file": filename,
        "source": source,
        "read": summary["read"],
        "loaded": summary["loaded"],
        "duplicates": summary["duplicates"],
        "rejected": summary["rejected"],
        "errors": errors,
        "more_errors": max(0, summary["rejected"] - len(errors)),
        "first_log": first_last[0],
        "last_log": first_last[1],
        "incidents_created": [{"id": i["id"], "title": i["title"], "severity": i["severity"]} for i in created],
        # TODO (Detection): once detection is merged, run it here before investigate()
        # and set this to True so the page stops showing the "not connected" note.
        "detection_connected": False,
    }


def upload_id_range(conn, upload_id):
    """(first_id, last_id) of the lines an upload loaded, or None."""
    init_uploads(conn)
    row = conn.execute("SELECT first_id, last_id FROM uploads WHERE id = ?", (upload_id,)).fetchone()
    return (row[0], row[1]) if row and row[0] is not None else None


def list_uploads(conn):
    init_uploads(conn)
    return [dict(r) for r in conn.execute("SELECT * FROM uploads ORDER BY id DESC LIMIT 50")]


def sample_file(kind):
    """Return (filename, text) of a fresh example file, or None for an unknown type."""
    if kind not in SAMPLE_TYPES:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        generate(tmp, lines=400, seed=random.randint(1000, 10**6))
        name = FILE_NAMES[SAMPLE_TYPES[kind]]
        with open(os.path.join(tmp, name), encoding="utf-8") as f:
            rows = f.read().splitlines()
    # put the 2 broken lines in the middle so the error report has something to show
    mid = len(rows) // 2
    rows[mid:mid] = BROKEN_LINES[kind]
    base, ext = os.path.splitext(name)
    return "%s_example%s" % (base, ext), "\n".join(rows) + "\n"
