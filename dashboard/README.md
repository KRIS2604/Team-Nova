# Dashboard

Analyst dashboard (frontend + backend API). Four pages:

- **Overview** – totals, the pipeline at a glance (logs → alerts → incidents → reviewed), open incidents that need attention, alerts by severity, log activity per hour, logs by source, and the most active IPs and users. Everything is clickable.
- **Incidents** – list on the left, full investigation on the right: when it happened, affected systems, users/IPs involved, what happened, what to do, timeline, its alerts, and a link to all related log lines. Analysts set the status (Open / Investigating / Resolved).
- **Alerts** – search and filter by severity and review status. Click a row to see the original log line. Mark alerts as false positive or confirmed (saved in the database).
- **Upload logs** – drag in log files (auth, network, system, application; max 5 MB each). Each file goes through the normal ingestion: shows lines loaded, duplicates skipped, and every rejected line with its line number and reason, then links to the new lines in the log explorer. Example files (with 2 broken lines on purpose) can be downloaded from the page. Upload history is kept in an `uploads` table.
- **Logs** – log explorer for every ingested line: search text, filter by source, event, user, IP, time, or only lines with alerts. 50 per page, click a row for the raw line.

All times are UTC, the same as the logs and reports.

**Owner:** Sahil Chaudhari

## Run it (from the repo root, Python 3.9+, no installs)

```
python -m dashboard.server
```

Then open http://localhost:8000 in your browser. Press Ctrl+C in the terminal to stop it.

On start the server runs the whole pipeline so the page has real data:
1. Ingestion loads `ingestion/sample_logs` into `teamnova.db`
2. Alerts are loaded (mock alerts from `agent/mock_alerts.json` until the Detection Engine is merged)
3. The Investigation Agent groups the alerts into incidents and writes the reports

Running it again is safe: nothing is loaded twice. Options:

| Option | What it does |
|---|---|
| `--fresh` | delete `teamnova.db` and rebuild it from the logs |
| `--generate 2000` | also load 2,000 generated log lines (seed 42, with the planted attacks) so the log pages have realistic volume |
| `--port 8080` | use another port (default 8000, or the `PORT` env variable) |
| `--host 0.0.0.0` | listen on all addresses (needed when deployed) |
| `--logs <folder>` | load a different log folder |
| `--db <file>` | use a different database file |

If `OPENAI_API_KEY` is set (see `.env.example`), the agent writes the reports with the LLM. If not, it uses the template reports.

## API

| Method | Path | Returns |
|---|---|---|
| GET | `/api/health` | `{"status": "ok", "log_entries": 34, "alerts": 8, "incidents": 5}` |
| GET | `/api/alerts` | all alerts (shared Alert format), newest first |
| GET | `/api/incidents` | all incidents with `report`, `alert_ids` and `timeline` |
| GET | `/api/incidents/<id>` | one incident, 404 if not found |
| GET | `/api/logs` | `{"total", "limit", "offset", "items"}`, newest first. Filters: `source`, `event_type`, `user`, `ip`, `host` (comma lists OK), `match=any` (user/ip/host joined with OR), `upload=<id>` (lines from one upload), `q` (text), `start`, `end`, `alerts_only=1`, `limit` (max 200), `offset` |
| GET | `/api/stats` | numbers for the overview: logs by source, events by type, alerts by severity, incidents by status, activity per hour, top IPs and users |
| POST | `/api/upload?filename=<name>&source=auto` | body = the file's text. `source` is `auto` (from the file name) or `auth`, `network`, `system`, `application`. Returns read / loaded / duplicates / rejected, the rejected lines with reasons, time range and new incidents. 400 unknown type or empty file, 413 over 5 MB |
| GET | `/api/uploads` | upload history, newest first |
| GET | `/samples/<type>` | a freshly generated example file to try uploading (`auth`, `network`, `system`, `application`) |
| POST | `/api/incidents/<id>/status` | body `{"status": "investigating"}` (`open`, `investigating`, `resolved`); 400 bad status, 404 unknown incident |
| POST | `/api/alerts/<id>/feedback` | body `{"is_false_positive": true}` (or `false`, or `null` to undo); returns the updated alert, 400 for a bad body, 404 for an unknown alert |

## Tests

```
python -m unittest discover -s dashboard/tests -t . -v
```

20 tests (TC-D11 to TC-D30): incidents API, alerts API, feedback saved, error cases, single incident timeline, static files, no duplicates on restart, alert log details, log paging, log filters, bad log query, stats, incident status, `--generate`, upload new lines + duplicates, rejected lines, file type, empty/too big, upload history, example files.

## Files
- `server.py` – web server + API (standard library only)
- `uploads.py` – log upload, upload history, example files
- `index.html`, `app.js`, `style.css` – the dashboard pages (get data from the API, no libraries)
- `tests/test_server.py` – API tests
