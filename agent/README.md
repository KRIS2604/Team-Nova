# Investigation Agent

Takes new alerts, groups the related ones into **incidents**, looks up the
surrounding logs for context, and writes a plain-English **incident report**
(title, summary, affected systems, recommendations). Saves incidents in the
shared format (see `shared/data_format.md`) so the dashboard can show them.

**Owner:** Kris Sathwara

## How it works
1. **Get new alerts.** Alerts with no incident yet. Until the Detection Engine
   is ready, `mock_alerts.json` gives 8 alerts that point at real log entries
   from `ingestion/sample_logs`.
2. **Group them.** Two alerts are the same incident if they share a user or an
   IP and are within 30 minutes of each other (chains count too). New alerts
   that belong to an **open** incident are added to it and its report is
   rewritten, instead of making a duplicate. Resolved incidents are not reopened.
3. **Gather context.** Pulls log entries with the same users/IPs from 15 minutes
   before to 15 minutes after the incident (uses Gauri's database).
4. **Judge it and write the report.** Rules decide what happened: the title,
   the severity and the reasons. For failed logins the agent scores the signs
   of an attack: tries 10 s apart or less (+2), 8+ tries (+1), an outside IP
   (+1), one IP trying 3+ usernames (+3). 3+ points = brute force, 0-1 =
   probably a forgotten password, 2 = unclear. The incident's severity comes
   from this, not just from the alerts.
   If `OPENAI_API_KEY` is set, an LLM then writes the summary and
   recommendations from the rules' verdict and the raw logs. It explains the
   verdict but can't change it (the title and severity always come from the
   rules). No key, a slow answer (over 10 s) or a broken answer means the
   template text is used, so it always works.
5. **Save.** Adds the incident to the `incidents` table and links its alerts.
6. **Timeline (R6).** For any incident, shows what happened in time order:
   every related log line, with the alert lines marked and repeats folded
   (e.g. "Failed login for jsmith (x4)"). Built from the database when asked,
   so nothing extra is stored.

## Files
| File | What it does |
|---|---|
| `mock_alerts.json` | 8 mock alerts (until Detection is ready) |
| `alerts.py` | Load mock alerts, get alerts not yet in an incident |
| `correlate.py` | Group related alerts, gather log context |
| `report.py` | Judge the incident (rules) and write the report (LLM or template) |
| `timeline.py` | Build the incident timeline (R6) |
| `investigate.py` | Command line tool that runs all the steps |
| `tests/` | 28 unit tests (TC-A01 to TC-A28) |

## How to run (from the repo root, Python 3.9+, no extra packages)
```
python -m ingestion.ingest ingestion/sample_logs      # 1. load the logs
python -m agent.investigate --mock                     # 2. add mock alerts + investigate
python -m agent.investigate --show                     # see all incidents
python -m agent.investigate --timeline inc_004         # timeline for one incident
python -m agent.investigate --export incidents.json    # JSON for the dashboard (with timelines)
python -m unittest discover -s agent/tests -t . -v     # run the tests
```
Running `--mock` again does not add duplicates. Don't commit `incidents.json`.

## Using an LLM (optional)
Set `OPENAI_API_KEY` in your terminal (or in Render's Environment settings),
never in the code. Optional: `OPENAI_MODEL` (default `gpt-4o-mini`) and
`OPENAI_TIMEOUT` in seconds (default 10). Without a key, template reports are used.

Windows (cmd): `set OPENAI_API_KEY=sk-...` · Mac: `export OPENAI_API_KEY=sk-...`

## Sample result (8 mock alerts -> 5 incidents)
| Incident | Severity | Alerts |
|---|---|---|
| Failed logins, then a successful login for jsmith (probably a forgotten password: 5 tries ~37 s apart from an internal IP) | low | alert_001, alert_002 |
| Possible data theft from 10.0.0.87 | high | alert_003, alert_004, alert_005 |
| Repeated access attempts on admin page by tnguyen | medium | alert_007 |
| Unusual process on web-server-02 | low | alert_006 |
| Failed login attempts for admin | low | alert_008 |

On the generated logs (`--generate`) with detection alerts, the planted attack
on rpatel (10 tries ~6 s apart from an outside IP, then success) comes out as
**Brute-force login on rpatel, critical**.

## Sample timeline (`--timeline inc_004`)
```
inc_004 [critical] Possible brute-force login on jsmith
  14:03-14:04 Failed login for jsmith from 192.168.1.45 (x4)
  14:05       Failed login for jsmith from 192.168.1.45  <-- ALERT alert_001 [high]
  14:07       Successful login for jsmith from 192.168.1.45  <-- ALERT alert_002 [critical]
```
