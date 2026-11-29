"""Write the incident report.

The rules below decide what happened: the title, the severity and the reasons
(for example "brute force" vs "probably a forgotten password").
If OPENAI_API_KEY is set, an LLM then writes the summary and recommendations,
given the rules' verdict and the raw logs. It explains the verdict; it can't
change it. If there is no key, the LLM is slow (OPENAI_TIMEOUT, default 10 s),
or its answer is broken, the template text is used, so there is always a report.
"""

import json
import os
import urllib.request
from collections import Counter
from datetime import datetime

OPENAI_URL = "https://api.openai.com/v1/chat/completions"


def _hhmm(ts):
    return ts[11:16]


def _time_range(start, end):
    """'10:40 to 10:45', or with seconds if both are in the same minute: '10:40:00 to 10:40:48'."""
    if start[11:19] == end[11:19]:
        return start[11:19]
    if start[11:16] == end[11:16]:
        return "%s to %s" % (start[11:19], end[11:19])
    return "%s to %s" % (start[11:16], end[11:16])


# ---------- login judgement: real attack or a person who forgot their password? ----------

def _is_internal(ip):
    """True for company-network addresses: 10.x, 172.16-31.x, 192.168.x, 127.x."""
    try:
        a, b = [int(x) for x in (ip or "").split(".")[:2]]
    except ValueError:
        return False
    return a in (10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def _user(e):
    """Log lines from the database use "username"; the shared format uses "user"."""
    return e.get("username", e.get("user"))


def _seconds(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp()


def assess_logins(context):
    """Look at the failed logins and decide how likely a brute-force attack is.

    Signs of an attack (points): tries a few seconds apart (+2), 8 or more tries (+1),
    an outside IP (+1), one IP trying 3+ usernames (+3, password spraying is a
    strong sign on its own).
    3+ points = "brute_force", 0-1 = "likely_forgotten", 2 = "unclear".
    Returns None if there are no failed logins.
    """
    fails = sorted((e for e in context if e["event_type"] == "login_failed"), key=lambda e: e["timestamp"])
    if not fails:
        return None
    ip = Counter(e["ip"] for e in fails).most_common(1)[0][0]
    from_ip = [e for e in fails if e["ip"] == ip]
    user = Counter(_user(e) for e in from_ip).most_common(1)[0][0]
    users_tried = sorted({_user(e) for e in from_ip if _user(e)})
    n = len(from_ip)
    gap = (_seconds(from_ip[-1]["timestamp"]) - _seconds(from_ip[0]["timestamp"])) / (n - 1) if n > 1 else None
    success = any(e["event_type"] == "login_success" and _user(e) == user
                  and e["timestamp"] >= from_ip[0]["timestamp"] for e in context)
    internal = _is_internal(ip)

    points, reasons = 0, []
    if gap is not None and gap <= 10:
        points += 2
        reasons.append("about %d seconds between tries, too fast for a person typing" % round(gap))
    elif gap is not None:
        reasons.append("about %d seconds between tries, normal for a person retyping" % round(gap))
    if n >= 8:
        points += 1
        reasons.append("%d failed attempts" % n)
    else:
        reasons.append("only %d failed attempt%s" % (n, "" if n == 1 else "s"))
    if internal:
        reasons.append("from an internal IP (%s)" % ip)
    else:
        points += 1
        reasons.append("from an outside IP (%s)" % ip)
    if len(users_tried) >= 3:
        points += 3
        reasons.append("the same IP tried %d different usernames" % len(users_tried))

    verdict = "brute_force" if points >= 3 else ("likely_forgotten" if points <= 1 else "unclear")
    severity = {
        ("brute_force", True): "critical", ("brute_force", False): "high",
        ("unclear", True): "high", ("unclear", False): "medium",
        ("likely_forgotten", True): "low", ("likely_forgotten", False): "low",
    }[(verdict, success)]
    return {"verdict": verdict, "severity": severity, "points": points, "user": user, "ip": ip,
            "attempts": n, "seconds_between": gap, "internal": internal,
            "users_tried": users_tried, "success": success, "reasons": reasons}


def _facts(alerts, context):
    """Count the things we look for in the logs."""
    events = Counter(e["event_type"] for e in context)
    return {
        "users": sorted({a["user"] for a in alerts if a["user"]}),
        "ips": sorted({a["ip"] for a in alerts if a["ip"]}),
        "hosts": sorted({e["host"] for e in context if e.get("host")} | {a["host"] for a in alerts if a["host"]}),
        "failed": events["login_failed"],
        "success_after_fail": any(e["event_type"] == "login_success" for e in context) and events["login_failed"] > 0,
        "blocked": events["connection_blocked"],
        "allowed": events["connection_allowed"],
        "file_reads": events["file_read"],
        "forbidden": events["http_403"],
        "processes": events["process_start"],
        "start": _hhmm(min([e["timestamp"] for e in context] + [alerts[0]["timestamp"]])),
        "end": _hhmm(max([e["timestamp"] for e in context] + [alerts[-1]["timestamp"]])),
        "range": _time_range(min([e["timestamp"] for e in context] + [alerts[0]["timestamp"]]),
                             max([e["timestamp"] for e in context] + [alerts[-1]["timestamp"]])),
    }


def template_report(alerts, context):
    """Plain-English report from simple rules. Returns (title, summary, recommendations)."""
    f = _facts(alerts, context)
    who = f["users"][0] if f["users"] else (f["ips"][0] if f["ips"] else "unknown source")
    ip = f["ips"][0] if f["ips"] else "an unknown IP"

    a = assess_logins(context)
    if a:
        why = "; ".join(a["reasons"])
        user, src = a["user"] or who, a["ip"]
        if a["verdict"] == "brute_force" and a["success"]:
            return (
                "Brute-force login on %s" % user,
                "%d failed logins for %s from %s, then a successful login (%s UTC). This looks like "
                "password guessing: %s. The account is probably compromised." % (a["attempts"], user, src, f["range"], why),
                "Lock %s's account and reset the password, check what it did after logging in, "
                "and block %s." % (user, src),
            )
        if a["verdict"] == "brute_force":
            return (
                "Brute-force attempt on %s (no successful login)" % user,
                "%d failed logins for %s from %s (%s UTC) and none worked. This looks like "
                "password guessing: %s." % (a["attempts"], user, src, f["range"], why),
                "Block %s. Check that %s's password is strong." % (src, user),
            )
        if a["verdict"] == "unclear":
            return (
                "Suspicious failed logins for %s" % user,
                "%d failed logins for %s from %s%s (%s UTC). Some signs point to an attack, some don't: %s."
                % (a["attempts"], user, src, ", then a successful login" if a["success"] else "", f["range"], why),
                "Ask %s if these logins were theirs. If not, reset the password and block %s." % (user, src),
            )
        if a["success"]:
            return (
                "Failed logins, then a successful login for %s" % user,
                "%d failed logins for %s from %s, then a successful login (%s UTC). Probably %s "
                "forgot or mistyped the password: %s." % (a["attempts"], user, src, f["range"], user, why),
                "Confirm with %s that it was them. No action needed if it was." % user,
            )
        return (
            "Failed login attempts for %s" % user,
            "%d failed login%s for %s from %s (%s UTC). No successful login followed. Low risk: %s."
            % (a["attempts"], "" if a["attempts"] == 1 else "s", user, src, f["range"], why),
            "Check if %s is a real account. Block %s if the attempts continue." % (user, src),
        )
    if f["blocked"] >= 5 and f["file_reads"]:
        return (
            "Possible data theft from %s" % ip,
            "%s scanned %d ports (blocked), then read files and made a large outbound "
            "connection (%s UTC). This looks like a scan followed by data being sent out."
            % (ip, f["blocked"], f["range"]),
            "Isolate %s, check which files were read, and find out what data was sent out." % ip,
        )
    if f["blocked"] >= 5:
        tried = f["blocked"] + f["allowed"]
        result = ("all were blocked" if not f["allowed"]
                  else "%d were blocked and %d were open" % (f["blocked"], f["allowed"]))
        return (
            "Port scan from %s" % ip,
            "%s tried %d ports and %s (%s UTC)." % (ip, tried, result, f["range"]),
            "Watch %s for more activity and block it if the scan continues." % ip,
        )
    if f["forbidden"] >= 3:
        return (
            "Repeated access attempts on admin page by %s" % who,
            "%s got %d 'forbidden' responses on admin pages (%s to %s UTC)." % (who, f["forbidden"], f["start"], f["end"]),
            "Check if %s should have admin access. If not, remind them of the access rules." % who,
        )
    if f["processes"]:
        host = f["hosts"][0] if f["hosts"] else "the host"
        return (
            "Unusual process on %s" % host,
            "A process started on %s that is not normally seen (%s UTC)." % (host, f["start"]),
            "Check if the process is a known job (for example a backup). If not, stop it and investigate.",
        )
    return (
        "Suspicious activity involving %s" % who,
        "Alerts involving %s (%s to %s UTC): %s."
        % (who, f["start"], f["end"], "; ".join(a["reason"] for a in alerts)),
        "Review the related logs and confirm whether this activity is expected.",
    )


def build_prompt(alerts, context, title, summary, logins=None):
    """The question we send to the LLM: the rules' verdict + the evidence."""
    verdict = "Our rules concluded: %s.\nWhat the rules found: %s" % (title, summary)
    if logins:
        verdict += "\nLogin check: verdict=%s, severity=%s, because %s." % (
            logins["verdict"].replace("_", " "), logins["severity"], "; ".join(logins["reasons"]))
    return (
        "You are a security analyst writing for a new analyst. Use plain English.\n"
        "Do NOT change the conclusion below - explain it using the evidence. "
        "If it says the activity is probably harmless, do not call it an attack.\n"
        'Reply with JSON only: {"summary": "2-3 sentences", "recommendations": "1-2 sentences"}.\n\n'
        + verdict
        + "\n\nAlerts:\n" + json.dumps([{k: a[k] for k in ("timestamp", "severity", "reason", "user", "ip", "host")}
                                         for a in alerts], indent=1)
        + "\n\nRelated log lines:\n" + "\n".join(e["raw_data"] for e in context[:40])
    )


def _ask_llm(prompt, api_key, model, timeout):
    """Send the prompt. Returns (summary, recommendations)."""
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "response_format": {"type": "json_object"},
    }).encode("utf-8")
    req = urllib.request.Request(OPENAI_URL, data=body, headers={
        "Authorization": "Bearer " + api_key,
        "Content-Type": "application/json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    out = json.loads(data["choices"][0]["message"]["content"])
    return out.get("summary"), out.get("recommendations")


def write_report(alerts, context, use_llm=True, llm=None):
    """Return a report dict plus where its text came from ("llm" or "template").

    llm: optional function(prompt) -> (summary, recommendations), used by the tests
    instead of calling OpenAI.
    """
    f = _facts(alerts, context)
    logins = assess_logins(context)
    api_key = os.environ.get("OPENAI_API_KEY", "")
    have_key = api_key and api_key != "your-key-here"
    source = "template"
    title, summary, recs = template_report(alerts, context)

    if use_llm and (have_key or llm):
        try:
            prompt = build_prompt(alerts, context, title, summary, logins)
            if llm:
                llm_summary, llm_recs = llm(prompt)
            else:
                llm_summary, llm_recs = _ask_llm(prompt, api_key,
                                                 os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                                                 float(os.environ.get("OPENAI_TIMEOUT", "10")))
            if not (isinstance(llm_summary, str) and llm_summary.strip()
                    and isinstance(llm_recs, str) and llm_recs.strip()):
                raise ValueError("LLM answer was empty or not text")
            summary, recs = llm_summary.strip(), llm_recs.strip()
            source = "llm"
        except Exception as e:  # any LLM problem -> keep the template report
            print("  LLM failed (%s), using template report" % e.__class__.__name__)

    return {
        "title": title,  # always from the rules, so the verdict can't change
        "summary": summary,
        "affected_systems": f["hosts"],
        "recommendations": recs,
        "source": source,
        # the agent's own severity for login incidents (None = use the alerts' severity)
        "severity": logins["severity"] if logins else None,
    }
