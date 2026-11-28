// Team Nova dashboard. Gets all data from the backend API (dashboard/server.py).
// Start it with:  python -m dashboard.server   then open http://localhost:8000
// Pages: #/overview, #/incidents/<id>, #/alerts, #/logs?ip=...&user=..., #/upload

const state = { alerts: [], incidents: [], stats: null, openAlert: null, openLog: null, logs: null };
const SEVERITIES = ["critical", "high", "medium", "low"];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const STATUS_LABEL = { open: "Open", investigating: "Investigating", resolved: "Resolved" };
const SOURCE_LABEL = { auth: "Auth (logins)", network: "Network (firewall)", system: "System (servers)", application: "Application (web)" };
const HTTP_TEXT = { 200: "OK", 301: "Redirect", 302: "Redirect", 304: "Not modified", 401: "Unauthorized", 403: "Forbidden", 404: "Not found", 500: "Server error" };
const EVENT_LABEL = {
  login_failed: "Failed login", login_success: "Successful login", logout: "Logout",
  sudo_command: "Admin (sudo) command", connection_allowed: "Connection allowed",
  connection_blocked: "Connection blocked", file_read: "File read", process_start: "Process started",
  service_restart: "Service restarted", disk_warning: "Disk space warning", config_change: "Config changed"
};
const LOG_PAGE = 50;

// ---------- small helpers ----------

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
// All times in the logs and reports are UTC, so the page shows UTC too.
function fmtTime(iso, withSeconds = true) {
  if (!iso) return "-";
  const t = iso.slice(11, withSeconds ? 19 : 16);
  return `${MONTHS[+iso.slice(5, 7) - 1]} ${+iso.slice(8, 10)}, ${t}`;
}
function fmtDate(iso) { return iso ? `${MONTHS[+iso.slice(5, 7) - 1]} ${+iso.slice(8, 10)}, ${iso.slice(0, 4)}` : "-"; }
function eventLabel(type) {
  if (!type) return "-";
  const m = /^http_(\d+)$/.exec(type);
  if (m) return `Web request ${m[1]}${HTTP_TEXT[m[1]] ? " (" + HTTP_TEXT[m[1]] + ")" : ""}`;
  return EVENT_LABEL[type] || type.replace(/_/g, " ");
}
const n = x => Number(x || 0).toLocaleString();
const badge = sev => `<span class="badge ${esc(sev)}">${esc(sev)}</span>`;
const statusTag = st => `<span class="status ${esc(st)}">${esc(STATUS_LABEL[st] || st)}</span>`;
function logsLink(params, text) {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
  return `<a href="#/logs?${qs}">${text}</a>`;
}

function showMessage(text) {
  const box = document.getElementById("message");
  box.textContent = text || "";
  box.hidden = !text;
}

async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Request failed (" + res.status + ")");
  return data;
}
async function post(path, body) {
  return api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

// ---------- tooltip (charts) ----------

const tip = document.getElementById("tooltip");
document.addEventListener("mousemove", e => {
  const target = e.target.closest("[data-tip]");
  if (!target) { tip.hidden = true; return; }
  tip.innerHTML = target.dataset.tip;
  tip.hidden = false;
  const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
  tip.style.left = x + "px";
  tip.style.top = (e.clientY + 14) + "px";
});

// ---------- loading ----------

async function loadData() {
  try {
    [state.alerts, state.incidents, state.stats] = await Promise.all([
      api("/api/alerts"), api("/api/incidents"), api("/api/stats")]);
    showMessage("");
  } catch (err) {
    showMessage("Could not load data from the server. Start it with: python -m dashboard.server");
    return;
  }
  renderHeader();
  fillEventTypes();
  route();
}

function renderHeader() {
  const s = state.stats;
  document.getElementById("data-range").textContent = s.logs_total
    ? `${n(s.logs_total)} log lines from ${fmtDate(s.first_log)} to ${fmtDate(s.last_log)} · all times UTC`
    : "No logs loaded yet";
  const openInc = state.incidents.filter(i => i.status !== "resolved").length;
  const toReview = state.alerts.filter(a => a.is_false_positive === null).length;
  document.getElementById("tab-incidents").textContent = openInc || "";
  document.getElementById("tab-alerts").textContent = toReview || "";
}

function fillEventTypes() {
  const sel = document.getElementById("event-type-select");
  const current = sel.value;
  sel.innerHTML = `<option value="">All events</option>` + state.stats.events_by_type
    .map(e => `<option value="${esc(e.event_type)}">${esc(eventLabel(e.event_type))} (${n(e.count)})</option>`).join("");
  sel.value = current;
}

// ---------- routing ----------

function route() {
  const hash = location.hash || "#/overview";
  const [path, query] = hash.slice(2).split("?");
  const [page, id] = path.split("/");
  const name = ["overview", "incidents", "alerts", "logs", "upload"].includes(page) ? page : "overview";
  document.querySelectorAll(".page").forEach(p => (p.hidden = p.id !== "page-" + name));
  document.querySelectorAll("#tabs a").forEach(a => a.classList.toggle("active", a.dataset.page === name));
  if (!state.stats) return;
  if (name === "overview") renderOverview();
  if (name === "incidents") renderIncidents(id);
  if (name === "alerts") renderAlerts();
  if (name === "logs") loadLogs(new URLSearchParams(query || ""));
  if (name === "upload") loadUploadHistory();
}
window.addEventListener("hashchange", () => { tip.hidden = true; route(); });
document.addEventListener("mouseleave", () => (tip.hidden = true));

// ---------- overview ----------

function renderOverview() {
  const s = state.stats;
  const open = state.incidents.filter(i => i.status !== "resolved");
  const serious = open.filter(i => i.severity === "critical" || i.severity === "high").length;
  const toReview = state.alerts.filter(a => a.is_false_positive === null).length;
  const fp = state.alerts.filter(a => a.is_false_positive === true).length;
  const tiles = [
    { num: n(s.logs_total), label: "Log lines ingested", href: "#/logs" },
    { num: n(state.alerts.length), label: `Alerts · ${toReview} need review`, href: "#/alerts" },
    { num: open.length, label: "Open incidents", href: "#/incidents" },
    { num: serious, label: "Critical or high open", href: "#/incidents", warn: serious > 0 },
    { num: fp, label: "Marked false positive", href: "#/alerts" }
  ];
  document.getElementById("stats").innerHTML = tiles.map(t =>
    `<a class="stat ${t.warn ? "warn" : ""}" href="${t.href}"><div class="num">${t.num}</div><div class="label">${t.label}</div></a>`).join("");

  document.getElementById("pipeline").innerHTML = [
    ["Logs ingested", n(s.logs_total), "#/logs"],
    ["Alerts raised", n(state.alerts.length), "#/alerts"],
    ["Incidents investigated", n(state.incidents.length), "#/incidents"],
    ["Reviewed by analyst", `${s.alerts_reviewed} / ${state.alerts.length}`, "#/alerts"]
  ].map(([label, value, href]) => `<a class="step" href="${href}"><b>${value}</b><span>${label}</span></a>`)
   .join(`<span class="arrow" aria-hidden="true">&rarr;</span>`);

  const list = [...open].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  document.getElementById("attention").innerHTML = list.length ? list.map(i => `
      <a class="attention-row" href="#/incidents/${esc(i.id)}">
        ${badge(i.severity)}
        <span class="grow"><b>${esc(i.title)}</b><br><span class="muted">${esc(i.report.summary)}</span></span>
        ${statusTag(i.status)}
      </a>`).join("") : `<p class="empty">No open incidents. Nice.</p>`;

  renderSeverityChart();
  renderActivityChart();
  renderSourceChart();
  document.getElementById("top-ips").innerHTML = topTable(s.top_ips, "IP", "ip");
  document.getElementById("top-users").innerHTML = topTable(s.top_users, "User", "user");
}

// Horizontal bars. rows = [{label, value, cls, href}]
function hbars(rows, unit) {
  const max = Math.max(1, ...rows.map(r => r.value));
  return `<div class="hbars">` + rows.map(r => `
    <a class="hbar" href="${r.href || "#"}" data-tip="<b>${esc(r.label)}</b><br>${n(r.value)} ${unit}">
      <span class="hbar-label">${esc(r.label)}</span>
      <span class="hbar-track"><span class="hbar-fill ${r.cls || ""}" style="width:${(r.value / max) * 100}%"></span></span>
      <span class="hbar-value">${n(r.value)}</span>
    </a>`).join("") + `</div>`;
}

function renderSeverityChart() {
  const by = state.stats.alerts_by_severity;
  document.getElementById("chart-severity").innerHTML = hbars(SEVERITIES.map(sev => ({
    label: sev[0].toUpperCase() + sev.slice(1), value: by[sev] || 0, cls: "sev-" + sev,
    href: "#/alerts?severity=" + sev })), "alerts");
}

function renderSourceChart() {
  const by = state.stats.logs_by_source;
  document.getElementById("chart-sources").innerHTML = hbars(Object.keys(SOURCE_LABEL).map(src => ({
    label: SOURCE_LABEL[src], value: by[src] || 0, href: "#/logs?source=" + src })), "log lines");
}

function renderActivityChart() {
  const data = state.stats.activity_by_hour;
  const box = document.getElementById("chart-activity");
  if (!data.length) { box.innerHTML = `<p class="empty">No logs yet.</p>`; return; }
  const gap = 4, top = 22, h = 150, left = 36, bottom = 34;
  const room = Math.max(600, box.clientWidth - 4);
  const barW = Math.max(8, Math.min(28, Math.floor((room - left - 10) / data.length) - gap));
  const width = Math.max(room, left + data.length * (barW + gap) + 10);
  const max = Math.max(...data.map(d => d.logs));
  const step = niceStep(max);
  const yMax = Math.ceil(max / step) * step;
  const y = v => top + h - (v / yMax) * h;
  let svg = `<svg width="${width}" height="${top + h + bottom}" role="img" aria-label="Log lines per hour">`;
  for (let v = 0; v <= yMax; v += step) {
    svg += `<line class="grid" x1="${left}" x2="${width}" y1="${y(v)}" y2="${y(v)}"/>`;
    svg += `<text class="axis" x="${left - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
  }
  let lastDay = "", lastLabelX = -100;
  data.forEach((d, i) => {
    const x = left + 4 + i * (barW + gap);
    const bh = Math.max(2, (d.logs / yMax) * h);
    const day = d.hour.slice(0, 10);
    const tipText = `<b>${fmtDate(d.hour)} ${d.hour.slice(11, 16)} UTC</b><br>${n(d.logs)} log line${d.logs === 1 ? "" : "s"}` +
      (d.alerts ? `<br><span class="red">${d.alerts} alert${d.alerts > 1 ? "s" : ""}</span>` : "");
    const href = `#/logs?start=${d.hour.slice(0, 13)}:00:00Z&end=${d.hour.slice(0, 13)}:59:59Z`;
    svg += `<a href="${href}"><g class="bar-hit" data-tip="${esc(tipText)}">
      <rect x="${x - gap / 2}" y="${top}" width="${barW + gap}" height="${h}" fill="transparent"/>
      <path class="bar" d="M${x},${top + h} v${-(bh - 4)} q0,-4 4,-4 h${barW - 8} q4,0 4,4 v${bh - 4} z"/>
      ${d.alerts ? `<circle class="alert-dot" cx="${x + barW / 2}" cy="${y(d.logs) - 9}" r="4.5"/>` : ""}
    </g></a>`;
    if (day !== lastDay) {
      svg += `<line class="day-tick" x1="${x - gap / 2}" x2="${x - gap / 2}" y1="${top + h}" y2="${top + h + 8}"/>`;
      if (x - lastLabelX > 46) { // skip a date label if it would overlap the previous one
        svg += `<text class="axis" x="${x - gap / 2 + 3}" y="${top + h + 20}">${MONTHS[+day.slice(5, 7) - 1]} ${+day.slice(8, 10)}</text>`;
        lastLabelX = x;
      }
      lastDay = day;
    }
  });
  svg += `<line class="baseline" x1="${left}" x2="${width}" y1="${top + h}" y2="${top + h}"/></svg>`;
  box.innerHTML = svg;
}
function niceStep(max) {
  const raw = max / 4, pow = Math.pow(10, Math.floor(Math.log10(raw || 1)));
  return [1, 2, 5, 10].map(m => m * pow).find(s => s >= raw) || pow;
}

function topTable(rows, title, key) {
  if (!rows.length) return `<p class="empty">No data.</p>`;
  return `<table class="compact"><thead><tr><th>${title}</th><th class="r">Events</th><th class="r">Failed / blocked</th></tr></thead><tbody>` +
    rows.map(r => `<tr class="click" data-href="#/logs?${key}=${encodeURIComponent(r.value)}">
      <td class="mono">${esc(r.value)}</td><td class="r">${n(r.count)}</td>
      <td class="r ${r.bad ? "red" : ""}">${n(r.bad)}</td></tr>`).join("") + `</tbody></table>`;
}
document.addEventListener("click", e => {
  const row = e.target.closest("tr[data-href]");
  if (row && !e.target.closest("a,button")) location.hash = row.dataset.href;
});

// ---------- incidents ----------

function incidentWindow(inc) {
  const times = state.alerts.filter(a => inc.alert_ids.includes(a.id)).map(a => a.timestamp).sort();
  const steps = inc.timeline || [];
  const all = times.concat(steps.map(s => s.start), steps.map(s => s.end)).filter(Boolean).sort();
  return { first: all[0], last: all[all.length - 1] };
}

function renderIncidents(selectedId) {
  const filter = document.getElementById("incident-status-filter").value;
  const list = state.incidents
    .filter(i => filter === "all" || i.status === filter)
    .sort((a, b) => (a.status === "resolved") - (b.status === "resolved") || SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  if (!selectedId && list.length) selectedId = list[0].id;
  document.getElementById("incident-list").innerHTML = list.map(i => {
    const w = incidentWindow(i);
    return `<a class="incident-item ${i.id === selectedId ? "selected" : ""}" href="#/incidents/${esc(i.id)}">
      <div class="row-between">${badge(i.severity)} ${statusTag(i.status)}</div>
      <b>${esc(i.title)}</b>
      <span class="muted">${esc(i.id)} · ${i.alert_ids.length} alert${i.alert_ids.length > 1 ? "s" : ""} · ${fmtTime(w.first, false)} UTC</span>
    </a>`;
  }).join("") || `<p class="empty">No incidents with this status.</p>`;

  const inc = state.incidents.find(i => i.id === selectedId);
  document.getElementById("incident-detail").innerHTML = inc ? incidentDetail(inc)
    : `<p class="empty">Pick an incident on the left to see the full investigation.</p>`;
}

function incidentDetail(inc) {
  const alerts = state.alerts.filter(a => a.incident_id === inc.id).sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const users = [...new Set(alerts.map(a => a.log.user).filter(Boolean))];
  const ips = [...new Set(alerts.map(a => a.log.ip).filter(Boolean))];
  const w = incidentWindow(inc);
  const pad = (iso, mins) => new Date(Date.parse(iso) + mins * 60000).toISOString().slice(0, 19) + "Z";
  // same users OR same IPs, 15 minutes either side (the same context the agent looked at)
  const related = w.first ? { user: users.join(","), ip: ips.join(","), match: users.length && ips.length ? "any" : "",
                              start: pad(w.first, -15), end: pad(w.last, 15) } : {};
  const chips = (vals, key) => vals.map(v => logsLink({ [key]: v }, `<span class="chip">${esc(v)}</span>`)).join(" ") || `<span class="muted">none</span>`;
  return `
    <div class="row-between">
      <div><span class="muted mono">${esc(inc.id)}</span><h2 class="detail-title">${esc(inc.title)}</h2></div>
      ${badge(inc.severity)}
    </div>
    <div class="status-buttons" role="group" aria-label="Incident status">
      <span class="muted">Status:</span>
      ${Object.keys(STATUS_LABEL).map(st => `<button type="button" class="btn ${inc.status === st ? "on" : "ghost"}"
          data-status="${st}" data-inc="${esc(inc.id)}">${STATUS_LABEL[st]}</button>`).join("")}
    </div>

    <div class="facts">
      <div><span>When</span>${fmtTime(w.first)} – ${fmtTime(w.last)} UTC</div>
      <div><span>Affected systems</span>${inc.report.affected_systems.map(h => `<span class="chip">${esc(h)}</span>`).join(" ") || "-"}</div>
      <div><span>Users involved</span>${chips(users, "user")}</div>
      <div><span>IPs involved</span>${chips(ips, "ip")}</div>
    </div>

    <h3>What happened</h3>
    <p>${esc(inc.report.summary)}</p>
    <div class="todo"><b>What to do</b><p>${esc(inc.report.recommendations)}</p></div>

    <h3>Timeline</h3>
    ${renderTimeline(inc.timeline)}
    <p>${logsLink(related, "See all related log lines &rarr;")} <span class="muted">(same users/IPs, 15 min before and after)</span></p>

    <h3>Alerts in this incident (${alerts.length})</h3>
    <table class="compact"><tbody>${alerts.map(a => `
      <tr><td class="nowrap">${fmtTime(a.timestamp)}</td><td>${badge(a.severity)}</td><td>${esc(a.reason)}</td><td class="nowrap">${reviewCell(a)}</td></tr>`).join("")}
    </tbody></table>
    <p class="muted">Created by the investigation agent on ${fmtTime(inc.created_at)} UTC.</p>`;
}

function renderTimeline(steps) {
  if (!steps || !steps.length) return `<p class="muted">No timeline for this incident.</p>`;
  return `<ol class="timeline">` + steps.map(s => {
    let when = s.start.slice(11, 19);
    if (s.end !== s.start) when += " – " + s.end.slice(11, 19);
    const count = s.count > 1 ? ` <span class="count">×${s.count}</span>` : "";
    const alert = s.alert
      ? `<div class="tl-alert">${badge(s.alert.severity)} ${esc(s.alert.id)}: ${esc(s.alert.reason)}</div>` : "";
    return `<li class="${s.alert ? "has-alert" : ""}">
        <span class="tl-time">${when}</span>
        <span>${esc(s.description)}${count} <span class="muted">(${esc(s.source)}, ${esc(s.host || "-")})</span></span>
        ${alert}
      </li>`;
  }).join("") + `</ol>`;
}

document.getElementById("incident-status-filter").addEventListener("change", () => renderIncidents());
document.addEventListener("click", async e => {
  const btn = e.target.closest("button[data-status]");
  if (!btn) return;
  btn.disabled = true;
  try {
    const updated = await post(`/api/incidents/${encodeURIComponent(btn.dataset.inc)}/status`, { status: btn.dataset.status });
    state.incidents = state.incidents.map(i => (i.id === updated.id ? updated : i));
    showMessage("");
  } catch (err) {
    showMessage("Could not change status: " + err.message);
  }
  renderHeader();
  renderIncidents(btn.dataset.inc);
});

// ---------- alerts ----------

function reviewCell(a) {
  const id = esc(a.id);
  if (a.is_false_positive === true)
    return `<span class="reviewed fp">False positive</span> <button class="btn tiny ghost" data-id="${id}" data-fp="null">Undo</button>`;
  if (a.is_false_positive === false)
    return `<span class="reviewed ok">Confirmed</span> <button class="btn tiny ghost" data-id="${id}" data-fp="null">Undo</button>`;
  return `<button class="btn tiny" data-id="${id}" data-fp="true">False positive</button>` +
         `<button class="btn tiny" data-id="${id}" data-fp="false">Confirm</button>`;
}

function renderAlerts() {
  const params = new URLSearchParams((location.hash.split("?")[1]) || "");
  if (params.get("severity")) document.getElementById("severity-filter").value = params.get("severity");
  const sev = document.getElementById("severity-filter").value;
  const review = document.getElementById("review-filter").value;
  const q = document.getElementById("alert-search").value.trim().toLowerCase();
  const rows = state.alerts
    .filter(a => sev === "all" || a.severity === sev)
    .filter(a => review === "all" || (review === "none" && a.is_false_positive === null) ||
      (review === "confirmed" && a.is_false_positive === false) || (review === "fp" && a.is_false_positive === true))
    .filter(a => !q || [a.reason, a.log.user, a.log.ip, a.log.host, a.id].join(" ").toLowerCase().includes(q))
    .sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  document.getElementById("alerts-body").innerHTML = rows.map(a => `
      <tr class="click ${state.openAlert === a.id ? "open" : ""}" data-alert="${esc(a.id)}">
        <td class="nowrap">${fmtTime(a.timestamp)}</td>
        <td>${badge(a.severity)}</td>
        <td>${esc(a.reason)}</td>
        <td>${esc(SOURCE_LABEL[a.source] || a.source)}</td>
        <td>${a.incident_id ? `<a href="#/incidents/${esc(a.incident_id)}">${esc(a.incident_id)}</a>` : "-"}</td>
        <td class="nowrap">${reviewCell(a)}</td>
      </tr>
      ${state.openAlert === a.id ? `<tr class="details"><td colspan="6">${logDetails(a.log, a.timestamp, a.source, a.log_entry_id)}</td></tr>` : ""}`)
    .join("") || `<tr><td colspan="6" class="empty">No alerts match these filters.</td></tr>`;
}

function logDetails(log, timestamp, source, id) {
  return `<div class="log-details">
      <div class="raw mono">${esc(log.raw_data)}</div>
      <div class="facts small">
        <div><span>Log line</span>${esc(id)}</div>
        <div><span>Time</span>${fmtTime(timestamp)} UTC</div>
        <div><span>Source</span>${esc(SOURCE_LABEL[source] || source)}</div>
        <div><span>Event</span>${esc(eventLabel(log.event_type))}</div>
        <div><span>User</span>${log.user ? logsLink({ user: log.user }, esc(log.user)) : "-"}</div>
        <div><span>IP</span>${log.ip ? logsLink({ ip: log.ip }, esc(log.ip)) : "-"}</div>
        <div><span>Host</span>${log.host ? logsLink({ host: log.host }, esc(log.host)) : "-"}</div>
      </div>
    </div>`;
}

// Feedback buttons work on the alerts page and in the incident detail
document.addEventListener("click", async e => {
  const btn = e.target.closest("button[data-fp]");
  if (!btn) return;
  e.stopPropagation();
  const id = btn.dataset.id;
  btn.disabled = true;
  try {
    const updated = await post(`/api/alerts/${encodeURIComponent(id)}/feedback`, { is_false_positive: JSON.parse(btn.dataset.fp) });
    state.alerts = state.alerts.map(a => (a.id === id ? updated : a));
    state.stats.alerts_reviewed = state.alerts.filter(a => a.is_false_positive !== null).length;
    showMessage("");
  } catch (err) {
    showMessage("Could not save feedback: " + err.message);
  }
  renderHeader();
  route();
}, true);

document.getElementById("alerts-body").addEventListener("click", e => {
  const row = e.target.closest("tr[data-alert]");
  if (!row || e.target.closest("a,button")) return;
  state.openAlert = state.openAlert === row.dataset.alert ? null : row.dataset.alert;
  renderAlerts();
});
["severity-filter", "review-filter"].forEach(id => document.getElementById(id).addEventListener("change", () => {
  if (location.hash.includes("?")) history.replaceState(null, "", "#/alerts");
  renderAlerts();
}));
document.getElementById("alert-search").addEventListener("input", renderAlerts);

// ---------- logs ----------

const logForm = document.getElementById("log-filters");
const FILTER_KEYS = ["q", "source", "event_type", "user", "ip", "host", "start", "end", "alerts_only", "match", "upload"];

async function loadLogs(params) {
  // put the filters from the link into the form
  FILTER_KEYS.forEach(k => {
    const field = logForm.elements[k];
    if (!field) return;
    if (field.type === "checkbox") field.checked = params.get(k) === "1";
    else field.value = params.get(k) || "";
  });
  const offset = +(params.get("offset") || 0);
  params.set("limit", LOG_PAGE);
  const body = document.getElementById("logs-body");
  body.innerHTML = `<tr><td colspan="7" class="empty">Loading…</td></tr>`;
  try {
    state.logs = await api("/api/logs?" + params.toString());
  } catch (err) {
    body.innerHTML = `<tr><td colspan="7" class="empty">Could not load logs: ${esc(err.message)}</td></tr>`;
    return;
  }
  const { total, items } = state.logs;
  document.getElementById("log-count").textContent = total
    ? `Showing ${n(offset + 1)}–${n(offset + items.length)} of ${n(total)} log lines (newest first)` : "No log lines match these filters.";
  document.getElementById("log-prev").disabled = offset === 0;
  document.getElementById("log-next").disabled = offset + items.length >= total;

  const chipNames = { q: "Text", source: "Source", event_type: "Event", user: "User", ip: "IP", host: "Host", start: "From", end: "To", alerts_only: "Only alerts", match: "Match", upload: "Upload #" };
  document.getElementById("log-active-filters").innerHTML = FILTER_KEYS.filter(k => params.get(k)).map(k => {
    let v = params.get(k);
    if (k === "event_type") v = eventLabel(v);
    if (k === "start" || k === "end") v = fmtTime(v) + " UTC";
    if (k === "alerts_only") v = "yes";
    if (k === "match") v = "user OR IP";
    return `<button type="button" class="chip removable" data-remove="${k}">${chipNames[k]}: ${esc(v)} ✕</button>`;
  }).join("");

  body.innerHTML = items.map(l => `
      <tr class="click ${l.alerts.length ? "flagged" : ""} ${state.openLog === l.id ? "open" : ""}" data-log="${esc(l.id)}">
        <td class="nowrap mono">${fmtTime(l.timestamp)}</td>
        <td>${esc(l.source)}</td>
        <td>${esc(eventLabel(l.event_type))}</td>
        <td>${esc(l.user || "-")}</td>
        <td class="mono">${esc(l.ip || "-")}</td>
        <td>${esc(l.host || "-")}</td>
        <td>${l.alerts.map(a => `${badge(a.severity)}`).join(" ")}</td>
      </tr>
      ${state.openLog === l.id ? `<tr class="details"><td colspan="7">${logDetails(l, l.timestamp, l.source, l.id)}
        ${l.alerts.length ? `<p>Alerts on this line: ${l.alerts.map(a => `${esc(a.id)} ${a.incident_id ? `(<a href="#/incidents/${esc(a.incident_id)}">${esc(a.incident_id)}</a>)` : ""}`).join(", ")}</p>` : ""}
        <p class="muted">Ingested ${fmtTime(l.ingested_at)} UTC</p></td></tr>` : ""}`)
    .join("") || `<tr><td colspan="7" class="empty">No log lines match these filters.</td></tr>`;
}

function currentLogParams() {
  return new URLSearchParams((location.hash.split("?")[1]) || "");
}
function goLogs(params) {
  params.delete("limit");
  const qs = params.toString();
  location.hash = "#/logs" + (qs ? "?" + qs : "");
}

logForm.addEventListener("submit", e => {
  e.preventDefault();
  const old = currentLogParams();
  const params = new URLSearchParams();
  for (const [k, v] of new FormData(logForm)) if (v.trim()) params.set(k, v.trim());
  ["host", "start", "end", "match", "upload"].forEach(k => old.get(k) && params.set(k, old.get(k))); // keep filters not in the form
  goLogs(params);
});
document.getElementById("log-clear").addEventListener("click", () => { state.openLog = null; location.hash = "#/logs"; });
document.getElementById("log-active-filters").addEventListener("click", e => {
  const chip = e.target.closest("[data-remove]");
  if (!chip) return;
  const params = currentLogParams();
  params.delete(chip.dataset.remove);
  params.delete("offset");
  goLogs(params);
});
function page(delta) {
  const params = currentLogParams();
  params.set("offset", Math.max(0, +(params.get("offset") || 0) + delta * LOG_PAGE));
  goLogs(params);
}
document.getElementById("log-prev").addEventListener("click", () => page(-1));
document.getElementById("log-next").addEventListener("click", () => page(1));
document.getElementById("logs-body").addEventListener("click", e => {
  const row = e.target.closest("tr[data-log]");
  if (!row || e.target.closest("a,button")) return;
  state.openLog = state.openLog === row.dataset.log ? null : row.dataset.log;
  loadLogs(currentLogParams());
});

// ---------- upload ----------

const SOURCE_FROM_NAME = [["auth", ".txt", "auth"], ["network", ".csv", "network"],
                          ["system", ".jsonl", "system"], ["app", ".txt", "application"]];
const MAX_UPLOAD = 5 * 1024 * 1024;
let queue = []; // [{file, source, state, result, error}]

function guessSource(name) {
  const lower = name.toLowerCase();
  const hit = SOURCE_FROM_NAME.find(([prefix, ext]) => lower.startsWith(prefix) && lower.endsWith(ext));
  return hit ? hit[2] : "";
}

function addFiles(files) {
  for (const file of files) {
    if (queue.some(q => q.file.name === file.name && q.state === "waiting")) continue;
    const item = { file, source: guessSource(file.name), state: "waiting" };
    if (file.size > MAX_UPLOAD) { item.state = "error"; item.error = "Too big (max 5 MB)"; }
    queue.push(item);
  }
  renderQueue();
}

function renderQueue() {
  const box = document.getElementById("upload-queue");
  box.innerHTML = queue.map((q, i) => {
    const kb = Math.max(1, Math.round(q.file.size / 1024));
    const picker = `<select data-q="${i}" ${q.state !== "waiting" ? "disabled" : ""} aria-label="Log type for ${esc(q.file.name)}">
        <option value="" ${!q.source ? "selected" : ""}>Pick log type…</option>
        ${Object.entries(SOURCE_LABEL).map(([v, l]) => `<option value="${v}" ${q.source === v ? "selected" : ""}>${l}</option>`).join("")}
      </select>`;
    const stateText = {
      waiting: q.source ? `<span class="muted">Ready</span>` : `<span class="red">Pick a type</span>`,
      uploading: `<span class="muted">Uploading…</span>`,
      done: `<span class="ok-text">Done</span>`,
      error: `<span class="red">${esc(q.error)}</span>`
    }[q.state];
    return `<div class="queue-row"><span class="mono grow">${esc(q.file.name)} <span class="muted">${kb} KB</span></span>${picker}${stateText}
      ${q.state === "waiting" ? `<button type="button" class="btn tiny ghost" data-remove-q="${i}" aria-label="Remove">✕</button>` : ""}</div>`;
  }).join("");
  const ready = queue.filter(q => q.state === "waiting");
  document.getElementById("upload-start").disabled = !ready.length || ready.some(q => !q.source);
  document.getElementById("upload-clear").hidden = !queue.length;
}

async function startUpload() {
  const results = document.getElementById("upload-results");
  for (const q of queue.filter(x => x.state === "waiting")) {
    q.state = "uploading"; renderQueue();
    try {
      const res = await fetch(`/api/upload?filename=${encodeURIComponent(q.file.name)}&source=${q.source}`, {
        method: "POST", headers: { "Content-Type": "text/plain" }, body: await q.file.text() });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Upload failed (" + res.status + ")");
      q.state = "done"; q.result = data;
      results.insertAdjacentHTML("afterbegin", uploadResult(data));
    } catch (err) {
      q.state = "error"; q.error = err.message;
      results.insertAdjacentHTML("afterbegin", `<div class="card upload-result bad"><b>${esc(q.file.name)}</b> was not loaded: ${esc(err.message)}</div>`);
    }
    renderQueue();
  }
  await loadData(); // refresh counts, charts, tabs
}

function uploadResult(r) {
  const verdict = r.loaded ? "ok" : (r.rejected ? "bad" : "same");
  const headline = r.loaded
    ? `${n(r.loaded)} new log line${r.loaded === 1 ? "" : "s"} loaded`
    : (r.duplicates ? "No new lines – everything in this file was already loaded" : "Nothing could be loaded");
  const errors = r.errors.length ? `
      <details ${r.loaded ? "" : "open"}><summary>${n(r.rejected)} line${r.rejected === 1 ? " was" : "s were"} rejected – see why</summary>
        <table class="compact"><thead><tr><th>Line</th><th>Problem</th><th>Content</th></tr></thead><tbody>
        ${r.errors.map(e => `<tr><td class="r">${e.line_no ?? "-"}</td><td>${esc(e.reason)}</td><td class="mono clip">${esc(e.line)}</td></tr>`).join("")}
        </tbody></table>
        ${r.more_errors ? `<p class="muted">…and ${n(r.more_errors)} more.</p>` : ""}
      </details>` : "";
  const incidents = r.incidents_created.length
    ? `<p><b>${r.incidents_created.length} new incident${r.incidents_created.length > 1 ? "s" : ""}:</b> ${r.incidents_created.map(i =>
        `<a href="#/incidents/${esc(i.id)}">${badge(i.severity)} ${esc(i.title)}</a>`).join(", ")}</p>`
    : !r.loaded ? "" : (r.detection_connected ? `<p class="muted">No new alerts from these lines.</p>`
      : `<p class="note">Detection isn't connected yet, so new lines don't create alerts on their own. They're searchable in the log explorer now, and they'll be checked once the detection engine is merged.</p>`);
  return `<div class="card upload-result ${verdict}">
      <div class="row-between"><div><b class="mono">${esc(r.file)}</b> <span class="muted">· ${esc(SOURCE_LABEL[r.source] || r.source)} · upload #${r.upload_id}</span></div>
      ${r.loaded ? `<a class="btn" href="#/logs?upload=${r.upload_id}">View these ${n(r.loaded)} lines &rarr;</a>` : ""}</div>
      <h3>${headline}</h3>
      <div class="result-nums">
        <div><b>${n(r.read)}</b><span>lines read</span></div>
        <div><b class="ok-text">${n(r.loaded)}</b><span>loaded</span></div>
        <div><b>${n(r.duplicates)}</b><span>already in database</span></div>
        <div><b class="${r.rejected ? "red" : ""}">${n(r.rejected)}</b><span>rejected</span></div>
        <div><b>${r.first_log ? fmtTime(r.first_log, false) + " – " + fmtTime(r.last_log, false) : "-"}</b><span>time range of new lines (UTC)</span></div>
      </div>
      ${errors}
      ${incidents}
    </div>`;
}

async function loadUploadHistory() {
  const body = document.getElementById("upload-history");
  let rows;
  try { rows = await api("/api/uploads"); } catch (err) {
    body.innerHTML = `<tr><td colspan="9" class="empty">Could not load history: ${esc(err.message)}</td></tr>`; return;
  }
  body.innerHTML = rows.map(u => `
    <tr>
      <td class="nowrap">${fmtTime(u.uploaded_at)}</td>
      <td class="mono">${esc(u.filename)}</td>
      <td>${esc(u.source)}</td>
      <td class="r">${n(u.read)}</td>
      <td class="r ok-text">${n(u.loaded)}</td>
      <td class="r">${n(u.duplicates)}</td>
      <td class="r ${u.rejected ? "red" : ""}">${n(u.rejected)}</td>
      <td class="nowrap">${u.first_log ? fmtTime(u.first_log, false) + " – " + fmtTime(u.last_log, false) : "-"}</td>
      <td>${u.loaded ? `<a href="#/logs?upload=${u.id}">View lines</a>` : ""}</td>
    </tr>`).join("") || `<tr><td colspan="9" class="empty">No uploads yet. The data you see was loaded when the server started.</td></tr>`;
}

const drop = document.getElementById("dropzone");
document.getElementById("file-input").addEventListener("change", e => { addFiles(e.target.files); e.target.value = ""; });
["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", e => addFiles(e.dataTransfer.files));
document.getElementById("upload-queue").addEventListener("change", e => {
  const i = e.target.dataset.q;
  if (i !== undefined) { queue[i].source = e.target.value; renderQueue(); }
});
document.getElementById("upload-queue").addEventListener("click", e => {
  const i = e.target.dataset.removeQ;
  if (i !== undefined) { queue.splice(+i, 1); renderQueue(); }
});
document.getElementById("upload-start").addEventListener("click", startUpload);
document.getElementById("upload-clear").addEventListener("click", () => {
  queue = []; renderQueue(); document.getElementById("upload-results").innerHTML = "";
});

document.getElementById("refresh").addEventListener("click", loadData);
route();      // show the right page right away
loadData();   // then fill it with data
