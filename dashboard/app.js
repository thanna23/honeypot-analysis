// SSH honeypot dashboard: draws stats.json (written by pipeline/publish.py).
//
// Usernames, passwords and commands are typed by attackers: they are only
// ever inserted with textContent / text nodes, never as HTML.
"use strict";

const STATS_URL = "stats.json";
const REFRESH_MS = 5 * 60 * 1000;
const SVG_NS = "http://www.w3.org/2000/svg";

const state = { stats: null, period: "all_time", tableView: new Set(), openSessions: new Set() };
const fmt = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

// --- small DOM helpers ---------------------------------------------------------

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

function svgEl(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function formatDay(iso, withYear = false) {
  const opts = { day: "numeric", month: "short", timeZone: "UTC" };
  if (withYear) opts.year = "numeric";
  return new Date(iso + "T00:00:00Z").toLocaleDateString("en-GB", opts);
}

function axisNumber(n, max) {
  return max >= 10000 ? compact.format(n) : fmt.format(n);
}

// clean, round axis ticks: 0, 20, 40, 60...
function niceTicks(max, count = 4) {
  if (max <= 0) return [0, 1];
  const raw = max / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let t = 0; t <= top + step / 2; t += step) ticks.push(Math.round(t * 100) / 100);
  return ticks;
}

// --- tooltip: value first and strong, then the label --------------------------

const tooltip = document.getElementById("tooltip");

function showTooltip(value, label, x, y) {
  tooltip.replaceChildren(el("strong", {}, value), el("span", {}, label));
  tooltip.hidden = false;
  const { width, height } = tooltip.getBoundingClientRect();
  const left = Math.min(x + 14, window.innerWidth - width - 8);
  const top = y - height - 12 < 8 ? y + 16 : y - height - 12;
  tooltip.style.left = `${Math.max(8, left)}px`;
  tooltip.style.top = `${top}px`;
}

function hideTooltip() { tooltip.hidden = true; }

function tooltipAt(node, value, label) {
  const r = node.getBoundingClientRect();
  showTooltip(value, label, r.left + r.width / 2, r.top);
}

// --- table view: every chart has one -----------------------------------------

function table(headers, rows, monoFirst = false) {
  const head = el("tr", {}, ...headers.map((h, i) => el("th", i ? { class: "num" } : {}, h)));
  const body = rows.map((r) =>
    el("tr", {}, ...r.map((v, i) =>
      el("td", i ? { class: "num" } : (monoFirst ? { class: "mono" } : {}),
         typeof v === "number" ? fmt.format(v) : v))));
  return el("table", {}, el("thead", {}, head), el("tbody", {}, ...body));
}

// --- charts ------------------------------------------------------------------------

// connections per day: one line with a 10% wash, crosshair + tooltip
function lineChart(box, points) {
  const width = Math.max(box.clientWidth, 280);
  const height = 240;
  const m = { top: 20, right: 16, bottom: 26, left: 44 };
  const w = width - m.left - m.right;
  const h = height - m.top - m.bottom;
  const max = Math.max(...points.map((p) => p[1]), 0);
  const ticks = niceTicks(max);
  const yMax = ticks[ticks.length - 1];
  const x = (i) => m.left + (points.length === 1 ? w / 2 : (i / (points.length - 1)) * w);
  const y = (v) => m.top + h - (v / yMax) * h;

  const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, height, tabindex: 0,
    role: "img", "aria-label": `Connections per day, ${points.length} days. Use arrow keys to read values.` });

  for (const t of ticks) {
    svg.append(svgEl("line", { class: t ? "gridline" : "baseline", x1: m.left, x2: width - m.right, y1: y(t), y2: y(t) }));
    svg.append(svgEl("text", { x: m.left - 8, y: y(t) + 4, "text-anchor": "end" }, axisNumber(t, yMax)));
  }

  // x labels: about one every 90px, always the last day
  const every = Math.max(1, Math.ceil(points.length / Math.max(1, Math.floor(w / 90))));
  points.forEach((p, i) => {
    const last = i === points.length - 1;
    if ((i % every === 0 && points.length - 1 - i >= every / 2) || last) {
      svg.append(svgEl("text", { x: x(i), y: height - 6, "text-anchor": last ? "end" : "middle" }, formatDay(p[0])));
    }
  });

  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p[1])}`).join("");
  svg.append(svgEl("path", { class: "area", d: `${line}L${x(points.length - 1)},${y(0)}L${x(0)},${y(0)}Z` }));
  svg.append(svgEl("path", { class: "line", d: line }));

  // one direct label: the busiest day
  const peak = points.reduce((best, p, i) => (p[1] > points[best][1] ? i : best), 0);
  if (max > 0) {
    svg.append(svgEl("circle", { class: "dot", cx: x(peak), cy: y(points[peak][1]), r: 4 }));
    const anchor = peak > points.length * 0.8 ? "end" : peak < points.length * 0.2 ? "start" : "middle";
    svg.append(svgEl("text", { class: "value-label", x: x(peak), y: y(points[peak][1]) - 10, "text-anchor": anchor },
      `${fmt.format(points[peak][1])} on ${formatDay(points[peak][0])}`));
  }

  // crosshair: snaps to the nearest day; pointer and arrow keys
  const cross = svgEl("line", { class: "crosshair", y1: m.top, y2: m.top + h, visibility: "hidden" });
  const marker = svgEl("circle", { class: "dot", r: 4, visibility: "hidden" });
  svg.append(cross, marker);
  let current = points.length - 1;

  function show(i, clientX, clientY) {
    current = i;
    const [day, n] = points[i];
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i));
    marker.setAttribute("cx", x(i)); marker.setAttribute("cy", y(n));
    cross.setAttribute("visibility", "visible"); marker.setAttribute("visibility", "visible");
    const r = svg.getBoundingClientRect();
    const px = clientX ?? r.left + (x(i) / width) * r.width;
    const py = clientY ?? r.top + (y(n) / height) * r.height;
    showTooltip(`${fmt.format(n)} connections`, formatDay(day, true), px, py);
  }
  function hide() {
    cross.setAttribute("visibility", "hidden"); marker.setAttribute("visibility", "hidden");
    hideTooltip();
  }
  const hit = svgEl("rect", { class: "hit", x: m.left - 8, y: 0, width: w + 16, height });
  hit.addEventListener("pointermove", (e) => {
    const r = svg.getBoundingClientRect();
    const sx = ((e.clientX - r.left) / r.width) * width;
    const i = Math.round(((sx - m.left) / Math.max(w, 1)) * (points.length - 1));
    show(Math.min(points.length - 1, Math.max(0, i)), e.clientX, e.clientY);
  });
  hit.addEventListener("pointerleave", hide);
  svg.append(hit);
  svg.addEventListener("focus", () => show(current));
  svg.addEventListener("blur", hide);
  svg.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      show(Math.min(points.length - 1, Math.max(0, current + (e.key === "ArrowRight" ? 1 : -1))));
    }
  });
  return svg;
}

// connections by hour: 24 thin columns, 4px rounded top, square at the baseline
function columnChart(box, values) {
  const width = Math.max(box.clientWidth, 280);
  const height = 220;
  const m = { top: 12, right: 8, bottom: 26, left: 44 };
  const w = width - m.left - m.right;
  const h = height - m.top - m.bottom;
  const ticks = niceTicks(Math.max(...values, 0));
  const yMax = ticks[ticks.length - 1];
  const y = (v) => m.top + h - (v / yMax) * h;
  const band = w / values.length;
  const barW = Math.min(24, band - 2);  // 2px surface gap at least

  const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img",
    "aria-label": "Connections by hour of day, UTC" });
  for (const t of ticks) {
    svg.append(svgEl("line", { class: t ? "gridline" : "baseline", x1: m.left, x2: width - m.right, y1: y(t), y2: y(t) }));
    svg.append(svgEl("text", { x: m.left - 8, y: y(t) + 4, "text-anchor": "end" }, axisNumber(t, yMax)));
  }
  values.forEach((v, hr) => {
    const cx = m.left + band * hr + band / 2;
    const x0 = cx - barW / 2;
    const top = y(v);
    const r = Math.min(4, barW / 2, y(0) - top);
    if (v > 0) {
      const d = `M${x0},${y(0)}V${top + r}Q${x0},${top} ${x0 + r},${top}H${x0 + barW - r}` +
                `Q${x0 + barW},${top} ${x0 + barW},${top + r}V${y(0)}Z`;
      const col = svgEl("path", { class: "col", d });
      svg.append(col);
    }
    if (hr % 3 === 0) {
      svg.append(svgEl("text", { x: cx, y: height - 6, "text-anchor": "middle" }, String(hr).padStart(2, "0")));
    }
    // the whole band is the hit target, bigger than the bar
    const hit = svgEl("rect", { class: "hit", x: m.left + band * hr, y: m.top, width: band, height: h,
      tabindex: 0, "aria-label": `${String(hr).padStart(2, "0")}:00 UTC, ${v} connections` });
    const label = `${String(hr).padStart(2, "0")}:00–${String((hr + 1) % 24).padStart(2, "0")}:00 UTC`;
    hit.addEventListener("pointermove", (e) => showTooltip(`${fmt.format(v)} connections`, label, e.clientX, e.clientY));
    hit.addEventListener("pointerleave", hideTooltip);
    hit.addEventListener("focus", () => tooltipAt(hit, `${fmt.format(v)} connections`, label));
    hit.addEventListener("blur", hideTooltip);
    svg.append(hit);
  });
  return svg;
}

// ranked horizontal bars: name | bar | value at the tip, largest first
function rankedBars(rows, { unit = "", mono = false } = {}) {
  const max = Math.max(...rows.map((r) => r[1]), 1);
  const list = el("ol", { class: "bars" });
  for (const [name, n] of rows) {
    const bar = el("div", { class: "bar" });
    bar.style.width = `${Math.max(1, (n / max) * 85)}%`;
    const item = el("li", { tabindex: 0 },
      el("span", { class: mono ? "name mono" : "name" }, name),
      el("div", { class: "bar-wrap" }, bar, el("span", { class: "num" }, fmt.format(n))));
    const value = `${fmt.format(n)}${unit ? " " + unit : ""}`;
    item.addEventListener("pointermove", (e) => showTooltip(value, name, e.clientX, e.clientY));
    item.addEventListener("pointerleave", hideTooltip);
    item.addEventListener("focus", () => tooltipAt(bar, value, name));
    item.addEventListener("blur", hideTooltip);
    list.append(item);
  }
  return list;
}

function empty(text = "No data yet for this period.") {
  return el("p", { class: "empty" }, text);
}

// --- latest activity: one expandable row per session ---------------------------

function timeAgo(date) {
  const min = Math.round((Date.now() - date.getTime()) / 60000);
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const h = Math.round(min / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  return d === 1 ? "yesterday" : `${d} days ago`;
}

function plural(n, word) {
  return `${fmt.format(n)} ${word}${n === 1 ? "" : "s"}`;
}

function sessionRow(s) {
  const when = new Date(s.time);
  const clock = when.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" });
  const day = when.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

  const login = s.logins
    ? `${s.login_ok ? "login accepted" : "login refused"}${s.logins > 1 ? ` (${s.logins} tries)` : ""}`
    : "no login";
  const what = s.attack_type
    ? s.attack_type.charAt(0).toUpperCase() + s.attack_type.slice(1)
    : s.files.length ? "File drop" : "Login only";
  const detail = [s.n_commands ? plural(s.n_commands, "command") : null,
                  s.files.length ? `dropped ${s.files.join(", ")}` : null].filter(Boolean).join(" · ");

  const summary = el("summary", {},
    el("span", { class: "when" }, el("strong", {}, `${clock} UTC`), el("span", {}, `${day} · ${timeAgo(when)}`)),
    el("span", { class: "where" }, s.country),
    el("span", { class: "who" },
      s.usernames.length ? el("span", { class: "mono" }, s.usernames.join(", ")) : el("span", {}, "–"),
      el("span", { class: "sub" }, login)),
    el("span", { class: "what" }, el("span", { class: "chip" }, what),
      detail ? el("span", { class: "sub" }, detail) : ""));

  let body;
  if (s.commands.length) {
    body = el("ol", { class: "typed mono" }, ...s.commands.map((c) => el("li", {}, c)));
    if (s.n_commands > s.commands.length) {
      body = el("div", {}, body, el("p", { class: "note" },
        `…and ${plural(s.n_commands - s.commands.length, "more command")}.`));
    }
  } else {
    body = el("p", { class: "note" }, s.files.length ? "Dropped files without typing a command."
      : "Tried to log in, typed nothing.");
  }
  const row = el("details", { class: "session" }, summary, body);
  // keep rows open across the 5-minute refresh
  const key = `${s.time}|${s.country}`;
  if (state.openSessions.has(key)) row.open = true;
  row.addEventListener("toggle", () => {
    if (row.open) state.openSessions.add(key); else state.openSessions.delete(key);
  });
  return row;
}

function latestList(sessions) {
  if (!sessions || !sessions.length) return empty("No session to show yet: the list fills as new attacks arrive.");
  return el("div", { class: "sessions" }, ...sessions.map(sessionRow));
}

// --- the page ------------------------------------------------------------------------

function periodData() {
  const s = state.stats;
  const data = s[state.period];
  const days = state.period === "last_30_days" ? s.per_day.slice(-30) : s.per_day;
  return { s, data, days };
}

function renderKpis() {
  const { s, data } = periodData();
  for (const node of document.querySelectorAll("[data-kpi]")) {
    const v = data.totals[node.dataset.kpi];
    node.textContent = v === null || v === undefined ? "–" : fmt.format(v);
    if (v === null) node.title = "Counted all time only";
    else node.removeAttribute("title");
  }
  document.getElementById("since").textContent = state.period === "all_time"
    ? `since ${formatDay(s.first_day, true)}` : "in the last 30 days";
}

// each card: chart or its table view
const cards = {
  // the same list whatever the period: it's about right now
  latest: (box, { s }) => ({
    chart: () => latestList(s.latest),
    table: null,
  }),
  "per-day": (box, { days }) => ({
    chart: () => (days.some((d) => d[1] > 0) ? lineChart(box, days) : empty()),
    table: () => table(["Day", "Connections"], days.slice().reverse().map(([d, n]) => [formatDay(d, true), n])),
  }),
  "per-hour": (box, { data }) => ({
    chart: () => (data.per_hour.some((v) => v > 0) ? columnChart(box, data.per_hour) : empty()),
    table: () => table(["Hour (UTC)", "Connections"],
      data.per_hour.map((n, hr) => [`${String(hr).padStart(2, "0")}:00`, n])),
  }),
  countries: (box, { data }) => ({
    chart: () => (data.countries.length ? rankedBars(data.countries, { unit: "connections" }) : empty()),
    table: () => table(["Country", "Connections"], data.countries),
  }),
  usernames: (box, { data }) => ({
    chart: () => (data.usernames.length ? rankedBars(data.usernames, { unit: "attempts", mono: true })
      : empty("No username tried at least twice yet.")),
    table: () => table(["Username", "Attempts"], data.usernames, true),
  }),
  passwords: (box, { data }) => ({
    chart: () => (data.passwords.length ? rankedBars(data.passwords, { unit: "attempts", mono: true })
      : empty("No password tried at least twice yet.")),
    table: () => table(["Password", "Attempts"], data.passwords, true),
  }),
  "attack-types": (box, { data }) => {
    const rows = Object.entries(data.attack_types).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const named = rows.map(([k, n]) => [k.charAt(0).toUpperCase() + k.slice(1), n]);
    return {
      chart: () => (named.length ? rankedBars(named, { unit: "sessions" }) : empty()),
      table: () => table(["Behaviour", "Sessions"], named),
    };
  },
  // commands are long text: a table is the clearest form
  commands: (box, { data }) => ({
    chart: () => (data.commands.length ? table(["Command", "Times"], data.commands, true)
      : empty("No command typed at least 3 times yet.")),
    table: null,
  }),
};

function renderCard(id) {
  const card = document.getElementById(id);
  const box = card.querySelector(".chart");
  const views = cards[id](box, periodData());
  const asTable = state.tableView.has(id) && views.table;
  box.replaceChildren(asTable ? views.table() : views.chart());
  const toggle = card.querySelector(".table-toggle");
  if (toggle) {
    toggle.textContent = asTable ? "Chart" : "Table";
    toggle.setAttribute("aria-pressed", String(Boolean(asTable)));
  }
}

function render() {
  if (!state.stats) return;
  hideTooltip();
  renderKpis();
  for (const id of Object.keys(cards)) renderCard(id);
  const updated = new Date(state.stats.updated);
  document.getElementById("updated").textContent =
    `Last updated ${updated.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })} UTC`;
}

async function load() {
  // refetch keeps the frame: the old render stays, dimmed, until new data arrives
  document.body.classList.add("refreshing");
  try {
    const res = await fetch(STATS_URL, { cache: "no-cache" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.stats = await res.json();
    render();
  } catch (err) {
    if (!state.stats) document.getElementById("updated").textContent = "Couldn't load the data. Try again later.";
    console.error(err);
  } finally {
    document.body.classList.remove("refreshing");
  }
}

// --- controls --------------------------------------------------------------------

for (const btn of document.querySelectorAll(".range")) {
  btn.addEventListener("click", () => {
    state.period = btn.dataset.period;
    for (const b of document.querySelectorAll(".range")) b.setAttribute("aria-pressed", String(b === btn));
    render();
  });
}

for (const btn of document.querySelectorAll(".table-toggle")) {
  btn.addEventListener("click", () => {
    const id = btn.closest(".card").id;
    if (state.tableView.has(id)) state.tableView.delete(id); else state.tableView.add(id);
    renderCard(id);
  });
}

// redraw the SVG charts when the layout width changes
let lastWidth = 0;
new ResizeObserver((entries) => {
  const width = Math.round(entries[0].contentRect.width);
  if (width !== lastWidth) { lastWidth = width; render(); }
}).observe(document.querySelector(".grid"));

load();
setInterval(load, REFRESH_MS);
