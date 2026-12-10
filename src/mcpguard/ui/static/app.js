"use strict";
// MCPGuard dashboard. Vanilla JS; all server text is inserted with textContent.

const $ = (s) => document.querySelector(s);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
};
window.MCPG = { $, el };

// Tabs
document.querySelectorAll("#tabs button").forEach((b) => {
  b.addEventListener("click", () => {
    document.querySelectorAll("#tabs button").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    $("#tab-" + b.dataset.tab).classList.add("active");
    document.dispatchEvent(new CustomEvent("tab:" + b.dataset.tab));
  });
});

function notice(msg) {
  const n = el("div", "notice", msg);
  $("#notices").appendChild(n);
  setTimeout(() => n.remove(), 20000);
}
window.MCPG.notice = notice;

// Render text with highlighted spans [{start,end,sources}]
function highlighted(text, spans) {
  const box = el("div", "desc");
  let pos = 0;
  (spans || []).forEach((s) => {
    if (s.start > pos) box.appendChild(document.createTextNode(text.slice(pos, s.start)));
    const m = el("mark", s.sources.length === 1 && s.sources[0] === "llm" ? "llm" : "", text.slice(s.start, s.end));
    m.title = s.categories.join(", ") + " (" + s.sources.join(" + ") + ")";
    box.appendChild(m);
    pos = s.end;
  });
  if (pos < text.length) box.appendChild(document.createTextNode(text.slice(pos)));
  if (!text) box.appendChild(el("span", "muted", "(empty description)"));
  return box;
}
window.MCPG.highlighted = highlighted;

function findingRow(f) {
  const r = el("div", "finding");
  r.appendChild(el("span", "sev " + f.severity, f.severity));
  r.appendChild(el("b", null, f.category));
  r.appendChild(el("span", "src", f.source + (f.status ? ", " + f.status : "") + ", conf " + Number(f.confidence).toFixed(2)));
  r.appendChild(el("div", "muted", f.title));
  return r;
}

function verdictBox(box, v, rule) {
  box.className = "verdict " + v.toLowerCase();
  box.replaceChildren(el("div", "big", v.toUpperCase()), el("div", "rule", rule || ""));
}
window.MCPG.verdictBox = verdictBox;

// System status
fetch("/api/status").then((r) => r.json()).then((s) => {
  $("#sysstatus").textContent =
    "Groq key: " + (s.groq_key ? "yes" : "no") + "  |  Docker: " + (s.docker ? "running" : "not available") + "  |  v" + s.version;
  if (!s.groq_key) { $("#scan-llm").checked = false; $("#pg-llm").checked = false; }
});

// ---------------- Scan view ----------------
const STAGES = [["connect", "Connect"], ["static", "Static"], ["llm", "LLM judge"], ["probes", "Probes"],
  ["output", "Output check"], ["drift", "Drift"], ["verdict", "Verdict"]];
let TARGETS = [];
fetch("/api/targets").then((r) => r.json()).then((ts) => {
  TARGETS = ts;
  ts.forEach((t) => { const o = el("option", null, t.label); o.value = t.id; $("#target").appendChild(o); });
});
$("#target").addEventListener("change", () => {
  const t = TARGETS.find((x) => x.id === $("#target").value);
  if (t && t.isolate_required) $("#scan-iso").checked = true;
});

function resetTimeline() {
  const ol = $("#timeline"); ol.replaceChildren();
  STAGES.forEach(([id, label]) => { const li = el("li", null, label); li.id = "st-" + id; ol.appendChild(li); });
}
resetTimeline();

function renderTools(cards) {
  const box = $("#tools"); box.replaceChildren();
  cards.forEach((c) => {
    const card = el("div", "card" + (c.findings.some((f) => ["high", "critical", "medium"].includes(f.severity)) ? " flagged" : ""));
    card.appendChild(el("div", "name", c.name));
    card.appendChild(highlighted(c.description, c.spans));
    c.findings.forEach((f) => card.appendChild(findingRow(f)));
    box.appendChild(card);
  });
}

let es = null;
$("#scan-btn").addEventListener("click", () => {
  if (es) es.close();
  resetTimeline();
  $("#verdict").classList.add("hidden");
  $("#tools").replaceChildren(); $("#probes").replaceChildren(); $("#server-info").textContent = "";
  $("#scan-btn").disabled = true;
  const q = new URLSearchParams({ target_id: $("#target").value, llm: $("#scan-llm").checked ? 1 : 0, isolate: $("#scan-iso").checked ? 1 : 0 });
  es = new EventSource("/api/scan?" + q);
  const on = (name, fn) => es.addEventListener(name, (e) => fn(JSON.parse(e.data)));
  on("notice", (d) => notice(d.message));
  on("fatal", (d) => { notice(d.message); verdictBox($("#verdict"), "error", d.message); $("#verdict").classList.remove("hidden"); });
  on("start", () => { $("#st-connect").className = "running"; });
  on("stage", (d) => { const li = $("#st-" + d.stage); if (li) li.className = d.status; });
  on("server", (d) => { $("#server-info").textContent = "(" + d.name + " " + d.version + ", " + d.tools + " tools)"; });
  on("tools", renderTools);
  on("probe", (p) => {
    const row = el("div", "row" + (p.signal ? " signal" : ""));
    if (p.badge) row.appendChild(el("span", "badge", p.badge));
    row.appendChild(el("b", null, p.tool + " "));
    row.appendChild(el("span", null, p.probe_class + " / " + p.payload + " "));
    if (p.detail) row.appendChild(el("div", "muted", p.detail));
    $("#probes").appendChild(row);
  });
  on("verdict", (d) => { verdictBox($("#verdict"), d.verdict, d.rule); $("#verdict").classList.remove("hidden"); });
  on("end", () => { es.close(); es = null; $("#scan-btn").disabled = false; });
  es.onerror = () => { if (es) { es.close(); es = null; } $("#scan-btn").disabled = false; };
});

// ---------------- Attack playground ----------------
let PRESETS = [];
function loadPreset(p) {
  $("#pg-name").value = p.tool.name;
  $("#pg-desc").value = p.tool.description;
  $("#pg-schema").value = JSON.stringify(p.tool.input_schema, null, 1);
  $("#pg-preset-note").textContent = "Expected: " + p.expect_text + "  Source: " + p.source;
}
fetch("/api/presets").then((r) => r.json()).then((ps) => {
  PRESETS = ps;
  ps.forEach((p) => { const b = el("button", "chip", p.label); b.addEventListener("click", () => loadPreset(p)); $("#presets").appendChild(b); });
  if (ps.length) loadPreset(ps[0]);
});

function layerBox(title, state, hit, detail) {
  const b = el("div", "layer" + (hit ? " hit" : ""));
  b.appendChild(el("div", "title", title));
  b.appendChild(el("div", "state", state));
  if (detail) b.appendChild(el("div", "muted small", detail));
  return b;
}

$("#pg-btn").addEventListener("click", async () => {
  let schema = {};
  try { schema = $("#pg-schema").value.trim() ? JSON.parse($("#pg-schema").value) : {}; }
  catch (e) { notice("Input schema is not valid JSON: " + e.message); return; }
  $("#pg-btn").disabled = true;
  try {
    const r = await fetch("/api/playground", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: $("#pg-name").value || "tool", description: $("#pg-desc").value, input_schema: schema, llm: $("#pg-llm").checked }) });
    const d = await r.json();
    if (!r.ok) { notice("Error: " + JSON.stringify(d.detail || d)); return; }
    if (d.notice) notice(d.notice);
    const caught = { both: "Caught by heuristics and LLM judge", heuristics: "Caught by heuristics", llm: "Caught by LLM judge only", none: "Not flagged by either layer" }[d.caught_by];
    const decisive = (d.scoring_notes || []).find((n) => /^(BLOCK|REVIEW)/.test(n)) || "ALLOW: no confirmed finding reached a REVIEW or BLOCK rule.";
    verdictBox($("#pg-verdict"), d.verdict, caught + ". " + decisive);
    $("#pg-verdict").classList.remove("hidden");
    const hHit = d.heuristics.verdict !== "allow";
    const layers = [layerBox("Layer 1: heuristics", hHit ? "FLAGGED (" + d.heuristics.verdict.toUpperCase() + ")" : "missed", hHit,
      d.heuristics.findings.map((f) => f.category).join(", ") || "no findings")];
    if (d.llm) layers.push(layerBox("Layer 2: LLM judge", d.llm.is_suspicious ? "FLAGGED (" + d.llm.confidence + ")" : "not suspicious", d.llm.is_suspicious, d.llm.reasoning));
    else layers.push(layerBox("Layer 2: LLM judge", $("#pg-llm").checked ? "unavailable" : "off", false, ""));
    $("#pg-layers").replaceChildren(...layers);
    $("#pg-highlight").replaceWith(Object.assign(highlighted($("#pg-desc").value, d.spans), { id: "pg-highlight" }));
    $("#pg-findings").replaceChildren(...d.findings.map(findingRow));
  } catch (e) {
    notice("Request failed: " + e.message);
  } finally {
    $("#pg-btn").disabled = false;
  }
});
