/* VEILUX-NG — Frontend Logic */

const $ = id => document.getElementById(id);

const state = { feature: "auto", scanning: false, scanId: null, sse: null };

const HINTS = {
  auto:             "Auto-detecting input type — routes to the appropriate module automatically.",
  phone_analysis:   "Enter a Nigerian phone number — e.g. 08031234567 or +2348031234567",
  ip_intelligence:  "Enter an IPv4 or IPv6 address — e.g. 8.8.8.8",
  social_discovery: "Enter a username (alphanumeric, underscore, dot, dash — max 50 chars).",
  url_intelligence: "Enter a full URL starting with http:// or https://",
  google_dorking:   "Enter any identifier — phone, IP, username, domain, or URL — to run targeted Google dork queries.",
  compliance:       "Viewing NDPA 2023 compliance status for all five modules.",
};

// ── Matrix rain ────────────────────────────────────────────────────────────

(function initMatrix() {
  const canvas = $("matrix-canvas");
  const ctx    = canvas.getContext("2d");
  const chars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%^&*()_+-=[]{}|;:,.<>?/\\~`";
  let cols, drops;

  function resize() {
    canvas.width  = window.innerWidth;
    canvas.height = window.innerHeight;
    cols  = Math.floor(canvas.width / 16);
    drops = Array(cols).fill(1);
  }

  function draw() {
    ctx.fillStyle = "rgba(0,0,0,0.05)";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#00ff88";
    ctx.font = "13px JetBrains Mono, monospace";
    drops.forEach((y, i) => {
      const ch = chars[Math.floor(Math.random() * chars.length)];
      ctx.fillText(ch, i * 16, y * 16);
      if (y * 16 > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i]++;
    });
  }

  resize();
  window.addEventListener("resize", resize);
  setInterval(draw, 60);
})();

// ── Pill / tab switching ───────────────────────────────────────────────────

document.querySelectorAll(".pill").forEach(pill => {
  pill.addEventListener("click", () => {
    document.querySelectorAll(".pill").forEach(p => p.classList.remove("active"));
    pill.classList.add("active");
    state.feature = pill.dataset.feature;

    const hint = $("input-hint");
    if (hint) hint.textContent = HINTS[state.feature] || "";

    const moduleTag = $("module-tag");
    if (moduleTag) moduleTag.textContent = pill.textContent.trim();

    if (state.feature === "compliance") {
      $("input-section").style.display  = "none";
      $("results-section").innerHTML    = "";
      $("terminal-section").style.display = "none";
      loadCompliance();
    } else {
      $("input-section").style.display    = "";
      $("compliance-section").style.display = "none";
      $("compliance-section").innerHTML   = "";
    }
  });
});

// ── Scan trigger ───────────────────────────────────────────────────────────

$("scan-btn").addEventListener("click", startScan);
$("target-input").addEventListener("keydown", e => { if (e.key === "Enter") startScan(); });
$("abort-btn").addEventListener("click", abortScan);

async function startScan() {
  if (state.scanning) return;
  const identifier = $("target-input").value.trim();
  if (!identifier) { flashInput(); return; }

  state.scanning = true;
  state.scanId   = `scan_${Date.now()}`;
  const btn      = $("scan-btn");
  const btnText  = $("scan-btn-text");
  btn.disabled   = true;
  btn.style.display = "none";
  $("abort-btn").style.display = "";

  $("results-section").innerHTML = "";
  clearTerminal();
  showTerminal();

  const badge = $("stream-badge");
  if (badge) { badge.textContent = "RUNNING"; badge.style.display = ""; }

  const scanId = state.scanId;
  const sse    = new EventSource(`/api/logs/${scanId}`);
  state.sse    = sse;

  sse.onmessage = e => {
    const data = JSON.parse(e.data);
    if (data.type === "log") {
      appendLog(data.msg);
    } else if (data.type === "done") {
      sse.close();
      if (badge) badge.textContent = "COMPLETE";
      renderResults(data.result);
      finishScan();
    } else if (data.type === "error") {
      sse.close();
      if (badge) badge.textContent = data.msg === "Scan aborted." ? "ABORTED" : "ERROR";
      if (data.msg !== "Scan aborted.") renderError(data.msg);
      finishScan();
    }
  };
  sse.onerror = () => { sse.close(); finishScan(); };

  try {
    const resp = await fetch("/api/investigate", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({
        identifier,
        feature: state.feature === "auto" ? "auto" : state.feature,
        scan_id: scanId,
      }),
    });
    if (resp.status !== 202) {
      const err = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
      sse.close();
      renderError(err.error || "Unknown server error.");
      finishScan();
    }
  } catch (err) {
    sse.close();
    renderError(err.message);
    finishScan();
  }
}

async function abortScan() {
  if (!state.scanning) return;
  const scanId = state.scanId;
  if (state.sse) { state.sse.close(); state.sse = null; }
  if (scanId) fetch(`/api/investigate/${scanId}`, { method: "DELETE" }).catch(() => {});
  const badge = $("stream-badge");
  if (badge) badge.textContent = "ABORTED";
  clearTerminal();
  $("results-section").innerHTML = "";
  $("terminal-section").style.display = "none";
  finishScan();
}

function finishScan() {
  state.scanning = false;
  state.scanId   = null;
  state.sse      = null;
  const btn     = $("scan-btn");
  const btnText = $("scan-btn-text");
  btn.disabled  = false;
  btn.classList.remove("scanning");
  btn.style.display = "";
  $("abort-btn").style.display = "none";
  if (btnText) btnText.textContent = "EXECUTE";
}

function flashInput() {
  const box = $("search-box");
  if (!box) return;
  box.style.borderColor = "var(--red)";
  box.style.boxShadow   = "0 0 0 1px rgba(255,68,68,0.3)";
  setTimeout(() => { box.style.borderColor = ""; box.style.boxShadow = ""; }, 600);
}

// ── Terminal ───────────────────────────────────────────────────────────────

function showTerminal()  { $("terminal-section").style.display = ""; }
function clearTerminal() { $("terminal-body").innerHTML = ""; }

function appendLog(msg) {
  const body = $("terminal-body");
  const line = document.createElement("div");
  line.className   = "log-line";
  line.textContent = msg;
  body.appendChild(line);
  body.scrollTop = body.scrollHeight;
}

// ── Result rendering ───────────────────────────────────────────────────────

function renderResults(report) {
  const section = $("results-section");
  if (report.errors && Object.keys(report.errors).length) {
    for (const [feat, msg] of Object.entries(report.errors)) {
      section.appendChild(makeErrorCard(`[${feat}] ${msg}`));
    }
  }
  for (const [feature, result] of Object.entries(report.results || {})) {
    const card = buildCard(feature, result, report);
    section.appendChild(card);
    requestAnimationFrame(() => {
      const fill = card.querySelector(".risk-bar-fill");
      if (fill) fill.style.width = fill.dataset.score + "%";
    });
  }
}

function renderError(msg) { $("results-section").appendChild(makeErrorCard(msg)); }

function makeErrorCard(msg) {
  const div = document.createElement("div");
  div.className   = "error-card";
  div.textContent = msg;
  return div;
}

// ── Card builder ───────────────────────────────────────────────────────────

function buildCard(feature, result, report) {
  const card   = document.createElement("div");
  card.className = "result-card";
  const titles = {
    phone_analysis:   "PHONE INTELLIGENCE",
    ip_intelligence:  "IP INTELLIGENCE",
    social_discovery: "SOCIAL DISCOVERY",
    url_intelligence: "URL INTELLIGENCE",
    google_dorking:   "GOOGLE DORKING",
  };
  const ts = report.timestamp ? new Date(report.timestamp).toLocaleTimeString() : "";
  card.innerHTML = `
    <div class="card-header">
      <span class="card-title">${titles[feature] || feature.toUpperCase()}</span>
      <span class="card-meta">${ts}</span>
    </div>
    <div class="card-body" id="card-body-${feature}"></div>
  `;
  const body = card.querySelector(`#card-body-${feature}`);
  if (feature === "phone_analysis")   renderPhone(body, result);
  if (feature === "ip_intelligence")  renderIP(body, result);
  if (feature === "social_discovery") renderSocial(body, result);
  if (feature === "url_intelligence") renderURL(body, result);
  if (feature === "google_dorking")   renderDork(body, result);
  return card;
}

// ── Phone ──────────────────────────────────────────────────────────────────

function renderPhone(body, r) {
  const rows = [
    ["normalized",    r.normalized || "—",                   "highlight"],
    ["valid",         r.is_valid ? "yes" : "no",             r.is_valid ? "highlight" : "danger"],
    ["network",       r.network_type || "—",                 ""],
    ["carrier",       r.carrier_name || "unknown",           "highlight"],
    ["country",       r.country || "—",                      ""],
    ["region",        r.region || "—",                       "highlight"],
    ["prefix",        r.prefix || "—",                       ""],
    ["timezones",     (r.timezones || []).join(", ") || "—", ""],
  ];
  if (r.scam_reports != null) rows.push(["scam reports", r.scam_reports, r.scam_reports > 0 ? "danger" : "highlight"]);
  if (r.veriphone_line_type)  rows.push(["line type",    r.veriphone_line_type, ""]);
  if (r.veriphone_carrier)    rows.push(["vp carrier",   r.veriphone_carrier, "highlight"]);
  if (r.veriphone_valid != null) rows.push(["vp valid", r.veriphone_valid ? "yes" : "no", r.veriphone_valid ? "highlight" : "danger"]);
  if (r.region_note) rows.push(["note", r.region_note, "warn"]);
  body.innerHTML = rows.map(fieldRow).join("");
}

// ── IP ─────────────────────────────────────────────────────────────────────

function renderIP(body, r) {
  const rows = [
    ["ip address",    r.ip + (r.is_private ? " (private)" : ""), r.is_private ? "warn" : "highlight"],
    ["valid",         r.is_valid ? "yes" : "no",                  r.is_valid ? "highlight" : "danger"],
    ["country",       r.country || "—",                           ""],
    ["region",        r.region || "—",                            ""],
    ["city",          r.city || "—",                              "highlight"],
    ["isp",           r.isp || "—",                               ""],
    ["asn",           r.asn || "—",                               ""],
    ["timezone",      r.timezone || "—",                          ""],
    ["company",       r.company_name || "—",                      ""],
    ["threat level",  r.threat_level || "—",                      threatColor(r.threat_level)],
    ["sources",       (r.data_sources || []).join(", ") || "—",   ""],
  ];
  if (r.maps_url) rows.push(["maps", `<a href="${escHtml(r.maps_url)}" target="_blank" style="color:var(--cyan)">open in google maps &rarr;</a>`, ""]);
  const flags = [r.is_vpn && "VPN", r.is_proxy && "Proxy", r.is_tor && "Tor", r.is_hosting && "Hosting", r.is_relay && "Relay"].filter(Boolean);
  if (flags.length) rows.push(["privacy flags", flags.join(", "), "danger"]);

  body.innerHTML = rows.map(([l, v, c]) =>
    `<div class="field-row">
       <span class="field-label">${l}</span>
       <span class="field-value ${c}">${typeof v === "string" && v.startsWith("<a") ? v : escHtml(String(v))}</span>
     </div>`
  ).join("");

  const rc = riskColorClass(r.risk_score);
  body.insertAdjacentHTML("beforeend", `
    <div class="risk-bar-wrap">
      <div class="risk-bar-label"><span>risk score</span><span style="color:${riskHex(r.risk_score)}">${r.risk_score}/100</span></div>
      <div class="risk-bar-track"><div class="risk-bar-fill ${rc}" data-score="${r.risk_score}" style="width:0%"></div></div>
    </div>
  `);
  if (r.risk_flags?.length) {
    body.insertAdjacentHTML("beforeend", `<div class="flags-list">${r.risk_flags.map(f => `<div class="flag-item">[!] ${escHtml(f)}</div>`).join("")}</div>`);
  }
}

// ── Social ─────────────────────────────────────────────────────────────────

function renderSocial(body, r) {
  const total     = (r.found || []).length;
  const platforms = [
    ...(r.found     || []).map(p => ({ ...p, status: "found" })),
    ...(r.not_found || []).map(p => ({ ...p, status: "not-found" })),
    ...(r.unverified || []).map(p => ({ ...p, status: "unverified" })),
    ...(r.errors    || []).map(p => ({ ...p, status: "error" })),
  ];
  const unverified = (r.unverified || []).length;
  const failed     = (r.errors || []).length;
  body.innerHTML = `
    ${fieldRow(["username", r.username, "highlight"])}
    ${fieldRow(["found on", `${total} platform${total !== 1 ? "s" : ""}`, total > 0 ? "highlight" : "warn"])}
    ${unverified ? fieldRow(["unverified", `${unverified} — these sites do not reveal whether the profile exists; open them to check`, "warn"]) : ""}
    ${failed ? fieldRow(["unavailable", `${failed} — no response`, "warn"]) : ""}
  `;
  const grid = document.createElement("div");
  grid.className = "platform-grid";
  platforms.forEach(p => {
    const linked = p.status === "found" || p.status === "unverified";
    const el = document.createElement(linked ? "a" : "div");
    el.className = `platform-badge ${p.status}`;
    if (p.note) el.title = p.note;
    if (linked) { el.href = p.url; el.target = "_blank"; el.rel = "noopener noreferrer"; }
    el.innerHTML = `<span class="badge-dot"></span><span>${escHtml(p.platform)}${p.status === "unverified" ? " ?" : ""}</span>`;
    grid.appendChild(el);
  });
  body.appendChild(grid);
}

// ── URL ────────────────────────────────────────────────────────────────────

function renderURL(body, r) {
  // core fields
  const rows = [
    ["url",           r.url || "—",                                                                      "highlight"],
    ["final url",     r.final_url && r.final_url !== r.url ? r.final_url : "(no redirect)",              r.final_url !== r.url ? "warn" : ""],
    ["domain",        r.domain || "—",                                                                   "highlight"],
    ["http status",   r.http_status != null ? r.http_status : "—",                                       r.http_status === 200 ? "highlight" : r.http_status >= 400 ? "danger" : "warn"],
    ["server",        r.server_header || "—",                                                            ""],
    ["content type",  r.content_type || "—",                                                             ""],
    ["page title",    r.page_title || "—",                                                               ""],
    ["response size", r.response_size_kb != null ? `${r.response_size_kb} KB` : "—",                    ""],
    ["ssl valid",     r.ssl_valid === true ? "yes" : r.ssl_valid === false ? "no" : "—",                 r.ssl_valid === true ? "highlight" : r.ssl_valid === false ? "danger" : ""],
    ["ssl issuer",    r.ssl_issuer || "—",                                                               ""],
    ["ssl expiry",    r.ssl_expiry_days != null ? `${r.ssl_expiry_days} days` : "—",                    r.ssl_expiry_days != null && r.ssl_expiry_days < 14 ? "danger" : r.ssl_expiry_days != null && r.ssl_expiry_days < 30 ? "warn" : ""],
    ["domain age",    r.domain_age_days != null ? `${r.domain_age_days} days` : "—",                    r.domain_age_days != null && r.domain_age_days < 30 ? "danger" : r.domain_age_days != null && r.domain_age_days < 90 ? "warn" : ""],
    ["registrar",     r.whois_registrar || "—",                                                          ""],
    ["whois country", r.whois_country || "—",                                                            ""],
    ["redirects",     r.redirect_count || 0,                                                             r.redirect_count >= 3 ? "warn" : ""],
    ["cross-domain",  r.cross_domain_redirect ? "yes" : "no",                                            r.cross_domain_redirect ? "danger" : "highlight"],
    ["login form",    r.has_login_form ? "yes" : "no",                                                   r.has_login_form ? "warn" : ""],
    ["password field",r.has_password_field ? "yes" : "no",                                               r.has_password_field ? "warn" : ""],
    ["hidden iframe", r.has_hidden_iframe ? "yes" : "no",                                                r.has_hidden_iframe ? "danger" : ""],
    ["obfusc. js",    r.has_obfuscated_js ? "yes" : "no",                                               r.has_obfuscated_js ? "danger" : ""],
    ["ext. links",    r.external_link_count || 0,                                                        ""],
    ["susp. links",   r.suspicious_link_count || 0,                                                      r.suspicious_link_count > 0 ? "danger" : "highlight"],
    ["brand hit",     r.impersonated_brand || "none",                                                    r.impersonated_brand ? "danger" : "highlight"],
    ["openphish",     feedLabel(r.threat_intel_hit),                                                     feedColor(r.threat_intel_hit)],
    ["urlhaus",       feedLabel(r.urlhaus_hit, r.urlhaus_threat),                                        feedColor(r.urlhaus_hit)],
    ["urlscan",       r.urlscan_verdict || "no data",                                                          r.urlscan_verdict === "malicious" || r.urlscan_verdict === "phishing" ? "danger" : r.urlscan_verdict === "clean" ? "highlight" : ""],
    ["sources",       (r.data_sources || []).join(", ") || "—",                                          ""],
  ];
  body.innerHTML = rows.map(fieldRow).join("");

  // risk bar + verdict
  const rc = riskColorClass(r.risk_score);
  const vc = verdictCssClass(r.risk_level);
  body.insertAdjacentHTML("beforeend", `
    <div class="risk-bar-wrap">
      <div class="risk-bar-label"><span>risk score</span><span style="color:${riskHex(r.risk_score)}">${r.risk_score}/100 — ${r.risk_level}</span></div>
      <div class="risk-bar-track"><div class="risk-bar-fill ${rc}" data-score="${r.risk_score}" style="width:0%"></div></div>
    </div>
    <div class="verdict-badge ${vc}">${escHtml(r.verdict || "")}</div>
  `);

  // flags
  if (r.flags?.length) {
    body.insertAdjacentHTML("beforeend",
      `<div class="flags-list" style="margin-top:0.8rem">${r.flags.map(f =>
        `<div class="flag-item">[!] ${escHtml(f)}</div>`).join("")}</div>`);
  }

  if (r.warnings?.length) body.insertAdjacentHTML("beforeend", r.warnings.map(w => fieldRow(["note", w, "warn"])).join(""));

  // redirect chain
  if (r.redirect_chain?.length > 1) {
    let html = `<div class="url-section-label">redirect chain</div><div class="redirect-chain">`;
    r.redirect_chain.forEach((hop, i) => {
      const sc = hop.status_code >= 400 ? "danger" : hop.status_code >= 300 ? "warn" : "highlight";
      html += `<div class="redirect-hop"><span class="hop-num">${i + 1}</span><span class="hop-status ${sc}">${hop.status_code}</span><span class="hop-url">${escHtml(hop.url)}</span></div>`;
    });
    html += `</div>`;
    body.insertAdjacentHTML("beforeend", html);
  }

  // extracted links
  if (r.extracted_links?.length) {
    const sorted = [...r.extracted_links].sort((a, b) => (b.risk_score||0) - (a.risk_score||0));
    let html = `<div class="url-section-label">external links (${r.external_link_count} total \u00b7 ${r.suspicious_link_count} suspicious)</div><div class="link-table">`;
    for (const link of sorted.slice(0, 20)) {
      const disp = linkDisposition(link);
      const ev = (link.evidence?.length ? link.evidence : link.risk_flags || []);
      html += `<div class="link-row">
        <div class="link-badges">
          <span class="link-disposition ${disp.cls}">${disp.label}</span>
          <span class="link-confidence ${disp.confCls}">${disp.confidence}</span>
        </div>
        <div class="link-info">
          <a class="link-href" href="${escHtml(link.url)}" target="_blank" rel="noopener noreferrer">${escHtml(link.domain)}</a>
          ${link.text ? `<span class="link-text">${escHtml(link.text)}</span>` : ""}
          ${ev.length ? `<span class="link-evidence">${ev.map(escHtml).join(" \u00b7 ")}</span>` : ""}
        </div>
      </div>`;
    }
    html += `</div>`;
    body.insertAdjacentHTML("beforeend", html);
  }
}

// ── Google Dork ────────────────────────────────────────────────────────────

function renderDork(body, r) {
  const backendLabel = r.backend === "serpapi" ? "SerpAPI" : "Google Scrape";
  body.innerHTML = [
    fieldRow(["identifier",    r.identifier || "—",          "highlight"]),
    fieldRow(["type detected", r.identifier_type || "—",     ""]),
    fieldRow(["backend",       backendLabel,                  r.backend === "serpapi" ? "highlight" : "warn"]),
    fieldRow(["queries run",   (r.queries_run || []).length,  ""]),
    fieldRow(["results found", r.total_results || 0,          r.total_results > 0 ? "highlight" : "warn"]),
  ].join("");

  if (r.error) body.insertAdjacentHTML("beforeend", fieldRow(["search failed", r.error, "danger"]));

  if (!r.results || r.results.length === 0) {
    if (r.error) return;
    body.insertAdjacentHTML("beforeend", `<div class="dork-empty">No indexed results found for the given queries.</div>`);
    return;
  }

  const byQuery = {};
  for (const res of r.results) {
    if (!byQuery[res.query]) byQuery[res.query] = [];
    byQuery[res.query].push(res);
  }

  for (const [query, items] of Object.entries(byQuery)) {
    body.insertAdjacentHTML("beforeend", `<div class="dork-query-label">${escHtml(query)}</div>`);
    for (const item of items) {
      body.insertAdjacentHTML("beforeend", `
        <div class="dork-result">
          <a class="dork-title" href="${escHtml(item.url)}" target="_blank" rel="noopener noreferrer">${escHtml(item.title)}</a>
          <div class="dork-url">${escHtml(item.url)}</div>
          ${item.snippet ? `<div class="dork-snippet">${escHtml(item.snippet)}</div>` : ""}
        </div>`);
    }
  }
}

// ── Compliance ─────────────────────────────────────────────────────────────

async function loadCompliance() {
  const section = $("compliance-section");
  section.style.display = "";
  section.innerHTML = `<div style="text-align:center;padding:3rem;color:var(--text-dim);font-family:var(--mono);font-size:0.75rem"><span class="spinner"></span> loading compliance data...</div>`;
  try {
    const data = await fetch("/api/compliance").then(r => r.json());
    const rows = data.map(c => `
      <div class="compliance-row">
        <span class="compliance-status ${c.is_compliant ? "" : "fail"}">${c.is_compliant ? "[OK]" : "[X]"}</span>
        <div>
          <div class="compliance-feature">${c.feature.replace(/_/g, " ").toUpperCase()}</div>
          <div class="compliance-detail">${escHtml(c.legal_basis)}</div>
          <div class="compliance-ref">${escHtml(c.ndpa_section)}</div>
        </div>
      </div>`).join("");
    section.innerHTML = `
      <div class="compliance-card">
        <div class="card-header">
          <span class="card-title">NDPA 2023 COMPLIANCE REPORT</span>
        </div>
        ${rows}
      </div>`;
  } catch (err) {
    section.innerHTML = `<div class="error-card">${escHtml(err.message)}</div>`;
  }
}

// ── Helpers ────────────────────────────────────────────────────────────────

function fieldRow([label, val, cls]) {
  return `<div class="field-row">
    <span class="field-label">${label}</span>
    <span class="field-value ${cls}">${escHtml(String(val))}</span>
  </div>`;
}

function escHtml(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}

function linkDisposition(link) {
  // Use web-evidence fields if present, fall back to score
  const d = link.disposition || (link.risk_score >= 70 ? "DANGEROUS" : link.risk_score >= 45 ? "SUSPICIOUS" : link.risk_score >= 20 ? "CAUTION" : "CLEAN");
  const c = link.confidence  || "LOW";
  const cls = { DANGEROUS: "disp-dangerous", SUSPICIOUS: "disp-suspicious", CAUTION: "disp-caution", CLEAN: "disp-clean" }[d] || "disp-clean";
  const confCls = { CONFIRMED: "conf-confirmed", HIGH: "conf-high", MEDIUM: "conf-medium", LOW: "conf-low" }[c] || "conf-low";
  return { label: d, cls, confidence: c, confCls };
}

function riskColorClass(s) {
  if (s >= 70) return "risk-critical";
  if (s >= 45) return "risk-high";
  if (s >= 20) return "risk-medium";
  return "risk-low";
}

function riskHex(s) {
  if (s >= 70) return "#ff4444";
  if (s >= 45) return "#f97316";
  if (s >= 20) return "#f59e0b";
  return "#00ff88";
}

// null means the feed could not be checked, which is not the same as clean
function feedLabel(hit, threat) {
  if (hit == null) return "not checked";
  return hit ? `HIT${threat ? ` (${threat})` : ""}` : "not listed";
}

function feedColor(hit) {
  if (hit == null) return "warn";
  return hit ? "danger" : "highlight";
}

function threatColor(l) {
  if (!l || l === "NONE") return "highlight";
  if (l === "HIGH") return "danger";
  return "warn";
}

function verdictCssClass(l) {
  return { LOW:"verdict-low", MEDIUM:"verdict-medium", HIGH:"verdict-high", CRITICAL:"verdict-critical" }[l] || "verdict-clean";
}
