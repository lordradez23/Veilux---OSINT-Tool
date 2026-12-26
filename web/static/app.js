/* VEILUX-NG frontend */

const $ = id => document.getElementById(id);
const state = { feature: "auto", scanning: false, scanId: null, sse: null, timer: null };

const MODULES = {
  auto:             { title: "Auto",             hint: "The type is detected for you, then every module that fits it runs.",
                      placeholder: "Phone number, IP address, URL or username" },
  phone_analysis:   { title: "Phone",            hint: "A Nigerian number, such as 08031234567 or +234 803 123 4567.",
                      placeholder: "08031234567",         example: "08031234567", does: "Operator from NCC's allocation table, validity, landline area" },
  ip_intelligence:  { title: "IP address",       hint: "An IPv4 or IPv6 address.",
                      placeholder: "8.8.8.8",             example: "8.8.8.8", does: "Location, network owner, proxy signs, open ports, known CVEs" },
  social_discovery: { title: "Social profiles",  hint: "A username: letters, digits, underscore, dot or dash, up to 50.",
                      placeholder: "username",            example: "torvalds", does: "Profiles on 21 platforms and the names shown on them" },
  url_intelligence: { title: "URL",              hint: "A web address or domain. The page and its links will be visited.",
                      placeholder: "https://example.com", example: "https://example.com", does: "Phishing signs, threat feeds, certificate, domain age, links" },
  google_dorking:   { title: "Google Dork",      hint: "Any identifier. Targeted searches are run or given to you as links.",
                      placeholder: "Phone, IP, username, domain or URL", example: "example.com", does: "Targeted searches for where it appears online" },
};

// ── Helpers ────────────────────────────────────────────────────────────────

const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
// Addresses come from scanned pages: never link to javascript: or data:
const safeUrl = u => /^https?:\/\//i.test(u) ? esc(u) : "#";
const link = (url, text) => `<a href="${safeUrl(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>`;
const yesNo = v => v ? "Yes" : "No";
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

// rows: [label, value, tone, isLead]; empty values are left out
function facts(rows) {
  return `<dl class="facts">${rows.filter(([, v]) => v != null && v !== "").map(([label, v, tone, lead]) =>
    `<div${lead ? ' class="lead"' : ""}><dt>${esc(label)}</dt><dd class="${tone || ""}">${esc(v)}</dd></div>`).join("")}</dl>`;
}
function notes(items, tone) {
  return items?.length ? `<ul class="notes">${items.map(i => `<li class="${tone}">${esc(i)}</li>`).join("")}</ul>` : "";
}
function more(title, html, open) {
  return html ? `<details${open ? " open" : ""}><summary>${esc(title)}</summary><div>${html}</div></details>` : "";
}
function riskTone(score) { return score >= 70 ? "bad" : score >= 45 ? "high" : score >= 20 ? "warn" : "good"; }
function risk(score, text) {
  return `<div class="risk ${riskTone(score)}"><strong>${Number(score)}<small>/100 risk</small></strong>
    <div><span>${esc(text)}</span><div class="bar"><i style="width:${Number(score)}%"></i></div></div></div>`;
}
// null means the feed could not be checked, which is not the same as clean
function feed(label, hit, threat) {
  return [label, hit == null ? "Not checked" : hit ? `Listed${threat ? ` (${threat})` : ""}` : "Not listed",
          hit == null ? "warn" : hit ? "bad" : "good"];
}

// ── Modules ────────────────────────────────────────────────────────────────

const modules = [...document.querySelectorAll(".module")];

function selectModule(feature) {
  state.feature = feature;
  modules.forEach(b => {
    const on = b.dataset.feature === feature;
    b.classList.toggle("active", on);
    b.setAttribute("aria-pressed", on);
  });
  $("input-hint").textContent = MODULES[feature].hint;
  $("target-input").placeholder = MODULES[feature].placeholder;
}
modules.forEach(b => b.addEventListener("click", () => { selectModule(b.dataset.feature); $("target-input").focus(); }));

function showExamples() {
  $("results-section").innerHTML = `<div class="panel"><div class="panel-head"><h2>What you can look up</h2></div>
    <ul class="examples">${Object.entries(MODULES).filter(([, m]) => m.example).map(([f, m]) =>
      `<li><button type="button" data-feature="${f}"><b>${m.title}</b><code>${m.example}</code><span>${m.does}</span></button></li>`).join("")}</ul></div>`;
  $("results-section").querySelectorAll("button").forEach(b => b.addEventListener("click", () => {
    selectModule(b.dataset.feature);
    $("target-input").value = MODULES[b.dataset.feature].example;
    $("target-input").focus();
  }));
}

// ── Terminal ───────────────────────────────────────────────────────────────

function termLine(text, cls) {
  const body = $("terminal-body");
  const atEnd = body.scrollHeight - body.scrollTop - body.clientHeight < 40;
  const line = document.createElement("div");
  const m = /^\[veilux\.([^\]]+)\] (.*)$/s.exec(text);
  if (m) {
    const src = document.createElement("span");
    src.className = "src";
    src.textContent = `${m[1]}  `;
    line.append(src);
  }
  line.append(m ? m[2] : text);
  line.className = cls || (/failed|refused|stopped|rejected/i.test(text) ? "warn" : "");
  body.append(line);
  if (atEnd) body.scrollTop = body.scrollHeight;   // do not pull the reader back down
}

function setState(text, bad) {
  $("term-state").textContent = text;
  $("term-state").classList.toggle("bad", !!bad);
}

// ── Scanning ───────────────────────────────────────────────────────────────

$("scan-form").addEventListener("submit", e => { e.preventDefault(); startScan(); });
$("abort-btn").addEventListener("click", abortScan);
$("target-input").addEventListener("input", e => e.target.classList.remove("invalid"));

async function startScan() {
  if (state.scanning) return;
  const input = $("target-input");
  const identifier = input.value.trim();
  if (!identifier) {
    input.classList.add("invalid");
    input.focus();
    $("input-hint").textContent = "Enter something to scan first.";
    return;
  }

  const scanId = `scan_${crypto.randomUUID?.() || Date.now()}`;
  const started = Date.now();
  Object.assign(state, { scanning: true, scanId });
  $("input-hint").textContent = MODULES[state.feature].hint;
  $("scan-btn").hidden = true;
  $("abort-btn").hidden = false;
  $("results-section").innerHTML = `<div class="panel muted">Scanning. Progress shows in the terminal; pages with many links take longest.</div>`;
  $("terminal-body").innerHTML = "";
  $("terminal-body").classList.add("running");
  termLine(`$ scan ${state.feature === "auto" ? "" : `--${state.feature.split("_")[0]} `}${identifier}`, "cmd");
  setState("Running");
  const tick = () => { $("term-time").textContent = `${((Date.now() - started) / 1000).toFixed(1)}s`; };
  tick();
  state.timer = setInterval(tick, 100);

  const sse = state.sse = new EventSource(`/api/logs/${scanId}`);
  sse.onmessage = e => {
    const data = JSON.parse(e.data);
    if (data.type === "log") termLine(data.msg);
    else if (data.type === "done") { finishScan("Complete"); renderReport(data.result); }
    else if (data.type === "error") fail(data.msg);
  };
  sse.onerror = () => fail("Lost connection to the server. Check that it is still running, then scan again.");

  try {
    const resp = await fetch("/api/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier, feature: state.feature, scan_id: scanId }),
    });
    if (resp.status !== 202 && state.scanId === scanId) {
      fail((await resp.json().catch(() => ({}))).error || `The server answered HTTP ${resp.status}.`);
    }
  } catch {
    if (state.scanId === scanId) fail("Could not reach the server. Check that it is still running, then scan again.");
  }
}

function fail(msg) {
  finishScan("Failed", true);
  $("results-section").innerHTML = "";
  $("results-section").append(errorPanel("Scan failed", msg));
}

function abortScan() {
  if (!state.scanning) return;
  fetch(`/api/investigate/${state.scanId}`, { method: "DELETE" }).catch(() => {});
  finishScan("Aborted", true);
  termLine("scan aborted", "warn");
  showExamples();
  $("target-input").focus();
}

function finishScan(text, bad) {
  state.sse?.close();
  clearInterval(state.timer);
  Object.assign(state, { scanning: false, scanId: null, sse: null });
  $("terminal-body").classList.remove("running");
  $("scan-btn").hidden = false;
  $("abort-btn").hidden = true;
  setState(text, bad);
}

// ── Results ────────────────────────────────────────────────────────────────

const RENDER = {
  phone_analysis: renderPhone, ip_intelligence: renderIP, social_discovery: renderSocial,
  url_intelligence: renderURL, google_dorking: renderDork,
};

function errorPanel(title, msg) {
  const div = document.createElement("div");
  div.className = "panel error";
  div.setAttribute("role", "alert");
  div.innerHTML = `<h2>${esc(title)}</h2><p>${esc(msg)}</p>`;
  return div;
}

function renderReport(report) {
  const section = $("results-section");
  section.innerHTML = "";
  for (const [f, msg] of Object.entries(report.errors || {})) {
    section.append(errorPanel(`${MODULES[f]?.title || f} could not finish`, msg));
  }
  Object.entries(report.results || {}).forEach(([f, result], i) => {
    const div = document.createElement("article");
    div.className = "panel";
    div.innerHTML = `<div class="panel-head"><h2>${esc(MODULES[f]?.title || f)}</h2><span class="spacer"></span>
      ${i === 0 ? '<button type="button" class="btn small" id="save-btn">Save JSON</button>' : ""}
      <span class="target">${esc(report.identifier)}</span></div>${RENDER[f](result)}`;
    section.append(div);
  });
  $("save-btn")?.addEventListener("click", () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    a.download = "veilux-report.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
}

function renderPhone(r) {
  return facts([
    ["Operator", r.carrier_name, r.carrier_name === "Not allocated" ? "bad" : "", true],
    ["Number", r.international_format || r.normalized, "", true],
    ["Valid", yesNo(r.is_valid), r.is_valid ? "good" : "bad", true],
    ["Type", r.network_type],
    ["Local format", r.local_format],
    ["Area", r.region],
    ["Country", r.country],
    ["Operator source", r.carrier_source],
    ["Line type (Veriphone)", r.veriphone_line_type],
    ["Current carrier (Veriphone)", r.veriphone_carrier],
  ]) + notes(r.notes ? [r.notes] : [], "bad")
    + (r.network_type === "Mobile" && r.is_valid ? notes([
        "This is the network the number was issued on. The owner may have since moved it to another network.",
        r.region_note], "") : "")
    + (r.owner_note ? more("Why is there no owner name?", `<p class="small muted">${esc(r.owner_note)}</p>`) : "");
}

function renderIP(r) {
  const signs = [r.is_vpn && "VPN", r.is_proxy && "Proxy", r.is_tor && "Tor", r.is_hosting && "Hosting",
                 r.is_relay && "Relay", r.is_mobile && "Mobile network"].filter(Boolean).join(", ");
  if (!r.is_valid) return notes(["This is not a valid IP address."], "bad");
  if (r.is_private) return notes([r.notes || "Private address, so there is nothing to look up."], "warn");
  return risk(r.risk_score, r.risk_flags?.length ? plural(r.risk_flags.length, "risk sign") : "No risk signs found")
    + facts([
      ["Location", [r.city, r.region, r.country].filter(Boolean).join(", "), "", true],
      ["Network", r.isp || r.org, "", true],
      ["ASN", r.asn],
      ["Organisation", r.company_name || r.org],
      ["Host name", r.hostname],
      ["Connection", signs],
      ["Open ports", r.open_ports == null ? "Not checked" : r.open_ports.join(", ") || "None on record", r.open_ports == null ? "warn" : ""],
      ["Threat level", r.threat_level],
      ["Time zone", r.timezone],
      ["Postcode", r.postal],
      ["Sources", (r.data_sources || []).join(", ")],
    ])
    + notes(r.risk_flags, "warn")
    + (r.maps_url ? `<p class="small" style="margin-top:1rem">${link(r.maps_url, "Open approximate location in Google Maps")}</p>` : "")
    + more(`Known CVEs (${r.known_vulns?.length || 0})`, r.known_vulns?.length
        ? `<p class="small muted">Matched by software version, so confirm before relying on them.</p><p class="small">${r.known_vulns.map(v => link(`https://nvd.nist.gov/vuln/detail/${v}`, v)).join(", ")}</p>` : "")
    + more(`Host names seen (${r.host_names?.length || 0})`, r.host_names?.length ? `<p class="small">${r.host_names.map(esc).join("<br>")}</p>` : "");
}

function renderSocial(r) {
  const tiles = (list, cls) => `<ul class="tiles ${cls}">${list.map(p =>
    `<li><a href="${safeUrl(p.url)}" target="_blank" rel="noopener noreferrer" title="${esc(p.note || p.url)}">${esc(p.platform)}${p.display_name ? `<small>${esc(p.display_name)}</small>` : ""}</a></li>`).join("")}</ul>`;
  const byName = (a, b) => a.platform.localeCompare(b.platform);
  const [found, unsure, none, failed] = [r.found, r.unverified, r.not_found, r.errors].map(l => [...(l || [])].sort(byName));
  return facts([
      ["Profiles found", found.length, found.length ? "good" : "", true],
      ["To check by hand", unsure.length, unsure.length ? "warn" : "", true],
      ["Not found", none.length, "", true],
      ["No response", failed.length || null, "warn", true],
    ])
    + (r.names?.length ? `<h3>Names shown on these profiles</h3><ul class="names">${r.names.map(n =>
        `<li><b>${esc(n.name)}</b><span class="muted small">${esc(n.platforms.join(", "))}</span></li>`).join("")}</ul>
        <p class="small muted" style="margin-top:.6rem">The account owners wrote these themselves. Accounts with the same username can belong to different people.</p>` : "")
    + (found.length ? `<h3>Found</h3>${tiles(found, "")}` : "")
    + (unsure.length ? `<h3>Check by hand</h3><p class="small muted" style="margin-bottom:.6rem">These sites do not say whether the profile exists. Open them to see.</p>${tiles(unsure, "unsure")}` : "")
    + more(`Not found (${none.length})`, none.length ? `<p class="small muted">${none.map(p => esc(p.platform)).join(", ")}</p>` : "")
    + more(`No response (${failed.length})`, failed.length ? `<p class="small muted">${failed.map(p => esc(p.platform)).join(", ")}</p>` : "");
}

function renderURL(r) {
  const unread = r.http_status == null;
  const days = d => d == null ? null : d > 730 ? `${Math.floor(d / 365)} years` : plural(d, "day");
  const linkTone = { DANGEROUS: "bad", SUSPICIOUS: "high", CAUTION: "warn", CLEAN: "good" };
  const links = [...(r.extracted_links || [])].sort((a, b) => b.risk_score - a.risk_score);
  return risk(r.risk_score, r.verdict || r.risk_level)
    + notes(r.flags, "bad")
    + notes([...(unread ? ["The page did not load, so its contents were not checked."] : []), ...(r.warnings || [])], "warn")
    + `<h3>Threat feeds and site</h3>`
    + facts([
      feed("OpenPhish", r.threat_intel_hit),
      feed("URLhaus", r.urlhaus_hit, r.urlhaus_threat),
      feed("Google Safe Browsing", r.safe_browsing_hit, r.safe_browsing_threat && `suspected ${r.safe_browsing_threat}`),
      ["URLScan", r.urlscan_verdict || "No data", r.urlscan_verdict === "malicious" ? "bad" : r.urlscan_verdict === "clean" ? "good" : ""],
      ["Imitates a brand", r.impersonated_brand || "No sign", r.impersonated_brand ? "bad" : "good"],
      ["Certificate", r.ssl_valid == null ? "Not checked" : r.ssl_valid ? "Valid" : "Not valid", r.ssl_valid == null ? "warn" : r.ssl_valid ? "good" : "bad"],
      ["Domain age", days(r.domain_age_days) || "Unknown", r.domain_age_days != null && r.domain_age_days < 90 ? "bad" : ""],
      ["Page title", r.page_title],
      ["Final address", (r.final_url || r.url).replace(/\/$/, "") !== r.url.replace(/\/$/, "") ? r.final_url : null],
    ])
    + more("Page and server details", facts([
      ["HTTP status", r.http_status],
      ["Server", r.server_header],
      ["Server IPs", (r.host_ips || []).join(", ")],
      ["Content type", r.content_type],
      ["Size", r.response_size_kb != null ? `${r.response_size_kb} KB` : null],
      ["Certificate issuer", r.ssl_issuer],
      ["Certificate expires in", r.ssl_expiry_days != null ? plural(r.ssl_expiry_days, "day") : null, r.ssl_expiry_days < 14 ? "bad" : ""],
      ["Registrar", r.whois_registrar],
      ["Registered in", r.whois_country],
      ...(unread ? [] : [
        ["Login form", yesNo(r.has_login_form), r.has_login_form ? "warn" : ""],
        ["Hidden iframe", yesNo(r.has_hidden_iframe), r.has_hidden_iframe ? "bad" : ""],
        ["Obfuscated JavaScript", yesNo(r.has_obfuscated_js), r.has_obfuscated_js ? "bad" : ""],
        ["Security headers missing", r.missing_security_headers?.join(", ") || "None"],
      ]),
      ["Sources", (r.data_sources || []).join(", ")],
    ]))
    + more(`Redirects (${r.redirect_count || 0})`, r.redirect_chain?.length > 1 ? `<ul class="links">${r.redirect_chain.map(h =>
        `<li><span class="tag">${Number(h.status_code)}</span>${esc(h.url)}</li>`).join("")}</ul>` : "")
    + more(`Outgoing links (${links.length} checked, ${r.suspicious_link_count || 0} suspicious)`, links.length ? `<ul class="links">${links.map(l =>
        `<li><span class="tag ${linkTone[l.disposition] || ""}">${esc(l.disposition)}</span>${link(l.url, l.domain)}
         <small>${esc([l.text, ...(l.evidence || [])].filter(Boolean).join(" · "))}</small></li>`).join("")}</ul>` : "", r.suspicious_link_count > 0);
}

function renderDork(r) {
  const items = r.results || [];
  const searches = `<ul class="links">${(r.search_links || []).map(s => `<li>${link(s.url, s.query)}</li>`).join("")}</ul>`;
  return facts([
      ["Results", r.error && !items.length ? "Not available" : items.length, r.error ? "warn" : "", true],
      ["Searched as", r.identifier_type, "", true],
    ])
    + (r.error ? notes([r.error], "warn") + `<h3>Run these searches yourself</h3>${searches}` : "")
    + (items.length ? `<h3>Results</h3><ul class="links">${items.map(i =>
        `<li>${link(i.url, i.title)}<small>${esc(i.url)}</small>${esc(i.snippet || "")}</li>`).join("")}</ul>`
      : r.error ? "" : `<p class="muted" style="margin-top:1rem">Google has nothing indexed for these searches.</p>`)
    + (r.error ? "" : more("Searches used", searches));
}

// ── Compliance ─────────────────────────────────────────────────────────────

async function showView(name) {
  const compliance = name === "compliance";
  $("scan-view").hidden = compliance;
  $("compliance-view").hidden = !compliance;
  for (const [id, on] of [["nav-scan", !compliance], ["nav-compliance", compliance]]) {
    $(id).classList.toggle("active", on);
    $(id).setAttribute("aria-pressed", on);
  }
  if (!compliance) return;
  const view = $("compliance-view");
  view.innerHTML = `<section class="query"><h1>NDPA 2023 compliance</h1><p class="muted">The legal basis recorded for each module.</p></section>`;
  try {
    const data = await fetch("/api/compliance").then(r => r.json());
    view.insertAdjacentHTML("beforeend", `<div class="panel"><ul class="links">${data.map(c =>
      `<li><b>${esc(MODULES[c.feature]?.title || c.feature)}</b> <span class="${c.is_compliant ? "good" : "bad"}">${c.is_compliant ? "Compliant" : "Not compliant"}</span>
       <small>${esc(c.legal_basis)}</small><small>${esc(c.ndpa_section)}</small></li>`).join("")}</ul></div>`);
  } catch {
    view.append(errorPanel("Compliance data did not load", "Check that the server is still running, then try again."));
  }
}
$("nav-scan").addEventListener("click", () => showView("scan"));
$("nav-compliance").addEventListener("click", () => showView("compliance"));

// ── Start ──────────────────────────────────────────────────────────────────

selectModule("auto");
showExamples();
termLine("Ready. Each step of a scan is logged here.");
