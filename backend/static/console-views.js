"use strict";
/* ==========================================================================
   VIEW: OVERVIEW — executive posture
   ========================================================================== */
VIEWS.overview = async (host) => {
  const [exec, qday, weather, kpis, obs, agility, velocity, hndl, board, assets, repos, rem, fix, scans, canaries, gate, mobileStats, zkProofs, reg, compliance, threat] = await all([
    "/executive-dashboard", "/qday/countdown", "/board-risk/weather", "/telemetry/kpis",
    "/observatory/dashboard", "/crypto-agility", "/migration-velocity", "/hndl/dashboard", "/board-risk",
    "/assets", "/repositories", "/remediations", "/fix-next", "/scans?limit=12",
    "/hndl-canaries", "/cicd-gate/scans", "/mobile-iot/stats", "/zk-compliance/proofs", "/regulatory/frameworks", "/compliance-mapping",
    "/api/public/threat",
  ]);
  const readiness = S.platKey ? await safe("/platform/readiness") : { ok: false, data: null };
  const E = exec.ok ? exec.data : {};
  const Q = qday.ok ? qday.data : null;
  const W = weather.ok ? weather.data : null;
  const K = kpis.ok ? kpis.data : {};
  const O = obs.ok ? obs.data : {};
  const A = agility.ok ? agility.data : null;
  const V = velocity.ok ? velocity.data : null;
  const HN = hndl.ok ? hndl.data : null;
  const B = board.ok ? board.data : null;
  const AS = assets.ok ? rows(assets.data) : [];
  const RP = repos.ok ? rows(repos.data) : [];
  const RM = rem.ok ? rows(rem.data) : [];
  const FX = fix.ok ? rows(fix.data) : [];
  const SC = scans.ok ? rows(scans.data) : [];
  const RD = readiness.ok ? readiness.data : null;
  const CN = canaries.ok ? rows(canaries.data, "canaries") : [];
  const CI = gate.ok ? rows(gate.data, "scans") : [];
  const MS = mobileStats.ok ? mobileStats.data : null;
  const ZK = zkProofs.ok ? rows(zkProofs.data, "proofs") : [];
  const RG = reg.ok ? rows(reg.data, "frameworks") : [];
  const CM = compliance.ok ? rows(compliance.data, "mappings", "controls") : [];
  const missionCtx = { TB: threat.ok ? threat.data : null, E, Q, W, K, O, A, V, HN, B, assets: AS, repos: RP, rems: RM, fixes: FX, scans: SC, readiness: RD, canaries: CN, cicdScans: CI, mobileStats: MS, zkProofs: ZK, regulatory: RG, compliance: CM };
  S.lastMissionContext = missionCtx;
  missionCtx.sources = { assets: assets.ok, remediations: rem.ok, cicd: gate.ok };

  /* Overview separates observed inventory from explicitly modeled forecasts. */
  const med = Q?.estimates?.median, secs = Q?.countdown_seconds?.median;
  const days = Number.isFinite(secs) ? Math.floor(secs / 86400) : null;
  const snapshot = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  /* The opening line is a reading, not a slogan: what the evidence says now, and the one thing to
     do next. An empty inventory says so instead of reporting clear skies over nothing. */
  const nothingYet = assets.ok && !AS.length && !SC.length;
  const nextFix = FX[0];
  const reading = nothingYet ? "Nothing measured yet"
    : W ? weatherHeadline(W) : "Risk reading unavailable";
  const nextLine = nothingYet ? "Scan a host you run to get the first reading: TLS version, key exchange and certificate, with what to change."
    : nextFix ? `Next fix: ${nextFix.asset_key || nextFix.host || nextFix.repository || "top of the queue"}${nextFix.priority_score != null ? ` (priority ${NUM(nextFix.priority_score)})` : ""}`
    : `${NUM(AS.length)} assets in inventory, ${NUM(SC.length)} recent scans.`;
  /* Make it safe is the first thing on the console: a domain, then its record at /r/<domain>, whose
     primary action is Make it safe (the fix for its own stack, a watched re-check, a signed proof). Pre-filled with the host
     at the top of the fix queue when that is a plain hostname. */
  const queued = safeDomain(String(nextFix?.host || nextFix?.asset_key || "").split(":")[0]);
  const hero = `<section class="consoleHero">
    <div class="overviewEyebrow"><span>Overview</span><span>Read at ${H(snapshot)}</span></div>
    <form class="safeForm" id="safeForm" novalidate>
      <label for="safeQ">Make a domain quantum-safe</label>
      <div class="safeRow"><input class="inp mono" id="safeQ" type="text" inputmode="url" autocomplete="url" autocapitalize="none"
        spellcheck="false" placeholder="your-domain.com" value="${H(queued || "")}" aria-describedby="safeNote">
        <button class="btn pri" type="submit">${I.shield}Make it safe</button></div>
      <span class="safeNote" id="safeNote" aria-live="polite">The exact change for what serves it, a re-check once it is live, and a signed proof.</span>
    </form>
    <div class="overviewHeading"><h2>${H(reading)}</h2>
      <p>${H(nextLine)}</p>
      <div class="overviewActions">
        ${actBtn("Start a TLS scan", "nav", { cls: "btn", icon: I.radar, data: { to: "scans" } })}
        ${S.enterprise ? actBtn("Open Quantum Airlock", "nav", { cls: "btn", icon: I.lock, data: { to: "airlock" } }) : ""}
      </div>
    </div>
  </section>`;
  const modelBand = `<div class="heroStats modelStats">
    ${heroStat("Model Q-Day", med ?? "—", days != null ? `${NUM(days)} days out · model, not a deadline` : "no estimate")}
    ${heroStat("Maturity", E?.maturity?.level ?? "—", E?.maturity?.label || "not assessed")}
    ${heroStat("Modeled board score", (B && B.score != null) ? `${NUM(B.score)}/100` : "—",
      !B ? "unavailable" : B.score == null ? "Not enough data yet — run a scan" : TITLE(B.maturity || ""))}
    ${heroStat("Modeled HNDL exposure", (HN && Number(HN.measured_asset_count ?? HN.asset_count) > 0) ? USD(HN.total_exposure_usd) : "—",
      !HN ? "unavailable" : Number(HN.measured_asset_count ?? HN.asset_count) > 0 ? `${NUM(HN.asset_count)} modeled assets` : "No assets modeled yet — run a scan")}
    ${heroStat("Nearest deadline", E?.regulatory?.days_remaining != null ? `${NUM(E.regulatory.days_remaining)}d` : "—", E?.regulatory?.nearest_deadline_name || "No deadline supplied")}
  </div>`;

  /* --- signal river: replaces small KPI squares with large operational lanes --- */
  const kpiRow = missionPulsePanel(missionCtx);

  /* Advisories stay visible; operational details expand without crowding the overview. */
  const advis = (S.warns || []).length ? `<details class="consoleAdvisories">
    <summary>${I.alert}<b>${S.warns.length} server security advisor${S.warns.length === 1 ? "y" : "ies"}</b><span>Review configuration</span></summary>
    <div>${H(S.warns.join(" · "))}</div>
  </details>` : "";

  /* --- board weather --- */
  const weatherCard = bind(weather, (w) => {
    const sig = rows(w, "signals");
    return card("Board risk weather", `
      <div class="row" style="margin-bottom:${sig.length ? "14px" : "0"}">
        <span class="pill ${TONE(w.state)}" style="font-size:12px;padding:4px 12px"><i class="pd"></i>${H(TITLE(w.state))}</span>
        <span style="font-size:12px;color:var(--ink3)">
          ${NUM(w.summary?.critical_signals_total ?? 0)} critical · ${NUM(w.summary?.high_signals_total ?? 0)} high ·
          ${NUM(w.summary?.assets_total ?? 0)} assets · policy ${H(w.summary?.policy_version || "v1")}</span>
      </div>
      ${sig.length ? `<div class="stack">${sig.slice(0, 5).map(s => `
        <div class="lrow"><i class="mark" style="background:${SEV_COLOR[String(s.severity).toLowerCase()] || "var(--ink3)"}"></i>
        <div class="grow"><b style="font-size:12.5px">${H(s.title || s.id)}</b>
        <div style="font-size:11.5px;color:var(--ink3);line-height:1.45">${H(s.board_message || "")}</div></div>
        ${pill(s.severity)}</div>`).join("")}</div>`
      : `<div class="banner ok">${I.check}<div><b>No active board-level signals</b>
        <span class="bx">${NUM(rows(w, "signal_catalog").length)} signal patterns armed and watching.</span></div></div>`}`,
      { icon: I.briefcase, sub: "Signals escalated to executive visibility",
        act: actBtn("Board view", "nav", { data: { to: "board" } }) });
  }, "/board-risk/weather");

  /* --- crypto agility gauge --- */
  const agilityCard = bind(agility, (a) => {
    /* No evidence, no score. An empty workspace is unmeasured, not "Crypto-Rigid". */
    if (unmeasured(a) || a.cryptoflex_score == null) {
      return card("CryptoFlex agility score", notEnoughData(a, { title: "Crypto-agility not measured yet" }),
        { icon: I.zap, sub: "How fast you could swap algorithms under pressure" });
    }
    const dims = Object.entries(a.dimensions || {})
      .filter(([, v]) => v && v.score != null)
      .map(([k, v]) => ({ k, v: v.score, c: PALETTE[0] }));
    const missing = (a.unmeasured_dimensions || []);
    return card("CryptoFlex agility score", `
      ${gauge(a.cryptoflex_score, { label: a.classification, max: 100 })}
      <p style="font-size:11.5px;color:var(--ink3);text-align:center;margin:8px 0 14px;line-height:1.5">${H(a.description || "")}</p>
      ${barChart(dims, { horizontal: true, fmt: v => NUM(v, 0) })}
      ${missing.length ? `<p style="font-size:11px;color:var(--ink3);margin-top:10px">Not measured yet: ${H(missing.join(", ").replace(/_/g, " "))}. The score is weighted over the dimensions with evidence.</p>` : ""}
      <p style="font-size:11px;color:var(--ink3);margin-top:6px">${H(a.industry_comparison?.reason || "")}</p>`,
      { icon: I.zap, sub: "How fast you could swap algorithms under pressure" });
  }, "/crypto-agility");

  /* --- velocity chart --- */
  const velCard = bind(velocity, (v) => {
    /* Nothing scanned means there is no migration to have velocity — and
       certainly not a "migration complete" verdict. */
    const deadlines = velocityMilestones(v.projection?.milestones || []);
    if (unmeasured(v)) {
      return card("Migration velocity", notEnoughData(v, { title: "Migration velocity not measured yet" }) + deadlines,
        { icon: I.chart, sub: "Assets moved off quantum-vulnerable crypto per week",
          act: actBtn("Deadlines", "velMilestones", { cls: "btn xs ghost", icon: I.flag }) });
    }
    const hist = (v.velocity?.weekly_history || []).map(w => ({ k: String(w.week_start || "").slice(5), v: w.assets_migrated }));
    const t = v.velocity?.trend;
    return card("Migration velocity", areaChart(hist, { color: "var(--ok)", yFmt: v => NUM(v, 0), label: "Assets migrated per week" }) + deadlines, {
      icon: I.chart, sub: v.velocity?.avg_4week_assets_per_week == null
        ? "No completed remediation yet, so there is no weekly rate to report"
        : `${NUM(v.velocity.avg_4week_assets_per_week, 1)} assets/week (4-week average)`,
      act: (t ? `<span class="trend ${t === "accelerating" ? "up" : t === "decelerating" ? "dn" : "flat"}">${H(TITLE(t))}
        ${v.velocity?.trend_pct ? ` ${v.velocity.trend_pct > 0 ? "+" : ""}${NUM(v.velocity.trend_pct)}%` : ""}</span>`
        : `<span class="trend flat">No trend yet</span>`)
        + actBtn("Deadlines", "velMilestones", { cls: "btn xs ghost", icon: I.flag }),
    });
  }, "/migration-velocity");

  /* --- subsystem runway: long-form rows instead of small square tiles --- */
  const tiles = exec.ok ? subsystemRunway(E, O) : errBox(exec.err, "/executive-dashboard");

  host.innerHTML = advis + hero + kpiRow + whyItMatters(missionCtx)
    + sec("Your risk landscape", `<div class="warRoom" id="missionLive">${missionRiskMapCard(AS, RP, RM, FX, SC)}${evidenceTelemetryCard(missionCtx)}</div>`,
      `<span class="liveMeta" id="missionFreshness">Risk panels refresh every ${MISSION_LIVE_MS / 1000}s</span>`)
    + sec("Move the work forward", `<div class="warRoom">${nextBestActionsCard(FX, RM, RD)}${evidenceTimelineCard(SC, RM, RD)}</div>`)
    + missionCommandStrip(missionCtx)
    + `<details class="workspaceFold"><summary><span>Models &amp; executive perspective</span><small>Forecasts, assumptions, and board narrative</small></summary><div class="foldContent">${modelBand}
      ${sec("Risk posture", `<div class="g g-2-1 alignTop">${weatherCard}${agilityCard}</div>`)}
      ${sec("Momentum", `<div class="g g-2-1 alignTop">${velCard}${hndlMini(hndl)}</div>`)}
      ${sec("Executive story mode", executiveStoryCard(missionCtx))}
    </div></details>`
    + `<details class="workspaceFold"><summary><span>Platform capabilities</span><small>Collectors, gateways, pipelines, and evidence</small></summary><div class="foldContent">${strategicCapabilityPanel(missionCtx)}</div></details>`
    + `<details class="workspaceFold"><summary><span>Operating runway</span><small>Regulation, monitoring, and maturity</small></summary><div class="foldContent">${tiles}</div></details>`;

  $("#safeForm", host)?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const field = $("#safeQ", host), note = $("#safeNote", host);
    const d = safeDomain(field.value);
    if (!d) {
      note.dataset.tone = "bad";
      note.textContent = field.value.trim() ? "That isn't a domain. Type one like example.com." : "Type a domain first, like example.com.";
      field.focus();
      return;
    }
    location.href = "/r/" + d;
  });

  /* Live mission control.

     The panels used to render once and then sit frozen until you navigated away
     and back, so a scan finishing or a canary tripping changed nothing on screen
     and the motion was the only thing moving. This re-reads just the endpoints
     the two mission panels consume -- not the twenty the whole view opens with --
     and swaps that section in place.

     Paused while the tab is hidden and stopped the moment the route changes, so
     a backgrounded console is not quietly polling ten endpoints forever. */
  startMissionLive(missionCtx);

  navBadge("overview", (S.warns || []).length || "");
};

/* ---- Migration deadlines: one row per milestone the organization measures velocity against.
        The list is per organization (GET/PUT/DELETE /migration-velocity/milestones); admins edit it. */
const MS_STATE = {
  complete: ["ok", "Complete"], on_track: ["ok", "On track"], behind: ["bad", "Behind"], missed: ["bad", "Missed"],
  no_velocity: ["warn", "No velocity yet"], not_measured: ["", "Not measured"],
};
function velocityMilestones(list) {
  if (!list.length) return "";
  return `<div class="stack" style="margin-top:14px">${list.map(m => {
    const [tone, label] = MS_STATE[m.status] || ["", TITLE(m.status || "")];
    const d = Number(m.days_left);
    const facts = [`${H(m.date)} · ${m.passed ? `passed ${NUM(Math.abs(d))} days ago` : `${NUM(d)} days left`}`];
    if (m.velocity_needed != null && m.status !== "complete") {
      facts.push(`needs ${NUM(m.velocity_needed)}/week${m.velocity_gap ? ` · gap ${NUM(m.velocity_gap, 1)}/week` : ""}`);
    }
    if (m.projected_completion_date && m.status !== "complete") {
      const margin = m.projected_margin_days;
      facts.push(`projected ${H(m.projected_completion_date)}${margin == null ? ""
        : margin >= 0 ? ` · ${NUM(margin)} days early` : ` · ${NUM(-margin)} days late`}`);
    }
    const src = SAFEURL(m.source_url) ? `<a href="${H(SAFEURL(m.source_url))}" target="_blank" rel="noopener noreferrer">${H(m.source || "source")} ↗</a>` : H(m.source || "");
    return `<div class="lrow"><i class="mark" style="background:${tone ? `var(--${tone})` : "var(--ink3)"}"></i>
      <div class="grow"><b style="font-size:12.5px">${H(m.name)}</b>
        <div style="font-size:11.5px;color:var(--ink3);line-height:1.45">${facts.join(" · ")}</div>
        ${m.scope || src ? `<div style="font-size:11px;color:var(--ink3);line-height:1.45">${H(m.scope || "")}${m.scope && src ? " · " : ""}${src}</div>` : ""}</div>
      <span class="pill ${tone}"><i class="pd"></i>${H(label)}</span></div>`;
  }).join("")}</div>`;
}
function msFieldRow(m, i) {
  const f = (k, label, attrs = "") => `<div class="field"><label for="ms_${k}_${i}">${label}</label>
    <input class="inp" id="ms_${k}_${i}" data-ms="${k}" value="${H(m[k] || "")}" ${attrs}></div>`;
  return `<fieldset class="msRow" data-i="${i}" style="border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:0 0 10px">
    <div class="row" style="gap:10px;align-items:flex-end">
      <div class="grow">${f("name", "Name", 'maxlength="120" placeholder="e.g. Internal target: TLS on ML-KEM"')}</div>
      <div>${f("date", "Date", 'type="date"')}</div>
      <button class="btn xs ghost" type="button" data-act="velMsRemove" data-i="${i}" aria-label="Remove milestone ${i + 1}">${I.x}</button>
    </div>
    ${f("scope", "Scope (optional)", 'maxlength="300" placeholder="What has to be migrated by then"')}
    ${f("source", "Source (optional)", 'maxlength="300" placeholder="Regulation, policy or internal decision"')}
    ${f("source_url", "Source link (optional)", 'maxlength="500" placeholder="https://…"')}
    <input type="hidden" data-ms="id" value="${H(m.id || "")}">
  </fieldset>`;
}
function msReadForm() {
  return $$("#msRows .msRow").map(row => {
    const m = {};
    $$("[data-ms]", row).forEach(el => { m[el.dataset.ms] = el.value.trim(); });
    return m;
  });
}
function msRender(list, d) {
  const box = $("#msRows"); if (!box) return;
  box.innerHTML = list.map(msFieldRow).join("")
    + (list.length < (d.bounds?.max_milestones || 12) ? actBtn("Add milestone", "velMsAdd", { cls: "btn sm", icon: I.plus }) : "");
  wire(box);
}
ACTIONS.velMilestones = async () => {
  const r = await safe("/migration-velocity/milestones");
  if (!r.ok) return err(r.err);
  const d = r.data; S.msData = d;
  const origin = d.source === "organization"
    ? `Set for this organization${d.updated_at ? ` ${H(AGO(d.updated_at))}` : ""}${d.updated_by ? ` by ${H(d.updated_by)}` : ""}.`
    : "These are the defaults: the NIST IR 8547 deprecation (after 2030) and disallowance (after 2035) dates.";
  if (!d.can_edit) {
    return modal("Migration deadlines", `<p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">${origin}</p>
      ${velocityMilestones(d.milestones.map(m => ({ ...m, status: "not_measured", days_left: Math.ceil((new Date(m.date + "T23:59:59Z") - Date.now()) / 86400000) })))}
      <p style="margin-top:12px"><span class="pill">Only organization admins can change these</span></p>`,
      `<button class="btn" data-close type="button">Close</button>`);
  }
  modal("Migration deadlines", `<p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">
      The velocity report says, for each milestone, whether the projected completion lands before it and what weekly rate it needs.
      ${origin} Dates from ${H(d.bounds?.earliest_date || "2000-01-01")} to ${H(d.bounds?.latest_date || "2100-12-31")}; past dates show as missed.</p>
    <div id="msRows"></div>
    <div class="field" style="margin-top:6px"><label for="msReason">Reason for the change (kept in the audit log)</label>
      <input class="inp" id="msReason" maxlength="500" placeholder="e.g. Board set an internal 2029 target"></div>`,
    `${d.source === "organization" ? `<button class="btn danger" data-act="velMsReset" type="button">Reset to defaults</button>` : ""}
     <button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="velMsSave" type="button">Save deadlines</button>`);
  msRender(d.milestones, d);
};
ACTIONS.velMsAdd = () => { const list = msReadForm(); list.push({}); msRender(list, S.msData || {}); };
ACTIONS.velMsRemove = (b) => {
  const list = msReadForm(); list.splice(Number(b.dataset.i), 1); msRender(list, S.msData || {});
};
ACTIONS.velMsSave = async () => {
  const milestones = msReadForm().filter(m => m.name || m.date);
  if (!milestones.length) return err("Keep at least one milestone, or reset to the defaults.");
  const r = await safe("/migration-velocity/milestones", { method: "PUT", body: { milestones, reason: $("#msReason")?.value || "" } });
  if (!r.ok) return err(r.err, "Deadlines not saved");
  $("#overlay").innerHTML = ""; ok(`${NUM(r.data.milestones.length)} migration deadlines saved`, "Deadlines updated"); retry();
};
ACTIONS.velMsReset = async () => {
  const r = await safe("/migration-velocity/milestones", { method: "DELETE" });
  if (!r.ok) return err(r.err, "Deadlines not reset");
  $("#overlay").innerHTML = ""; ok("Back to the NIST IR 8547 defaults", "Deadlines reset"); retry();
};

const MISSION_LIVE_MS = 20000;
async function startMissionLive(seed) {
  if (S.livePoll) { clearInterval(S.livePoll); S.livePoll = null; }
  let ctx = seed;
  let inFlight = false;
  const tick = async () => {
    const host = $("#missionLive");
    // The node is gone once the user navigates: stop rather than poll into the void.
    if (!host || S.route !== "overview") { clearInterval(S.livePoll); S.livePoll = null; return; }
    if (document.hidden || inFlight) return;
    inFlight = true;
    try {
    const [hndl, board, kpis, obs, agility, assets, repos, rem, fix, scans] = await all([
      "/hndl/dashboard", "/board-risk/weather", "/telemetry/kpis", "/observatory/dashboard",
      "/crypto-agility", "/assets", "/repositories", "/remediations", "/fix-next", "/scans?limit=12",
    ]);
    if (S.route !== "overview" || !host.isConnected) return;
    // A failed endpoint keeps its previous value rather than blanking the panel:
    // a transient 503 should not redraw the estate as empty.
    const AS = assets.ok ? rows(assets.data) : ctx.assets;
    const RP = repos.ok ? rows(repos.data) : ctx.repos;
    const RM = rem.ok ? rows(rem.data) : ctx.rems;
    const FX = fix.ok ? rows(fix.data) : ctx.fixes;
    const SC = scans.ok ? rows(scans.data) : ctx.scans;
    ctx = { ...ctx, assets: AS, repos: RP, rems: RM, fixes: FX, scans: SC,
      HN: hndl.ok ? hndl.data : ctx.HN, W: board.ok ? board.data : ctx.W,
      K: kpis.ok ? kpis.data : ctx.K, O: obs.ok ? obs.data : ctx.O,
      A: agility.ok ? agility.data : ctx.A };
    const next = missionRiskMapCard(AS, RP, RM, FX, SC) + evidenceTelemetryCard(ctx);
    // Only touch the DOM when something actually changed, so the entrance
    // animations do not restart every 20s and the graph stops flickering.
    if (next !== host.innerHTML) { host.innerHTML = next; wire(host); }
    const freshness = $("#missionFreshness");
    if (freshness) {
      const unavailable = [hndl, board, kpis, obs, agility, assets, repos, rem, fix, scans].filter(r => !r.ok).length;
      freshness.dataset.state = unavailable ? "partial" : "current";
      freshness.textContent = unavailable
        ? `${unavailable} sources unavailable - retaining last available values`
        : `Risk panels updated ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
    }
    } finally { inFlight = false; }
  };
  S.livePoll = setInterval(tick, MISSION_LIVE_MS);
}
/** A hostname from what someone typed or pasted (a URL, a host:port), or "" when it is not one. */
function safeDomain(raw) {
  const host = String(raw || "").trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
    .split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/\.$/, "").replace(/^\*\./, "");
  return /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(host) ? host : "";
}
/* Why it matters: the four Quantum Risk views folded into one panel. Each line is one reading from
   data Overview already loaded, and a button to the view that explains it. A reading that is not
   there says so; nothing is filled in. */
function whyItMatters({ TB, HN, canaries }) {
  // The quantum year is the threat board's (services/threat_board.py): the cited expert survey the
  // risk sentence and the harvest clock use too, not a model of this console's own.
  const est = TB?.estimate;
  const modeled = HN && Number(HN.measured_asset_count ?? HN.asset_count) > 0;
  const lines = [
    ["hndl", I.hourglass, "Recorded today, readable later",
      modeled ? `${USD(HN.total_exposure_usd)} of modelled exposure across ${NUM(HN.asset_count)} assets. A model, not a measurement.`
        : "Nothing modelled yet. Scan a host you run to see what someone could record from it now.", "Exposure"],
    ["qday", I.clock, "When it could be read",
      est ? `${TB.headline.sentence} Recorded traffic is dated from about ${est.low}. An estimate, with its sources.`
        : "The threat board could not be read just now.", "Evidence"],
    ["graph", I.network, "What breaks together",
      "If one certificate authority or key falls, see everything that depends on it.", "Blast radius"],
    ["canaries", I.bird, "Knowing if it is opened",
      canaries.length ? `${NUM(canaries.length)} canary token${canaries.length === 1 ? "" : "s"} in place.`
        : "No canary tokens yet. A canary tells you if recorded data is ever opened.", "Canaries"],
  ];
  return sec("Why it matters", `<div class="whyPanel">${lines.map(([id, icon, title, body, label]) =>
    `<div class="whyRow">${icon}<div class="grow"><b>${H(title)}</b><span>${H(body)}</span></div>
      ${actBtn(label, "nav", { cls: "btn xs", data: { to: id } })}</div>`).join("")}</div>`, boardSlideBtns());
}
/* Board slide in one click (services/board_slide.py): one 16:9 slide for a board pack with the risk
   sentence, the deadline, the trend and the next actions, every figure with its source and date.
   PowerPoint (editable text) or PDF. The kind of data picked for the risk sentence goes with it.
   A support view cannot download exports, so it shows no button. */
const boardSlideBtns = () => SUPPORT.active ? "" : `<span class="row tight boardSlide">
  <button class="btn xs" type="button" data-act="boardSlide" data-fmt="pptx" aria-label="Download the board slide as PowerPoint">${I.dl}Board slide</button>
  <button class="btn xs ghost" type="button" data-act="boardSlide" data-fmt="pdf" aria-label="Download the board slide as PDF">PDF</button></span>`;
ACTIONS.boardSlide = async (b) => {
  const fmt = b?.dataset?.fmt === "pdf" ? "pdf" : "pptx";
  const q = [["data", LS.get("morrow_data", "")], ["jur", LS.get("morrow_jur", "")]]
    .filter(([, v]) => v).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
  const path = `/board-slide/export.${fmt}${q ? `?${q}` : ""}`;
  let res = await rawFetch(path, { method: "GET", timeout: 60000 });
  if (res.status === 401 && !SUPPORT.active && await refreshAccess()) res = await rawFetch(path, { method: "GET", timeout: 60000 });
  if (!res.ok) {
    const d = await res.json().catch(() => null);
    throw new Error(`${res.status} · ${d?.detail || "Morrow could not make the board slide just now."}`);
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "")?.[1] || `board-slide.${fmt}`;
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  ok(`Board slide saved as ${name}`);
};
const heroStat = (label, value, sub) =>
  `<div class="heroStat"><small>${H(label)}</small><b>${H(String(value))}</b>
   <div style="font-size:11px;color:var(--ink3);margin-top:2px">${H(sub)}</div></div>`;
const execTile = (title, icon, pairs, to) => `<div class="card lift">
  <div class="cardHead"><div class="grow"><h3>${icon}${H(title)}</h3></div>
  ${to ? `<div class="act">${actBtn("Open", "nav", { cls: "btn xs ghost", data: { to } })}</div>` : ""}</div>
  <div class="cardBody tight">${kvList(pairs)}</div></div>`;
function subsystemRunway(E, O) {
  const lanes = [
    {
      icon: I.clock, color: "var(--warn)", title: "Q-Day threat model",
      detail: `RSA-2048 now ${PCT((E.q_day?.rsa2048_prob_now ?? 0) * 100, 1)}; 5-year probability ${PCT((E.q_day?.rsa2048_prob_5y ?? 0) * 100, 1)}.`,
      meta: E.q_day?.threat_label || "monitoring", to: "qday",
    },
    {
      icon: I.scale, color: "var(--ok)", title: "Cross-border regulatory clock",
      detail: `${NUM(E.regulatory?.total_frameworks ?? 0)} frameworks tracked; nearest deadline ${E.regulatory?.nearest_deadline_name || "unavailable"}.`,
      meta: E.regulatory?.days_remaining != null ? `${NUM(E.regulatory.days_remaining)}d` : "no date", to: "governance",
    },
    {
      icon: I.bird, color: "var(--warn)", title: "HNDL canary network",
      detail: `${NUM(E.canary?.active ?? E.canary?.total ?? 0)} active tokens; ${NUM(E.canary?.triggered_30d ?? 0)} triggered in the last 30 days.`,
      meta: E.canary?.highest_tier_triggered || "armed", to: "canaries",
    },
    {
      icon: I.network, color: "var(--accent)", title: "Threat-intel mesh",
      detail: `${NUM(E.qtisn?.network_signals_24h ?? 0)} network signals in 24h across ${NUM(E.qtisn?.member_count ?? 0)} members.`,
      meta: E.qtisn?.threat_level || "watching", to: "canaries",
    },
    {
      icon: I.eye, color: "var(--brand)", title: "Operational observatory",
      detail: `${NUM(E.observatory?.total_assets ?? O.total_monitored_assets ?? 0)} assets; ${NUM(E.observatory?.active_alerts ?? O.active_alerts ?? 0)} active alerts; last scan ${E.observatory?.last_scan_at ? AGO(E.observatory.last_scan_at) : "never"}.`,
      meta: E.observatory?.health || O.health || "idle", to: "operations",
    },
    {
      icon: I.gauge, color: "var(--brand2)", title: "Maturity model",
      detail: E.maturity?.label || "Maturity not assessed yet. Use governance to score ownership, crypto inventory, policy and evidence quality.",
      meta: E.maturity?.level ?? "not set", to: "governance",
    },
  ];
  return `<div class="capabilityTheater">${lanes.map(x => `<div class="capabilityLane" style="--cap:${x.color}">
    <div class="capabilityGlyph">${x.icon}</div>
    <div><small>${H(TITLE(x.meta))}</small><h3>${H(x.title)}</h3><p>${H(x.detail)}</p></div>
    <div class="capabilityMeta">${actBtn("Open", "nav", { cls: "btn xs ghost", data: { to: x.to } })}</div>
  </div>`).join("")}</div>`;
}
function weatherHeadline(w) {
  const st = String(w.state || "").toLowerCase();
  const crit = w.summary?.critical_signals_total ?? 0, high = w.summary?.high_signals_total ?? 0;
  if (crit) return `${crit} critical risk signal${crit > 1 ? "s" : ""} open`;
  if (high) return `${high} high risk signal${high > 1 ? "s" : ""} open`;
  if (st === "clear") return "No board-level risk signals open";
  return `Risk state: ${TITLE(st)}`;
}
function hndlMini(hndl) {
  return bind(hndl, (h) => {
    const tiers = Object.entries(h.risk_tier_counts || {})
      .map(([k, v]) => ({ k, v, c: SEV_COLOR[k] || "var(--ink3)" }));
    /* $0 across zero modelled assets is an absence of data, not an exposure of zero. */
    if (!(Number(h.asset_count) > 0)) {
      return card("Harvest-now-decrypt-later", notEnoughData(
        { reason: "No assets have been modelled for harvest-now-decrypt-later exposure yet.",
          minimum_data: { scanned_assets: 1, how_to_get_it: "Run a TLS scan from the Scans view, or import a CBOM/SBOM." } },
        { title: "Exposure not modelled yet" }),
        { icon: I.hourglass, sub: "Modelled dollar exposure by risk tier",
          act: actBtn("Detail", "nav", { cls: "btn xs", data: { to: "hndl" } }) });
    }
    return card("Harvest-now-decrypt-later", `
      ${donut(tiers, { center: USD(h.total_exposure_usd), sub: "exposure" })}
      <div class="row" style="margin-top:14px;font-size:11.5px;color:var(--ink3)">
        <span>Q-Day model year <b class="mono" style="color:var(--ink2)">${H(h.q_day_year)}</b></span>
        <span>·</span><span><b class="mono" style="color:var(--ink2)">${NUM(h.asset_count)}</b> assets modelled</span>
      </div>`,
      { icon: I.hourglass, sub: "Modelled dollar exposure by risk tier",
        act: actBtn("Detail", "nav", { cls: "btn xs", data: { to: "hndl" } }) });
  }, "/hndl/dashboard");
}

/* --- high-impact command center extensions --- */
function missionOpenRemediation(r) {
  return !/merged|closed|resolved|rejected|done|complete/i.test(String(r?.status || ""));
}
function missionRiskScore(x) {
  const raw = x?.risk_score ?? x?.priority_score ?? x?.score ?? x?.cvss ?? x?.severity_score;
  const n = Number(raw);
  if (isFinite(n)) return clamp(n <= 1 ? n * 100 : n, 0, 100);
  const s = String(x?.risk_level || x?.severity || x?.criticality || x?.priority || x?.status || "").toLowerCase();
  if (/critical|omega|tier-?0|tier-?1|blocker|breach|expired/.test(s)) return 94;
  if (/high|tier-?2|urgent|degraded|at.?risk/.test(s)) return 76;
  if (/medium|moderate|warn|pending|drift/.test(s)) return 52;
  if (/low|safe|ok|ready|healthy|complete/.test(s)) return 20;
  return 34;
}
function missionRiskBucket(x) {
  const s = String(x?.risk_level || x?.severity || x?.criticality || x?.priority || x?.status || "").toLowerCase();
  if (/critical|omega|tier-?0|tier-?1|blocker|breach|expired/.test(s)) return "critical";
  if (/high|tier-?2|urgent|degraded|at.?risk/.test(s)) return "high";
  if (/medium|moderate|warn|pending|drift/.test(s)) return "medium";
  if (/low|safe|ok|ready|healthy|complete/.test(s)) return "low";
  const r = missionRiskScore(x);
  return r >= 85 ? "critical" : r >= 65 ? "high" : r >= 40 ? "medium" : r > 0 ? "low" : "unknown";
}
function readinessFailures(d) {
  if (!d) return [];
  let checks = rows(d, "checks", "items", "results");
  if (!checks.length && isObj(d.checks)) {
    checks = Object.entries(d.checks).map(([id, v]) => isObj(v) ? { id, ...v } : { id, status: v });
  }
  if (!checks.length && isObj(d)) {
    checks = Object.entries(d)
      .filter(([, v]) => isObj(v) && ("status" in v || "ok" in v || "passed" in v))
      .map(([id, v]) => ({ id, ...v }));
  }
  return checks.filter(c => {
    const st = String(c.status || c.state || (c.ok === true || c.passed === true ? "ok" : c.ok === false || c.passed === false ? "failed" : "")).toLowerCase();
    return st && !/(ok|pass|passed|ready|healthy|success|enabled|configured)/.test(st);
  });
}
function missionCommandStrip(ctx) {
  const { W, O, A, V, HN, B, assets, repos, rems, fixes, readiness } = ctx;
  const open = (rems || []).filter(missionOpenRemediation).length;
  const blockers = (S.warns || []).length + readinessFailures(readiness).length;
  const progress = V?.snapshot?.progress_pct ?? A?.cryptoflex_score ?? null;
  const exposure = HN?.total_exposure_usd ? USD(HN.total_exposure_usd) : `${NUM((fixes || []).length)} prioritized fixes`;
  const weather = W?.state || B?.risk_tier || O?.health || "monitoring";
  return `<div class="missionBoard">
    <div class="missionNarrative">
      <small>Mission objective</small>
      <h3>Your next decision.</h3>
      <p>One operating loop: discover weak cryptography, map blast radius, explain board risk, and drive fixes to closure.</p>
      <div class="row" style="margin-top:12px">
        ${actBtn("Ask CipherLens", "openCopilot", { cls: "btn sm pri", icon: I.zap, data: { q: "What should I do next to make this deployment production-ready and market-ready?" } })}
        ${actBtn("Open Quantum Airlock", "nav", { cls: "btn sm", icon: I.lock, data: { to: "airlock" } })}
        ${actBtn("Start scan", "nav", { cls: "btn sm ghost", data: { to: "scans" } })}
      </div>
    </div>
    <div class="missionDeck">
      <div class="line"><small>Risk weather</small><b>${H(TITLE(weather))}</b><span>${NUM(assets?.length || 0)} assets, ${NUM(repos?.length || 0)} repos, ${NUM(open)} open remediations</span></div>
      <div class="line"><small>HNDL exposure</small><b>${H(exposure)}</b><span>${HN ? `${NUM(HN.asset_count || 0)} modeled assets at harvest-now-decrypt-later risk` : "Run scans to quantify durable-data exposure"}</span></div>
      <div class="line"><small>Workspace advisories</small><b>${NUM(blockers)}</b><span>${blockers ? "Review workspace checks; the platform launch gate provides the deployment verdict" : (progress == null ? "Migration progress: not enough data yet — run a scan" : `Migration progress ${PCT(progress, 0)}`)}</span></div>
    </div>
  </div>`;
}
function missionPulsePanel(ctx) {
  const source = ctx.sources || {};
  const rems = (ctx.rems || []).filter(missionOpenRemediation);
  const ci = ctx.cicdScans || [];
  const passing = ci.filter(x => /^(pass|passed|ok|success|succeeded)$/i.test(String(x.result || x.status || ""))).length;
  const metrics = [
    ["Inventory", source.assets ? NUM(ctx.assets.length) : "—", source.assets ? "assets in the current inventory" : "Inventory source unavailable"],
    ["Open remediations", source.remediations ? NUM(rems.length) : "—", source.remediations ? "tracked items awaiting closure" : "Remediation source unavailable"],
    /* $0 across zero modelled assets is not a finding; it reads as one. */
    ["Modeled exposure", (ctx.HN && Number(ctx.HN.measured_asset_count ?? ctx.HN.asset_count) > 0) ? USD(ctx.HN.total_exposure_usd) : "—",
      !ctx.HN ? "Exposure model unavailable"
        : Number(ctx.HN.measured_asset_count ?? ctx.HN.asset_count) > 0 ? `Model, not a measurement: ${NUM(ctx.HN.asset_count)} assets, each: a fixed yearly data value for its port's service × criticality × years already recordable (at most 5) × a planning probability that its algorithm is broken. Inputs per asset: HNDL Exposure.`
        : "Not enough data yet — run a scan", "modelled"],
    /* Reads "—" and "Not enough data yet" on an empty workspace: an unscored
       estate must never appear on the Overview as a percentage. */
    ["Crypto-agility",
      (ctx.A && ctx.A.cryptoflex_score != null) ? PCT(ctx.A.cryptoflex_score, 0) : "—",
      !ctx.A ? "Agility model unavailable"
        : ctx.A.cryptoflex_score == null ? "Not enough data yet — run a scan"
        : `${ctx.A.classification || "agility score"}: a weighted score over scanned evidence (TLS versions, provider, key types); dimensions and weights in the CryptoFlex card.`, "modelled"],
    ["Pipeline checks", source.cicd ? (ci.length ? `${NUM(passing)}/${NUM(ci.length)}` : "No runs") : "—", source.cicd ? (ci.length ? "recorded checks passing" : "No pipeline scans recorded") : "Pipeline source unavailable"],
  ];
  // Modelled figures (money, scores) show only at expert depth, with their basis beside them.
  return `<div class="metricRiver overviewMetrics">${metrics.map(([label, value, detail, kind]) =>
    `<div class="metricRow${kind ? " " + kind : ""}"><small>${H(label)}</small><b>${H(String(value))}</b><p>${H(detail)}</p></div>`).join("")}</div>`;
}
function strategicCapabilityPanel(ctx) {
  const canaryHits = (ctx.canaries || []).filter(x => x.hit_count || x.triggered).length;
  const ciTotal = (ctx.cicdScans || []).length;
  const iotTotal = Number(ctx.mobileStats?.total_scans ?? 0);
  const regimes = (ctx.regulatory || []).length;
  const controls = (ctx.compliance || []).length;
  const lanes = [
    {
      icon: I.bird, color: "var(--warn)", title: "Harvest-now-decrypt-later honeypot network",
      status: `${NUM((ctx.canaries || []).length || ctx.E?.canary?.total || 0)} armed`,
      detail: `${NUM(canaryHits || ctx.E?.canary?.triggered_30d || 0)} triggered`,
      body: "Deploy cryptographic canary tokens into files, APIs and customer data paths. If stolen data is decrypted later, the token phones home and creates evidence.",
      cap: "honeypot", run: "Deploy token", to: "canaries", q: "Design a harvest-now-decrypt-later honeypot network for this product. Include token placement, alerts and customer value.",
    },
    {
      icon: I.zap, color: "var(--brand)", title: "Automated cryptographic agility middleware",
      status: ctx.A?.cryptoflex_score == null ? "—" : PCT(ctx.A.cryptoflex_score, 0),
      detail: ctx.A?.cryptoflex_score == null ? "CryptoFlex score — not enough data yet" : "CryptoFlex score",
      body: "A reverse-proxy and transparent sidecar package that wraps selected inbound/outbound traffic in quantum-safe tunnels with zero application code changes after routing or injection.",
      cap: "middleware", run: "Build CAM", to: "integrations", q: "Specify the automated CAM/API transparent proxy and how it reroutes traffic safely without application code changes.",
    },
    {
      icon: I.bell, color: "var(--bad)", title: "CI/CD quantum vulnerability buzzer engine",
      status: ciTotal ? `${NUM(ciTotal)} scans` : "idle",
      detail: "merge protection",
      body: "Pull requests buzz when they add RSA/ECDH, pinned classical certificates, weak TLS policy, or missing post-quantum migration metadata.",
      cap: "cicd", run: "Buzz diff", to: "integrations", q: "Create the product spec for a CI/CD quantum vulnerability buzzer engine that blocks risky merges.",
    },
    {
      icon: I.lock, color: "var(--accent)", title: "Zero-knowledge firmware provenance for IoT and edge",
      status: `${NUM(iotTotal)} scans`,
      detail: `${NUM((ctx.zkProofs || []).length)} proofs`,
      body: "Scan firmware and edge packages for embedded crypto, then issue privacy-preserving provenance proofs customers can verify without seeing the inventory.",
      cap: "firmware", run: "Scan proof", to: "scanners", q: "Define zero-knowledge firmware provenance for IoT and edge devices using the current scanner and proof features.",
    },
    {
      icon: I.scale, color: "var(--ok)", title: "Automated compliance ledger for cross-border post-quantum mandates",
      status: `${NUM(regimes)} regimes`,
      detail: `${NUM(controls)} controls`,
      body: "A tamper-evident ledger of policies, scans, exemptions, evidence packs and filings mapped to NIST, CNSA and regional post-quantum mandates.",
      cap: "ledger", run: "Build ledger", to: "governance", q: "Design the automated compliance ledger for cross-border post-quantum mandates and explain what evidence it should store.",
    },
    {
      icon: I.radar, color: "var(--accent)", title: "Autonomous predictive security mesh",
      status: "truth audited",
      detail: "no silent sample claims",
      body: "Truth-audited eBPF packages, HSM/KMS drift enforcement, crypto-anomaly SIEM feed, evidence-based contagion, Q-Day modeling, PR plans, compliance proof, and insurance proof-of-agility.",
      cap: "mesh", run: "Open mesh", to: "api", q: "Explain how the autonomous predictive security mesh works and where it still needs customer-controlled deployment.",
    },
  ];
  return `<div class="capabilityTheater">${lanes.map(x => `<div class="capabilityLane" style="--cap:${x.color}">
    <div class="capabilityGlyph">${x.icon}</div>
    <div><small>${H(x.detail)}</small><h3>${H(x.title)}</h3><p>${H(x.body)}</p></div>
    <div class="capabilityMeta"><span class="big">${H(x.status)}</span>${actBtn(x.run, "capRun", { cls: "btn xs pri", data: { cap: x.cap } })}${actBtn("Open", "nav", { cls: "btn xs ghost", data: { to: x.to } })}${actBtn("Ask", "openCopilot", { cls: "btn xs", icon: I.zap, data: { q: x.q } })}</div>
  </div>`).join("")}</div>`;
}
/* Measured evidence signals.
 *
 * This was a radar. A radar needs a lot of dimensions before its shape means
 * anything, and this panel usually has three or four — so it drew a triangle on
 * a spider web and buried the one number anyone wanted. Bars sorted by pressure
 * show the same measurements, in order, with the value on the page. */
/* Evidence pressure radar.
 *
 * Kept as a radar, rebuilt so it reads as an instrument rather than a toy:
 * polygonal grid instead of circles, hairline axes, an unfilled outline, square
 * vertex marks toned by the value they sit at, and the measured number printed
 * beside every axis. A radar with three or four dimensions cannot carry meaning
 * in its shape alone, so the numbers are on the page too. */
function radarChart(points) {
  const list = (points || []).slice(0, 7).map(p => ({ k: String(p.k), v: clamp(Number(p.v) || 0, 0, 100) }));
  if (list.length < 3) return emptyBox("Not enough real dimensions to draw the radar.", I.radar);
  const w = 460, hgt = 300, cx = 230, cy = 148, maxR = 96;
  const at = (i, val = 100, r = maxR) => {
    const a = -Math.PI / 2 + (i / list.length) * Math.PI * 2;
    const d = r * clamp(Number(val) || 0, 0, 100) / 100;
    return { x: cx + Math.cos(a) * d, y: cy + Math.sin(a) * d, a };
  };
  const ringAt = frac => list.map((_, i) => {
    const q = at(i, 100, maxR * frac);
    return `${q.x.toFixed(1)},${q.y.toFixed(1)}`;
  }).join(" ");
  const shape = list.map((p, i) => {
    const q = at(i, p.v);
    return `${q.x.toFixed(1)},${q.y.toFixed(1)}`;
  }).join(" ");

  const peak = list.reduce((m, p) => Math.max(m, p.v), 0);
  // Motion is measured, not decorative: below the threshold the instrument is
  // completely still, so a calm estate never animates urgency it has not found.
  const BREATHE_AT = 70;
  const live = peak >= BREATHE_AT ? " live" : "";

  return c3dWrap("radar", { pts: list }, `<div class="radarBox"><svg class="radarSvg" viewBox="0 0 ${w} ${hgt}" role="img"
      aria-label="Evidence pressure radar: ${H(list.map(p => `${p.k} ${Math.round(p.v)}`).join(", "))}">
    ${[.25, .5, .75, 1].map(f =>
      `<polygon class="radarRing${f === 1 ? " outer" : ""}" points="${ringAt(f)}"/>`).join("")}
    ${list.map((_, i) => {
      const e = at(i, 100);
      return `<line class="radarAxis" x1="${cx}" y1="${cy}" x2="${e.x.toFixed(1)}" y2="${e.y.toFixed(1)}"/>`;
    }).join("")}
    ${[25, 50, 75, 100].map(t => {
      const q = at(0, t);
      return `<text class="radarTick" x="${(q.x + 5).toFixed(1)}" y="${(q.y + 3).toFixed(1)}">${t}</text>`;
    }).join("")}
    <polygon class="radarShape${live}" points="${shape}"/>
    ${list.map((p, i) => {
      const q = at(i, p.v);
      return `<rect class="radarPt" x="${(q.x - 3).toFixed(1)}" y="${(q.y - 3).toFixed(1)}" width="6" height="6"
        fill="${graphRiskTone(p.v)}"><title>${H(p.k)}: ${NUM(Math.round(p.v))} of 100</title></rect>`;
    }).join("")}
    ${list.map((p, i) => {
      const l = at(i, 100, maxR + 20);
      const cos = Math.cos(l.a);
      const anchor = cos > .28 ? "start" : cos < -.28 ? "end" : "middle";
      return `<text class="radarLabel" x="${l.x.toFixed(1)}" y="${l.y.toFixed(1)}" text-anchor="${anchor}"
        dominant-baseline="middle">${H(p.k)} <tspan class="radarValue">${NUM(Math.round(p.v))}</tspan></text>`;
    }).join("")}
  </svg></div>`);
}
function evidenceTelemetrySignals(ctx) {
  const { W, O, A, HN, B, rems, fixes, K, assets } = ctx || {};
  const pts = [], facts = [], missing = [];
  const add = (k, v, fact) => {
    const n = Number(v);
    if (!isFinite(n)) return;
    pts.push({ k, v: clamp(n, 0, 100) });
    if (fact) facts.push(fact);
  };

  const hndlAssets = Number(HN?.asset_count || 0);
  const tiers = HN?.risk_tier_counts || {};
  if (hndlAssets > 0) {
    const hot = Number(tiers.critical || tiers.omega || 0) + Number(tiers.high || 0);
    add("HNDL", (hot / hndlAssets) * 100, `${NUM(hndlAssets)} HNDL-scored assets`);
  } else {
    missing.push("Run a TLS scan to score HNDL exposure.");
  }

  const boardCritical = Number(W?.summary?.critical_signals_total || 0);
  const boardHigh = Number(W?.summary?.high_signals_total || 0);
  const obsAlerts = Number(O?.unacknowledged_alerts ?? O?.active_alerts ?? 0);
  const hasBoardEvidence = !!W?.summary && (hndlAssets > 0 || (assets || []).length > 0 || boardCritical || boardHigh || obsAlerts);
  if (hasBoardEvidence) {
    add("Board", boardCritical * 34 + boardHigh * 18 + obsAlerts * 8, `${NUM(boardCritical + boardHigh + obsAlerts)} board/observatory signals`);
  } else {
    missing.push("Board pressure needs asset, compliance, or observatory evidence.");
  }

  const openRems = (rems || []).filter(missionOpenRemediation).length;
  const fixCount = (fixes || []).length;
  const hasDebtEvidence = Array.isArray(rems) && Array.isArray(fixes) && (hndlAssets > 0 || (assets || []).length > 0 || openRems || fixCount);
  if (hasDebtEvidence) {
    add("Debt", openRems * 9 + fixCount * 11, `${NUM(openRems)} open remediations, ${NUM(fixCount)} queued fixes`);
  } else {
    missing.push("Remediation pressure needs scan-backed findings or fixes.");
  }

  const agilityScoreRaw = A?.cryptoflex_score ?? B?.crypto_agility_score;
  const agilityScore = Number(agilityScoreRaw);
  const agilityAssets = Number(A?.dimension_details?.hndl_exposure?.total_assets || 0);
  const uniqueAlgos = Number(A?.dimension_details?.algorithm_diversity?.unique_algorithms || 0);
  if (!UNSET(agilityScoreRaw) && isFinite(agilityScore) && (agilityAssets > 0 || uniqueAlgos > 0 || hndlAssets > 0)) {
    add("Agility gap", 100 - agilityScore, `${PCT(agilityScore, 0)} crypto-agility score`);
  } else {
    missing.push("Agility gap needs real scan-backed crypto inventory.");
  }

  const runtimeSignals = Number(K?.critical_findings_24h || 0) + Number(K?.hndl_alerts_24h || 0) + Number(K?.canary_trips_24h || 0) + Number(K?.runtime_proofs_24h || 0);
  if (Number(K?.evidence_event_count || 0) > 0 || runtimeSignals > 0) {
    add("Runtime", runtimeSignals * 18, `${NUM(K?.evidence_event_count || runtimeSignals)} telemetry evidence events`);
  } else {
    missing.push("Runtime pressure needs telemetry events, canary hits, or Airlock proofs.");
  }

  return { pts, facts, missing };
}
function evidenceTelemetryCard(ctx) {
  const { pts, facts, missing } = evidenceTelemetrySignals(ctx);
  if (pts.length < 3) {
    return card("Evidence telemetry", `
      ${emptyBox("Not enough real telemetry yet. Run scans, connect Airlock, or record canary hits before this panel can measure pressure.", I.radar, "Waiting for evidence")}
      <div class="banner info" style="margin-top:12px">${I.info}<div><b>No synthetic fallback values</b>
      <span class="bx">Missing: ${H(missing.slice(0, 3).join(" "))}</span></div></div>`,
      { icon: I.radar, sub: "Real evidence only - no decorative sweep" });
  }
  const max = pts.reduce((a, b) => b.v > a.v ? b : a, pts[0]);
  const src = facts.slice(0, 5).map(x => `<span class="pill info">${H(x)}</span>`).join("");
  return card("Evidence telemetry", `
    ${radarChart(pts)}
    <div class="banner ${max.v >= 70 ? "bad" : max.v >= 45 ? "warn" : "info"}">${I.radar}
      <div><b>${H(max.k)} is the strongest measured pressure signal</b>
      <span class="bx">Every signal is computed only from real scans, telemetry events, canary hits, alerts and Airlock proof records.</span></div></div>
    <div class="chipRow" style="margin-top:12px">${src}</div>`,
    { icon: I.radar, sub: `${NUM(pts.length)} measured signals - no synthetic fallbacks` });
}

function missionRiskMapCard(assets, repos, rems, fixes, scans) {
  const nodes = [], edges = [], seen = new Set();
  const addNode = (id, label, type, risk = 0) => {
    if (!id || seen.has(id)) return;
    seen.add(id);
    nodes.push({ id, label: label || id, type, risk_score: risk });
  };
  const addEdge = (source, target) => { if (source && target) edges.push({ source, target }); };
  (assets || []).slice(0, 22).forEach(a => {
    const key = String(a.asset_key || a.host || a.name || a.id || "").trim();
    if (!key) return;
    addNode("asset:" + key, key, "asset", missionRiskScore(a));
    const repo = a.repository_name || a.repository || a.repo || a.repo_name;
    if (repo) {
      addNode("repo:" + repo, repo, "repository", 30);
      addEdge("repo:" + repo, "asset:" + key);
    }
  });
  (repos || []).slice(0, 10).forEach(r => addNode("repo:" + (r.full_name || r.name || r.id), r.full_name || r.name || r.id, "repository", 28));
  (rems || []).slice(0, 14).forEach(r => {
    const id = String(r.id || r.remediation_id || r.title || r.asset_key || "").trim();
    if (!id) return;
    addNode("rem:" + id, String(r.summary || r.title || id).slice(0, 44), "remediation", missionRiskScore(r));
    if (r.asset_key) addEdge("asset:" + r.asset_key, "rem:" + id);
    const repo = r.repository_name || r.repository || r.repo_name;
    if (repo) addEdge("repo:" + repo, "rem:" + id);
  });
  (fixes || []).slice(0, 10).forEach((f, i) => {
    const key = f.asset_key || f.host || f.target || `fix-${i + 1}`;
    addNode("fix:" + key, String(f.title || f.pq_recommendation || f.recommendation || key).slice(0, 42), "next fix", missionRiskScore(f));
    if (f.asset_key || f.host || f.target) addEdge("asset:" + key, "fix:" + key);
  });
  (scans || []).slice(0, 4).forEach(s => {
    const id = s.id || s.scan_id;
    if (!id) return;
    addNode("scan:" + id, `scan ${String(id).slice(0, 8)}`, "scan", missionRiskScore(s));
  });
  const buckets = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  [...(assets || []), ...(rems || []), ...(fixes || [])].forEach(x => { buckets[missionRiskBucket(x)] = (buckets[missionRiskBucket(x)] || 0) + 1; });
  const mx = Math.max(1, ...Object.values(buckets).map(Number));
  const rail = `<div class="riskBands">${["critical", "high", "medium", "low", "unknown"].map(k => {
    const n = Number(buckets[k] || 0), col = SEV_COLOR[k] || "var(--ink2)";
    return `<div class="riskBand"><small>${H(TITLE(k))}</small><div class="bar"><i style="width:${(n / mx * 100).toFixed(1)}%;background:${col}"></i></div><b style="color:${col}">${NUM(n)}</b></div>`;
  }).join("")}</div>`;
  return card("Crypto risk map", `
    ${rail}
    <div style="height:12px"></div>
    ${forceGraph(nodes, edges, { h: 340 })}
    <div class="row" style="margin-top:12px">
      ${actBtn("Open blast radius", "nav", { cls: "btn xs ghost", data: { to: "graph" } })}
      ${actBtn("Explain map", "openCopilot", { cls: "btn xs", icon: I.zap, data: { q: "Explain the crypto risk map. Which nodes matter most and why?" } })}
    </div>`,
    // Motion that encodes data is only useful if the reader knows it does, so the
    // rule is stated rather than left to be inferred from watching.
    { icon: I.map, sub: `${NUM(nodes.length)} nodes and ${NUM(edges.length)} links from scans, assets, repos and fixes `
      + `- links in the accent colour carry the highest risk scores; the map is redrawn from new data every ${MISSION_LIVE_MS / 1000}s` });
}
function evidenceTimelineCard(scans, rems, readiness) {
  const events = [];
  const add = (at, title, detail, cls = "done") => {
    const t = at ? new Date(at).getTime() : Date.now();
    events.push({ t: isFinite(t) ? t : 0, at, title, detail, cls });
  };
  (scans || []).slice(0, 5).forEach(s => add(s.created_at || s.started_at || s.updated_at,
    `Scan ${String(s.id || s.scan_id || "").slice(0, 8) || "completed"}`,
    `${TITLE(s.status || s.job_state || "recorded")} - ${String(s.target || s.host || s.targets || "").slice(0, 80)}`));
  (rems || []).slice(0, 5).forEach(r => add(r.updated_at || r.created_at,
    `Remediation ${String(r.id || r.remediation_id || "").slice(0, 8) || "tracked"}`,
    `${TITLE(r.status || "open")} - ${String(r.summary || r.title || r.asset_key || "").slice(0, 90)}`));
  const failed = readinessFailures(readiness);
  if (failed.length) add(new Date().toISOString(), `${failed.length} readiness blocker${failed.length === 1 ? "" : "s"}`,
    failed.slice(0, 3).map(x => x.id || x.name || x.check || x.status).join(", "), "now");
  events.sort((a, b) => b.t - a.t);
  return card("Evidence timeline", events.length ? `<div class="tl">${events.slice(0, 9).map(e => `
    <div class="tli ${e.cls}">
      <div class="ty">${H(e.at ? AGO(e.at) : "now")}</div>
      <div class="te"><b>${H(e.title)}</b><br><span style="color:var(--ink3)">${H(e.detail || "")}</span></div>
    </div>`).join("")}</div>` : emptyBox("No evidence events yet. Run a scan or generate remediations to build the audit trail.", I.clock),
    { icon: I.clock, sub: "Recent proof points for audits, boards and launch reviews" });
}
function nextBestActionsCard(fixes, rems, readiness) {
  const failed = readinessFailures(readiness);
  let actions = (fixes || []).slice(0, 5).map((f, i) => ({
    title: f.pq_recommendation || f.recommendation || f.action || f.title || `Fix ${f.asset_key || f.host || `#${i + 1}`}`,
    detail: `${f.asset_key || f.host || f.target || "asset"} - ${TITLE(f.risk_level || f.priority || f.severity || "priority")} - score ${NUM(missionRiskScore(f), 0)}`,
    to: "remediation",
    q: `Explain the highest impact fix for ${f.asset_key || f.host || f.target || "this asset"} and give an implementation plan.`,
  }));
  if (!actions.length) actions = (rems || []).filter(missionOpenRemediation).slice(0, 5).map(r => ({
    title: r.summary || r.title || r.suggested_fix || `Remediate ${r.asset_key || "asset"}`,
    detail: `${r.asset_key || r.repository_name || "queue"} - ${TITLE(r.status || "open")}`,
    to: "remediation",
    q: `Turn remediation ${r.id || r.remediation_id || r.asset_key || ""} into a step-by-step owner plan.`,
  }));
  if (!actions.length && failed.length) actions = failed.slice(0, 5).map(f => ({
    title: `Resolve ${TITLE(f.id || f.name || f.check || "readiness check")}`,
    detail: f.reason || f.message || f.detail || f.status || "Production readiness check is not passing.",
    to: "admin",
    q: `Explain how to resolve this production readiness blocker: ${f.id || f.name || f.check || JSON.stringify(f).slice(0, 140)}.`,
  }));
  if (!actions.length) actions = [
    { title: "Run an external TLS scan", detail: "Populate evidence, assets and findings before launch.", to: "scans", q: "What targets should I scan first for a production launch review?" },
    { title: "Connect source repositories", detail: "Map crypto findings to owners, repos and remediation pull requests.", to: "integrations", q: "How should I set up repository integrations so findings map to owners and pull requests?" },
    { title: "Review launch readiness", detail: "Check auth, secrets, CSP, CORS, backups and deployment health.", to: "admin", q: "Give me a production readiness checklist for this platform." },
  ];
  return card("Guided next actions", `<div class="stack">${actions.slice(0, 5).map((a, i) => `
    <div class="nextAction">
      <div class="rank">${i + 1}</div>
      <div><b>${H(String(a.title).slice(0, 150))}</b><p>${H(String(a.detail || "").slice(0, 190))}</p></div>
      <div class="row tight" style="justify-content:flex-end">
        ${a.to ? actBtn("Open", "nav", { cls: "btn xs ghost", data: { to: a.to } }) : ""}
        ${actBtn("Ask", "openCopilot", { cls: "btn xs", icon: I.zap, data: { q: a.q } })}
      </div>
    </div>`).join("")}</div>`,
    { icon: I.zap, sub: "Prioritized actions designed to move risk, not just show data" });
}
function executiveStoryFrames(ctx) {
  const { W, A, V, HN, rems, fixes, readiness } = ctx || {};
  const open = (rems || []).filter(missionOpenRemediation).length;
  const blockers = (S.warns || []).length + readinessFailures(readiness).length;
  return [
    ["1. Threat", weatherHeadline(W || { state: "monitoring", summary: {} }), `${TITLE(W?.state || "monitoring")} risk weather with ${NUM(W?.summary?.critical_signals_total || 0)} critical board signals.`],
    ["2. Exposure",
      (HN && Number(HN.measured_asset_count ?? HN.asset_count) > 0) ? `${USD(HN.total_exposure_usd)} modeled HNDL exposure` : "Exposure model needs scan data",
      (HN && Number(HN.measured_asset_count ?? HN.asset_count) > 0) ? `${NUM(HN.asset_count)} assets are represented in HNDL modeling.`
        : "Run scans and inventory sync to quantify durable-data risk."],
    ["3. Migration",
      (() => { const p = V?.snapshot?.progress_pct ?? A?.cryptoflex_score;
               return UNSET(p) ? "No readiness signal yet" : `${PCT(p, 0)} readiness signal`; })(),
      `${NUM(open)} open remediations and ${NUM((fixes || []).length)} next-best fixes are queued.`],
    ["4. Launch", blockers ? `${NUM(blockers)} blockers remain` : "No visible blockers", blockers ? "Resolve security advisories and readiness failures before go-live." : "Proceed to deployment validation and customer proof package."],
    ["5. Moat", "Five differentiated product engines", "HNDL honeypots, agility middleware, CI/CD buzzer, ZK firmware provenance, and cross-border compliance ledger make this more than a traditional scanner."],
  ];
}
function buildExecutiveStory(ctx) {
  const f = executiveStoryFrames(ctx);
  return `Executive story for Morrow

${f.map(x => `${x[0]}: ${x[1]}
${x[2]}`).join("\n\n")}

Decision needed:
Approve the next remediation wave, keep production launch blocked until readiness checks pass, and use the capability layer as the market narrative: HNDL honeypots, CAM/API transparent proxy, CI/CD buzzer, ZK firmware provenance, and cross-border compliance ledger.`;
}
function executiveStoryCard(ctx) {
  const frames = executiveStoryFrames(ctx);
  return card("Board-ready story", `
    <div class="storyFrames">${frames.map(f => `<div class="storyFrame"><small>${H(f[0])}</small><div><b>${H(f[1])}</b><p>${H(f[2])}</p></div></div>`).join("")}</div>
    <div class="row" style="margin-top:14px">
      ${actBtn("Present story", "execStory", { cls: "btn sm pri", icon: I.briefcase })}
      ${actBtn("Ask for investor pitch", "openCopilot", { cls: "btn sm ghost", icon: I.zap, data: { q: "Turn this dashboard into a concise investor/customer pitch. Include differentiation versus traditional scanners." } })}
    </div>`,
    { icon: I.briefcase, sub: "Turns technical findings into a board/customer narrative" });
}
ACTIONS.execStory = () => {
  const script = buildExecutiveStory(S.lastMissionContext || {});
  drawer("Executive story mode", "Board/customer narrative generated from current dashboard data", `
    <div class="banner info" style="margin-bottom:14px">${I.briefcase}<div><b>Use this as a concise talk track</b>
      <span class="bx">It is grounded in currently loaded dashboard data. Validate numbers before external use.</span></div></div>
    <pre class="out" style="--pmax:60vh">${H(script)}</pre>
    <div class="row" style="margin-top:12px">
      <button class="btn sm pri" data-copy="${H(script)}">${I.dl}Copy script</button>
      ${actBtn("Ask CipherLens to sharpen it", "openCopilot", { cls: "btn sm ghost", icon: I.zap, data: { q: "Improve this executive story for our board, using only the evidence in this workspace." } })}
    </div>`);
  $("#overlay .drawer")?.classList.add("copilotDrawer");
};
function copilotContext() {
  const c = S.lastMissionContext || {};
  const payload = {
    route: S.route || "overview",
    org: S.org || "default",
    /* No actor identity and no advisory text: the signed-in user's id or email is not
     * needed to answer a posture question, and advisory strings are free text from
     * anywhere in the UI. Only the role and a count go to the model. */
    role: S.role || "",
    scan_id: S.scan?.id || "",
    advisory_count: (S.warns || []).length,
    overview: {
      assets: c.assets?.length || 0,
      repositories: c.repos?.length || 0,
      open_remediations: (c.rems || []).filter(missionOpenRemediation).length,
      prioritized_fixes: c.fixes?.length || 0,
      board_weather: c.W?.state || "",
      crypto_agility_score: c.A?.cryptoflex_score,
      migration_progress_pct: c.V?.snapshot?.progress_pct,
      hndl_exposure_usd: c.HN?.total_exposure_usd,
      hndl_canaries: c.canaries?.length || 0,
      cicd_gate_scans: c.cicdScans?.length || 0,
      iot_firmware_scans: c.mobileStats?.total_scans || 0,
      zk_proofs: c.zkProofs?.length || 0,
      cross_border_regimes: c.regulatory?.length || 0,
      compliance_controls: c.compliance?.length || 0,
      readiness_failures: readinessFailures(c.readiness).map(x => x.id || x.name || x.check || x.status).slice(0, 8),
    },
  };
  return "Dashboard context: " + JSON.stringify(payload).slice(0, 1500);
}
function copilotLogHtml() {
  if (!(S.copilotHistory || []).length) {
    return `<div class="banner info">${I.info}<div><b>Ask for decisions, not trivia</b>
      <span class="bx">Good prompts: what blocks go-live, what should I fix first, how do I pitch this to buyers?</span></div></div>`;
  }
  return S.copilotHistory.map(m => `<div class="chatBubble ${m.role === "user" ? "user" : "bot"}">${H(m.content)}</div>`).join("");
}
function openCopilot(seed = "") {
  drawer("CipherLens", "Contextual advisor for launch, remediation and executive decisions", `
    <div class="promptGrid">
      <button class="promptBtn" data-act="copilotPrompt" data-q="What are the exact blockers before this can go live?">Go-live blockers</button>
      <button class="promptBtn" data-act="copilotPrompt" data-q="What should I fix first to reduce the most quantum risk?">Next best fix</button>
      <button class="promptBtn" data-act="copilotPrompt" data-q="Explain this product in a way that beats traditional scanners.">Differentiation pitch</button>
      <button class="promptBtn" data-act="copilotPrompt" data-q="Create a 7-day production launch plan with owners and validation steps.">7-day launch plan</button>
    </div>
    <div class="chatLog" id="copilotLog">${copilotLogHtml()}</div>
    <div class="row" style="margin-top:12px">
      <input class="inp" id="copilotIn" data-autofocus placeholder="Ask about launch, risk, fixes or strategy..." value="${H(seed)}" style="flex:1;min-width:180px">
      ${actBtn("Send", "copilotSend", { cls: "btn pri", icon: I.zap })}
    </div>`);
  $("#overlay .drawer")?.classList.add("copilotDrawer");
  const input = $("#copilotIn");
  if (input) input.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); ACTIONS.copilotSend(); } };
}
ACTIONS.openCopilot = (b, seed) => openCopilot(seed || b?.dataset?.q || "");
ACTIONS.copilotPrompt = async (b) => {
  const input = $("#copilotIn");
  if (input) input.value = b.dataset.q || "";
  await ACTIONS.copilotSend();
};
ACTIONS.copilotSend = async () => {
  const input = $("#copilotIn"), log = $("#copilotLog");
  const q = String(input?.value || "").trim();
  if (!q || !log) return;
  if (input) input.value = "";
  S.copilotHistory.push({ role: "user", content: q });
  log.insertAdjacentHTML("beforeend", `<div class="chatBubble user">${H(q)}</div>`);
  const id = "cp" + Date.now();
  log.insertAdjacentHTML("beforeend", `<div id="${id}" class="sk" style="height:58px;max-width:88%;border-radius:0"></div>`);
  log.scrollTop = log.scrollHeight;
  const history = S.copilotHistory.slice(-8).map(m => ({ role: m.role, content: String(m.content).slice(0, 700) }));
  const message = `${copilotContext()}\n\nUser request: ${q}`.slice(0, 1900);
  /* /agent/chat answers with built-in guidance (notice set, ai_configured false) when the server has no AI
   * provider. If the AI call itself fails or returns only an error, fall back to the rule-based
   * /assistant/chat so the user still gets an answer, with a short note saying why. */
  let r = await safe("/agent/chat", { method: "POST", body: { message, question: q, history }, timeout: 60000 });
  let note = r.ok ? String(r.data?.notice || "") : "";
  /* Say which model produced the answer. answered_by comes from the provider layer, so
   * this is what actually replied -- not what is configured. Never claim a model when
   * the built-in rules answered. */
  let by = r.ok && isObj(r.data?.answered_by) ? r.data.answered_by : null;
  const aiEmpty = r.ok && !String(r.data?.reply || "").trim();
  if (!r.ok || aiEmpty) {
    const why = r.ok ? String(r.data?.error || "the AI returned no answer") : r.err;
    const fb = await safe("/assistant/chat", { method: "POST", body: { message: q, history, context: { route: S.route } }, timeout: 60000 });
    if (fb.ok) {
      r = fb;
      by = { provider: "builtin", model: "builtin-rules", network: false };
      note = fb.data?.ai_enabled === false || fb.data?.source === "rules"
        ? `Built-in guidance (AI unavailable: ${why}).` : `Answered by the assistant fallback (AI unavailable: ${why}).`;
    }
  }
  const byLine = by
    ? (by.network === false
        ? `Answered by the built-in rules in this workspace. No model was called.`
        : `Answered by ${by.provider}${by.model ? " / " + by.model : ""}${by.tools === false ? ", without tools" : ""}.`)
    : "";
  const node = $("#" + id);
  const text = r.ok ? (r.data.reply || r.data.answer || r.data.response || r.data.message || r.data.error
    || (typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 2))) : `CipherLens unavailable: ${r.err}`;
  S.copilotHistory.push({ role: "assistant", content: text });
  if (node) {
    const evidence = r.ok && isObj(r.data?.evidence) && Object.keys(r.data.evidence).length
      ? `<details style="margin-top:10px"><summary style="cursor:pointer;color:var(--brand)">Evidence</summary><pre class="out" style="--pmax:220px;margin-top:8px">${H(JSON.stringify(r.data.evidence, null, 2))}</pre></details>` : "";
    node.className = `chatBubble bot${r.ok ? "" : " bad"}`;
    node.style.cssText = "";
    const foot = [byLine, note].filter(Boolean).join(" ");
    node.innerHTML = `${H(text)}${evidence}${foot ? `<small class="copilotNote" style="display:block;margin-top:8px;opacity:.7;font-size:11px">${H(foot)}</small>` : ""}`;
  }
  log.scrollTop = log.scrollHeight;
};
function capResultDrawer(title, path, result) {
  const d = result?.data || result;
  const artifacts = isObj(d?.artifacts) ? d.artifacts : {};
  const bundle = isObj(d?.bundle) ? d.bundle : null;
  const safeRaw = isObj(d) ? { ...d } : d;
  if (isObj(safeRaw?.bundle) && safeRaw.bundle.content_base64) {
    safeRaw.bundle = { ...safeRaw.bundle, content_base64: `[omitted ${NUM(String(safeRaw.bundle.content_base64).length)} base64 chars]` };
  }
  const bundleHtml = bundle?.content_base64 ? card("One-step customer package", `
    <div class="banner ok">${I.dl}<div><b>${H(bundle.filename || "middleware-package.zip")}</b>
      <span class="bx">ZIP bundle with transparent sidecar, reverse proxy, iptables rollback, telemetry proof, Compose/Kubernetes manifests, and README.</span></div></div>
    <div class="kv" style="margin-top:12px"><dt>SHA-256</dt><dd><span class="mono">${H(bundle.sha256 || "")}</span></dd><dt>Size</dt><dd>${NUM(bundle.size_bytes || 0)} bytes</dd></div>`,
    { lift: false, icon: I.package || I.file, act: `<button class="btn xs pri" data-download-b64="${H(bundle.content_base64)}" data-filename="${H(bundle.filename || "middleware-package.zip")}" data-mime="${H(bundle.content_type || "application/zip")}">${I.dl}Download ZIP</button><button class="btn xs" data-copy="${H(bundle.sha256 || "")}">Copy SHA</button>` }) : "";
  drawer(title, path, `
    ${isObj(d) ? autoKV(d.profile || d, { skip: ["artifacts", "bundle"], limit: 18 }) : `<pre class="out">${H(String(d))}</pre>`}
    ${bundleHtml ? `<div style="height:14px"></div>${bundleHtml}` : ""}
    ${Object.keys(artifacts).length ? `<div style="height:14px"></div><div class="stack">${Object.entries(artifacts).map(([name, body]) => `
      ${card(name, `<pre class="out" style="--pmax:300px">${H(body)}</pre>`,
        { lift: false, icon: I.file, act: `<button class="btn xs" data-copy="${H(body)}">Copy</button>` })}`).join("")}</div>` : ""}
    ${isObj(safeRaw) ? `<div style="height:14px"></div>${card("Raw response", `<pre class="out" style="--pmax:300px">${H(JSON.stringify(safeRaw, null, 2))}</pre>`,
      { lift: false, icon: I.terminal, act: `<button class="btn xs" data-copy='${H(JSON.stringify(safeRaw))}'>Copy JSON</button>` })}` : ""}`);
  $("#overlay .drawer")?.classList.add("copilotDrawer");
}
async function rawBytesPost(path, filename, text) {
  const h = headers(false);
  h["x-filename"] = filename;
  const res = await fetch(S.base + path, { method: "POST", headers: h, body: text });
  const ct = res.headers.get("content-type") || "";
  const payload = ct.includes("json") ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) {
    const msg = isObj(payload) ? (payload.detail || payload.message || JSON.stringify(payload)) : String(payload || "");
    throw new Error(`${res.status} - ${msg}`);
  }
  return payload;
}
ACTIONS.capRun = async (b) => {
  const cap = b.dataset.cap;
  if (cap === "honeypot") {
    const r = await safe("/hndl-canary-tokens", { method: "POST", body: {
      label: "Overview HNDL honeypot token",
      scope: "strategic-capability-layer",
      metadata: { source: "overview", created_from: "capability_lane" },
    } });
    if (!r.ok) return err(r.err + " (requires operator/admin role)");
    capResultDrawer("HNDL honeypot token deployed", "/hndl-canary-tokens", r);
    return;
  }
  if (cap === "middleware") {
    return requestForm("Plan a transparent post-quantum proxy", "Describe the service to put behind a hybrid key-exchange sidecar.", [
      { name: "service", label: "Service name", mono: true },
      { name: "upstream", label: "Upstream host", mono: true },
      { name: "port", label: "Upstream port", type: "number" },
      { name: "listen", label: "Proxy listen port", type: "number", value: "15443" },
    ], v => safe("/crypto-mesh/middleware-plan", { method: "POST", body: {
      name: `${v.service}-pq-proxy`, emergency_algorithm: "X25519MLKEM768", deployment_mode: "transparent_sidecar", outbound_capture_port: 15001,
      services: [{ name: v.service, upstream_host: v.upstream, upstream_port: Number(v.port), listen_port: Number(v.listen) || 15443,
        gateway_host: `${v.service}-pq-gateway`, destination_cidr: "" }],
    } }).then(r => (r.ok ? capResultDrawer("Automated CAM/API transparent proxy", "/crypto-mesh/middleware-plan", r) : err(r.err))));
  }
  if (cap === "mesh") {
    const r = await safe("/autonomous-mesh/capability-truth");
    if (!r.ok) return err(r.err);
    capResultDrawer("Autonomous predictive security mesh", "/autonomous-mesh/capability-truth", r);
    return;
  }
  if (cap === "cicd") {
    return requestForm("Scan a diff for quantum-vulnerable crypto", "Paste a unified diff from a pull request.", [
      { name: "diff", label: "Diff", type: "textarea", mono: true, rows: 10, placeholder: "diff --git a/... b/..." },
    ], v => safe("/cicd-gate/scan-diff", { method: "POST", body: { diff_text: v.diff } })
      .then(r => (r.ok ? capResultDrawer("CI/CD quantum vulnerability buzzer", "/cicd-gate/scan-diff", r) : err(r.err + " (requires operator/admin role)"))));
  }
  if (cap === "firmware") {
    return requestForm("Scan a firmware image", "The file is uploaded to this workspace and scanned for classical and post-quantum crypto libraries.", [
      { name: "file", label: "Firmware image", type: "file" },
    ], v => rawBytesPost("/mobile-iot/scan", v.file.name, v.file)
      .then(data => capResultDrawer("IoT / edge firmware provenance scan", "/mobile-iot/scan", { data })));
  }
  if (cap === "ledger") {
    const r = await safe("/compliance-ledger/snapshot");
    if (!r.ok) return err(r.err);
    capResultDrawer("Cross-border post-quantum compliance ledger", "/compliance-ledger/snapshot", r);
  }
};

/* ==========================================================================
   VIEW: SCANS — TLS scanner
   ========================================================================== */
/* ==========================================================================
   VIEW: QUANTUM AIRLOCK - privacy boundary + trust proofs
   ========================================================================== */
VIEWS.airlock = async (host) => {
  const [arch, passport, redaction, ready, flight, onboard] = await all([
    "/airlock/architecture", "/trust-passport", "/sovereign-copilot/redaction-policy", "/airlock/enterprise-readiness", "/airlock/flight-recorder", "/airlock/onboarding-status",
  ]);
  const A = arch.ok ? arch.data : {};
  const P = passport.ok ? passport.data?.payload?.passport || {} : {};
  const boundary = A.boundary || {};
  const red = redaction.ok ? redaction.data : {};
  const R = ready.ok ? ready.data : {};
  const F = flight.ok ? flight.data : {};
  const O = onboard.ok ? onboard.data : {};
  const lanes = [
    { icon: I.lock, color: "var(--brand)", title: "Enterprise Airlock Agent", body: "Working Python agent package with HMAC submissions, offline spool, TLS metadata collector, firmware hash proof, systemd timer and Docker deployment.", status: boundary.default_mode || "read_only", act: "airlockAgent" },
    { icon: I.file, color: "var(--brand2)", title: "Signed Airlock Policy Pull", body: "Customer-side agent can pull a signed policy defining collectors, blocked exports, required hybrid TLS groups and submission endpoints.", status: "signed policy", act: "airlockPolicy" },
    { icon: I.shield, color: "var(--ok)", title: "Trust Passport", body: "Signed post-quantum readiness proof for an app, API, vendor or device. Shareable with customers, procurement, regulators and cyber insurers.", status: P.status || "ready", act: "airlockTrust" },
    { icon: I.radar, color: "var(--brand)", title: "Runtime post-quantum Flight Recorder", body: "Persists payload-blind handshake evidence from agents. Proves what TLS version, cipher and hybrid group were actually observed.", status: `${NUM(F.summary?.returned || 0)} proofs`, act: "airlockFlightSubmit" },
    { icon: I.map, color: "var(--warn)", title: "Autopilot Change Simulator", body: "Simulates middleware and kill-switch rollout before enforcement. Shows affected services, legacy clients and rollback plan.", status: "no change applied", act: "airlockSimulate" },
    { icon: I.git, color: "var(--accent)", title: "Signed Remediation PR Factory", body: "Creates review-only PR bundles with patch, CI gate, middleware route policy and SLSA-style provenance. No repository push required.", status: "signed bundle", act: "airlockPrFactory" },
    { icon: I.layers, color: "var(--accent)", title: "Privacy-Preserving CBOM", body: "Creates salted cryptographic component fingerprints. Raw proprietary component names stay inside the customer boundary by default.", status: "hash-only", act: "airlockCbom" },
    { icon: I.wrench, color: "var(--warn)", title: "Proof-Carrying Remediation", body: "Generates reviewable fix packages with signed policy, CI/CD gate, and middleware controls. Customer approves before anything changes.", status: "manual approval", act: "airlockRemediate" },
    { icon: I.bird, color: "var(--bad)", title: "HNDL Canary Mesh", body: "Deploy decoy cryptographic canaries that create evidence if harvested data is touched later. No real sensitive data is required.", status: "armed", act: "airlockCanary" },
    { icon: I.bug, color: "var(--brand2)", title: "Firmware Proof Without Upload", body: "Accepts firmware hash, findings and provenance only. The raw binary remains in the customer environment.", status: "hash proof", act: "airlockFirmware" },
    { icon: I.scale, color: "var(--ok)", title: "Compliance Credential", body: "Turns the post-quantum compliance ledger into a machine-verifiable credential that can be shared without exposing raw customer data.", status: "VC export", act: "airlockCompliance" },
    { icon: I.zap, color: "var(--bad)", title: "Crypto Kill Switch", body: "Generates signed OPA, CI/CD and middleware policy to rapidly block unsafe algorithms and require hybrid TLS groups.", status: "policy pack", act: "airlockKillSwitch" },
    { icon: I.radar, color: "var(--brand)", title: "Runtime Handshake Proof", body: "Creates a signed individual handshake proof without inspecting payloads. Useful for API demos and one-off evidence.", status: "payload blind", act: "airlockRuntime" },
    { icon: I.truck, color: "var(--accent)", title: "Vendor Trust Network", body: "Creates vendor trust credentials so suppliers can prove post-quantum readiness to customers through passports instead of PDFs.", status: "network ready", act: "airlockVendor" },
    { icon: I.briefcase, color: "var(--warn)", title: "CipherLens Airlock Wall", body: "Redacts secrets, source, payloads and large raw text before AI calls. The assistant works from summaries and signed evidence.", status: red.default_prompt_mode || "redacted", act: "airlockRedact" },
  ];
  host.innerHTML = `
    <div class="missionBoard">
      <div class="missionNarrative">
        <small>Category moat</small>
        <h3>Quantum Airlock: customer-boundary post-quantum trust infrastructure.</h3>
        <p>The platform should not need deep customer access to prove value. The Airlock keeps raw data inside the customer environment and sends signed proofs, hashes, posture metadata, credentials and reviewable remediation packages.</p>
        <div class="row" style="margin-top:16px">
          ${actBtn("Download Airlock Agent", "airlockAgent", { cls: "btn sm pri", icon: I.dl })}
          ${actBtn("Bash one-command", "airlockInstallSh", { cls: "btn sm", icon: I.terminal })}
          ${actBtn("PowerShell one-command", "airlockInstallPs", { cls: "btn sm", icon: I.terminal })}
          ${actBtn("Simulate rollout", "airlockSimulate", { cls: "btn sm", icon: I.map })}
          ${actBtn("Generate Trust Passport", "airlockTrust", { cls: "btn sm", icon: I.shield })}
          ${actBtn("Share Passport", "airlockShare", { cls: "btn sm ghost", icon: I.link })}
        </div>
      </div>
      <div class="missionDeck">
        <div class="line"><b>${NUM(P.score)}</b><span>${P.score == null
          ? H(P.reason || "No evidence on record yet, so no Trust Passport score can be issued. Run a TLS scan.")
          : "Trust Passport score from scans, CI/CD, firmware, canaries and middleware readiness."}</span>${rawPill(P.status || "ready")}</div>
        <div class="line"><b>${R.ready ? "Ready" : "Gated"}</b><span>Enterprise readiness checks for signed agents, production auth and observability.</span>${rawPill(R.ready ? "pass" : "needs hardening")}</div>
        <div class="line"><b>${boundary.raw_data_leaves_customer === false ? "No" : "Unknown"}</b><span>Raw data leaves customer boundary.</span>${rawPill("proofs only")}</div>
        <div class="line"><b>${NUM((A.collectors || []).length)}</b><span>Boundary-safe collectors configured.</span>${rawPill(boundary.default_mode || "read_only")}</div>
      </div>
    </div>
    ${sec("Enterprise onboarding wizard", bind(onboard, (d) => `<div class="warRoom">
      ${card("Guided rollout", table([
        { h: "Step", f: x => `<b>${H(x.title)}</b><div class="sub">${H(x.detail || "")}</div>` },
        { h: "Status", w: "1%", f: x => pill(x.status) },
      ], rows(d, "steps"), { empty: "No onboarding steps returned" }), { icon: I.flag, flush: true, sub: d.status || "in_progress" })}
      ${card("One-command installer", `<div class="stack">
        <div class="banner info">${I.info}<div><b>Customer runs one command</b><span class="bx">Use JWT in production. Dev header command is only for local testing.</span></div></div>
        <pre class="out" style="--pmax:180px">${H(JSON.stringify(d.install_commands || {}, null, 2))}</pre>
        <div class="row">${actBtn("Copy Bash dev command", "copyInline", { cls: "btn xs", data: { text: d.install_commands?.bash_dev_headers || "" } })}${actBtn("Show status", "airlockOnboarding", { cls: "btn xs pri" })}</div>
      </div>`, { icon: I.terminal, lift: false })}
    </div>`, "/airlock/onboarding-status"))}
    ${sec("Airlock moat layer", `<div class="capabilityTheater">${lanes.map(x => `<div class="capabilityLane" style="--cap:${x.color}">
      <div class="capabilityGlyph">${x.icon}</div>
      <div><small>${H(x.status)}</small><h3>${H(x.title)}</h3><p>${H(x.body)}</p></div>
      <div class="capabilityMeta">${actBtn("Run", x.act, { cls: "btn xs pri" })}${actBtn("Ask", "openCopilot", { cls: "btn xs", icon: I.zap, data: { q: `Explain the product moat and production requirements for ${x.title}.` } })}</div>
    </div>`).join("")}</div>`)}
    ${sec("Boundary contract", `<div class="warRoom">
      ${card("What never leaves by default", table([{ h: "Blocked export", f: x => `<span class="mono">${H(x)}</span>` }], boundary.blocked_exports || [], { max: "340px", empty: "Boundary list unavailable" }), { icon: I.lock, flush: true, sub: "Data wall filter" })}
      ${bind(passport, () => card("Current Trust Passport", autoKV(P, { limit: 18 }), { icon: I.shield, sub: "/trust-passport" }), "/trust-passport")}
    </div>`)}
    ${sec("Enterprise readiness", bind(ready, (d) => table([
      { h: "Check", f: x => `<b>${H(TITLE(x.key))}</b><div class="sub">${H(x.detail || "")}</div>` },
      { h: "Status", w: "1%", f: x => pill(x.status) },
    ], rows(d, "checks"), { empty: "No checks returned" }), "/airlock/enterprise-readiness"))}
  `;
  navBadge("airlock", "");
  wire(host);
};

async function airlockShow(path, title, options = {}) {
  const r = await safe(path, options);
  if (!r.ok) return err(r.err);
  capResultDrawer(title, path, r);
}
ACTIONS.copyInline = async (b) => {
  try { await navigator.clipboard.writeText(b.dataset.text || ""); ok("Copied to clipboard"); }
  catch { err("Clipboard blocked by browser"); }
};
/* Airlock and capability actions send what the person running them provides,
 * or records from this organization's own inventory. Nothing is sent on their
 * behalf from a sample payload. */
const orgId = () => S.ctx?.organization_id || S.org || "";
const needOrg = () => { const id = orgId(); if (!id) throw new Error("Choose an organization first"); return id; };
function parseJSONField(value, what) {
  if (!value) return undefined;
  try { return JSON.parse(value); } catch { throw new Error(`${what} must be valid JSON`); }
}
function requestForm(title, intro, fields, run) {
  const id = "rf" + Math.random().toString(36).slice(2, 8);
  S.pendingForm = { id, fields, run };
  const control = f => {
    const common = `id="${id}-${f.name}"${f.required === false ? "" : " required"}`;
    if (f.type === "textarea") return `<textarea class="inp${f.mono ? " mono" : ""}" ${common} rows="${f.rows || 5}" spellcheck="false" placeholder="${H(f.placeholder || "")}">${H(f.value ?? "")}</textarea>`;
    if (f.type === "select") return `<select class="inp" ${common}>${f.options.map(([v, l]) => `<option value="${H(v)}"${String(f.value ?? "") === String(v) ? " selected" : ""}>${H(l)}</option>`).join("")}</select>`;
    if (f.type === "file") return `<input class="inp" type="file" ${common}>`;
    return `<input class="inp${f.mono ? " mono" : ""}" type="${f.type || "text"}" ${common} placeholder="${H(f.placeholder || "")}" value="${H(f.value ?? "")}">`;
  };
  modal(title, `${intro ? `<p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">${H(intro)}</p>` : ""}
    <div class="col">${fields.map(f => `<div class="field"><label for="${id}-${f.name}">${H(f.label)}</label>${control(f)}
      ${f.help ? `<small style="display:block;margin-top:4px;font-size:11px;color:var(--ink3)">${H(f.help)}</small>` : ""}</div>`).join("")}</div>`,
    `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="requestFormGo" type="button">Run</button>`);
}
ACTIONS.requestFormGo = async () => {
  const form = S.pendingForm;
  if (!form) return;
  const values = {};
  for (const f of form.fields) {
    const el = $(`#${form.id}-${f.name}`);
    if (f.type === "file") {
      values[f.name] = el?.files?.[0] || null;
      if (!values[f.name] && f.required !== false) { el?.focus(); return err(`${f.label} is required`); }
      continue;
    }
    const v = String(el?.value ?? "").trim();
    if (!v && f.required !== false) { el?.focus(); return err(`${f.label} is required`); }
    values[f.name] = v;
  }
  let job;
  try { job = form.run(values); } catch (e) { return err(e.message || "Check the values you entered"); }
  $("#overlay").innerHTML = "";
  S.pendingForm = null;
  try { await job; } catch (e) { err(e.message || String(e)); }
};
async function topFix() {
  const r = await safe("/fix-next");
  const item = r.ok ? rows(r.data)[0] : null;
  return item
    ? { asset: item.asset_key || [item.host, item.port].filter(Boolean).join(":"), finding: item.top_findings?.[0]?.title || item.pq_recommendation || "" }
    : { asset: "", finding: "" };
}
ACTIONS.airlockAgent = () => {
  let id;
  try { id = needOrg(); } catch (e) { return err(e.message); }
  airlockShow("/airlock/agent-package", "Quantum Airlock Agent package", {
    method: "POST", body: { customer_id: id, deployment_mode: "read_only", allow_write_actions: false },
  });
};
ACTIONS.airlockInstallSh = () => {
  try { airlockShow(`/airlock/install.sh?customer_id=${encodeURIComponent(needOrg())}`, "Bash one-command Airlock installer"); } catch (e) { err(e.message); }
};
ACTIONS.airlockInstallPs = () => {
  try { airlockShow(`/airlock/install.ps1?customer_id=${encodeURIComponent(needOrg())}`, "PowerShell one-command Airlock installer"); } catch (e) { err(e.message); }
};
ACTIONS.airlockOnboarding = () => airlockShow("/airlock/onboarding-status", "Enterprise Airlock onboarding status");
ACTIONS.airlockPolicy = () => airlockShow("/airlock/policy", "Signed Airlock policy");
ACTIONS.airlockReady = () => airlockShow("/airlock/enterprise-readiness", "Enterprise Airlock readiness");
ACTIONS.airlockTrust = () => airlockShow("/trust-passport", "Post-Quantum Trust Passport");
ACTIONS.airlockShare = () => requestForm("Share a Trust Passport",
  "Anyone with the link can read this organization's current passport until the link expires.", [
    { name: "subject", label: "Subject name", placeholder: "The system or product this passport describes" },
    { name: "days", label: "Expires after (days)", type: "number", value: "30", help: "Between 1 and 365 days." },
  ], v => airlockShow("/trust-passport/share", "Shareable Trust Passport", {
    method: "POST", body: { subject_name: v.subject, visibility: "public", expires_days: clamp(Number(v.days) || 30, 1, 365) },
  }));
ACTIONS.airlockCbom = async () => {
  const r = await safe("/cbom");
  if (!r.ok) return err(r.err);
  const components = (r.data?.components || []).map(c => ({
    type: c.cryptoProperties?.assetType || c.type || "component",
    name: c.name || c["bom-ref"] || "component",
    version: String(c.cryptoProperties?.protocolProperties?.version || c.version || ""),
    algorithm: c.cryptoProperties?.algorithmProperties?.parameterSetIdentifier
      || c.cryptoProperties?.algorithmProperties?.primitive || c.cryptoProperties?.protocolProperties?.type || "",
  }));
  if (!components.length) return toast("Your CBOM has no components yet. Run a scan or ingest a CBOM first.", "info", "Nothing to fingerprint");
  airlockShow("/privacy-cbom/fingerprint", "Privacy-preserving CBOM fingerprint", { method: "POST", body: { reveal_counts_only: true, components } });
};
ACTIONS.airlockRemediate = async () => {
  const top = await topFix();
  requestForm("Build a proof-carrying remediation package",
    top.asset ? "Prefilled from your highest-priority fix. Change it to target another asset." : "Enter the asset and finding to remediate.", [
      { name: "asset", label: "Asset", mono: true, value: top.asset, placeholder: "host:port" },
      { name: "finding", label: "Finding", value: top.finding, placeholder: "What needs fixing" },
      { name: "runtime", label: "Target runtime", value: "kubernetes", help: "Where the fix is deployed, for example kubernetes." },
    ], v => airlockShow("/remediation/proof-package", "Proof-carrying remediation package", {
      method: "POST", body: { asset_key: v.asset, finding: v.finding, target_runtime: v.runtime, approve_mode: "manual" },
    }));
};
ACTIONS.airlockPrFactory = async () => {
  const top = await topFix();
  requestForm("Prepare a signed remediation pull request",
    top.asset ? "Prefilled from your highest-priority fix." : "Enter the repository, asset and finding.", [
      { name: "repo", label: "Repository", mono: true, placeholder: "owner/repository" },
      { name: "asset", label: "Asset", mono: true, value: top.asset, placeholder: "host:port" },
      { name: "finding", label: "Finding", value: top.finding },
      { name: "language", label: "Language", value: "generic", help: "Language of the change, or generic." },
    ], v => airlockShow("/airlock/remediation-pr-factory", "Signed remediation PR factory", {
      method: "POST", body: { repository: v.repo, asset_key: v.asset, finding: v.finding, language: v.language },
    }));
};
ACTIONS.airlockSimulate = () => requestForm("Simulate a change before rollout",
  "Describe your services and any legacy clients. Nothing is changed; this only simulates.", [
    { name: "percent", label: "Rollout percentage", type: "number", value: "10" },
    { name: "services", label: "Services (JSON array)", type: "textarea", mono: true,
      placeholder: '[{"name":"service","algorithm":"cipher suite or group","owner":"team","supports_hybrid_tls":false}]' },
    { name: "legacy", label: "Legacy clients (JSON array, optional)", type: "textarea", mono: true, rows: 3, required: false,
      placeholder: '[{"name":"client","max_tls":"TLSv1.2","supports_hybrid_tls":false}]' },
  ], v => airlockShow("/airlock/change-simulator", "Autopilot change simulator", {
    method: "POST", body: {
      rollout_percent: clamp(Number(v.percent) || 10, 1, 100), enforcement_mode: "simulate_only",
      services: parseJSONField(v.services, "Services"), legacy_clients: parseJSONField(v.legacy, "Legacy clients") || [],
    },
  }));
ACTIONS.airlockFlightSubmit = () => requestForm("Submit runtime handshake observations",
  "Collectors normally submit these automatically. Paste observations exported by your collector.", [
    { name: "agent", label: "Collector ID", mono: true, placeholder: "The collector that recorded these" },
    { name: "observations", label: "Observations (JSON array)", type: "textarea", mono: true, rows: 7,
      placeholder: '[{"service_name":"","peer":"","sni":"","tls_version":"TLSv1.3","negotiated_group":"","cipher":"","payload_visible":false}]' },
  ], v => airlockShow("/airlock/flight-recorder/submit", "Runtime post-quantum flight-recorder submission", {
    method: "POST", body: { agent_id: v.agent, policy_version: "airlock-enterprise-v1", observations: parseJSONField(v.observations, "Observations") },
  }));
ACTIONS.airlockFlightList = () => airlockShow("/airlock/flight-recorder", "Runtime post-quantum flight recorder");
ACTIONS.airlockCanary = () => requestForm("Deploy an HNDL canary token",
  "A decoy secret that reveals itself if traffic harvested from this system is ever decrypted.", [
    { name: "label", label: "Label", placeholder: "Where this token will live" },
    { name: "scope", label: "Scope", mono: true, placeholder: "System or environment name" },
  ], v => airlockShow("/hndl-canary-tokens", "HNDL canary mesh token", {
    method: "POST", body: { label: v.label, scope: v.scope, metadata: { boundary: "no-real-sensitive-data", created_from: "airlock" } },
  }));
ACTIONS.airlockFirmware = () => requestForm("Record firmware provenance",
  "Only the hash and metadata are sent; the firmware image itself is not uploaded.", [
    { name: "filename", label: "Firmware file name", mono: true },
    { name: "sha256", label: "SHA-256", mono: true, placeholder: "64 hexadecimal characters" },
    { name: "size", label: "Size (bytes)", type: "number" },
    { name: "builder", label: "Builder", placeholder: "The CI system that built it" },
    { name: "slsa", label: "SLSA level", type: "select", value: "0", options: [["0", "Unknown"], ["1", "1"], ["2", "2"], ["3", "3"]] },
    { name: "signed", label: "Signed", type: "select", value: "false", options: [["true", "Yes"], ["false", "No"]] },
    { name: "findings", label: "Findings (JSON array, optional)", type: "textarea", mono: true, rows: 3, required: false,
      placeholder: '[{"severity":"","algorithm":"","location":""}]' },
  ], v => {
    if (!/^[a-f0-9]{64}$/i.test(v.sha256)) throw new Error("SHA-256 must be 64 hexadecimal characters");
    return airlockShow("/firmware/proof", "Firmware provenance proof", {
      method: "POST", body: {
        filename: v.filename, sha256: v.sha256.toLowerCase(), size_bytes: Number(v.size) || 0, raw_firmware_uploaded: false,
        findings: parseJSONField(v.findings, "Findings") || [],
        provenance: { builder: v.builder, slsa_level: Number(v.slsa), signed: v.signed === "true" },
      },
    });
  });
ACTIONS.airlockCompliance = () => airlockShow("/compliance-ledger/credential", "Compliance ledger verifiable credential");
ACTIONS.airlockKillSwitch = () => airlockShow("/crypto-kill-switch/policy", "Crypto kill-switch policy package", {
  method: "POST",
  body: { enforcement_mode: "detect_then_block", blocked_algorithms: ["TLS_RSA_*", "RSA key exchange", "RSA-1024", "SHA1 signatures"] },
});
ACTIONS.airlockRuntime = () => requestForm("Record a runtime handshake proof", "Enter a handshake your collector observed.", [
  { name: "service", label: "Service", mono: true },
  { name: "peer", label: "Peer", mono: true },
  { name: "sni", label: "SNI", mono: true },
  { name: "group", label: "Negotiated group", mono: true, placeholder: "For example X25519MLKEM768" },
], v => airlockShow("/runtime-handshake/proof", "Runtime handshake proof", {
  method: "POST", body: { service_name: v.service, peer: v.peer, sni: v.sni, negotiated_group: v.group, payload_visible: false },
}));
ACTIONS.airlockVendor = () => requestForm("Create a vendor trust passport", "", [
  { name: "vendor", label: "Vendor name" },
  { name: "domain", label: "Vendor domain", mono: true, placeholder: "vendor-domain.com" },
  { name: "services", label: "Services they provide", placeholder: "Comma separated, for example api, firmware" },
  { name: "program", label: "Their post-quantum programme", type: "select", value: "unknown",
    options: [["unknown", "Unknown"], ["planned", "Planned"], ["monitored", "In progress, monitored"], ["complete", "Complete"]] },
], v => airlockShow("/vendor-trust/passport", "Vendor trust network passport", {
  method: "POST", body: {
    vendor_name: v.vendor, domain: v.domain, services: v.services.split(",").map(s => s.trim()).filter(Boolean),
    claims: { pq_program: v.program, raw_vendor_data_exported: false },
  },
}));
ACTIONS.airlockRedact = () => requestForm("Test CipherLens redaction",
  "Paste text you plan to send to the assistant. The result shows what would be removed before it leaves the boundary.", [
    { name: "prompt", label: "Text to check", type: "textarea", rows: 6 },
  ], v => airlockShow("/sovereign-copilot/redact", "CipherLens redaction", { method: "POST", body: { prompt: v.prompt, metadata: {} } }));

VIEWS.scans = async (host) => {
  const hist = await safe("/scans?limit=25");
  const list = hist.ok ? rows(hist.data) : [];
  // The estate panel replays the latest completed scan against the inventory.
  const latestScanRow = list.find(s => /complete/i.test(String(s.status || "")));
  const [latestScan, inventory] = await Promise.all([
    latestScanRow ? safe(`/scans/${encodeURIComponent(latestScanRow.id)}/results`) : Promise.resolve(null),
    safe("/assets"),
  ]);

  host.innerHTML = `${viewLead("Command / TLS Scanner", "See what your endpoints actually negotiate.",
    "An external posture check across up to 500 targets. Every result is a real handshake — certificate chain, negotiated group and cipher suite as the server presented them.",
    [["Targets per scan", "500"], ["Collected", "Handshake only"], ["Stored", "Metadata, no payloads"]])}
  ${opsPanel("scanLive", scanLiveData(latestScanRow, latestScan?.ok ? latestScan.data.results : [], inventory.ok ? rows(inventory.data) : []), "live · latest scan")}
  <div class="scanWork" id="scanWork" data-pane="empty">
    <div class="col">
      ${card("New scan", `
        <div class="field"><label for="tg">Targets — one per line, <span class="mono">host</span> or <span class="mono">host:port</span></label>
          <textarea class="inp" id="tg" spellcheck="false" placeholder="your-company.com&#10;api.your-company.com:443">${H(LS.get("pq_targets", ""))}</textarea>
          <a href="/ui/domains.html" style="font-size:12px;color:var(--ink2)">Hosted accounts scan their verified domains · Manage domains &#8599;</a></div>
        <div class="chipRow" style="margin-top:10px">
          ${[["Clear", ""]].map(([l, v]) =>
            `<button class="chip" type="button" data-act="preset" data-v="${H(v)}">${H(l)}</button>`).join("")}
          <button class="chip" type="button" data-act="presetInventory">Use my inventory</button>
        </div>
        <div class="field" style="margin-top:12px"><label for="scMode">Execution mode</label>
          <select class="inp" id="scMode">
            <option value="auto">Auto — queue, fall back to direct</option>
            <option value="queue">Queued worker (needs Redis + Celery)</option>
            <option value="direct">Direct, synchronous (no queue)</option>
          </select></div>
        <div class="row" style="margin-top:14px">
          <button class="btn pri" data-act="startScan" type="button">${I.play}Start scan</button>
          <button class="btn" data-act="loadLatest" type="button">Load latest</button>
          ${S.authCfg?.demo_lab_available === true ? `<button class="btn" data-act="seedDemo" type="button" title="Local development only: seeds a tagged sample asset">Seed local sample</button>` : ""}
          <span class="grow"></span><span class="pill mono" id="tgCount">0</span>
        </div>
        <div id="progWrap" style="margin-top:16px" hidden>
          <div class="spread" style="font-size:11.5px;margin-bottom:6px">
            <span class="pill" id="pState">queued</span><span class="mono" id="pPct">0% (0/0)</span></div>
          <div class="bar"><i id="pBar" style="width:0%"></i></div>
          <div class="spread" style="font-size:10.5px;color:var(--ink3);margin-top:6px">
            <span class="mono" id="pId">—</span>
            <button class="btn xs ghost" data-act="stopPoll" type="button">Stop polling</button></div>
        </div>`,
        { icon: I.radar, sub: "External TLS posture check — up to 500 targets" })}

    </div>
    <div class="col" id="scanPane">
      ${scanOutputsCard()}
    </div>
  </div>
  ${card("Recent scans", list.length ? `<div class="stack">${list.map(s => scanRow(s)).join("")}</div>`
    : (hist.ok ? emptyBox("No scans recorded yet. Start one to build your first inventory snapshot.", I.radar, "No scan history")
      : errBox(hist.err, "/scans")),
    { icon: I.clock, sub: `${list.length} most recent`, act: actBtn("Refresh", "retry", { cls: "btn xs ghost" }) })}`;

  const ta = $("#tg");
  const count = () => $("#tgCount").textContent = `${targetList().length} targets`;
  ta.oninput = () => { LS.set("pq_targets", ta.value); count(); };
  count();
  if (S.scan.id) renderScanPane(S.scan.id);
  navBadge("scans", list.length || "");
};
const targetList = () => ($("#tg")?.value || "").split(/[\n,;]+/).map(s => s.trim()).filter(Boolean);
const scanRow = (s) => {
  const id = s.id || s.scan_id || "";
  const p = s.progress || {};
  return `<button class="card lift" type="button" data-act="openScan" data-id="${H(id)}"
    style="text-align:left;cursor:pointer;padding:11px 13px;display:block;width:100%;background:var(--surface2)">
    <div class="spread"><span class="row tight">${pill(s.status)}
      <b style="font-size:12.5px">${H((s.targets?.[0]) || s.target || "scan")}</b>
      ${s.targets?.length > 1 ? `<span class="pill mono">+${s.targets.length - 1}</span>` : ""}</span>
      <span style="font-size:10.5px;color:var(--ink3);flex:none">${H(AGO(s.created_at))}</span></div>
    <div class="mono" style="font-size:10px;color:var(--ink3);margin-top:4px">${H(String(id).slice(0, 30))}
      ${p.total ? ` · ${NUM(p.done)}/${NUM(p.total)}` : ""}</div></button>`;
};
/** The editorial header a working view opens with. It carries no ground of its
 *  own, so the live cloth behind the workspace shows through it. Facts are
 *  optional; without them the supporting line takes the right-hand column. */
function viewLead(eyebrow, heading, blurb, facts) {
  const aside = facts
    ? `<dl class="viewFacts">${facts.map(([k, v]) => `<div><dt>${H(k)}</dt><dd>${H(v)}</dd></div>`).join("")}</dl>`
    : `<p>${H(blurb)}</p>`;
  return `<section class="viewLead${facts ? "" : " leadWide"}">
    <div><span class="leadEyebrow">${H(eyebrow)}</span><h2>${H(heading)}</h2>${facts ? `<p>${H(blurb)}</p>` : ""}</div>
    ${aside}</section>`;
}
/* Inputs for the live console panels. Each builder reads only workspace
 * records; nothing here is sample data. An empty input makes the panel show an
 * empty state rather than filler. */
const HOSTLIKE = /^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?$/i;
function scanLiveData(scanRow, results, assets) {
  const seen = new Map();
  const keyOf = name => String(name).toLowerCase().replace(/:443$/, "");
  (results || []).forEach(r => {
    const name = rTarget(r);
    const text = [r.tls_version, r.cipher_name, r.key_type, r.key_detail, JSON.stringify(r.tls_support_map || "")].join(" ");
    const state = r.error ? "error"
      : /mlkem|ml-kem|kyber/i.test(text) ? "hybrid"
      : r.classical_crypto_dependency || /rsa|ec|dsa/i.test(String(r.key_type || r.classical_algorithm || "")) ? "classical" : "unknown";
    seen.set(keyOf(name), { name, state, risk: String(r.risk_level || r.risk || "").toLowerCase(),
      detail: r.error ? String(r.error).slice(0, 60) : [r.tls_version, r.key_type, r.risk_level].filter(Boolean).join(" · ") });
  });
  (assets || []).forEach(a => {
    const name = a.asset_key || a.hostname || a.host || a.name;
    if (typeof name !== "string" || !HOSTLIKE.test(name.trim()) || seen.has(keyOf(name))) return;
    seen.set(keyOf(name), { name, state: "unscanned", detail: "in inventory · not in the latest scan" });
  });
  return {
    endpoints: [...seen.values()].slice(0, 40),
    scanId: scanRow?.id || "", when: scanRow ? AGO(scanRow.created_at) : "",
    score: scanRow?.summary?.quantum_risk_score ?? null, level: scanRow?.summary?.quantum_risk_level || "",
  };
}
/** The animated operational panel (ops-motion.js) was decoration: a scene that
 *  replayed data the page already lists. It is gone; the TLS Scanner view still
 *  calls this, so it renders nothing until that call is removed. */
function opsPanel() {
  return "";
}
const emptyCard = (title, msg, icon) => `<section class="card"><div class="cardBody">${emptyBox(msg, icon, title)}</div></section>`;
const SCAN_OUTPUTS = [
  [I.radar, "Posture per target", "Negotiated TLS version, cipher suite, key exchange group and the risk band each one earns."],
  [I.lock, "Certificate detail", "Issuer, validity window, key type and size, and the full chain as the server served it."],
  [I.check, "Baseline diff", "What changed against the pinned reference scan, once the scan is persisted."],
  [I.wrench, "Migration plan", "The generated post-quantum remediation order for everything the scan touched."],
];
const scanOutputsCard = () => card("What a scan produces", `<div class="scanOutputs">${SCAN_OUTPUTS.map(([icon, name, detail]) =>
  `<div><span class="scanOutputGlyph" aria-hidden="true">${icon}</span><div><b>${H(name)}</b><span>${H(detail)}</span></div></div>`).join("")}</div>`,
  { icon: I.radar, sub: "Results appear here once a scan is selected or finished" });

ACTIONS.preset = (b) => { const ta = $("#tg"); ta.value = b.dataset.v; ta.dispatchEvent(new Event("input")); };
ACTIONS.stopPoll = () => { if (S.poll) { clearInterval(S.poll); S.poll = null; ok("Polling stopped"); } };
ACTIONS.openScan = (b) => renderScanPane(b.dataset.id);
ACTIONS.loadLatest = async () => {
  const r = await safe("/scans?limit=1");
  const first = r.ok ? rows(r.data)[0] : null;
  if (!first) return toast("No scans available to load");
  renderScanPane(first.id || first.scan_id);
};
ACTIONS.startScan = async () => {
  const targets = targetList();
  if (!targets.length) return err("Add at least one target host");
  const mode = $("#scMode")?.value || "auto";
  const wrap = $("#progWrap");

  /* --- queued path (Celery worker) --- */
  if (mode !== "direct") {
    const r = await safe("/scans", { method: "POST", body: { targets } });
    if (r.ok) {
      const id = r.data.id || r.data.scan_id;
      S.scan.id = id; LS.set("pq_scan", id);
      ok(`Queued ${targets.length} target${targets.length > 1 ? "s" : ""} to the worker`, "Scan started");
      if (wrap) wrap.hidden = false;
      pollScan(id);
      renderScanPane(id);
      return;
    }
    if (mode === "queue") return err(r.err, "Queue unavailable");
    toast("Worker queue unavailable — running the scan directly instead.", "info", "Falling back to direct mode");
  }

  /* --- direct path: synchronous scan, then persist as a real scan row --- */
  if (wrap) {
    wrap.hidden = false;
    $("#pState").className = "pill info";
    $("#pState").textContent = "Scanning directly";
    $("#pPct").textContent = `0% (0/${targets.length})`;
    $("#pBar").style.width = "6%";
    $("#pId").textContent = "direct mode — no queue";
  }
  const live = await safe("/scan", { method: "POST", body: { targets }, timeout: 180000 });
  if (!live.ok) return err(live.err, "Direct scan failed");
  const results = rows(live.data, "results");
  if (!results.length) return err("Scanner returned no results");
  if (wrap) { $("#pBar").style.width = "70%"; $("#pPct").textContent = `70% (${results.length}/${targets.length})`; }

  /* persist so the inventory, CBOM, HNDL and remediation pipelines all see it */
  const saved = await safe("/scans/synthetic", { method: "POST", body: { results, auto_close_merged: true } });
  const savedId = saved.ok ? (saved.data?.scan?.id || saved.data?.id || saved.data?.scan_id) : null;
  if (saved.ok && savedId) {
    const id = savedId;
    S.scan.id = id; LS.set("pq_scan", id);
    if (wrap) {
      $("#pBar").style.width = "100%";
      $("#pPct").textContent = `100% (${results.length}/${results.length})`;
      $("#pState").className = "pill ok";
      $("#pState").textContent = "Completed";
      $("#pId").textContent = id;
    }
    ok(`Scanned ${results.length} target${results.length > 1 ? "s" : ""} and saved to inventory`, "Scan complete");
    renderScanPane(id);
  } else {
    /* couldn't persist — still show the live results rather than losing them */
    if (wrap) { $("#pBar").style.width = "100%"; $("#pState").className = "pill warn"; $("#pState").textContent = "Not persisted"; }
    toast(`Results shown but not saved to inventory${saved.err ? `: ${saved.err}` : ""}`, "info", "Scan complete");
    renderLiveResults(results);
  }
};
/* Fill the target list from the organization's own inventory. */
ACTIONS.presetInventory = async () => {
  const r = await safe("/assets");
  if (!r.ok) return err(r.err);
  const hosts = [...new Set(rows(r.data).map(a => a.asset_key || a.hostname || a.host).filter(v => typeof v === "string" && /^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?$/i.test(v.trim())))];
  if (!hosts.length) return toast("Your inventory has no hostnames yet. Import assets or type targets.", "info", "No hostnames");
  const ta = $("#tg");
  ta.value = hosts.slice(0, 500).join("\n");
  ta.dispatchEvent(new Event("input"));
  ok(`${NUM(Math.min(500, hosts.length))} hosts from your inventory`);
};
ACTIONS.seedDemo = async () => {
  const r = await safe("/demo/lab/seed", { method: "POST", body: {}, timeout: 90000 });
  if (!r.ok) return err(r.err);
  ok(`Seeded ${r.data.target || "local sample"}`, "Local sample ready");
  if (r.data.scan_id) renderScanPane(r.data.scan_id); else retry();
};
/** Render results that exist only in memory (persist step failed). */
function renderLiveResults(results) {
  S.scan.results = results;
  const pane = $("#scanPane");
  if (!pane) return;
  pane.innerHTML = `<div class="banner warn" style="margin-bottom:14px">${I.alert}
    <div><b>Live results — not saved to the inventory</b>
    <span class="bx">The scan ran, but the scan row could not be written. Downstream views (CBOM, HNDL, remediation) will not see these.</span></div></div>`
    + scanResultBlocks({ status: "completed", results, progress: { done: results.length, total: results.length, percent: 100 }, summary: {} }, null, null);
  wire(pane);
  paintRisk(pane);
}
function pollScan(id) {
  if (S.poll) clearInterval(S.poll);
  const tick = async () => {
    const r = await safe(`/scans/${encodeURIComponent(id)}`);
    if (!r.ok) { clearInterval(S.poll); S.poll = null; return; }
    const s = r.data, p = s.progress || {};
    const wrap = $("#progWrap");
    if (wrap) {
      wrap.hidden = false;
      $("#pState").className = "pill " + TONE(s.status);
      $("#pState").textContent = TITLE(s.status);
      $("#pPct").textContent = `${p.percent ?? 0}% (${p.done ?? 0}/${p.total ?? 0})`;
      $("#pBar").style.width = clamp(p.percent ?? 0, 0, 100) + "%";
      $("#pId").textContent = id;
    }
    if (/^(done|completed|complete|failed|error)$/i.test(s.status || "")) {
      clearInterval(S.poll); S.poll = null;
      toast(`Scan ${s.status}`, /fail|error/i.test(s.status) ? "bad" : "ok", "Scan finished");
      renderScanPane(id);
    }
  };
  tick();
  S.poll = setInterval(tick, 1500);
}
async function renderScanPane(id) {
  const pane = $("#scanPane");
  if (!pane) return;
  S.scan.id = id; LS.set("pq_scan", id);
  const work = $("#scanWork");
  if (work) work.dataset.pane = "result";
  pane.innerHTML = skel(3, 90);
  const [res, diff] = await all([`/scans/${encodeURIComponent(id)}/results`, `/scans/${encodeURIComponent(id)}/diff`]);
  if (!res.ok) { pane.innerHTML = errBox(res.err, `/scans/${id}/results`); return; }
  S.scan.results = res.data.results || [];
  pane.innerHTML = scanResultBlocks(res.data, diff, id);
  wire(pane);
  paintRisk(pane);
}
/* Your quantum risk in one sentence (services/risk_sentence.py, GET /api/public/risk-sentence): the
   harvest clock, the Shelf-Life kind of data and the fixable findings, the same words as the public
   check. The kind of data is assumed until it is picked here; the pick is kept on this device. */
function riskQ(list) {
  const at = list.filter(r => r.decrypt_window?.status === "at_risk");
  const safe = list.filter(r => r.decrypt_window?.status === "protected");
  const r = at[0] || (safe.length === list.length ? safe[0] : list[0]);
  if (!r) return null;
  return {
    host: String(rTarget(r) || "").replace(/:443$/, ""),
    state: at.length ? "at_risk" : safe.length && safe.length === list.length ? "safe" : "unknown",
    fixable: (r.findings || []).filter(f => f.remediation || f.recommendation).length,
    observed: (r.decrypt_window?.notes || []).some(n => /could not be seen/.test(n)) ? "0" : "1",
    others: Math.max(0, (at.length || list.length) - 1),
  };
}
function riskTop(list) {
  const q = riskQ(list);
  if (!q) return "";
  return `<section class="riskTop" data-risk="${H(JSON.stringify(q))}" aria-label="Your quantum risk">
    <p class="riskSay" aria-live="polite">Working out what this means for your data…</p><div class="riskAs"></div></section>`;
}
async function paintRisk(root) {
  const box = root?.querySelector(".riskTop");
  if (!box) return;
  let q;
  try { q = JSON.parse(box.dataset.risk || "{}"); } catch { return; }
  q.data = LS.get("morrow_data", "") || ""; q.jur = LS.get("morrow_jur", "") || "";
  let built = false;
  const say = box.querySelector(".riskSay"), as = box.querySelector(".riskAs");
  const draw = async () => {
    const qs = Object.entries(q).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
    let r;
    try { r = await api(`/api/public/risk-sentence?${qs}`); }
    catch (e) { say.textContent = `Morrow could not put this into one sentence just now: ${e.message}`; return; }
    if (!document.body.contains(box)) return;
    say.textContent = r.sentence;
    const d = r.data, c = r.choices || {}, est = r.estimate || {};
    const why = `${H(r.assumption)} The quantum year is an estimate from the <a href="${H(SAFEURL(est.source_url))}" target="_blank" rel="noopener">Global Risk Institute expert survey</a>, not a date.`;
    if (!d || !(c.categories || []).length) { as.innerHTML = `<p class="riskWhy">${why}</p>`; return; }
    if (!built) {
      const id = `rk${Math.random().toString(36).slice(2, 8)}`;
      as.innerHTML = `<div class="riskPick"><label for="${id}" class="riskLbl"></label>
        <select id="${id}" class="riskData">${c.categories.map(k => `<option value="${H(k.short)}">${H(k.label)}</option>`).join("")}</select>
        <select class="riskJur" aria-label="Whose law">${c.jurisdictions.map(j => `<option value="${H(j.code)}">${H(j.short)}</option>`).join("")}</select></div>
        <p class="riskWhy"></p>`;
      built = true;
      const pick = () => {
        q.data = as.querySelector(".riskData").value; q.jur = as.querySelector(".riskJur").value;
        LS.set("morrow_data", q.data); LS.set("morrow_jur", q.jur);
        draw();
      };
      as.querySelector(".riskData").addEventListener("change", pick);
      as.querySelector(".riskJur").addEventListener("change", pick);
    }
    as.querySelector(".riskLbl").textContent = d.assumed ? "Assumed kind of data (change it)" : "Kind of data";
    as.querySelector(".riskData").value = d.short;
    if (c.jurisdictions.some(j => j.code === d.requested_jurisdiction)) as.querySelector(".riskJur").value = d.requested_jurisdiction;
    as.querySelector(".riskWhy").innerHTML = why;
  };
  draw();
}
/** Build the whole result panel. Works with or without a persisted scan id. */
function scanResultBlocks(d, diff, id) {
  const list = d.results || [], sum = d.summary || {};
  const sev = {}, findings = [];
  list.forEach(r => {
    sev[String(rRisk(r)).toLowerCase()] = (sev[String(rRisk(r)).toLowerCase()] || 0) + 1;
    (r.findings || []).forEach(f => findings.push({ ...f, __host: rTarget(r) }));
  });
  const segs = ["critical", "high", "medium", "low", "none", "unknown"].filter(k => sev[k]).map(k => ({ k, v: sev[k], c: SEV_COLOR[k] || "var(--ink3)" }));
  const classical = list.filter(r => r.classical_crypto_dependency || /rsa|ec|dsa/i.test(String(r.classical_algorithm || r.key_type || ""))).length;
  const expiring = list.filter(r => r.days_until_expiry != null && r.days_until_expiry < 30).length;
  const hasId = !!id;

  return `${riskTop(list)}
    <div class="g g4">
      ${kpi("Assets scanned", NUM(list.length), { icon: I.server, tone: "var(--brand)",
        sub: `${NUM(findings.length)} finding${findings.length === 1 ? "" : "s"} raised` })}
      ${kpi("Critical", NUM(sev.critical || 0), { icon: I.fire, tone: "var(--bad)", sub: `${NUM(sev.high || 0)} high` })}
      ${kpi("Classical dependency", NUM(classical), { icon: I.key, tone: "var(--warn)",
        sub: classical ? "quantum-vulnerable public key" : "none detected" })}
      ${kpi("Status", H(TITLE(d.status || "—")), { icon: I.check, tone: TONE(d.status) === "ok" ? "var(--ok)" : "var(--accent)",
        sub: `${NUM(d.progress?.done ?? 0)}/${NUM(d.progress?.total ?? 0)} complete${expiring ? ` · ${NUM(expiring)} cert expiring` : ""}` })}
    </div>
    <div class="row" style="margin:14px 0">
      <div class="tabs" data-tabs="sc">
        ${[["res", "Posture"], ["find", `Findings${findings.length ? ` (${findings.length})` : ""}`], ["cert", "Certificates"], ["tls", "TLS support"],
           ["pq", "Post-quantum guidance"], ["diff", "Baseline diff"], ["plan", "Migration plan"], ["raw", "Raw JSON"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
      <span class="grow"></span>
      ${hasId ? actBtn("Set baseline", "setBase", { cls: "btn sm", data: { id } }) : ""}
      ${hasId ? actBtn("Export CSV", "csv", { cls: "btn sm", icon: I.dl, data: { id } }) : ""}
      ${hasId ? actBtn("CBOM", "scanCbom", { cls: "btn sm", data: { id } }) : ""}
    </div>

    <div data-pane="sc" data-key="res">
      ${card("", list.length ? table([
        { h: "Target", w: "20%", f: r => `<b>${H(rTarget(r))}</b><span class="sub mono">${H(r.provider_guess || r.owner || r.environment || "—")}</span>` },
        { h: "Risk", f: r => pill(rRisk(r)) },
        { h: "TLS", f: r => `<span class="m">${H(r.tls_version || r.protocol || "—")}</span>${
            r.tls12_weak_accepted_ciphers?.length ? `<span class="sub" style="color:var(--warn)">${NUM(r.tls12_weak_accepted_ciphers.length)} weak ciphers</span>` : ""}` },
        { h: "Public key", f: r => `<span class="m">${H(r.classical_algorithm || r.key_type || "—")}${r.key_detail ? ` ${H(r.key_detail)}` : ""}</span>` },
        { h: "Signature", f: r => `<span class="m">${H(r.signature_algorithm || r.sig_algorithm || "—")}</span>` },
        { h: "Quantum", f: r => `${pill(r.quantum_risk_level || r.pq_relevance || "unknown")}${
            r.quantum_risk_score != null ? `<span class="sub mono">score ${NUM(r.quantum_risk_score)}</span>` : ""}` },
        { h: "HNDL", f: r => r.harvest_now_decrypt_later_risk ? pill(r.harvest_now_decrypt_later_risk) : "—" },
        { h: "Readable from", f: r => decryptCell(r.decrypt_window) },
        { h: "Safe?", f: r => /not_quantum_proof|not_safe/i.test(String(r.quantum_safe_claim || ""))
            ? `<span class="pill bad">Not PQ-safe</span>${/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(String(r.host || r.hostname || "")) ? ` <a class="sub" href="/${encodeURIComponent(String(r.host || r.hostname).toLowerCase())}#make-safe">Make it safe</a>` : ""}`
            : r.quantum_safe_claim ? `<span class="pill ok">${H(TITLE(r.quantum_safe_claim))}</span>` : "—" },
        { h: "", w: "1%", f: r => actBtn("Detail", "scanDetail", { cls: "btn xs ghost", data: { k: rTarget(r) } }) },
      ], list, { max: "560px" }) : emptyBox("This scan returned no results.", I.radar), { flush: true, lift: false })}
    </div>

    <div data-pane="sc" data-key="find" hidden>
      ${card("", table([
        { h: "Severity", f: f => pill(f.severity) },
        { h: "Asset", f: f => `<b class="m">${H(f.__host)}</b>` },
        { h: "Rule", f: f => `<span class="m">${H(f.rule_id || f.rule || "—")}</span>` },
        { h: "Finding", f: f => `<b style="font-size:12px">${H(f.title || "—")}</b>${
            f.description || f.detail ? `<span class="sub">${H(String(f.description || f.detail).slice(0, 150))}</span>` : ""}` },
        { h: "Remediation", f: f => f.remediation || f.recommendation
            ? `<span style="font-size:11.5px">${H(String(f.remediation || f.recommendation).slice(0, 120))}</span>` : "—" },
      ], findings, { max: "560px", empty: "No findings raised — every scanned endpoint passed the rule set." }), { flush: true, lift: false })}
    </div>

    <div data-pane="sc" data-key="cert" hidden>
      ${card("", table([
        { h: "Asset", f: r => `<b>${H(rTarget(r))}</b>` },
        { h: "Subject", f: r => `<span class="m">${H(String(r.subject || r.cert_subject || "—").slice(0, 40))}</span>` },
        { h: "Issuer", f: r => `<span class="m">${H(String(r.issuer || r.cert_issuer || "—").slice(0, 40))}</span>` },
        { h: "Expires", f: r => r.not_after
            ? `${DAY(r.not_after)}<span class="sub" style="${r.days_until_expiry != null && r.days_until_expiry < 30 ? "color:var(--bad)" : ""}">${
                r.days_until_expiry != null ? `${NUM(r.days_until_expiry)} days` : AGO(r.not_after)}</span>` : "—" },
        { h: "Key", f: r => `<span class="m">${H(r.key_type || "—")} ${H(r.key_detail || "")}</span>` },
        { h: "Chain", f: r => `${pill(r.chain_issues?.length ? "issues" : r.chain_confidence || "unknown")}${
            r.chain_length ? `<span class="sub mono">${NUM(r.chain_length)} certs</span>` : ""}` },
        { h: "OCSP", f: r => r.ocsp_stapled ? `<span class="pill ok">Stapled</span>`
            : r.ocsp_stapling_supported ? `<span class="pill warn">Supported</span>` : `<span class="pill">None</span>` },
        { h: "SANs", num: true, f: r => NUM((r.san_dns || []).length) },
      ], list, { max: "560px", empty: "No certificate data in this scan" }), { flush: true, lift: false })}
    </div>

    <div data-pane="sc" data-key="tls" hidden>
      ${card("", table([
        { h: "Asset", f: r => `<b>${H(rTarget(r))}</b>` },
        ...["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"].map(v => ({
          h: v.replace("TLSv", "TLS "),
          f: r => {
            const m = r.tls_support_map || {};
            if (!(v in m)) return "—";
            const legacy = v === "TLSv1.0" || v === "TLSv1.1";
            return m[v] ? `<span class="pill ${legacy ? "bad" : "ok"}">On</span>` : `<span class="pill">Off</span>`;
          },
        })),
        { h: "Forward secrecy", f: r => r.forward_secrecy_possible ? `<span class="pill ok">Yes</span>` : `<span class="pill bad">No</span>` },
        { h: "Weak ciphers", num: true, f: r => (r.tls12_weak_accepted_ciphers || []).length
            ? `<b style="color:var(--warn)">${NUM(r.tls12_weak_accepted_ciphers.length)}</b>` : "0" },
        { h: "Cipher", f: r => `<span class="m" style="font-size:10.5px">${H(r.cipher_name || "—")}</span>` },
      ], list, { max: "560px", empty: "No TLS probe data" }), { flush: true, lift: false })}
    </div>

    <div data-pane="sc" data-key="pq" hidden>
      <div class="g gWide">${list.map(r => `
        <div class="card lift"><div class="cardHead"><div class="grow">
          <h3>${I.atom}${H(rTarget(r))}</h3><p>${H(r.pq_migration_status ? TITLE(r.pq_migration_status) : "")}</p></div>
          ${pill(r.pq_relevance || r.quantum_risk_level)}</div>
          <div class="cardBody tight">
            ${r.pq_recommendation ? `<div class="banner info" style="font-size:11.5px;padding:9px 11px;margin-bottom:11px">${I.info}
              <div><span class="bx">${H(r.pq_recommendation)}</span></div></div>` : ""}
            ${kvList([
              ["Readiness", r.quantum_readiness_level ? rawPill(r.quantum_readiness_level) : ""],
              ["Crypto agility", r.crypto_agility_score != null ? `<span class="mono">${NUM(r.crypto_agility_score)}/100</span>` : ""],
              ["Provider", r.provider_guess ? `${H(r.provider_guess)} · ${rawPill(r.provider_pq_support_status || "")}` : ""],
              ["Claim", r.quantum_safe_claim ? rawPill(r.quantum_safe_claim) : ""],
            ])}
            ${(r.immediate_hardening_actions || []).length ? `<div style="margin-top:11px">
              <div style="font-size:9.5px;text-transform:uppercase;letter-spacing:.12em;color:var(--ink3);font-weight:700;margin-bottom:6px">Harden now</div>
              <ul style="margin:0;padding-left:16px;font-size:11.5px;color:var(--ink2);line-height:1.6">
              ${r.immediate_hardening_actions.map(a => `<li>${H(a)}</li>`).join("")}</ul></div>` : ""}
            ${(r.pq_migration_actions || []).length ? `<div style="margin-top:11px">
              <div style="font-size:9.5px;text-transform:uppercase;letter-spacing:.12em;color:var(--ink3);font-weight:700;margin-bottom:6px">Post-quantum migration</div>
              <ul style="margin:0;padding-left:16px;font-size:11.5px;color:var(--ink2);line-height:1.6">
              ${r.pq_migration_actions.map(a => `<li>${H(a)}</li>`).join("")}</ul></div>` : ""}
            ${(r.pq_migration_plan || []).length ? `<div style="margin-top:12px"><div class="tl">${r.pq_migration_plan.map(s => `
              <div class="tli ${/complete/i.test(s.status || "") ? "done" : /progress|active/i.test(s.status || "") ? "now" : "next"}">
                <div class="ty">${H(TITLE(String(s.stage || "").replace(/^\d+_/, "")))}</div>
                <div class="te">${H(s.title || "")}</div></div>`).join("")}</div></div>` : ""}
          </div></div>`).join("") || emptyBox("No post-quantum guidance in this scan", I.atom)}</div>
    </div>

    <div data-pane="sc" data-key="diff" hidden>
      ${diff ? bind(diff, (dd) => {
        const items = rows(dd, "diff", "changes");
        return card("", items.length ? table([
          { h: "Change", f: r => pill(r.change_type || r.type || r.status) },
          { h: "Asset", f: r => `<b class="m">${H(r.asset_key || r.target || r.host || "—")}</b>` },
          { h: "Detail", f: r => `<span style="font-size:11.5px;color:var(--ink2)">${H(String(r.summary || r.detail || r.reason || JSON.stringify(r)).slice(0, 130))}</span>` },
        ], items) : emptyBox("No differences against the recorded baseline — posture is stable.", I.check, "No drift detected"),
          { flush: true, lift: false });
      }, `/scans/${id}/diff`) : emptyCard("Baseline diff unavailable", "This scan is not persisted, so there is nothing to diff against.", I.check)}
    </div>

    <div data-pane="sc" data-key="plan" hidden>
      ${hasId ? card("Migration plan", `<div id="planBox">${emptyBox("Generate a prioritized remediation plan from this scan.", I.wrench, "Plan not generated")}</div>`,
        { icon: I.wrench, act: actBtn("Generate plan", "plan", { cls: "btn sm pri", data: { id } }) })
        : emptyCard("Plan unavailable", "Persist this scan first to generate a migration plan.", I.wrench)}
    </div>

    <div data-pane="sc" data-key="raw" hidden>
      ${card("Scan payload", `<pre class="out" style="--pmax:560px">${H(JSON.stringify({ ...d, results: list.slice(0, 4) }, null, 2))}</pre>`,
        { icon: I.terminal, sub: `${list.length} results · showing first 4 in full`,
          act: `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy all</button>` })}
    </div>

    ${Object.keys(sum).length ? sec("Scan summary", card("", autoKV(sum), { lift: false })) : ""}
    ${segs.length ? sec("Risk distribution", card("", donut(segs, { center: NUM(list.length), sub: "assets" }), { lift: false })) : ""}`;
}
const rRisk   = (r) => r.risk_level || r.risk || r.severity || r.classification?.risk || r.pq_relevance || "unknown";
const rTarget = (r) => r.asset_key || r.target || [r.host, r.port].filter(Boolean).join(":") || r.hostname || "unknown";
ACTIONS.csv = (b) => { location.href = `${S.base}/scans/${encodeURIComponent(b.dataset.id)}/export.csv`; };
ACTIONS.scanCbom = (b) => { location.href = `${S.base}/scans/${encodeURIComponent(b.dataset.id)}/cbom.json`; };
ACTIONS.setBase = async (b) => {
  const r = await safe(`/baselines/from-scan/${encodeURIComponent(b.dataset.id)}`, { method: "POST" });
  r.ok ? ok(`Baseline recorded (${NUM(r.data.updated ?? r.data.count ?? 0)} assets)`, "Baseline set") : err(r.err);
};
ACTIONS.plan = async (b) => {
  const box = $("#planBox");
  box.innerHTML = skel(3, 40);
  const r = await safe(`/scans/${encodeURIComponent(b.dataset.id)}/migration-plan`);
  if (!r.ok) { box.innerHTML = errBox(r.err); return; }
  const items = rows(r.data, "plan", "steps", "tasks", "actions");
  box.innerHTML = items.length ? table([
    { h: "#", w: "1%", f: (_, i) => `<b class="mono">${i + 1}</b>` },
    { h: "Priority", f: r => pill(r.priority || r.severity || r.risk) },
    { h: "Asset", f: r => `<b class="m">${H(r.asset_key || r.target || r.host || "—")}</b>` },
    { h: "Action", f: r => `<span style="font-size:12px">${H(String(r.action || r.recommendation || r.title || r.summary || "").slice(0, 150))}</span>` },
    { h: "Effort", f: r => r.effort || r.estimated_effort ? pill(r.effort || r.estimated_effort) : "—" },
  ], items) : `<pre class="out">${H(typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 2))}</pre>`;
  wire(box);
};
/* services/decrypt_window.for_scan_result: the year traffic recorded today could be read back. */
function decryptCell(w) {
  if (!w || w.status === "unknown") return "—";
  if (w.status === "protected") return `<span class="pill ok">not by a quantum computer</span>`;
  return `<span class="pill warn mono">${H(w.readable_from)}–${H(w.readable_by)}</span>`;
}
function decryptDetail(w) {
  if (!w) return "";
  const src = SAFEURL(w.source_url) ? ` <a href="${H(SAFEURL(w.source_url))}" target="_blank" rel="noopener">source</a>` : "";
  const now = new Date().getUTCFullYear();
  const life = w.status === "at_risk" && w.readable_from
    ? `<div style="font-size:11.5px;color:var(--ink2);margin-top:4px">Anything sent to this endpoint that must stay secret past ${H(w.readable_from)} (${H(w.readable_from - now)} years from now) is already exposed to recording.</div>` : "";
  const notes = (w.notes || []).map(n => `<div style="font-size:11.5px;color:var(--ink3);margin-top:4px">${H(n)}</div>`).join("");
  return `${decryptCell(w)}<div style="font-size:11.5px;margin-top:4px">${H(w.basis || "")}${src}</div>${life}${notes}`;
}
ACTIONS.scanDetail = (b) => {
  const key = b.dataset.k;
  const r = (S.scan.results || []).find(x => rTarget(x) === key);
  if (!r) return err("Result not found in the loaded scan");
  const chain = r.cert_chain || [];
  drawer(key, `${r.tls_version || "TLS"} · ${r.cipher_name || ""}`, `
    <div class="banner ${TONE(rRisk(r)) || "info"}">${TONE(rRisk(r)) === "ok" ? I.check : I.alert}
      <div><b>${H(TITLE(rRisk(r)))} risk${r.quantum_risk_score != null ? ` · quantum score ${NUM(r.quantum_risk_score)}` : ""}</b>
      <span class="bx">${H(r.quantum_safe_claim_explanation || r.pq_recommendation || "")}</span></div></div>
    <div style="height:16px"></div>

    ${card("Transport", kvList([
      ["TLS version", rawPill(r.tls_version)],
      ["Cipher", `<span class="mono">${H(r.cipher_name || "—")}</span>${r.cipher_bits ? ` <span class="pill mono">${NUM(r.cipher_bits)}-bit</span>` : ""}`],
      ["ALPN", r.alpn ? `<span class="mono">${H(r.alpn)}</span>` : ""],
      ["Supported versions", (r.tls_supported_versions || []).map(v => rawPill(v)).join(" ")],
      ["Forward secrecy", r.forward_secrecy_possible ? `<span class="pill ok">Available</span>` : `<span class="pill bad">Unavailable</span>`],
      ["Weak TLS 1.2 ciphers", (r.tls12_weak_accepted_ciphers || []).length
        ? `<span class="pill warn">${NUM(r.tls12_weak_accepted_ciphers.length)} accepted</span>` : `<span class="pill ok">none</span>`],
      ["Verification", r.verify_error ? `<span class="pill bad">${H(r.verify_error)}</span>` : `<span class="pill ok">${H(r.verify_mode || "verified")}</span>`],
    ]), { icon: I.lock, lift: false })}
    <div style="height:14px"></div>

    ${card("Certificate", kvList([
      ["Subject", `<span class="mono" style="font-size:11px">${H(r.subject || "—")}</span>`],
      ["Issuer", `<span class="mono" style="font-size:11px">${H(r.issuer || "—")}</span>`],
      ["Valid from", r.not_before ? DAY(r.not_before) : ""],
      ["Expires", r.not_after ? `${DAY(r.not_after)} <span class="pill ${r.days_until_expiry < 30 ? "bad" : r.days_until_expiry < 90 ? "warn" : "ok"} mono">${NUM(r.days_until_expiry)} days</span>` : ""],
      ["Public key", `<span class="mono">${H(r.key_type || "—")} ${H(r.key_detail || "")}</span>`],
      ["Signature", `<span class="mono">${H(r.sig_algorithm || r.signature_algorithm || "—")}</span>`],
      ["Chain", `${NUM(r.chain_length ?? chain.length)} certificates · ${rawPill(r.chain_confidence || "unknown")}`],
      ["Chain issues", (r.chain_issues || []).length ? `<span class="pill bad">${NUM(r.chain_issues.length)}</span> ${H(r.chain_issues.join("; ").slice(0, 120))}` : `<span class="pill ok">none</span>`],
      ["OCSP stapling", r.ocsp_stapled ? `<span class="pill ok">Stapled</span>` : r.ocsp_stapling_supported ? `<span class="pill warn">Supported, not stapled</span>` : `<span class="pill">Not supported</span>`],
      ["SAN entries", (r.san_dns || []).length ? `${NUM(r.san_dns.length)} names` : ""],
      ["Extended key usage", (r.eku || []).map(e => `<span class="pill mono">${H(e)}</span>`).join(" ")],
    ]), { icon: I.file, lift: false })}
    ${chain.length ? `<div style="height:14px"></div>${card("Certificate chain", `<div class="tl">${chain.map(c => `
      <div class="tli ${c.index === 0 ? "now" : "next"}"><div class="ty">#${H(c.index)}${c.index === 0 ? " — leaf" : ""}</div>
        <div class="te"><span class="mono" style="font-size:11px">${H(c.subject || "")}</span>
        <div style="color:var(--ink3);font-size:11px;margin-top:2px">issued by ${H(c.issuer || "—")}${
          c.not_after ? ` · expires ${DAY(c.not_after)}` : ""}</div></div></div>`).join("")}</div>`, { icon: I.layers, lift: false })}` : ""}
    <div style="height:14px"></div>

    ${(r.findings || []).length ? card(`Findings (${r.findings.length})`, `<div class="stack">${r.findings.map(f => `
      <div class="card" style="background:var(--surface2);padding:12px">
        <div class="spread"><b style="font-size:12.5px">${H(f.title || f.rule_id)}</b>${pill(f.severity)}</div>
        ${f.description || f.detail ? `<div style="font-size:11.5px;color:var(--ink2);line-height:1.55;margin-top:5px">${H(f.description || f.detail)}</div>` : ""}
        ${f.remediation || f.recommendation ? `<div class="banner ok" style="font-size:11.5px;padding:8px 10px;margin-top:8px">${I.wrench}
          <div><span class="bx">${H(f.remediation || f.recommendation)}</span></div></div>` : ""}
        <div class="mono" style="font-size:10px;color:var(--ink3);margin-top:6px">${H(f.rule_id || "")}</div>
      </div>`).join("")}</div>`, { icon: I.bug, lift: false })
      : `<div class="banner ok">${I.check}<div><b>No findings</b><span class="bx">This endpoint passed every rule in the active set.</span></div></div>`}
    <div style="height:14px"></div>

    ${card("Post-quantum posture", kvList([
      ["Post-quantum relevance", rawPill(r.pq_relevance)],
      ["Quantum risk", `${rawPill(r.quantum_risk_level)} ${r.quantum_risk_score != null ? `<span class="pill mono">${NUM(r.quantum_risk_score)}/100</span>` : ""}`],
      ["HNDL risk", rawPill(r.harvest_now_decrypt_later_risk)],
      ["Recorded traffic readable from", decryptDetail(r.decrypt_window)],
      ["Readiness level", rawPill(r.quantum_readiness_level)],
      ["Migration status", rawPill(r.pq_migration_status)],
      ["Crypto agility", r.crypto_agility_score != null ? `<span class="mono">${NUM(r.crypto_agility_score)}/100</span>` : ""],
      ["Classical dependency", r.classical_crypto_dependency ? `<span class="pill bad">Yes — ${H(r.classical_algorithm || "")} ${H(r.classical_algorithm_detail || "")}</span>` : `<span class="pill ok">No</span>`],
      ["Provider", r.provider_guess ? `${H(r.provider_guess)} · ${rawPill(r.provider_pq_support_status || "")}` : ""],
      ["Provider note", r.provider_pq_support_note ? `<span style="font-size:11.5px">${H(r.provider_pq_support_note)}</span>` : ""],
      ["Blockers", (r.pq_blockers || []).length ? r.pq_blockers.map(x => `<span class="pill bad">${H(x)}</span>`).join(" ") : `<span class="pill ok">none</span>`],
    ]), { icon: I.atom, lift: false })}
    ${(r.recommended_quantum_safe_controls || []).length ? `<div style="height:14px"></div>
      ${card("Recommended controls", table([
        { h: "Control", f: c => `<b>${H(c.control)}</b>` },
        { h: "Status", f: c => pill(c.status) },
        { h: "Why", f: c => `<span style="font-size:11.5px">${H(String(c.why || "").slice(0, 130))}</span>` },
      ], r.recommended_quantum_safe_controls), { icon: I.shield, flush: true, lift: false })}` : ""}
    <div style="height:14px"></div>
    ${card("Raw record", `<pre class="out">${H(JSON.stringify(r, null, 2))}</pre>`,
      { lift: false, icon: I.terminal, act: `<button class="btn xs" data-copy='${H(JSON.stringify(r))}'>Copy</button>` })}`);
};

/* ==========================================================================
   VIEW: ASSETS — inventory, tags, collections, repositories
   ========================================================================== */
VIEWS.assets = async (host) => {
  const [assets, tags, colls, repos, baselines, gov, passive] = await all([
    "/assets", "/tags", "/collections", "/repositories", "/baselines", "/governance/certificates",
    "/v1/runtime/passive/endpoints",
  ]);
  const A = assets.ok ? rows(assets.data) : [];
  const envs = {}, owners = {}, crit = {};
  A.forEach(a => {
    envs[a.environment || "unset"] = (envs[a.environment || "unset"] || 0) + 1;
    owners[a.owner || "unassigned"] = (owners[a.owner || "unassigned"] || 0) + 1;
    crit[a.criticality || "unset"] = (crit[a.criticality || "unset"] || 0) + 1;
  });
  const G = gov.ok ? gov.data : null;

  host.innerHTML = `${viewLead("Command / Asset Inventory", "Every certificate and key, with an owner beside it.",
    "The cryptographic asset registry: owners, teams, environments, tags and collections, built from scan results and imports.")}
    <div class="g g5">
      ${kpi("Total assets", NUM(A.length), { icon: I.server, tone: "var(--brand)", sub: `${Object.keys(owners).length} distinct owners` })}
      ${kpi("Certificates expired", NUM(G?.summary?.expired ?? 0), { icon: I.alert, tone: "var(--bad)" })}
      ${kpi("Expiring soon", NUM(G?.summary?.expiring_soon ?? 0), { icon: I.clock, tone: "var(--warn)", sub: `within ${NUM(G?.warning_days ?? 30)} days` })}
      ${kpi("Healthy certs", NUM(G?.summary?.healthy ?? 0), { icon: I.check, tone: "var(--ok)" })}
      ${kpi("Baselines", NUM(baselines.ok ? rows(baselines.data, "baselines").length : 0), { icon: I.target, tone: "var(--accent)", sub: "assets pinned to a reference scan" })}
    </div>

    ${sec("Inventory", `<div class="row" style="margin-bottom:12px">
      <input class="inp" id="aq" placeholder="Filter by asset, owner, team or environment…" style="max-width:340px">
      <span class="grow"></span>
      ${actBtn("Import CSV", "assetCsv", { cls: "btn sm", icon: I.plus })}
      ${actBtn("Discover repo ownership", "discoverOwn", { cls: "btn sm" })}
    </div>` + card("", `<div id="aTable">${bind(assets, () => assetTable(A), "/assets")}</div>`, { flush: true, lift: false }))}

    <div class="g g3">
      ${card("By environment", barChart(Object.entries(envs).map(([k, v]) => ({ k, v })), { horizontal: true }), { icon: I.layers })}
      ${card("By criticality", donut(Object.entries(crit).map(([k, v]) => ({ k, v, c: SEV_COLOR[k.replace("tier-", "")] })), { center: NUM(A.length), sub: "assets" }), { icon: I.target })}
      ${card("Top owners", barChart(Object.entries(owners).sort((a, b) => b[1] - a[1]).slice(0, 7).map(([k, v]) => ({ k, v })), { horizontal: true }), { icon: I.users })}
    </div>

    ${sec("Passive discovery", card("", `<div id="passiveBox">${bind(passive, (d) => passiveTable(rows(d)), "/v1/runtime/passive/endpoints")}</div>`,
      { flush: true, lift: false, sub: "Hosts, TLS versions, ciphers and key-exchange groups seen in proxy logs — no scan needed" }))}

    ${sec("Grouping", `<div class="g g3">
      ${card("Collections", bind(colls, (d) => {
        const c = rows(d);
        return c.length ? `<div class="stack">${c.map(x => `<div class="lrow">
          <div class="grow"><b style="font-size:12.5px">${H(x.name || x.id)}</b>
          <div style="font-size:11px;color:var(--ink3)">${H(x.description || "")} ${x.asset_count != null ? `· ${NUM(x.asset_count)} assets` : ""}</div></div>
          ${actBtn("Scan", "collScan", { cls: "btn xs", data: { id: x.id } })}</div>`).join("")}</div>`
          : emptyBox("Group assets into collections to scan them together.", I.box, "No collections");
      }, "/collections"), { icon: I.box, act: actBtn("New", "newColl", { cls: "btn xs", icon: I.plus }) })}
      ${card("Tags", bind(tags, (d) => {
        const t = rows(d);
        return t.length ? `<div class="chipRow">${t.map(x => `<span class="chip">${H(x.name || x.tag || x)}
          ${x.count != null ? `<b class="mono" style="font-size:10px">${NUM(x.count)}</b>` : ""}</span>`).join("")}</div>`
          : emptyBox("No tags defined yet.", I.flag, "No tags");
      }, "/tags"), { icon: I.flag })}
      ${card("Repositories", bind(repos, (d) => {
        const r = rows(d);
        return r.length ? `<div class="stack">${r.slice(0, 10).map(x => `<div class="lrow">
          <div class="grow"><b style="font-size:12.5px">${H(x.full_name || x.name || x.id)}</b>
          <div style="font-size:11px;color:var(--ink3)">${H(x.owner || x.team || "")} ${x.default_branch ? `· ${H(x.default_branch)}` : ""}</div></div>
          ${SAFEURL(x.html_url) ? `<a class="btn xs ghost" href="${H(SAFEURL(x.html_url))}" target="_blank" rel="noopener">Open</a>` : ""}</div>`).join("")}</div>`
          : emptyBox("Connect GitHub to sync repositories.", I.git, "No repositories");
      }, "/repositories"), { icon: I.git, act: actBtn("Integrations", "nav", { cls: "btn xs ghost", data: { to: "integrations" } }) })}
    </div>`)}

    ${sec("Certificate governance", `<div class="g g2">
      ${bind(gov, (d) => card("Certificate inventory", table([
        { h: "Asset", f: r => `<b class="m">${H(r.asset_key)}</b><span class="sub">${H(r.owner || "unassigned")}</span>` },
        { h: "Status", f: r => pill(r.status || r.certificate_status || "unknown") },
        { h: "Expires", f: r => r.not_after ? `${DAY(r.not_after)}<span class="sub">${AGO(r.not_after)}</span>` : "—" },
        { h: "Algorithm", f: r => `<span class="m">${H(r.signature_algorithm || r.algorithm || "—")}</span>` },
      ], rows(d), { max: "380px", empty: "No certificates discovered" }), { icon: I.lock, flush: true, sub: `${NUM((d && d.inventory_coverage && d.inventory_coverage.assets_in_report) || rows(d).length)} tracked` }), "/governance/certificates")}
      ${card("Shadow IT & unmanaged crypto", `<div id="shadowBox">${skel(2, 34)}</div>`,
        { icon: I.eye, sub: "Endpoints discovered outside the managed inventory", act: actBtn("Scan for shadow IT", "shadow", { cls: "btn xs" }) })}
    </div>`)}`;

  const q = $("#aq");
  q.oninput = () => {
    const s = q.value.trim().toLowerCase();
    const f = s ? A.filter(a => JSON.stringify(a).toLowerCase().includes(s)) : A;
    $("#aTable").innerHTML = assetTable(f);
    wire($("#aTable"));
  };
  ACTIONS.shadow();
  navBadge("assets", A.length || "");
};
/* Passive discovery: endpoints learned from proxy/sensor logs (POST /v1/runtime/passive/ingest). */
const PASSIVE_PQ = { pq_safe_key_exchange: ["ok", "PQ key exchange"], quantum_vulnerable: ["bad", "quantum-vulnerable"], unknown: ["", "group not logged"] };
const passiveBadge = (a) => {
  const m = a.metadata || {};
  if (!((m.discovery_sources || []).includes("passive") || (a.tags || []).includes("passive-discovered"))) return "";
  const [tone, label] = PASSIVE_PQ[m.passive_pq_status] || ["", "unclassified"];
  return ` <span class="pill mono" title="Seen in proxy logs (passive)">passive</span> <span class="pill ${tone}">${H(label)}</span>`;
};
const passiveTable = (items) => table([
  { h: "Endpoint", w: "26%", f: e => `<b class="m">${H(e.asset_key)}</b><span class="sub">${H(e.source_format)} · passive</span>` },
  { h: "TLS", f: e => `<span class="m">${H(e.tls_version || "—")}</span>` },
  { h: "Key exchange", f: e => e.key_exchange_group ? `<span class="m">${H(e.key_exchange_group)}</span>` : `<span class="pill">${e.group_logged_by_source ? "not logged" : "source cannot log"}</span>` },
  { h: "Cipher", f: e => `<span class="m" style="font-size:11px">${H(e.cipher || "—")}</span>` },
  { h: "PQ status", f: e => { const [t, l] = PASSIVE_PQ[e.pq_status] || ["", e.pq_status]; return `<span class="pill ${t}">${H(l)}</span>`; } },
  { h: "Seen", f: e => `<span class="mono">${NUM(e.observation_count)}×</span><span class="sub">${H(AGO(e.last_seen))}</span>` },
], items, { max: "420px", empty: "No passive observations yet. Create an ingest token and point Fluent Bit or Vector at /v1/runtime/passive/ingest." });
const assetTable = (A) => table([
  { h: "Asset key", w: "24%", f: a => `<b class="m">${H(a.asset_key)}</b>${passiveBadge(a)}${a.repository_name ? `<span class="sub">${H(a.repository_name)}</span>` : ""}` },
  { h: "Owner", f: a => a.owner ? `<span>${H(a.owner)}</span><span class="sub">${H(a.team || "")}</span>` : `<span class="pill">unassigned</span>` },
  { h: "Environment", f: a => a.environment ? pill(a.environment) : "—" },
  { h: "Criticality", f: a => a.criticality ? pill(a.criticality) : "—" },
  { h: "Data lifetime", f: a => a.confidentiality_lifetime ? `<span class="m">${H(a.confidentiality_lifetime)}</span>` : "—" },
  { h: "Tags", f: a => (a.tags || []).length ? `<span class="chipRow">${a.tags.slice(0, 3).map(t => `<span class="pill mono">${H(t.name || t)}</span>`).join("")}</span>` : "—" },
  { h: "Updated", f: a => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(a.updated_at))}</span>` },
  { h: "", w: "1%", f: a => actBtn("Edit", "editAsset", { cls: "btn xs ghost", data: { k: a.asset_key } }) },
], A, { max: "520px", empty: "No assets in the inventory. Run a TLS scan or import a CSV to populate it." });

ACTIONS.shadow = async () => {
  const box = $("#shadowBox"); if (!box) return;
  const r = await safe("/governance/shadow-it");
  box.innerHTML = bind(r, (d) => {
    const list = rows(d);
    return list.length ? table([
      { h: "Endpoint", f: x => `<b class="m">${H(x.asset_key || x.host || x.endpoint)}</b>` },
      { h: "Reason", f: x => `<span style="font-size:11.5px">${H(x.reason || x.detail || "unmanaged")}</span>` },
      { h: "Risk", f: x => pill(x.risk || x.severity) },
    ], list, { max: "300px" }) : `<div class="banner ok">${I.check}<div><b>No shadow IT detected</b>
      <span class="bx">All discovered cryptographic endpoints are in the managed inventory.</span></div></div>`;
  }, "/governance/shadow-it");
  wire(box);
};
ACTIONS.editAsset = async (b) => {
  const key = b.dataset.k;
  const a = rows((await safe("/assets")).data).find(x => x.asset_key === key) || { asset_key: key };
  modal(`Edit ${key}`, `<div class="col">
    ${["owner", "team", "environment", "criticality", "confidentiality_lifetime", "notes"].map(f =>
      `<div class="field"><label for="fa_${f}">${TITLE(f)}</label>
       <input class="inp" id="fa_${f}" value="${H(a[f] || "")}"></div>`).join("")}
  </div>`, `<button class="btn" data-close type="button">Cancel</button>
    <button class="btn pri" data-act="saveAsset" data-k="${H(key)}" type="button">Save asset</button>`);
};
ACTIONS.saveAsset = async (b) => {
  const body = {};
  ["owner", "team", "environment", "criticality", "confidentiality_lifetime", "notes"].forEach(f => body[f] = $("#fa_" + f).value);
  const r = await safe(`/assets/${encodeURIComponent(b.dataset.k)}`, { method: "PUT", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Asset updated"); retry();
};
ACTIONS.assetCsv = () => modal("Import assets from CSV", `
  <div class="field"><label for="csvBody">CSV content — header row required</label>
    <textarea class="inp" id="csvBody" placeholder="asset_key,owner,team,environment,criticality&#10;api.example.com:443,platform,api,prod,tier-1"></textarea></div>
  <div class="banner info" style="margin-top:12px">${I.info}<div><span class="bx">Posted to
    <span class="mono">/assets/import-csv</span>. Existing assets are updated in place.</span></div></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="assetCsvGo" type="button">Import</button>`);
ACTIONS.assetCsvGo = async () => {
  const r = await safe("/assets/import-csv", { method: "POST", body: { csv: $("#csvBody").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok(`Imported ${NUM(r.data.imported ?? r.data.count ?? 0)} assets`); retry();
};
ACTIONS.discoverOwn = async () => {
  const r = await safe("/repositories/discover-ownership", { method: "POST", body: {} });
  r.ok ? ok(`Ownership discovery complete (${NUM(r.data.matched ?? r.data.count ?? 0)} matched)`) : err(r.err);
};
ACTIONS.newColl = () => modal("New collection", `<div class="col">
  <div class="field"><label for="ncName">Name</label><input class="inp" id="ncName" placeholder="Production edge"></div>
  <div class="field"><label for="ncDesc">Description</label><input class="inp" id="ncDesc" placeholder="Internet-facing tier-1 services"></div>
  <div class="field"><label for="ncT">Targets (one per line)</label><textarea class="inp" id="ncT" placeholder="api.example.com:443"></textarea></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="newCollGo" type="button">Create</button>`);
ACTIONS.newCollGo = async () => {
  const body = { name: $("#ncName").value, description: $("#ncDesc").value,
    targets: $("#ncT").value.split(/\n+/).map(s => s.trim()).filter(Boolean) };
  const r = await safe("/collections", { method: "POST", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Collection created"); retry();
};
ACTIONS.collScan = async (b) => {
  const r = await safe(`/collections/${encodeURIComponent(b.dataset.id)}/scan`, { method: "POST", body: {} });
  r.ok ? ok("Collection scan queued") : err(r.err);
};

/* ==========================================================================
   VIEW: CBOM / SBOM
   ========================================================================== */
/* The CBOM view answers what a reviewer asks first — how much of this is
 * quantum-vulnerable — before listing components, and shows the supply-chain
 * inputs (imports, webhook ingests) that feed it instead of only counting them. */
const CBOM_Q = {
  classical: ["Quantum-vulnerable", "tBad"],
  pq: ["Post-quantum", "tOk"],
  na: ["No algorithm recorded", "tNa"],
};
function cbomQuantum(c) {
  const s = JSON.stringify(c).toLowerCase();
  if (/ml-kem|mlkem|kyber|dilithium|ml-dsa|slh-dsa|sphincs|falcon|hybrid|x25519kyber/.test(s)) return "pq";
  if (/\brsa|ecdsa|ecdh|\bdh\b|\bdsa\b|x25519|p-256|p-384|secp|ed25519/.test(s)) return "classical";
  return "na";
}

VIEWS.cbom = async (host) => {
  const [cbom, imports, hook, inv] = await all(["/cbom", "/sbom/imports", "/cbom/webhook/ingests", "/v1/crypto-inventory?limit=200"]);
  const invList = inv.ok ? rows(inv.data, "assets") : [];
  const C = cbom.ok ? cbom.data : null;
  const comps = C?.components || [];
  const counts = { classical: 0, pq: 0, na: 0 };
  comps.forEach(c => { counts[cbomQuantum(c)]++; });
  const byType = {};
  comps.forEach(c => { const t = c.cryptoProperties?.assetType || c.type || "unknown"; byType[t] = (byType[t] || 0) + 1; });
  const importList = imports.ok ? rows(imports.data, "imports") : [];
  const ingests = hook.ok ? rows(hook.data, "ingests") : [];
  const when = v => AGO(typeof v === "number" ? new Date(v < 1e12 ? v * 1000 : v).toISOString() : v);
  const distinctDocs = new Set(ingests.map(i => i.sha256).filter(Boolean)).size;
  const tool = C?.metadata?.tools?.components?.[0];

  host.innerHTML = `${viewLead("Command / CBOM · SBOM", "A cryptographic bill of materials you can hand over.",
    "CycloneDX output covering the algorithms, key material and components found across this workspace.",
    [["Components", NUM(comps.length)], ["Quantum-vulnerable", NUM(counts.classical)], ["Format", `${C?.bomFormat || "CycloneDX"} ${C?.specVersion || ""}`.trim()]])}

    <div class="cbomTools">
      <a class="btn sm pri" href="${H(S.base)}/cbom" target="_blank" rel="noopener">${I.dl}Download JSON</a>
      <a class="btn sm" href="${H(S.base)}/cbom.csv" target="_blank" rel="noopener">${I.dl}Download CSV</a>
      ${actBtn("Import CBOM", "cbomkitImport", { cls: "btn sm", icon: I.plus })}
      ${actBtn("Import SBOM", "sbomImport", { cls: "btn sm", icon: I.plus })}
      ${actBtn("Webhook setup", "cbomHook", { cls: "btn sm" })}
      <span class="grow"></span>
      ${C ? `<span class="liveMeta">Serial …${H(String(C.serialNumber || "").slice(-12))} · generated ${H(AGO(C.metadata?.timestamp))}</span>` : ""}
    </div>

    ${comps.length ? `<section class="vendSummary">
      <div>
        <span class="vendLabel">Quantum readiness · ${NUM(comps.length)} component${comps.length === 1 ? "" : "s"}</span>
        <div class="tierBar" role="img" aria-label="${H(Object.entries(counts).map(([k, n]) => `${n} ${CBOM_Q[k][0]}`).join(", "))}">
          ${Object.entries(counts).filter(([, n]) => n).map(([k, n]) => `<i class="${CBOM_Q[k][1]}" style="flex:${n}"></i>`).join("")}</div>
        <ul class="tierLegend">${Object.entries(counts).map(([k, n]) => `<li class="${CBOM_Q[k][1]}"><i></i>${H(CBOM_Q[k][0])}<b>${NUM(n)}</b></li>`).join("")}</ul>
      </div>
      <div class="vendDims">
        <span class="vendLabel">By asset type</span>
        ${Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<div class="dimRow"><span>${H(TITLE(k))}</span>
          <span class="dimMeter"><i style="width:${clamp(n / comps.length * 100, 0, 100)}%"></i></span><b>${NUM(n)}</b></div>`).join("")}
        <dl class="qtFacts cbomFacts">
          <div><dt>Dependencies</dt><dd>${NUM((C?.dependencies || []).length)}</dd></div>
          <div><dt>Vulnerabilities</dt><dd>${NUM((C?.vulnerabilities || []).length)}</dd></div>
          ${tool ? `<div><dt>Generated by</dt><dd>${H(tool.name || "")} ${H(tool.version || "")}</dd></div>` : ""}
        </dl>
      </div>
    </section>` : ""}

    ${sec("Components", bind(cbom, () => card("", table([
      { h: "Component", w: "26%", f: c => `<b>${H(c.name)}</b><span class="sub mono">${H(c["bom-ref"] || "")}</span>` },
      { h: "Asset type", f: c => pill(c.cryptoProperties?.assetType || c.type || "unknown") },
      { h: "Primitive / protocol", f: c => `<span class="m">${H(c.cryptoProperties?.algorithmProperties?.primitive
          || c.cryptoProperties?.protocolProperties?.type || "—")}</span>` },
      { h: "Version / parameters", f: c => `<span class="m">${H(c.cryptoProperties?.protocolProperties?.version
          || c.cryptoProperties?.algorithmProperties?.parameterSetIdentifier || c.version || "—")}</span>` },
      { h: "OID / cipher suites", f: c => `<span class="m">${H(c.cryptoProperties?.oid
          || (c.cryptoProperties?.protocolProperties?.cipherSuites || []).map(s => s.name).filter(Boolean).slice(0, 2).join(", ") || "—")}</span>` },
      { h: "Quantum status", f: c => { const q = CBOM_Q[cbomQuantum(c)]; return `<span class="tierChip ${q[1]}"><i></i>${H(q[0])}</span>`; } },
    ], comps, { max: "520px", empty: "No cryptographic components discovered yet — run a TLS scan first." }),
      { flush: true, lift: false }), "/cbom"))}

    ${sec("Supply chain", `<div class="qtGrid">
      ${bind(imports, () => card("SBOM imports", importList.length ? table([
        { h: "Source", f: r => `<b>${H(r.source || r.filename || r.name || r.id)}</b><span class="sub">${H(AGO(r.created_at || r.imported_at))}</span>` },
        { h: "Format", f: r => pill(r.format || "cyclonedx") },
        { h: "Components", num: true, f: r => NUM(r.component_count ?? r.components ?? 0) },
        { h: "", w: "1%", f: r => actBtn("Delete", "sbomDel", { cls: "btn xs danger", data: { id: r.id } }) },
      ], importList) : `<p class="qtMsg" style="margin:0">No SBOMs imported yet. Import a CycloneDX or SPDX document to map third-party components against this bill of materials.</p>`,
        { icon: I.box, flush: importList.length > 0, act: actBtn("Import", "sbomImport", { cls: "btn xs", icon: I.plus }) }), "/sbom/imports")}
      ${bind(inv, () => card("Imported crypto inventory", invList.length ? table([
        { h: "Asset", f: a => `<b>${H(a.name)}</b><span class="sub mono">${H(a.algorithm || a.asset_type)}</span>` },
        { h: "Type", f: a => pill(a.asset_type) },
        { h: "Sources", f: a => `<span class="m">${H((a.sources || []).join(", "))}</span>` },
        { h: "Seen", num: true, f: a => NUM(a.occurrence_count ?? 0) },
        { h: "Quantum status", f: a => { const q = CBOM_Q[a.pq_safe ? "pq" : a.quantum_vulnerable ? "classical" : "na"]; return `<span class="tierChip ${q[1]}"><i></i>${H(q[0])}</span>`; } },
      ], invList, { max: "380px" }) : `<p class="qtMsg" style="margin:0">Nothing imported yet. Import a CBOM produced by CBOMkit (CycloneDX 1.6) to add the algorithms, keys and protocols it found in source code.</p>`,
        { icon: I.layers, flush: invList.length > 0, sub: `${NUM(invList.length)} deduplicated asset${invList.length === 1 ? "" : "s"}`,
          act: actBtn("Import", "cbomkitImport", { cls: "btn xs", icon: I.plus }) }), "/v1/crypto-inventory")}
      ${bind(hook, () => card("Webhook ingests", ingests.length ? `
        <div class="ingSum"><b>${NUM(ingests.length)}</b>ingest${ingests.length === 1 ? "" : "s"} · ${NUM(distinctDocs)} distinct document${distinctDocs === 1 ? "" : "s"} · last ${H(when(ingests[0].created_at))}</div>
        ${ingests.every(i => !Number(i.components)) ? `<p class="ingWarn">None of these documents contained components. Check the payload your pipeline sends.</p>` : ""}
        <ul class="ingList">${ingests.slice(0, 5).map(i => `<li>
          <span class="m">${H(String(i.sha256 || "—").slice(0, 12))}</span><small>${H(when(i.created_at))}</small>
          <span>${H(i.repo || "unknown repo")} · ${NUM(i.components ?? 0)} components · ${NUM(i.classical ?? 0)} classical · ${NUM(i.pq ?? 0)} post-quantum</span></li>`).join("")}</ul>`
        : `<p class="qtMsg" style="margin:0">No webhook ingests yet. Set up the CBOM webhook to push documents from CI.</p>`,
        { icon: I.plug, act: actBtn("Setup", "cbomHook", { cls: "btn xs" }) }), "/cbom/webhook/ingests")}
      ${card("Supply-chain crypto scan", `
        <div class="field"><label for="scRepo">Repository or package manifest URL</label>
          <input class="inp" id="scRepo" placeholder="https://github.com/org/repo"></div>
        <div class="row" style="margin-top:12px">${actBtn("Run supply-chain scan", "supplyScan", { cls: "btn sm pri", icon: I.play })}</div>
        <div id="supplyOut" style="margin-top:12px"></div>`, { icon: I.truck, sub: "Detect classical crypto in dependencies" })}
    </div>`)}

    ${(C?.vulnerabilities || []).length ? sec("Vulnerabilities", card("", table([
      { h: "ID", f: v => `<b class="m">${H(v.id)}</b>` },
      { h: "Severity", f: v => pill(v.ratings?.[0]?.severity || v.severity) },
      { h: "Affects", f: v => `<span class="m">${H((v.affects || []).map(a => a.ref).join(", ").slice(0, 60))}</span>` },
      { h: "Description", f: v => `<span style="font-size:11.5px">${H(String(v.description || "").slice(0, 130))}</span>` },
    ], C.vulnerabilities), { flush: true, lift: false })) : ""}`;
  navBadge("cbom", comps.length || "");
};
/* "Import SBOM": /sbom/import takes a multipart upload in the "file" field, not a JSON body. */
ACTIONS.sbomImport = () => modal("Import an SBOM", `
  <div class="field"><label for="sbFile">SBOM file (CycloneDX JSON)</label><input class="inp" id="sbFile" type="file" accept=".json,application/json"></div>
  <div class="field" style="margin-top:12px"><label for="sbIn">…or paste the document</label><textarea class="inp" id="sbIn" style="min-height:180px"></textarea></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="sbomImportGo" type="button">Import</button>`);
ACTIONS.sbomImportGo = async () => {
  const f = $("#sbFile")?.files?.[0];
  const text = f ? await f.text() : $("#sbIn").value;
  if (!text.trim()) return err("Choose a file or paste an SBOM");
  try { JSON.parse(text); } catch { return err("Invalid JSON"); }
  const form = new FormData();
  form.append("file", new Blob([text], { type: "application/json" }), (f && f.name) || "sbom.json");
  const r = await safe("/sbom/import", { method: "POST", body: form, timeout: 120000 });
  if (!r.ok) return err(r.err, "SBOM not imported");
  $("#overlay").innerHTML = ""; ok(`${NUM(r.data?.crypto_component_count ?? 0)} cryptographic components found`, "SBOM imported"); retry();
};
ACTIONS.cbomkitImport = () => modal("Import a CBOM", `
  <div class="field"><label for="ckFile">CBOM file (CycloneDX 1.6 JSON, e.g. as written by CBOMkit)</label><input class="inp" id="ckFile" type="file" accept=".json,application/json"></div>
  <div class="field" style="margin-top:12px"><label for="ckIn">…or paste the document</label><textarea class="inp" id="ckIn" style="min-height:180px" placeholder='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[…]}'></textarea></div>
  <div class="field" style="margin-top:12px"><label for="ckSrc">Produced by</label>
    <select class="inp" id="ckSrc"><option value="cbomkit">CBOMkit</option><option value="cbom">Another CycloneDX 1.6 tool</option></select></div>
  <p class="qtMsg">The document is validated against the CycloneDX 1.6 schema. Assets already in the inventory are merged, not duplicated. CI pipelines push to the webhook instead (Webhook setup).</p>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="cbomkitImportGo" type="button">Import</button>`);
ACTIONS.cbomkitImportGo = async () => {
  const f = $("#ckFile")?.files?.[0];
  const text = f ? await f.text() : $("#ckIn").value;
  if (!text.trim()) return err("Choose a file or paste a CBOM");
  try { JSON.parse(text); } catch { return err("Invalid JSON"); }
  const name = encodeURIComponent((f && f.name) || "cbom.json");
  const src = $("#ckSrc")?.value === "cbom" ? "cbom" : "cbomkit";
  const r = await safe(`/v1/cbom/import?source=${src}&filename=${name}`, { method: "POST", body: text, timeout: 120000 });
  if (!r.ok) return err(r.err, "CBOM not imported");
  const d = r.data || {};
  $("#overlay").innerHTML = "";
  ok(`${NUM(d.inventory_assets ?? 0)} assets · ${NUM(d.new_inventory_assets ?? 0)} new · ${NUM(d.deduplicated_inventory_assets ?? 0)} already known`, "CBOM imported");
  retry();
};
ACTIONS.sbomDel = async (b) => {
  const r = await safe(`/sbom/imports/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
  r.ok ? (ok("Import deleted"), retry()) : err(r.err);
};
/* CBOM webhook (routers/cbom_ingest.py): CI posts to /v1/runtime/cbom/ingest with a per-org ingest
   token; an optional signing key makes signatures mandatory. Setup is read-only; secrets appear once. */
ACTIONS.cbomHook = async () => {
  const r = await safe("/cbom/webhook/setup");
  if (!r.ok) return err(r.err);
  const d = r.data || {};
  drawer("CBOM webhook setup", "/cbom/webhook/setup", `
    <dl class="qtFacts cbomFacts">
      <div><dt>CI endpoint</dt><dd class="m">${H(d.endpoint || "")}</dd></div>
      <div><dt>Signed uploads</dt><dd>${d.signing_required ? "required" : "not required (no signing key)"}</dd></div>
      <div><dt>Active ingest tokens</dt><dd>${NUM((d.ingest_tokens || []).length)}</dd></div>
    </dl>
    <div class="row" style="margin:12px 0;gap:8px">
      ${actBtn("Create ingest token", "cbomTokenNew", { cls: "btn sm pri", icon: I.key })}
      ${actBtn(d.signing_required ? "Rotate signing key" : "Create signing key", "cbomSignKey", { cls: "btn sm", icon: I.lock })}
    </div>
    <div id="cbomSecret"></div>
    <label class="vendLabel">GitHub Actions step</label><pre class="out">${H(d.github_actions_step || "")}</pre>
    <ul class="qtMsg">${(d.next_steps || []).map(s => `<li>${H(s)}</li>`).join("")}</ul>`);
};
const cbomShowSecret = (title, secret, note) => {
  const box = $("#cbomSecret"); if (!box) return;
  box.innerHTML = `<div class="banner warn">${I.key}<div><span class="bx"><b>${H(title)}</b> — ${H(note || "Shown once.")}</span>
    <pre class="out">${H(secret)}</pre><button class="btn xs" data-copy='${H(secret)}'>Copy</button></div></div>`;
  wire(box);
};
ACTIONS.cbomTokenNew = async () => {
  const r = await safe("/cbom/ingest-tokens", { method: "POST", body: { name: "ci" } });
  r.ok ? cbomShowSecret("MORROW_CBOM_INGEST_TOKEN", r.data.secret, r.data.note) : err(r.err);
};
ACTIONS.cbomSignKey = async () => {
  const r = await safe("/cbom/webhook/signing-key", { method: "POST" });
  r.ok ? cbomShowSecret("MORROW_CBOM_SIGNING_KEY", r.data.secret, r.data.note) : err(r.err);
};
ACTIONS.supplyScan = async () => {
  const box = $("#supplyOut");
  box.innerHTML = skel(2, 30);
  const r = await safe("/supply-chain/scan", { method: "POST", body: { repo_url: $("#scRepo").value } });
  box.innerHTML = bind(r, (d) => {
    const list = rows(d, "findings", "packages");
    return list.length ? table([
      { h: "Package", f: x => `<b class="m">${H(x.name || x.package)}</b>` },
      { h: "Severity", f: x => pill(x.severity) },
      { h: "Reason", f: x => `<span style="font-size:11.5px">${H(String(x.reason || x.detail || "").slice(0, 90))}</span>` },
    ], list, { max: "260px" }) : autoKV(d);
  }, "/supply-chain/scan");
  wire(box);
};

/* ==========================================================================
   VIEW: HNDL — harvest-now-decrypt-later exposure
   ========================================================================== */
/* HNDL exposure is a question about time: what is captured now, and when it
 * becomes readable. So the view leads with the priority queue and then draws
 * the two curves that set it — exposure accumulating year by year, and the
 * modelled chance each algorithm is broken — against the model's Q-Day. */
const HNDL_CLASS = {
  rsa2048: "RSA-2048", rsa3072: "RSA-3072", rsa4096: "RSA-4096", ecc256: "ECC P-256", ecc384: "ECC P-384",
  x25519: "X25519", dh_classical: "Classical DH", pq_hybrid: "Post-quantum hybrid", pq_pure: "post-quantum", unknown_classical: "Unknown classical",
};
const hndlClass = k => HNDL_CLASS[k] || TITLE(String(k || "unknown"));
const hndlTone = tier => ({ critical: "tBad", high: "tWarn", medium: "tInfo", low: "tOk" })[String(tier || "").toLowerCase()] || "tNa";
const HNDL_TIER_COLOR = { critical: "var(--bad)", high: "var(--warn)", medium: "var(--info)", low: "var(--ok)" };

function hndlExposureChart(timeline, qYear) {
  const pts = (timeline || []).map(p => ({ yr: Number(p.year), v: Number(p.total_exposure_usd ?? p.exposure_usd ?? p.value) || 0 }))
    .filter(p => Number.isFinite(p.yr)).sort((a, b) => a.yr - b.yr);
  if (pts.length < 2) return emptyBox("Exposure accumulates once assets carry harvest windows and data-lifetime metadata.", I.chart, "No timeline yet");
  const W = 640, HT = 250, L = 58, R = 12, T = 26, B = 30;
  const max = Math.max(...pts.map(p => p.v), 1);
  const mag = 10 ** Math.floor(Math.log10(max));
  const top = Math.ceil(max / mag) * mag;
  const slot = (W - L - R) / pts.length, bw = slot * .58;
  const x = i => L + (i + .5) * slot, y = v => T + (HT - T - B) * (1 - v / top);
  const grid = [0, top / 2, top].map(v => `<line class="hxGrid" x1="${L}" x2="${W - R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}"/>
    <text class="hxAxis" x="${L - 8}" y="${(y(v) + 3).toFixed(1)}" text-anchor="end">${H(USD(v))}</text>`).join("");
  const peak = pts.reduce((m, p, i) => (p.v > pts[m].v ? i : m), 0);
  const bars = pts.map((p, i) => {
    const after = Number.isFinite(Number(qYear)) && p.yr >= Number(qYear);
    const h = Math.max(1, HT - B - y(p.v));
    return `<rect x="${(x(i) - bw / 2).toFixed(1)}" y="${(HT - B - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${h.toFixed(1)}" style="fill:${after ? "var(--bad)" : "var(--warn)"};opacity:${after ? .9 : .55}"><title>${p.yr}: ${H(USD(p.v))}</title></rect>
      <text class="hxAxis" x="${x(i).toFixed(1)}" y="${HT - B + 16}" text-anchor="middle">${p.yr}</text>
      ${i === peak || i === pts.length - 1 ? `<text class="hxValue" x="${x(i).toFixed(1)}" y="${(HT - B - h - 7).toFixed(1)}" text-anchor="middle">${H(USD(p.v))}</text>` : ""}`;
  }).join("");
  const qi = pts.findIndex(p => p.yr >= Number(qYear));
  const mark = qi > 0 ? (() => {
    const mx = (L + qi * slot).toFixed(1);
    return `<line class="hxMark" x1="${mx}" x2="${mx}" y1="${T - 12}" y2="${HT - B}"/><text class="hxMarkLabel" x="${(+mx + 6).toFixed(1)}" y="${T - 4}">MODEL Q-DAY ${H(qYear)}</text>`;
  })() : "";
  // The 3D timeline uses the same rounded scale, ticks and Q-Day split as the flat chart it replaces.
  return c3dWrap("timeline", {
    items: pts.map(p => ({ k: String(p.yr), v: p.v, f: USD(p.v) })),
    max: top, ticks: [0, top / 2, top].map(v => ({ v, lab: USD(v) })),
    qYear: qYear ?? null, qIndex: qi, before: "var(--warn)", after: "var(--bad)",
  }, `<svg class="hxChart" viewBox="0 0 ${W} ${HT}" role="img" aria-label="Modelled exposure by year, ${H(USD(pts[0].v))} in ${pts[0].yr} rising to ${H(USD(pts[pts.length - 1].v))} in ${pts[pts.length - 1].yr}">${grid}${mark}${bars}</svg>
    <div class="hxLegend"><span><i style="background:var(--warn);opacity:.55"></i>Captured, still sealed</span><span><i style="background:var(--bad)"></i>Readable after model Q-Day</span></div>`);
}

const HNDL_CURVES = [["rsa2048", "var(--bad)"], ["ecc256", "var(--warn)"], ["rsa4096", "var(--brand)"], ["unknown_classical", "var(--ink3)"]];
function hndlCurveChart(model, qYear) {
  const curves = model?.curves || {};
  const series = HNDL_CURVES.map(([k, color]) => ({
    k, color, pts: (curves[k] || []).map(p => ({ yr: Number(p.year), p: Number(p.probability) })).filter(p => Number.isFinite(p.yr) && Number.isFinite(p.p)),
  })).filter(s => s.pts.length > 1);
  if (!series.length) return emptyBox("The quantum model returned no probability curves.", I.chart, "No curves");
  const W = 640, HT = 250, L = 44, R = 14, T = 26, B = 30;
  const years = series.flatMap(s => s.pts.map(p => p.yr));
  const y0 = Math.min(...years), y1 = Math.max(...years);
  const x = yr => L + (yr - y0) / Math.max(1, y1 - y0) * (W - L - R), y = p => T + (1 - p) * (HT - T - B);
  const grid = [0, .25, .5, .75, 1].map(p => `<line class="${p === .5 ? "hxHalf" : "hxGrid"}" x1="${L}" x2="${W - R}" y1="${y(p).toFixed(1)}" y2="${y(p).toFixed(1)}"/>
    <text class="hxAxis" x="${L - 8}" y="${(y(p) + 3).toFixed(1)}" text-anchor="end">${p * 100}%</text>`).join("");
  const step = y1 - y0 > 10 ? 2 : 1;
  const ticks = [];
  for (let yr = y0; yr <= y1; yr += step) ticks.push(`<text class="hxAxis" x="${x(yr).toFixed(1)}" y="${HT - B + 16}" text-anchor="middle">${yr}</text>`);
  const q = Number(qYear);
  const mark = Number.isFinite(q) && q >= y0 && q <= y1
    ? `<line class="hxMark" x1="${x(q).toFixed(1)}" x2="${x(q).toFixed(1)}" y1="${T - 12}" y2="${HT - B}"/><text class="hxMarkLabel" x="${(x(q) + 6).toFixed(1)}" y="${T - 4}">MODEL Q-DAY ${q}</text>` : "";
  const lines = series.map(s => {
    const d = s.pts.map((p, i) => `${i ? "L" : "M"}${x(p.yr).toFixed(1)},${y(p.p).toFixed(1)}`).join(" ");
    const atQ = s.pts.find(p => p.yr === q);
    return `<path d="${d}" style="fill:none;stroke:${s.color};stroke-width:2;stroke-linejoin:round"${s.k === "unknown_classical" ? ' stroke-dasharray="5 4"' : ""}/>
      ${atQ ? `<circle cx="${x(q).toFixed(1)}" cy="${y(atQ.p).toFixed(1)}" r="3.5" style="fill:${s.color}"><title>${H(hndlClass(s.k))} ${q}: ${PCT(atQ.p * 100)}</title></circle>` : ""}`;
  }).join("");
  const half = model?.q_day_50pct_estimates || {};
  return c3dWrap("curves", {
    qYear: Number.isFinite(q) ? q : null,
    series: series.map(s => ({ k: s.k, label: hndlClass(s.k), color: s.color, dash: s.k === "unknown_classical", half: half[s.k] || null, pts: s.pts })),
  }, `<svg class="hxChart" viewBox="0 0 ${W} ${HT}" role="img" aria-label="Probability each algorithm is broken, by year">${grid}${ticks.join("")}${mark}${lines}
      <text class="hxAxis" x="${W - R}" y="${(y(.5) - 6).toFixed(1)}" text-anchor="end">50% LINE</text></svg>
    <div class="hxLegend">${series.map(s => `<span><i style="background:${s.color}"></i>${H(hndlClass(s.k))}${half[s.k] ? ` <b>50% by ${H(half[s.k])}</b>` : ""}</span>`).join("")}</div>`);
}

VIEWS.hndl = async (host) => {
  const [dash, tl, dark, attr] = await all(["/hndl/dashboard", "/hndl/timeline", "/dark-matter/map", "/q-intel/model"]);
  const D = dash.ok ? dash.data : null;
  const queue = D?.priority_queue || [];
  const total = Number(D?.total_exposure_usd) || queue.reduce((s, r) => s + (Number(r.exposure_usd) || 0), 0);
  const tierCounts = ["critical", "high", "medium", "low", "unmeasured"].map(t => [t, Number(D?.risk_tier_counts?.[t]) || 0]);
  const byClass = {};
  queue.forEach(r => {
    const k = r.algo_class || "unknown";
    byClass[k] ||= { n: 0, usd: 0 };
    byClass[k].n++; byClass[k].usd += Number(r.exposure_usd) || 0;
  });
  const classes = Object.entries(byClass).sort((a, b) => b[1].usd - a[1].usd);

  host.innerHTML = `${viewLead("Quantum Risk / HNDL Exposure", "What an adversary could store today and read later.",
    "Harvest-now-decrypt-later exposure modelled per asset: what it is worth, when it becomes readable, and who is likely collecting it.",
    [["Modelled exposure", D ? USD(total) : "—"], ["Assets", NUM(D?.asset_count ?? 0)], ["Model Q-Day", D?.q_day_year ?? "—"]])}

    ${queue.length ? `<section class="vendSummary">
      <div>
        <span class="vendLabel">Risk tiers · ${NUM(D?.asset_count ?? queue.length)} assets</span>
        ${donut(tierCounts.map(([t, n]) => ({ k: t, v: n, c: HNDL_TIER_COLOR[t] })), { center: NUM(D?.asset_count ?? queue.length), sub: "assets" })}
      </div>
      <div class="vendDims">
        <span class="vendLabel">Exposure by algorithm class · largest in amber</span>
        ${c3dWrap("bar", classes.length <= 14 ? {
          items: classes.map(([k, c], i) => ({ k: `${hndlClass(k)} · ${c.n}`, v: c.usd, f: USD(c.usd), c: i === 0 ? "var(--warn)" : "var(--info)" })),
        } : null, classes.map(([k, c], i) => `<div class="dimRow${i === 0 ? " weak" : ""}"><span>${H(hndlClass(k))} · ${NUM(c.n)}</span>
          <span class="dimMeter"><i style="width:${total ? clamp(c.usd / total * 100, 0, 100) : 0}%"></i></span><b class="wide">${H(USD(c.usd))}</b></div>`).join(""))}
      </div>
    </section>` : ""}

    ${sec("Priority queue", bind(dash, () => card("", table([
      { h: "Asset", w: "22%", f: r => `<b class="m">${H(r.asset_key || `${r.host}:${r.port}`)}</b><span class="sub">${H(r.owner || "unassigned")}${r.environment ? ` · ${H(r.environment)}` : ""}</span>` },
      { h: "Tier", f: r => `<span class="tierChip ${hndlTone(r.risk_tier)}"><i></i>${H(r.risk_tier || "—")}</span>` },
      { h: "Exposure", f: r => `<span class="vendScore ${hndlTone(r.risk_tier)}"><b>${H(USD(r.exposure_usd))}</b><span class="dimMeter"><i style="width:${total ? clamp((Number(r.exposure_usd) || 0) / total * 100, 0, 100) : 0}%"></i></span></span>` },
      { h: "Algorithm", f: r => `<span class="m">${H(hndlClass(r.algo_class))}</span>` },
      { h: "P(broken)", f: r => `<span class="vendScore tBad"><b>${PCT((r.p_broken || 0) * 100)}</b><span class="dimMeter"><i style="width:${clamp((r.p_broken || 0) * 100, 0, 100)}%"></i></span></span>` },
      { h: "Data", f: r => `<span style="font-size:12px">${H(r.data_category || "—")}</span><span class="sub">${NUM(r.data_lifetime_years)}-year secrecy</span>` },
      { h: "Harvested", num: true, f: r => `<span class="m">${NUM(r.years_recorded, 1)} y</span>` },
      { h: "", w: "1%", f: r => actBtn("Why", "hndlWhy", { cls: "btn xs ghost", data: { r: JSON.stringify(r) } }) },
    ], queue, { max: "520px", empty: "No assets in the HNDL model. Add data-lifetime metadata to assets to enable exposure modelling." }),
      { flush: true, lift: false }), "/hndl/dashboard"),
      `${basisBadge(D)}<span class="liveMeta">Ranked by modelled dollar exposure</span>`)}

    ${sec("When the harvest pays off", `<div class="g g2">
      ${bind(tl, (d) => card("Exposure by year", hndlExposureChart(rows(d, "timeline", "points"), D?.q_day_year),
        { icon: I.chart, sub: "Modelled value of captured traffic, year by year", act: basisBadge(d) }), "/hndl/timeline")}
      ${bind(attr, (d) => card("Chance each algorithm is broken", hndlCurveChart(d, D?.q_day_year),
        { icon: I.atom, sub: "The curves behind every asset's P(broken)", act: basisBadge(d) }), "/q-intel/model")}
    </div>`)}

    ${sec("Adversary landscape", `<div class="g g2">
      ${bind(dark, (d) => {
        // Only observed key records are shown. Per-agency harvest odds were not measured, so they are not displayed.
        const records = rows(d, "key_records");
        const keys = new Map();
        records.forEach(r => { const id = r.id || `${r.host}:${r.port}`; const seen = keys.get(id); seen ? seen.n++ : keys.set(id, { ...r, n: 1 }); });
        return card("Keys exposed to collection", keys.size
          ? `<p class="advMeta">${NUM(keys.size)} distinct key${keys.size === 1 ? "" : "s"} observed on public endpoints. Traffic protected by these keys could be recorded today.</p>
            ${[...keys.values()].slice(0, 8).map(r => `<div class="keyObs">
              <div><b class="m">${H(r.host)}:${H(r.port)}</b><span class="sub">${H(r.key_type || "—")}${r.key_bits ? ` ${H(r.key_bits)}` : ""} · ${H(r.tls_version || "—")}${r.country ? ` · ${H(r.country)}` : ""}</span></div>
              <div class="keyP"><small>${r.n > 1 ? `seen ${NUM(r.n)} times` : "seen once"}</small></div></div>`).join("")}`
          : `<div class="empty">${I.map}<b>No keys observed</b><p>Run a TLS scan to list the keys your public endpoints present.</p></div>`,
          { icon: I.map, sub: "Observed keys only; no attribution to specific adversaries", act: basisBadge(d) });
      }, "/dark-matter/map")}
      ${bind(attr, (d) => {
        const best = d.best_milestone;
        const half = Object.entries(d.q_day_50pct_estimates || {});
        return card("Quantum threat model", `
          <dl class="qtStats">
            <div><dt>Logical qubits</dt><dd>${NUM(d.current_effective_logical_qubits ?? 0)}</dd></div>
            <div><dt>Milestones</dt><dd>${NUM(d.milestone_count ?? 0)}</dd></div>
            <div><dt>RSA-2048 at 50%</dt><dd>${H(d.rsa2048_q_day_50pct ?? "—")}</dd></div>
          </dl>
          ${best ? `<div class="qMile"><span class="vendLabel">Best published milestone</span>
            <b>${H(best.org || "")} ${H(best.system || "")}</b>
            <span>${H(best.date ? new Date(best.date).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—")} · ${NUM(best.logical_qubits_eq ?? 0)} logical-qubit equivalent</span></div>` : ""}
          ${half.length ? `<span class="vendLabel">Year each algorithm reaches a 50% chance of being broken</span>
            <div class="qChips">${half.map(([k, v]) => `<span class="${v ? "" : "safe"}"><small>${H(hndlClass(k))}</small><b>${v ? H(v) : "Not expected"}</b></span>`).join("")}</div>` : ""}
          <p class="qNote">Model updated ${H(AGO(d.model_updated_at))}</p>`,
          { icon: I.atom, sub: "What drives each asset's P(broken)", act: basisBadge(d) + actBtn("Network analysis", "attrRun", { cls: "btn xs" }) });
      }, "/q-intel/model")}
    </div>`)}

    ${sec("Canary tokens", card("HNDL canary tokens", `<div id="hcBox">${skel(2, 34)}</div>`, {
      icon: I.bird, flush: true, sub: "Decoy secrets that reveal when harvested traffic is decrypted",
      act: actBtn("Deploy token", "hcNew", { cls: "btn sm pri", icon: I.plus }) }))}`;

  ACTIONS.hcLoad();
  navBadge("hndl", (D?.risk_tier_counts?.critical || 0) + (D?.risk_tier_counts?.high || 0) || "");
};
ACTIONS.hndlWhy = (b) => {
  const r = JSON.parse(b.dataset.r);
  drawer(r.asset_key || `${r.host}:${r.port}`, "HNDL exposure rationale", `
    <div class="banner info">${I.info}<div><b>Why this ranking</b><span class="bx">${H(r.rationale || "No rationale supplied")}</span></div></div>
    <div style="height:16px"></div>
    ${kvList([
      ["Exposure (USD)", `<b>${USD(r.exposure_usd)}</b>`],
      ["Risk tier", pill(r.risk_tier)],
      ["Algorithm class", `<span class="mono">${H(r.algo_class)}</span>`],
      ["P(broken by Q-Day)", PCT((r.p_broken || 0) * 100)],
      ["Data category", H(r.data_category || "—")],
      ["Data lifetime", `${NUM(r.data_lifetime_years)} years`],
      ["Criticality multiplier", `×${NUM(r.criticality_multiplier, 1)}`],
      ["Years already harvested", `${NUM(r.years_recorded, 1)}`],
      ["Owner", H(r.owner || "unassigned")],
      ["Environment", r.environment ? pill(r.environment) : "—"],
    ])}
    <div style="height:16px"></div>
    ${card("Exposure formula", `<pre class="out">exposure = data_value
         × P(broken by Q-Day)
         × criticality_multiplier
         × harvest_window_factor

P(broken)      = ${PCT((r.p_broken || 0) * 100)}
criticality    = ×${NUM(r.criticality_multiplier, 1)}
harvest window = ${NUM(r.years_recorded, 1)} years recorded
data lifetime  = ${NUM(r.data_lifetime_years)} years
---------------------------------
exposure       = ${USD(r.exposure_usd)}</pre>`, { lift: false })}`);
};
ACTIONS.attrRun = async () => {
  const r = await safe("/attribution/analyze", { method: "POST", body: {} });
  r.ok ? drawer("Attribution analysis", "/attribution/analyze", autoKV(r.data, { limit: 40 })) : err(r.err);
};
ACTIONS.hcLoad = async () => {
  const box = $("#hcBox"); if (!box) return;
  const r = await safe("/hndl-canaries");
  box.innerHTML = bind(r, (d) => {
    // The endpoint returns tokens under "tokens"; reading only "canaries" hid every deployed token.
    const list = rows(d, "tokens", "canaries");
    const hits = rows(d, "recent_hits");
    return list.length ? `${hits.length ? `<div class="banner bad" style="margin:14px 16px 0">${I.alert}<div><b>${NUM(hits.length)} recent hit${hits.length === 1 ? "" : "s"}</b>
        <span class="bx">A decoy secret was used — traffic harvested from this workspace may have been decrypted.</span></div></div>` : ""}
      ${table([
        { h: "Token", f: x => `<b class="m">${H(String(x.token_id || x.token || x.id || "").slice(0, 28))}</b><span class="sub">${H(x.scope || "")}</span>` },
        { h: "Label", f: x => H(x.label || x.name || "—") },
        { h: "Status", f: x => (x.hit_count || x.triggered) ? `<span class="tierChip tBad"><i></i>Hit</span>` : `<span class="tierChip tOk"><i></i>Armed</span>` },
        { h: "Hits", num: true, f: x => `<span class="m">${NUM(x.hit_count ?? 0)}</span>` },
        { h: "Last hit", f: x => x.last_hit_at ? `<span style="font-size:11px;color:var(--bad)">${H(AGO(x.last_hit_at))}</span>` : `<span style="font-size:11px;color:var(--ink3)">Never</span>` },
        { h: "Deployed", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
      ], list, { max: "300px" })}`
      : emptyBox("No HNDL canary tokens deployed. Deploy one to detect retrospective decryption.", I.bird, "No tokens");
  }, "/hndl-canaries");
  wire(box);
};
ACTIONS.hcNew = async () => {
  const r = await safe("/hndl-canary-tokens", { method: "POST", body: { label: "Console-deployed token" } });
  if (!r.ok) return err(r.err);
  ok("Canary token deployed"); ACTIONS.hcLoad();
};

/* ==========================================================================
   VIEW: Q-DAY — moved. The quantum threat board at /threat (services/threat_board.py) is the one
   place for how close Q-Day is: the machines, the attack cost, the deadlines, every source. The old
   address /ui/#qday forwards there.
   ========================================================================== */
VIEWS.qday = async (host) => {
  host.innerHTML = `${viewLead("Quantum Risk / Quantum threat board", "How close Q-Day is, with every source.",
    "This screen moved to the quantum threat board.")}
    <p>Opening <a href="/threat">the quantum threat board</a>&hellip;</p>`;
  location.replace("/threat");
};
ACTIONS.qiNew = () => modal("Ingest a quantum milestone", `<div class="col">
  ${[["date", "2026-01-15"], ["org", "IBM"], ["system", "Condor"], ["qubit_count", "1121"], ["headline", "Milestone description"], ["source_url", "https://…"]]
    .map(([f, ph]) => `<div class="field"><label for="qi_${f}">${TITLE(f)}</label><input class="inp" id="qi_${f}" placeholder="${H(ph)}"></div>`).join("")}
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="qiNewGo" type="button">Ingest</button>`);
ACTIONS.qiNewGo = async () => {
  const body = {};
  ["date", "org", "system", "qubit_count", "headline", "source_url"].forEach(f => {
    const v = $("#qi_" + f).value; if (v) body[f] = f === "qubit_count" ? Number(v) : v;
  });
  const r = await safe("/q-intel/ingest", { method: "POST", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Milestone ingested"); retry();
};
ACTIONS.detonate = async () => {
  const r = await safe("/quantum-sim/detonate", { method: "POST", body: {} });
  r.ok ? drawer("Simulation detonated", "/quantum-sim/detonate", autoKV(r.data, { limit: 40 })
    + `<div style="height:14px"></div><pre class="out">${H(JSON.stringify(r.data, null, 2))}</pre>`) : err(r.err);
};
ACTIONS.redTeam = async () => {
  const box = $("#rtOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/red-team/qday-event", { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 30 }), "/red-team/qday-event");
  wire(box);
};
ACTIONS.emergency = async () => {
  const r = await safe("/emergency-response/plan", { method: "POST", body: {} });
  r.ok ? drawer("Emergency response plan", "/emergency-response/plan", autoKV(r.data, { limit: 40 })) : err(r.err);
};

/* ==========================================================================
   VIEW: GRAPH — security graph, blast radius, contagion
   ========================================================================== */
/* Blast Radius draws each graph as a blast. The node being examined sits at the
 * centre and whatever depends on it lands on rings by hop count; a shock ring
 * travels out across them and each node flashes as it is reached. What the
 * selection depends on sits to its left, and everything unrelated orbits the
 * outside, dimmed, so the whole estate stays in view. A lone chain with nothing
 * around it opens as a fan from the left edge instead of a mostly empty circle. */
const lgLabel = n => String(n?.label || n?.asset_key || n?.id || "").replace(/^[a-z]+:/, "");
const lgRisk = n => {
  const s = Number(n?.risk_score ?? n?.risk);
  if (Number.isFinite(s)) return clamp(s, 0, 100);
  return ({ critical: 90, high: 70, medium: 45, low: 20 })[String(n?.risk_level || "").toLowerCase()] ?? 0;
};
function layerGraph(key, nodes, edges, { empty = "Graph has no nodes yet — run a scan to populate it" } = {}) {
  const N = (nodes || []).slice(0, 120);
  if (!N.length) return emptyBox(empty, I.network);
  const ids = new Set(N.map(n => n.id));
  const E = (edges || []).map(e => ({ from: e.source ?? e.from, to: e.target ?? e.to, type: e.type || e.edge_type || "" }))
    .filter(e => ids.has(e.from) && ids.has(e.to) && e.from !== e.to).slice(0, 400);
  (S.layerGraphs ||= {})[key] = { nodes: N, edges: E };
  const linked = new Set(E.flatMap(e => [e.from, e.to]));
  const loose = N.filter(n => !linked.has(n.id)).length;
  const ranked = [...N].sort((a, b) => lgRisk(b) - lgRisk(a)).slice(0, 12);
  return `<div class="lgWrap blast" data-lg="${H(key)}">
    <div class="bwStage">
      <canvas role="img" aria-label="Blast radius diagram for ${NUM(N.length)} nodes. Choose a node from the ranked list to move the blast."></canvas>
      <div class="bwKey">
        <span><i class="k-focus"></i>Failure point</span>
        <span><i class="k-hit"></i>Affected</span>
        <span><i class="k-up"></i>Depends on</span>
        <span><i class="k-rest"></i>Unaffected${loose ? ` · ${NUM(loose)} unlinked` : ""}</span>
        <span class="bwHint">Click any node to move the blast</span>
      </div>
    </div>
    <aside class="lgSide">
      <div class="lgFocus" aria-live="polite"></div>
      <div><span class="vendLabel">Ranked by risk</span>
        <ol class="lgRank">${ranked.map(n => `<li><button type="button" data-id="${H(n.id)}">${H(lgLabel(n))}
          <small>${H(TITLE(String(n.type || "node")))}</small><b>${lgRisk(n) ? NUM(lgRisk(n)) : "—"}</b></button></li>`).join("")}</ol></div>
    </aside></div>`;
}

function blastStage(wrap, G, out, inc, pick) {
  const canvas = wrap.querySelector(".bwStage canvas");
  const ctx = canvas.getContext("2d");
  const byId = Object.fromEntries(G.nodes.map(n => [n.id, n]));
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const still = () => reduced.matches || document.body.dataset.motion === "paused" || document.hidden;
  const TAU = Math.PI * 2;
  let W = 0, HT = 0, ratio = 1, raf = 0, last = 0, clock = 0, visible = true, hover = null;
  let orbit = 0, view = null;   // camera sway, and the last projection for hit-testing
  let focusId = null, dist = new Map(), parent = new Map(), upSet = new Set();
  let fan = false, center = { x: 0, y: 0 }, rings = [];
  let from = {}, target = {}, tweenAt = -1e9;
  let P = palette();

  function palette() {
    const s = getComputedStyle(wrap), v = (name, fallback) => s.getPropertyValue(name).trim() || fallback;
    return {
      bad: v("--bad", "#E46E62"), warn: v("--warn", "#D4913F"), info: v("--info", v("--brand", "#7B6BFF")),
      brand: v("--brand", "#7B6BFF"), ink: v("--ink", "#E9EDF4"), ink2: v("--ink2", "#B8C0CC"), ink3: v("--ink3", "#8A94A6"),
      line: v("--line", "#1A2130"), ground: v("--surface", "#0A0E15"),
    };
  }
  const tone = r => (r >= 70 ? P.bad : r >= 45 ? P.warn : r >= 20 ? P.info : P.ink3);
  const ease = k => 1 - Math.pow(1 - k, 3);
  const at = (id, now) => {
    const b = target[id];
    if (!b) return null;
    const a = from[id] || { x: center.x, y: center.y };
    const k = ease(clamp((now - tweenAt) / 480, 0, 1));
    return { x: a.x + (b.x - a.x) * k, y: a.y + (b.y - a.y) * k };
  };

  function layout() {
    if (!W || !focusId) return;
    const next = {};
    const maxHop = Math.max(0, ...dist.values());
    const others = G.nodes.filter(n => n.id !== focusId && !dist.has(n.id) && !upSet.has(n.id));
    const children = new Map();
    parent.forEach((p, id) => { if (!children.has(p)) children.set(p, []); children.get(p).push(id); });
    const leaves = id => { const c = children.get(id) || []; return c.length ? c.reduce((s, k) => s + leaves(k), 0) : 1; };
    fan = maxHop > 0 && !others.length && !upSet.size;
    if (fan) {
      center = { x: Math.max(70, W * .1), y: HT / 2 };
      const reach = Math.max(120, W - center.x - (W < 560 ? 44 : 170));
      rings = Array.from({ length: maxHop }, (_, i) => {
        const rx = reach * (i + 1) / maxHop;
        return { rx, ry: Math.min(rx, HT / 2 - 56) };
      });
    } else {
      center = { x: W / 2, y: HT / 2 + 6 };
      // On a phone the labels go under the nodes, so the rings can use the width.
      const RX = W < 560 ? W / 2 - 46 : Math.max(80, W / 2 - 160), RY = W < 560 ? HT / 2 - 64 : Math.max(60, HT / 2 - 50);
      const inner = others.length ? .72 : 1;
      rings = Array.from({ length: maxHop }, (_, i) => ({ rx: RX * inner * (i + 1) / maxHop, ry: RY * inner * (i + 1) / maxHop }));
      const ups = [...upSet], r1 = rings[0] || { rx: RX * .42, ry: RY * .42 };
      ups.forEach((id, i) => {
        const a = Math.PI + (ups.length === 1 ? 0 : (i / (ups.length - 1) - .5) * Math.PI * .5);
        next[id] = { x: center.x + Math.cos(a) * r1.rx, y: center.y + Math.sin(a) * r1.ry };
      });
      others.forEach((n, i) => {
        const a = -Math.PI / 2 + (i + .5) / others.length * TAU;
        next[n.id] = { x: center.x + Math.cos(a) * RX, y: center.y + Math.sin(a) * RY };
      });
    }
    // Children share their parent's angular sector in proportion to what hangs below them.
    // A full circle is rotated so first-hop nodes sit across the horizontal axis
    // (right and left for two, a triangle for three) where their labels have room.
    const firstHop = (children.get(focusId) || []).length || 1;
    const lo = fan ? -Math.PI * .34 : upSet.size ? -Math.PI * .72 : -Math.PI + (firstHop === 1 ? 0 : Math.PI / firstHop);
    const hi = fan ? Math.PI * .34 : upSet.size ? Math.PI * .72 : lo + TAU;
    const place = (id, a0, a1) => {
      const c = children.get(id) || [];
      const total = c.reduce((s, k) => s + leaves(k), 0) || 1;
      let cursor = a0;
      c.forEach(k => {
        const span = (a1 - a0) * leaves(k) / total, mid = cursor + span / 2, ring = rings[dist.get(k) - 1];
        next[k] = { x: center.x + Math.cos(mid) * ring.rx, y: center.y + Math.sin(mid) * ring.ry };
        place(k, cursor, cursor + span);
        cursor += span;
      });
    };
    place(focusId, lo, hi);
    next[focusId] = { x: center.x, y: center.y };
    target = next;
  }

  function focus(id) {
    if (!byId[id]) return;
    const now = performance.now();
    const snapshot = {};
    Object.keys(target).forEach(k => { snapshot[k] = at(k, now); });
    focusId = id;
    dist = new Map(); parent = new Map();
    const queue = [id], seen = new Set([id]);
    while (queue.length) {
      const cur = queue.shift();
      for (const nxt of out.get(cur) || []) {
        if (seen.has(nxt)) continue;
        seen.add(nxt); parent.set(nxt, cur); dist.set(nxt, (dist.get(cur) || 0) + 1); queue.push(nxt);
      }
    }
    upSet = new Set();
    const stack = [...(inc.get(id) || [])];
    while (stack.length) { const u = stack.pop(); if (u === id || upSet.has(u) || dist.has(u)) continue; upSet.add(u); stack.push(...(inc.get(u) || [])); }
    layout();
    from = snapshot;
    tweenAt = target && Object.keys(snapshot).length ? now : -1e9;
    clock = 0;
    wake();
  }

  function quad(a, b) {
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2, dx = b.x - a.x, dy = b.y - a.y;
    const bend = .12;
    return { cx: mx - dy * bend, cy: my + dx * bend };
  }
  function draw(now) {
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, W, HT);
    // The layout lies on a tilted floor seen in perspective, turning slowly.
    // Without the camera module it draws flat.
    const g = window.airlockSpace
      ? window.airlockSpace.view(ctx, W, HT, { tilt: .72, yaw: Math.sin(orbit * .24) * .2, yawRange: .2, lift: 18, pad: .02, inset: [.03, .05] })
      : null;
    view = g;
    const d = g || ctx;
    const pt = (x, y, z) => (g ? g.project(x, y, z ?? g.lift) : { x, y, s: 1 });
    const floor = on => { if (g) g.lift = on ? 0 : g.base; };
    if (g) g.floorGrid(28, P.line, P.ground);
    else {
      ctx.lineWidth = 1; ctx.strokeStyle = P.line; ctx.globalAlpha = .5; ctx.beginPath();
      for (let x = 14; x < W; x += 28) { ctx.moveTo(Math.round(x) + .5, 0); ctx.lineTo(Math.round(x) + .5, HT); }
      for (let y = 14; y < HT; y += 28) { ctx.moveTo(0, Math.round(y) + .5); ctx.lineTo(W, Math.round(y) + .5); }
      ctx.stroke(); ctx.globalAlpha = 1;
    }
    if (!focusId) return;

    const outerRing = rings[rings.length - 1];
    const wave = still() || !outerRing ? -1 : (clock % 2.8) / 2.8;
    const arc = (rx, ry) => { d.beginPath(); fan ? d.ellipse(center.x, center.y, rx, ry, 0, -1.2, 1.2) : d.ellipse(center.x, center.y, rx, ry, 0, 0, TAU); };

    // Hop rings lie on the floor. A fan labels them as a ruler along the bottom;
    // a circle labels them at the upper left, where nodes rarely land.
    floor(true);
    ctx.font = '500 9.5px "IBM Plex Mono", ui-monospace, monospace'; ctx.textBaseline = "middle";
    if (fan && rings.length) {
      ctx.globalAlpha = .45; ctx.strokeStyle = P.ink3; ctx.lineWidth = 1;
      d.beginPath(); d.moveTo(center.x, HT - 30.5); d.lineTo(center.x + rings[rings.length - 1].rx, HT - 30.5); d.stroke();
    }
    rings.forEach((r, i) => {
      ctx.setLineDash([3, 6]); ctx.strokeStyle = P.ink3; ctx.globalAlpha = .38; ctx.lineWidth = 1; arc(r.rx, r.ry); ctx.stroke();
      ctx.setLineDash([]); ctx.globalAlpha = .8; ctx.fillStyle = P.ink3;
      if (fan) {
        const x = center.x + r.rx;
        d.beginPath(); d.moveTo(x, HT - 35); d.lineTo(x, HT - 26); d.stroke();
        const q = pt(x, HT - 14, 0);
        ctx.textAlign = "center"; ctx.fillText(`HOP ${i + 1}`, q.x, q.y);
      } else {
        const a = -2.3, q = pt(center.x + Math.cos(a) * r.rx - 6, center.y + Math.sin(a) * r.ry - 4, 0);
        ctx.textAlign = "right"; ctx.fillText(`HOP ${i + 1}`, q.x, q.y);
      }
    });
    ctx.globalAlpha = 1;

    // The shock ring spreads across the floor.
    if (wave >= 0) {
      const k = wave * 1.1;
      ctx.globalAlpha = .08 * (1 - wave); ctx.fillStyle = P.bad;
      if (fan) {
        // A wedge from the failure point, so the fill never shows a chord across the arc.
        d.beginPath(); d.moveTo(center.x, center.y);
        d.ellipse(center.x, center.y, outerRing.rx * k, outerRing.ry * k, 0, -1.2, 1.2); d.closePath();
      } else arc(outerRing.rx * k, outerRing.ry * k);
      ctx.fill();
      ctx.globalAlpha = .65 * (1 - wave); ctx.strokeStyle = P.bad; ctx.lineWidth = 2; arc(outerRing.rx * k, outerRing.ry * k); ctx.stroke();
      ctx.globalAlpha = 1; ctx.lineWidth = 1;
    }
    floor(false);

    // Links arch over the floor, and packets ride the arch.
    const curve = (a, b) => {
      const { cx, cy } = quad(a, b);
      const rise = g ? Math.min(46, Math.hypot(b.x - a.x, b.y - a.y) * .24) : 0;
      return u => {
        const v = 1 - u;
        const x = v * v * a.x + 2 * v * u * cx + u * u * b.x, y = v * v * a.y + 2 * v * u * cy + u * u * b.y;
        return pt(x, y, g ? g.lift + Math.sin(u * Math.PI) * rise : 0);
      };
    };
    G.edges.forEach((e, i) => {
      const a = at(e.from, now), b = at(e.to, now);
      if (!a || !b) return;
      const impact = (e.from === focusId || dist.has(e.from)) && dist.has(e.to);
      const upstream = (e.to === focusId || upSet.has(e.to)) && upSet.has(e.from);
      const c = curve(a, b);
      ctx.setLineDash(upstream ? [4, 5] : []);
      ctx.strokeStyle = impact ? P.bad : P.ink3;
      ctx.globalAlpha = impact ? .85 : upstream ? .55 : .16;
      ctx.lineWidth = impact ? 1.8 : 1.1;
      ctx.beginPath();
      for (let s = 0; s <= 20; s++) { const q = c(s / 20); if (s) ctx.lineTo(q.x, q.y); else ctx.moveTo(q.x, q.y); }
      ctx.stroke();
      ctx.setLineDash([]);
      if (impact && !still()) {
        for (const offset of [0, .5]) {
          const q = c((clock * .5 + i * .17 + offset) % 1);
          if (g) g.glow(q.x, q.y, 9 * q.s, P.bad, .45);
          ctx.globalAlpha = .95; ctx.fillStyle = P.bad; ctx.beginPath(); ctx.arc(q.x, q.y, 2.4 * q.s, 0, TAU); ctx.fill();
        }
      }
    });
    ctx.globalAlpha = 1; ctx.lineWidth = 1;

    // Nodes: unaffected first, the failure point last so it always sits on top;
    // within a group nearer nodes draw over farther ones.
    function rank(id) { return id === focusId ? 3 : dist.has(id) ? 2 : upSet.has(id) ? 1 : 0; }
    const nearness = id => { const p = at(id, now); return p ? pt(p.x, p.y).s : 0; };
    const order = [...G.nodes].sort((a, b) => rank(a.id) - rank(b.id) || nearness(a.id) - nearness(b.id));
    // Narrow canvases name only what the blast touches; the rest answer on hover.
    const labelAll = G.nodes.length <= 16 && W >= 560;
    const centerS = pt(center.x, center.y).x;
    order.forEach(n => {
      const p = at(n.id, now);
      if (!p) return;
      const isFocus = n.id === focusId, hop = dist.get(n.id), up = upSet.has(n.id), rest = !isFocus && hop == null && !up;
      const risk = lgRisk(n), exposure = Number(n.exposure_usd) || 0;
      const r = isFocus ? 12 : rest ? 4.5 : 7 + Math.min(4, Math.log10(1 + exposure) / 1.6);
      let flash = 0;
      if (hop != null && wave >= 0) {
        const ring = rings[hop - 1], front = outerRing.rx * wave * 1.1;
        flash = Math.max(0, 1 - Math.abs(front - ring.rx) / 36);
      }
      const pulse = still() ? .5 : .5 + .5 * Math.sin(clock * 3);
      const z = g ? (isFocus ? g.base + 12 : g.base) : 0;
      if (g) {
        if (isFocus || hop != null) {
          floor(true);
          ctx.globalAlpha = isFocus ? .2 + pulse * .12 : .14 + flash * .45; ctx.fillStyle = P.bad;
          d.beginPath(); d.arc(p.x, p.y, isFocus ? r + 14 + pulse * 6 : r + 6 + flash * 8, 0, TAU); d.fill();
          floor(false); ctx.globalAlpha = 1;
        }
        g.ball(p.x, p.y, r, rest ? P.ink3 : isFocus ? P.ground : tone(risk), {
          z, alpha: rest ? .55 : 1,
          stroke: isFocus || hop != null ? P.bad : up ? P.ink2 : null, strokeW: isFocus ? 3 : 1.5, dash: up ? [2, 3] : null,
          glow: isFocus || hop != null ? P.bad : null, glowA: isFocus ? .9 : .4 + flash,
          core: isFocus ? (tone(risk) === P.ink3 ? P.bad : tone(risk)) : null,
        });
      } else {
        if (isFocus) {
          ctx.globalAlpha = .18 + pulse * .12; ctx.fillStyle = P.bad;
          ctx.beginPath(); ctx.arc(p.x, p.y, r + 12 + pulse * 5, 0, TAU); ctx.fill();
        } else if (hop != null) {
          ctx.globalAlpha = .16 + flash * .5; ctx.fillStyle = P.bad;
          ctx.beginPath(); ctx.arc(p.x, p.y, r + 5 + flash * 7, 0, TAU); ctx.fill();
        }
        ctx.globalAlpha = rest ? .5 : 1;
        ctx.fillStyle = rest ? P.ink3 : isFocus ? P.ground : tone(risk);
        ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, TAU); ctx.fill();
        ctx.lineWidth = isFocus ? 3 : 1.5;
        ctx.strokeStyle = isFocus ? P.bad : hop != null ? P.bad : up ? P.ink2 : P.line;
        if (up) ctx.setLineDash([2, 3]);
        ctx.stroke();
        ctx.setLineDash([]);
        if (isFocus) { ctx.fillStyle = tone(risk) === P.ink3 ? P.bad : tone(risk); ctx.beginPath(); ctx.arc(p.x, p.y, 4.5, 0, TAU); ctx.fill(); }
        ctx.globalAlpha = 1; ctx.lineWidth = 1;
      }

      if (!(labelAll || !rest || hover === n.id)) return;
      // Labels are placed in screen space around the node's projected position.
      const q = pt(p.x, p.y, g ? z : undefined), rs = r * q.s;
      const name = lgLabel(n), type = TITLE(String(n.type || "node")).toUpperCase();
      const text = name.length > 26 ? name.slice(0, 25) + "…" : name;
      ctx.textBaseline = "middle";
      if (isFocus) {
        ctx.textAlign = fan ? "left" : "center";
        const lx = fan ? q.x - 10 : q.x, ly = W < 560 ? q.y - rs - 36 : q.y + rs + 22;
        ctx.font = '500 9.5px "IBM Plex Mono", ui-monospace, monospace'; ctx.fillStyle = P.bad; ctx.fillText(`FAILURE POINT · ${type}`, lx, ly);
        ctx.font = '700 14px "Archivo", "IBM Plex Sans", sans-serif'; ctx.fillStyle = P.ink; ctx.fillText(text, lx, ly + 17);
        return;
      }
      if (W < 560) {
        // Narrow: a short centred label beneath the node, kept inside the canvas.
        const brief = name.length > 16 ? name.slice(0, 15) + "…" : name;
        ctx.textAlign = "center";
        ctx.globalAlpha = rest && hover !== n.id ? .7 : 1;
        ctx.font = '500 8.5px "IBM Plex Mono", ui-monospace, monospace'; ctx.fillStyle = hop != null ? P.bad : P.ink3;
        // Along a fan, alternate below and above so neighbouring hops never share a baseline.
        const above = fan && hop != null && hop % 2 === 0;
        ctx.fillText(hop != null ? `HOP ${hop}` : up ? "UPSTREAM" : type, q.x, above ? q.y - rs - 22 : q.y + rs + 11);
        ctx.font = `${rest ? 500 : 600} 11px "IBM Plex Sans", system-ui, sans-serif`; ctx.fillStyle = rest ? P.ink2 : P.ink;
        const half = ctx.measureText(brief).width / 2 + 4;
        ctx.fillText(brief, clamp(q.x, half, W - half), above ? q.y - rs - 9 : q.y + rs + 24);
        ctx.globalAlpha = 1;
        return;
      }
      const caption = hop != null ? `HOP ${hop} · ${type}` : up ? `UPSTREAM · ${type}` : type;
      ctx.font = `${rest ? 500 : 600} 12.5px "IBM Plex Sans", system-ui, sans-serif`;
      const need = Math.max(ctx.measureText(text).width, caption.length * 6) + rs + 14;
      // Prefer the outward side, but never let a label run off the canvas.
      let right = fan || q.x >= centerS;
      if (right && q.x + need > W - 4) right = false;
      else if (!right && q.x - need < 4) right = true;
      ctx.textAlign = right ? "left" : "right";
      const lx = q.x + (right ? rs + 9 : -(rs + 9));
      ctx.globalAlpha = rest && hover !== n.id ? .7 : 1;
      ctx.font = '500 9px "IBM Plex Mono", ui-monospace, monospace'; ctx.fillStyle = hop != null ? P.bad : P.ink3;
      ctx.fillText(caption, lx, q.y - 8);
      ctx.font = `${rest ? 500 : 600} 12.5px "IBM Plex Sans", system-ui, sans-serif`; ctx.fillStyle = rest ? P.ink2 : P.ink;
      ctx.fillText(text, lx, q.y + 7);
      ctx.globalAlpha = 1;
    });
  }

  function frame(now) {
    raf = 0;
    if (!wrap.isConnected) { teardown(); return; }
    if (!last) last = now;
    const dt = Math.min(.1, (now - last) / 1000);
    last = now;
    if (!still()) { clock += dt; orbit += dt; }
    if (W) draw(now);
    const tweening = now - tweenAt < 500;
    // A re-focus tween runs at full rate; the resting sway is paced to ~30fps.
    if (visible && W && tweening) raf = requestAnimationFrame(frame);
    else if (visible && W && !still()) blastTimer = setTimeout(() => { blastTimer = 0; wake(); }, Math.max(0, 33 - (performance.now() - now)));
    else last = 0;
  }
  let blastTimer = 0;
  function wake() {
    if (blastTimer) { clearTimeout(blastTimer); blastTimer = 0; }
    if (!raf) raf = requestAnimationFrame(frame);
  }
  function fit() {
    const rect = canvas.getBoundingClientRect();
    W = rect.width; HT = rect.height;
    ratio = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.max(1, Math.round(W * ratio));
    canvas.height = Math.max(1, Math.round(HT * ratio));
    if (!W) return;
    layout();
    from = {};
    tweenAt = -1e9;
    wake();
  }
  function hit(ev) {
    const rect = canvas.getBoundingClientRect(), x = ev.clientX - rect.left, y = ev.clientY - rect.top, now = performance.now();
    let best = null, bestD = 22;
    G.nodes.forEach(n => { const p = at(n.id, now); if (!p) return; const q = view ? view.project(p.x, p.y) : p; const d = Math.hypot(q.x - x, q.y - y); if (d < bestD) { bestD = d; best = n.id; } });
    return best;
  }
  canvas.addEventListener("click", ev => { const id = hit(ev); if (id) pick(id); });
  canvas.addEventListener("pointermove", ev => {
    const id = hit(ev);
    canvas.style.cursor = id ? "pointer" : "default";
    if (id !== hover) { hover = id; wake(); }
  });
  canvas.addEventListener("pointerleave", () => { hover = null; wake(); });

  const ro = new ResizeObserver(fit);
  ro.observe(canvas);
  const io = new IntersectionObserver(entries => { visible = entries.some(e => e.isIntersecting); if (visible) wake(); });
  io.observe(canvas);
  const mo = new MutationObserver(() => { P = palette(); wake(); });
  mo.observe(document.documentElement, { attributeFilter: ["data-theme"] });
  const motion = new MutationObserver(wake);
  motion.observe(document.body, { attributeFilter: ["data-motion"] });
  function teardown() { ro.disconnect(); io.disconnect(); mo.disconnect(); motion.disconnect(); }
  fit();
  return { focus };
}

function wireLayerGraphs(root) {
  root.querySelectorAll(".lgWrap[data-lg]").forEach(wrap => {
    const G = S.layerGraphs?.[wrap.dataset.lg];
    if (!G || wrap.__lg) return;
    wrap.__lg = true;
    const out = new Map(), inc = new Map();
    const push = (m, k, v) => { if (!m.has(k)) m.set(k, []); m.get(k).push(v); };
    G.edges.forEach(e => { push(out, e.from, e.to); push(inc, e.to, e.from); });
    const walk = (start, adj) => {
      const seen = new Set(), stack = [...(adj.get(start) || [])];
      while (stack.length) { const id = stack.pop(); if (id === start || seen.has(id)) continue; seen.add(id); stack.push(...(adj.get(id) || [])); }
      return seen;
    };
    const byId = Object.fromEntries(G.nodes.map(n => [n.id, n]));
    const focusPanel = wrap.querySelector(".lgFocus");
    let stage = null;
    const select = id => {
      const n = byId[id];
      if (!n) return;
      const down = walk(id, out), up = walk(id, inc);
      up.forEach(k => { if (down.has(k)) up.delete(k); });
      stage?.focus(id);
      wrap.querySelectorAll(".lgRank [data-id]").forEach(el => el.classList.toggle("sel", el.dataset.id === id));
      const exposure = [id, ...down].reduce((s, k) => s + (Number(byId[k]?.exposure_usd) || 0), 0);
      const facts = [
        n.key_type ? ["Key", `${n.key_type}${Number(n.key_bits) ? ` ${n.key_bits}` : ""}`] : null,
        n.tls_version ? ["TLS", n.tls_version] : null,
        n.owner ? ["Owner", n.owner] : null,
        n.host_count ? ["Hosts", NUM(n.host_count)] : null,
      ].filter(Boolean);
      focusPanel.innerHTML = `<span class="vendLabel">${H(TITLE(String(n.type || "node")))}${n.risk_level ? ` · ${H(n.risk_level)} risk` : ""}</span>
        <h4>${H(lgLabel(n))}</h4>
        <p>${down.size ? `If this fails, ${NUM(down.size)} dependent node${down.size === 1 ? " is" : "s are"} affected.` : "Nothing recorded downstream depends on this node."}</p>
        <div class="lgReach${exposure ? "" : " three"}">
          <div><b>${NUM(down.size)}</b><span>Affected</span></div>
          <div><b>${NUM(up.size)}</b><span>Depends on</span></div>
          <div><b>${lgRisk(n) ? NUM(lgRisk(n)) : "—"}</b><span>Risk score</span></div>
          ${exposure ? `<div><b>${USD(exposure)}</b><span>Exposure</span></div>` : ""}
        </div>
        ${down.size ? `<ul class="lgList">${[...down].slice(0, 8).map(k => `<li><i style="background:${graphRiskTone(lgRisk(byId[k]))}"></i>${H(lgLabel(byId[k]))}<small>${H(TITLE(String(byId[k].type || "")))}</small></li>`).join("")}</ul>` : ""}
        ${facts.length ? `<dl class="lgFacts">${facts.map(([k, v]) => `<div><dt>${H(k)}</dt><dd>${H(v)}</dd></div>`).join("")}</dl>` : ""}`;
    };
    wrap.addEventListener("click", ev => {
      const el = ev.target.closest(".lgRank [data-id]");
      if (el && wrap.contains(el)) select(el.dataset.id);
    });
    stage = blastStage(wrap, G, out, inc, select);
    // Open on the node whose failure reaches furthest, so the graph starts by answering its own question.
    const start = [...G.nodes].sort((a, b) => walk(b.id, out).size - walk(a.id, out).size || lgRisk(b) - lgRisk(a))[0];
    if (start) select(start.id);
  });
}

VIEWS.graph = async (host) => {
  const [sg, br, cg, dm] = await all(["/security-graph", "/blast-radius/graph", "/contagion/graph", "/blast-radius/custom-edges"]);
  const SG = sg.ok ? sg.data : null;
  const BR = br.ok ? br.data : null;
  const CG = cg.ok ? cg.data : null;
  S.layerGraphs = {};

  host.innerHTML = `${viewLead("Quantum Risk / Blast Radius", "If one authority fails, see what it takes with it.",
    "The security graph across assets, repositories and remediations, with certificate blast radius and CA contagion.")}
    <div class="g g5">
      ${kpi("Graph nodes", NUM(SG?.summary?.nodes ?? 0), { icon: I.network, tone: "var(--brand)" })}
      ${kpi("Graph edges", NUM(SG?.summary?.edges ?? 0), { icon: I.link, tone: "var(--accent)" })}
      ${kpi("Root CAs", NUM(BR?.meta?.root_ca_count ?? 0), { icon: I.shield, tone: "var(--brand2)",
        sub: `${NUM(BR?.meta?.intermediate_ca_count ?? 0)} intermediates` })}
      ${kpi("Leaf certificates", NUM(BR?.meta?.leaf_cert_count ?? 0), { icon: I.lock, tone: "var(--ok)" })}
      ${kpi("CA contagion reach", NUM(CG?.meta?.ca_count ?? 0), { icon: I.fire, tone: "var(--bad)",
        sub: CG?.meta?.most_connected_ca ? H(String(CG.meta.most_connected_ca).slice(0, 22)) : "no CA clustering" })}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="gr">
        ${[["sg", "Security graph"], ["br", "Certificate blast radius"], ["cg", "CA contagion"], ["sim", "Simulate"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
      <span class="grow"></span>
      <a class="btn sm" href="${H(S.base)}/blast-radius/export" target="_blank" rel="noopener">${I.dl}Export graph</a>
    </div>

    <div data-pane="gr" data-key="sg">
      ${bind(sg, (d) => card("Asset · repository · remediation relationships",
        layerGraph("sg", rows(d, "nodes"), d.edges || []), {
          icon: I.network, flush: true,
          sub: `${NUM(d.summary?.assets ?? 0)} assets · ${NUM(d.summary?.repositories ?? 0)} repositories · ${NUM(d.summary?.remediations ?? 0)} remediations · select a node to see what depends on it`,
        }), "/security-graph")}
    </div>

    <div data-pane="gr" data-key="br" hidden>
      ${bind(br, (d) => card("Certificate authority blast radius",
        layerGraph("br", rows(d, "nodes"), d.edges || []), {
          icon: I.shield, flush: true,
          sub: `${NUM(d.meta?.node_count ?? 0)} nodes · ${NUM(d.meta?.service_count ?? 0)} services · ${NUM(d.meta?.data_store_count ?? 0)} data stores`,
        }), "/blast-radius/graph")}
      <div style="height:14px"></div>
      ${bind(dm, (d) => card("Custom edges", table([
        { h: "From", f: e => `<span class="m">${H(e.source || e.from)}</span>` },
        { h: "To", f: e => `<span class="m">${H(e.target || e.to)}</span>` },
        { h: "Type", f: e => pill(e.edge_type || e.type) },
        { h: "", w: "1%", f: e => actBtn("Delete", "brDel", { cls: "btn xs danger", data: { id: e.id || e.edge_id } }) },
      ], rows(d, "edges"), { empty: "No manually-declared relationships. Add edges to model dependencies the scanner cannot see." }), {
        icon: I.link, flush: true, act: actBtn("Add edge", "brNew", { cls: "btn sm", icon: I.plus }) }), "/blast-radius/custom-edges")}
    </div>

    <div data-pane="gr" data-key="cg" hidden>
      ${bind(cg, (d) => {
        // ca_to_orgs is keyed by node id; show the CA's name, not its hash.
        const caNodes = rows(d, "nodes");
        const ca = Object.entries(d.ca_to_orgs || {}).map(([k, v]) => ({
          k: lgLabel(caNodes.find(n => n.id === k)) || k, v: Array.isArray(v) ? v.length : Number(v) || 0 }));
        return card("Cross-organization CA contagion", `
          ${layerGraph("cg", rows(d, "nodes"), d.edges || [])}
          ${ca.length > 1 ? `<div class="lgBars"><span class="vendLabel">Organizations per certificate authority</span>
            ${barChart(ca.sort((a, b) => b.v - a.v).slice(0, 10), { horizontal: true })}</div>` : ""}`, {
          icon: I.fire, flush: true,
          sub: `${NUM(d.meta?.ca_count ?? 0)} CAs across ${NUM(d.meta?.org_count ?? 0)} observed organizations — a single CA compromise propagates to every dependent org`,
          act: basisBadge(d),
        });
      }, "/contagion/graph")}
    </div>

    <div data-pane="gr" data-key="sim" hidden>
      <div class="g g2">
        ${card("Blast radius simulation", `
          <div class="field"><label for="brNode">Compromise this node</label>
            <input class="inp mono" id="brNode" placeholder="ca:DigiCert Global Root CA"></div>
          <div class="row" style="margin-top:12px">${actBtn("Simulate compromise", "brSim", { cls: "btn sm pri", icon: I.zap })}</div>
          <div id="brSimOut" style="margin-top:14px"></div>`, { icon: I.zap, sub: "What breaks if this certificate authority falls" })}
        ${card("Contagion simulation", `
          <div class="field"><label for="cgCa">Certificate authority</label>
            <input class="inp mono" id="cgCa" placeholder="DigiCert Global Root CA"></div>
          <div class="row" style="margin-top:12px">${actBtn("Simulate contagion", "cgSim", { cls: "btn sm pri", icon: I.fire })}</div>
          <div id="cgSimOut" style="margin-top:14px"></div>`, { icon: I.fire, sub: "Cross-organization spread of a CA compromise" })}
      </div>
    </div>`;
  wireLayerGraphs(host);
  navBadge("graph", SG?.summary?.nodes || "");
};
ACTIONS.brNew = () => modal("Add a custom graph edge", `<div class="col">
  <div class="field"><label for="beS">Source node</label><input class="inp mono" id="beS" placeholder="asset:api.example.com:443"></div>
  <div class="field"><label for="beT">Target node</label><input class="inp mono" id="beT" placeholder="datastore:customer-db"></div>
  <div class="field"><label for="beY">Edge type</label><input class="inp" id="beY" placeholder="depends_on"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="brNewGo" type="button">Add edge</button>`);
ACTIONS.brNewGo = async () => {
  const r = await safe("/blast-radius/custom-edges", { method: "POST",
    body: { source: $("#beS").value, target: $("#beT").value, edge_type: $("#beY").value || "depends_on" } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Edge added"); retry();
};
ACTIONS.brDel = async (b) => {
  const r = await safe(`/blast-radius/custom-edges/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
  r.ok ? (ok("Edge removed"), retry()) : err(r.err);
};
ACTIONS.brSim = async () => {
  const box = $("#brSimOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/blast-radius/simulate", { method: "POST", body: { node: $("#brNode").value } });
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 30 }), "/blast-radius/simulate");
  wire(box);
};
ACTIONS.cgSim = async () => {
  const box = $("#cgSimOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/contagion/simulate", { method: "POST", body: { ca: $("#cgCa").value } });
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 30 }), "/contagion/simulate");
  wire(box);
};

/* ==========================================================================
   VIEW: CANARIES & QTISN
   ========================================================================== */
/* Canaries read as a ladder: five tripwires in order of the capability it takes
 * to break them, so the first one to trip says how far an attacker has got.
 * Only the tier being read shows its playbook; five expanded playbooks at once
 * made the page a wall nobody would scan during an incident. */
const CANARY_ORDER = ["alpha", "beta", "gamma", "delta", "omega"];
const canaryColor = c => /^#[0-9a-f]{3,8}$/i.test(String(c || "")) ? c : "var(--ok)";
function canaryDetail(k, t) {
  const tone = TONE(t.severity) === "bad" ? "bad" : "warn";
  const deployed = Number(t.deployed) || 0;
  return `<div class="tripDetailHead">
      <div><span class="vendLabel">${H(TITLE(k))} · ${H(t.algo || "")}${k === "omega" ? " · control canary" : ""}</span>
        <h3>${H(vendorText(t.description || ""))}</h3></div>
      ${pill(t.severity)}
    </div>
    ${t.urgency ? `<div class="tripUrgency ${tone}">${I.zap}<span>${H(vendorText(t.urgency))}</span></div>` : ""}
    ${(t.playbook || []).length ? `<span class="vendLabel">If it trips</span>
      <ol class="tripPlaybook">${t.playbook.map(p => `<li>${H(vendorText(p))}</li>`).join("")}</ol>` : ""}
    <div class="row">${actBtn(`Deploy ${TITLE(k)} canary`, "canDeploy", { cls: "btn sm pri", icon: I.plus, data: { tier: k } })}
      <span class="tripNote">${deployed ? `${NUM(deployed)} deployed` : "Not deployed yet"}</span></div>`;
}

VIEWS.canaries = async (host) => {
  const [dash, list, tiers, qt, qh, qm] = await all([
    "/canaries/dashboard", "/canaries", "/canaries/tiers", "/qtisn/dashboard", "/qtisn/history", "/qtisn/membership",
  ]);
  const D = dash.ok ? dash.data : null;
  const Q = qt.ok ? qt.data : null;
  const tierMap = D?.tiers || (tiers.ok ? tiers.data?.tiers : null) || {};
  const order = [...CANARY_ORDER.filter(k => tierMap[k]), ...Object.keys(tierMap).filter(k => !CANARY_ORDER.includes(k))];
  const deployedList = list.ok ? rows(list.data, "canaries") : [];
  const history = qh.ok ? rows(qh.data, "history", "signals") : [];
  const tripped = order.filter(k => Number(tierMap[k].triggered) > 0 || /trigger|trip/i.test(String(tierMap[k].status || "")));
  const highest = tripped[tripped.length - 1];
  const firstOpen = highest || order.find(k => !(Number(tierMap[k].deployed) > 0)) || order[0];
  const level = String(Q?.global_threat_level || "").toLowerCase();

  host.innerHTML = `${viewLead("Quantum Risk / Canaries & QTISN", "Tripwires that fire when protected material is touched.",
    "Canary keys at five strengths. Each only breaks if an attacker can break that algorithm, so the first to trip tells you how far quantum capability has reached.",
    [["Deployed", NUM(D?.total_deployed ?? 0)], ["Tripped", NUM(D?.total_triggered ?? 0)], ["Network", level ? TITLE(level) : "—"]])}

    ${Q?.omega_triggered_local ?? Q?.omega_triggered_globally ? `<div class="banner bad" style="margin-top:16px">${I.alert}
      <div><b>Omega tier canary tripped</b><span class="bx">An organization in this deployment has recorded a canary trip at the highest tier.
      Treat all classical cryptography as compromised and activate your emergency response runbook immediately.</span></div></div>` : ""}

    ${order.length ? sec("Tripwire ladder", `<div class="tripLadder" role="tablist" aria-label="Canary tiers">
      ${order.map((k, i) => {
        const t = tierMap[k], n = Number(t.deployed) || 0, trig = Number(t.triggered) || 0;
        return `<button type="button" class="tripStep ${trig ? "tripped" : n ? "armed" : "idle"}" role="tab" data-tier="${H(k)}"
            aria-selected="${k === firstOpen}" aria-controls="tripDetail">
          <span class="tripIdx">${String(i + 1).padStart(2, "0")}${k === "omega" ? " · control" : ""}</span>
          <b>${H(t.algo || TITLE(k))}</b>
          <span class="tripName">${H(TITLE(k))}</span>
          <span class="tripDesc">${H(vendorText(t.description || ""))}</span>
          <span class="tripState"><i></i>${trig ? `Tripped${t.latest_trigger ? ` · ${H(AGO(t.latest_trigger))}` : ""}` : n ? `Armed · ${NUM(n)}` : "Not deployed"}</span>
        </button>`;
      }).join("")}
      </div>
      <div class="tripDetail" id="tripDetail" role="tabpanel"></div>`,
      `<span class="liveMeta">${highest ? `Highest tier tripped: ${H(TITLE(highest))}` : "No tier has tripped"}</span>`)
      : sec("Tripwire ladder", emptyCard("No canary tiers configured", "The server returned no canary tiers.", I.bird))}

    ${deployedList.length ? sec("Deployed canaries", card("", table([
      { h: "Canary", f: x => `<b class="m">${H(String(x.id || x.token || "").slice(0, 24))}</b><span class="sub">${H(x.label || x.name || "")}</span>` },
      { h: "Tier", f: x => rawPill(x.tier) },
      { h: "Algorithm", f: x => `<span class="m">${H(x.algo || x.algorithm || "—")}</span>` },
      { h: "Status", f: x => x.triggered_at ? `<span class="pill bad">Triggered</span>` : `<span class="pill ok">Armed</span>` },
      { h: "Deployed", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at || x.deployed_at))}</span>` },
      { h: "Triggered", f: x => x.triggered_at ? `<span style="font-size:11px;color:var(--bad)">${H(AGO(x.triggered_at))}</span>` : "—" },
    ], deployedList, { max: "400px" }), { flush: true, lift: false })) : !list.ok ? sec("Deployed canaries", errBox(list.err, "/canaries")) : ""}

    ${sec("QTISN · quantum threat intelligence sharing network", `<div class="qtGrid">
      ${bind(qt, (d) => card("Network status", `
        <div class="qtLevel" style="--lvl:${H(canaryColor(d.global_threat_color))}"><i></i><b>${H(TITLE(String(d.global_threat_level || "unknown").toLowerCase()))}</b></div>
        <p class="qtMsg">${H(d.network_message || "")}</p>
        <dl class="qtStats">
          <div><dt>Organizations</dt><dd>${NUM(d.local_org_records ?? d.member_organizations ?? 0)}</dd></div>
          <div><dt>Signals 24h</dt><dd>${NUM(d.signals_last_24h ?? 0)}</dd></div>
          <div><dt>Signals 7d</dt><dd>${NUM(d.signals_last_7d ?? 0)}</dd></div>
        </dl>
        ${Object.keys(d.by_tier_48h || {}).length ? `<div style="margin-top:16px"><span class="vendLabel">Signals by tier · 48h</span>
          ${barChart(Object.entries(d.by_tier_48h).map(([k, v]) => ({ k, v })), { horizontal: true })}</div>` : ""}
        ${Object.keys(d.by_sector_48h || {}).length ? `<div style="margin-top:16px"><span class="vendLabel">Signals by sector · 48h</span>
          ${barChart(Object.entries(d.by_sector_48h).map(([k, v]) => ({ k, v })), { horizontal: true })}</div>` : ""}`,
        { icon: I.network, sub: d.network_scope === "local" || !d.network_scope ? "Canary signals recorded in this deployment" : "Anonymized canary trips shared across member organizations", act: basisBadge(d) }), "/qtisn/dashboard")}
      ${bind(qm, (d) => {
        const m = d?.membership;
        return card("Your membership", m ? `<dl class="qtFacts">${[
            ["Anonymous ID", m.anonymous_id || "—"],
            ["Sector", TITLE(m.sector || "—")],
            ["Region", TITLE(m.region || "—")],
            ["Joined", m.joined_at ? new Date(m.joined_at).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—"],
            ["Shares signals", m.share_signals ? "Yes" : "No"],
            ["Receives alerts", m.receive_alerts ? "Yes" : "No"],
          ].map(([k, v]) => `<div><dt>${H(k)}</dt><dd>${H(v)}</dd></div>`).join("")}</dl>`
          : `<div class="col"><p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0">Join QTISN to receive anonymized early warning
            when other organizations' cryptographic canaries trip — often the first signal of real quantum capability.</p>
            ${actBtn("Join the network", "qtJoin", { cls: "btn sm pri block", icon: I.plus })}</div>`,
          { icon: I.users, sub: "How your organization is registered for canary signals" });
      }, "/qtisn/membership")}
      ${card("Emit a signal", `
        <div class="field"><label for="qsTier">Tier</label>
          <select class="inp" id="qsTier">${order.map(k => `<option value="${H(k)}">${H(TITLE(k))} · ${H(tierMap[k].algo || "")}</option>`).join("") || `<option>alpha</option>`}</select></div>
        <div class="field" style="margin-top:10px"><label for="qsDetail">Detail</label>
          <input class="inp" id="qsDetail" placeholder="RSA-1024 canary tripped in prod"></div>
        <div class="row" style="margin-top:12px">${actBtn("Broadcast signal", "qtSignal", { cls: "btn sm block", icon: I.zap })}</div>`,
        { icon: I.activity, sub: "Share a canary trip with the network" })}
    </div>
    ${history.length || rows(Q || {}, "recent_signals").length ? `<div style="height:14px"></div>${card("Signal history", table([
      { h: "When", f: s => `<span class="m">${H(AGO(s.created_at || s.timestamp))}</span>` },
      { h: "Tier", f: s => rawPill(s.tier) },
      { h: "Sector", f: s => H(TITLE(s.sector || "—")) },
      { h: "Detail", f: s => `<span style="font-size:11.5px">${H(String(s.detail || s.message || "").slice(0, 100))}</span>` },
    ], history.length ? history : rows(Q, "recent_signals"), { max: "300px" }), { icon: I.clock, flush: true })}` : ""}`)}`;

  const detail = $("#tripDetail");
  if (detail) {
    const open = k => {
      $$(".tripStep", host).forEach(b => b.setAttribute("aria-selected", String(b.dataset.tier === k)));
      detail.innerHTML = canaryDetail(k, tierMap[k]);
      wire(detail);
    };
    $$(".tripStep", host).forEach(b => { b.onclick = () => open(b.dataset.tier); });
    open(firstOpen);
  }
  navBadge("canaries", D?.total_triggered || "");
};
const miniStat = (l, v) => `<div style="padding:10px 12px;background:var(--surface2);border:1px solid var(--line);border-radius:0">
  <div style="font-size:9.5px;text-transform:uppercase;letter-spacing:.12em;color:var(--ink3);font-weight:700">${H(l)}</div>
  <b style="font-size:19px;font-weight:680;letter-spacing:-.03em;font-variant-numeric:tabular-nums">${v}</b></div>`;
ACTIONS.canDeploy = async (b) => {
  const r = await safe("/canaries/deploy", { method: "POST", body: { tier: b.dataset.tier } });
  r.ok ? (ok(`${TITLE(b.dataset.tier)} canary deployed`), retry()) : err(r.err);
};
ACTIONS.qtJoin = async () => {
  const r = await safe("/qtisn/join", { method: "POST", body: {} });
  r.ok ? (ok("Joined QTISN"), retry()) : err(r.err);
};
ACTIONS.qtSignal = async () => {
  const r = await safe("/qtisn/signal", { method: "POST", body: { tier: $("#qsTier").value, detail: $("#qsDetail").value } });
  r.ok ? (ok("Signal broadcast to the network"), retry()) : err(r.err);
};

/* ==========================================================================
   VIEW: REMEDIATION — fix queue, autopilot, playbooks, codegen
   ========================================================================== */
VIEWS.remediation = async (host) => {
  // /v1/remediation-candidates is deliberately absent: it is a POST-only endpoint that *creates*
  // candidates (it even reserves an idempotency key), so fetching it here returned 405 on every
  // visit, and its result was never read. Opening a view must not attempt a mutation.
  const [rem, fix, feed, tasks, plays, auto, drift] = await all([
    "/remediations", "/fix-next", "/remediation-feed", "/migration-tasks",
    "/playbooks", "/autopilot/tasks", "/remediations/branches/cleanup/status",
  ]);
  const R = rem.ok ? rows(rem.data) : [];
  const T = tasks.ok ? rows(tasks.data) : [];
  const byStatus = {};
  R.forEach(x => { const k = x.status || "unknown"; byStatus[k] = (byStatus[k] || 0) + 1; });

  host.innerHTML = `
    <div id="fireDrill"></div>
    <div class="g g5">
      ${kpi("Open remediations", NUM(R.filter(x => !/merged|closed|rejected/i.test(x.status || "")).length), { icon: I.wrench, tone: "var(--brand)", sub: `${NUM(R.length)} total tracked` })}
      ${kpi("Awaiting approval", NUM(R.filter(x => /pending|proposed|review/i.test(x.status || "")).length), { icon: I.inbox, tone: "var(--warn)" })}
      ${kpi("Merged", NUM(R.filter(x => /merged/i.test(x.status || "")).length), { icon: I.check, tone: "var(--ok)" })}
      ${kpi("Migration tasks", NUM(T.length), { icon: I.flag, tone: "var(--accent)", sub: `${NUM(T.filter(x => /done|complete/i.test(x.status || "")).length)} complete` })}
      ${kpi("Next best fix", fix.ok && rows(fix.data).length ? NUM(rows(fix.data).length) : "0", { icon: I.zap, tone: "var(--brand2)", sub: "prioritized queue depth" })}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="rm">
        ${[["queue", "Fix queue"], ["next", "Next best fix"], ["tasks", "Migration tasks"], ["plays", "Playbooks"], ["auto", "Autopilot"], ["gen", "Code generation"], ["feed", "Activity feed"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
      <span class="grow"></span>
      ${actBtn("Suggest remediations", "remSuggest", { cls: "btn sm pri", icon: I.zap })}
    </div>

    <div data-pane="rm" data-key="queue">
      <div id="codeWatchEntry"></div>
      ${bind(rem, () => `${R.length ? `<div class="g g-3-2" style="margin-bottom:14px">
        ${card("Pipeline", barChart(Object.entries(byStatus).map(([k, v]) => ({ k, v, c: TONE(k) === "ok" ? "var(--ok)" : TONE(k) === "warn" ? "var(--warn)" : "var(--brand)" })), { horizontal: true }), { icon: I.chart })}
        ${card("Branch cleanup", bind(drift, (d) => autoKV(d, { limit: 12 }), "/remediations/branches/cleanup/status"),
          { icon: I.git, act: actBtn("Run cleanup", "remCleanup", { cls: "btn xs" }) })}
      </div>` : ""}
      ${card("", table([
        { h: "Remediation", w: "24%", f: r => `<b class="m">${H(String(r.id || r.remediation_id).slice(0, 18))}</b><span class="sub">${H(r.asset_key || r.target || r.repository || "—")}</span>` },
        { h: "Status", f: r => pill(r.status) },
        { h: "Type", f: r => r.remediation_type || r.type ? pill(r.remediation_type || r.type) : "—" },
        { h: "Summary", f: r => `<span style="font-size:11.5px">${H(String(r.summary || r.title || r.description || "").slice(0, 90))}</span>` },
        { h: "PR", f: r => SAFEURL(r.pr_url) ? `<a href="${H(SAFEURL(r.pr_url))}" target="_blank" rel="noopener">#${H(r.pr_number || "PR")}</a>` : (r.branch_name ? `<span class="m">${H(r.branch_name)}</span>` : "—") },
        { h: "Created", f: r => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(r.created_at))}</span>` },
        { h: "", w: "1%", f: r => `<div class="row tight">
            ${actBtn("Open", "remOpen", { cls: "btn xs ghost", data: { id: r.id || r.remediation_id } })}</div>` },
      ], R, { max: "540px", empty: "No remediations yet. Run a scan, then generate suggestions to populate the fix queue." }),
        { flush: true, lift: false })}`, "/remediations")}
    </div>

    <div data-pane="rm" data-key="next" hidden>
      ${bind(fix, (d) => {
        const items = rows(d);
        return card("Highest-leverage next actions", items.length ? table([
          { h: "#", w: "1%", f: (_, i) => `<b class="mono">${i + 1}</b>` },
          { h: "Asset", f: x => `<b class="m">${H(x.asset_key || x.target || x.host || "—")}</b>` },
          { h: "Priority", f: x => pill(x.priority || x.severity || x.risk) },
          { h: "Action", f: x => `<span style="font-size:12px">${H(String(x.action || x.recommendation || x.title || "").slice(0, 140))}</span>` },
          { h: "Impact", f: x => x.impact || x.risk_reduction ? `<b>${H(x.impact || x.risk_reduction)}</b>` : "—" },
        ], items) : emptyBox("Queue is empty — either everything is remediated or no scan data exists yet.", I.check, "Nothing to fix"),
          { icon: I.zap, flush: !!items.length, sub: d.scan_id ? `derived from scan ${String(d.scan_id).slice(0, 14)}` : "" });
      }, "/fix-next")}
    </div>

    <div data-pane="rm" data-key="tasks" hidden>
      ${bind(tasks, () => card("", table([
        { h: "Task", w: "26%", f: t => `<b>${H(t.title || t.name || t.id)}</b><span class="sub">${H(t.asset_key || t.scope || "")}</span>` },
        { h: "Status", f: t => pill(t.status) },
        { h: "Owner", f: t => H(t.owner || t.assignee || "unassigned") },
        { h: "Due", f: t => t.due_date ? `${DAY(t.due_date)}<span class="sub">${AGO(t.due_date)}</span>` : "—" },
        { h: "Progress", f: t => `<div class="bar" style="min-width:70px"><i style="width:${clamp(Number(t.progress_pct ?? 0), 0, 100)}%"></i></div>` },
        { h: "", w: "1%", f: t => actBtn("Advance", "taskAdv", { cls: "btn xs", data: { id: t.id } }) },
      ], T, { max: "480px", empty: "No migration tasks. Create one to track remediation work with owners and due dates." }),
        { flush: true, lift: false, act: actBtn("New task", "taskNew", { cls: "btn sm", icon: I.plus }) }), "/migration-tasks")}
    </div>

    <div data-pane="rm" data-key="plays" hidden>
      ${bind(plays, (d) => `<div class="g gWide">${rows(d, "playbooks").map(p => `
        <div class="card lift"><div class="cardHead"><div class="grow">
          <h3>${I.book}${H(p.name)}</h3><p>${H(p.description || "")}</p></div>${pill(p.difficulty)}</div>
          <div class="cardBody tight">
            ${kvList([["Stack", `<span class="mono">${H(p.stack || "—")}</span>`], ["Steps", NUM(p.step_count ?? 0)], ["Estimated", H(p.estimated_time || "—")]])}
            ${(p.prerequisites || []).length ? `<div style="margin-top:11px">
              <div style="font-size:9.5px;text-transform:uppercase;letter-spacing:.12em;color:var(--ink3);font-weight:700;margin-bottom:6px">Prerequisites</div>
              <ul style="margin:0;padding-left:16px;font-size:11.5px;color:var(--ink2);line-height:1.6">${p.prerequisites.map(x => `<li>${H(x)}</li>`).join("")}</ul></div>` : ""}
            <div class="row" style="margin-top:12px">${actBtn("Open playbook", "playOpen", { cls: "btn xs pri", data: { id: p.id } })}</div>
          </div></div>`).join("") || emptyBox("No playbooks available", I.book)}</div>
        <div style="height:14px"></div>
        ${card("Recommendations for your estate", `<div id="playRec">${skel(2, 32)}</div>`, { icon: I.target, act: actBtn("Recommend", "playRec", { cls: "btn xs" }) })}
        <div style="height:14px"></div>
        ${card("Progress by asset", `<div id="playProg">${skel(2, 32)}</div>`, { icon: I.chart, act: actBtn("Load progress", "playProg", { cls: "btn xs" }) })}`,
        "/playbooks")}
    </div>

    <div data-pane="rm" data-key="auto" hidden>
      <div class="g g-2-1">
        ${bind(auto, (d) => card("Autopilot tasks", table([
          { h: "Task", f: t => `<b class="m">${H(String(t.id || t.task_id).slice(0, 18))}</b><span class="sub">${H(t.asset_key || t.target || "")}</span>` },
          { h: "Status", f: t => pill(t.status) },
          { h: "Action", f: t => `<span style="font-size:11.5px">${H(String(t.action || t.description || "").slice(0, 90))}</span>` },
          { h: "Created", f: t => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(t.created_at))}</span>` },
        ], rows(d, "tasks"), { max: "400px", empty: "Autopilot has no queued tasks." }), { icon: I.zap, flush: true }), "/autopilot/tasks")}
        ${card("Autopilot control", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Autopilot analyzes your inventory, proposes hybrid-post-quantum configuration changes, and can open pull requests
            against connected repositories for review.</p>
          <div class="col">
            ${actBtn("Propose fixes from latest scan", "autoAnalyze", { cls: "btn sm block", icon: I.eye })}
            <a href="/ui/code-hosts.html" style="font-size:12px;color:var(--ink2)">Code hosts: GitHub, GitLab, Bitbucket, Azure DevOps, Gitea &#8599;</a>
            <a href="/ui/crypto-switch.html" style="font-size:12px;color:var(--ink2)">Crypto kill switch and staged post-quantum rollout &#8599;</a>
          </div>
          <div id="autoOut" style="margin-top:14px"></div>`, { icon: I.atom, sub: "Automated migration engine" })}
      </div>
    </div>

    <div data-pane="rm" data-key="gen" hidden>
      <div class="g g2">
        ${card("Post-quantum code generation", `
          <div class="field"><label for="cgTarget">Target</label>
            <select class="inp" id="cgTarget"><option value="">Loading targets…</option></select></div>
          <div class="field" style="margin-top:10px"><label for="cgCtx">Context (optional JSON)</label>
            <textarea class="inp" id="cgCtx" style="min-height:80px" placeholder='{"language":"python"}'></textarea></div>
          <div class="row" style="margin-top:12px">${actBtn("Generate code", "codegen", { cls: "btn sm pri", icon: I.terminal })}</div>`,
          { icon: I.terminal, sub: "Produce migration-ready hybrid crypto snippets" })}
        ${card("Hybrid certificate tooling", `
          <div class="field"><label for="hcCn">Common name</label><input class="inp mono" id="hcCn" placeholder="api.example.com"></div>
          <div class="row" style="margin-top:12px">
            ${actBtn("Generate CSR", "hcCsr", { cls: "btn sm" })}
            ${actBtn("Generate hybrid cert", "hcGen", { cls: "btn sm pri" })}
            ${actBtn("Libraries", "hcLibs", { cls: "btn sm ghost" })}
          </div>`, { icon: I.lock, sub: "Classical + post-quantum dual-signature certificates" })}
      </div>
      <div style="height:14px"></div>
      <div id="genOut"></div>
    </div>

    <div data-pane="rm" data-key="feed" hidden>
      ${bind(feed, (d) => card("", table([
        { h: "When", f: x => `<span class="m">${H(AGO(x.created_at || x.timestamp))}</span>` },
        { h: "Event", f: x => pill(x.event_type || x.type || x.action) },
        { h: "Asset", f: x => `<span class="m">${H(x.asset_key || x.target || "—")}</span>` },
        { h: "Detail", f: x => `<span style="font-size:11.5px">${H(String(x.summary || x.detail || x.message || "").slice(0, 130))}</span>` },
      ], rows(d, "feed", "events"), { max: "560px", empty: "No remediation activity recorded" }), { flush: true, lift: false }), "/remediation-feed")}
    </div>`;

  if (window.fireDrillMount) fireDrillMount($("#fireDrill"));  /* fire-drill.js: the quantum fire drill */
  if (window.codeWatchEntry) codeWatchEntry($("#codeWatchEntry"), "remediation");  /* code-watch.js: what Morrow opened by itself */
  const sel = $("#cgTarget");
  if (sel) {
    const t = await safe("/pq-codegen/targets");
    const list = t.ok ? rows(t.data, "targets") : [];
    sel.innerHTML = list.length
      ? list.map(x => `<option value="${H(x.id || x)}">${H(x.name || x.label || x.id || x)}</option>`).join("")
      : `<option value="">No targets available</option>`;
  }
  navBadge("remediation", R.filter(x => /pending|proposed|review/i.test(x.status || "")).length || "");
};
/* A suggestion is for one file in one synced repository, read with a stored GitHub credential. */
ACTIONS.remSuggest = async () => {
  const [creds, repos] = await Promise.all([ghCreds(GH_ANY), safe("/repositories")]);
  const names = repos.ok ? rows(repos.data, "items").map(x => String(x.name || "")).filter(n => n.includes("/")) : [];
  modal("Suggest a remediation", `<div class="col">
    <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0">Morrow reads one file with the credential you choose and proposes the change. Nothing is opened in the repository until a person approves it.</p>
    ${names.length ? `<div class="field"><label for="rsRepo">Repository</label><select class="inp mono" id="rsRepo">${names.map(n => `<option value="${H(n)}">${H(n)}</option>`).join("")}</select></div>`
      : `<div class="banner warn">${I.alert}<div><b>No repository is synced yet</b><span class="bx">${H(repos.ok ? "Sync repositories under Integrations, Source control, then come back." : String(repos.err || "").replace(/^\d{3} · /, ""))}</span></div></div>`}
    <div class="field"><label for="rsFile">File in the repository</label><input class="inp mono" id="rsFile" maxlength="400" placeholder="nginx/nginx.conf"></div>
    <div class="field"><label for="rsAsset">Asset it serves</label><input class="inp mono" id="rsAsset" maxlength="300" placeholder="api.example.com:443"></div>
    <div class="field"><label for="rsVuln">What is wrong</label><input class="inp" id="rsVuln" maxlength="300" placeholder="Key exchange is classical only (X25519)"></div>
    ${ghCredField("rsCred", creds)}
    <div class="field"><label for="rsRef">Branch or commit (optional)</label><input class="inp mono" id="rsRef" maxlength="200" placeholder="empty: the default branch"></div>
  </div>`, ghCredFoot("remSuggestGo", "Suggest", names.length ? creds : { ok: true, list: [] }));
};
ACTIONS.remSuggestGo = async () => {
  const body = { repository: $("#rsRepo")?.value || "", file_path: $("#rsFile").value.trim(), asset_key: $("#rsAsset").value.trim(),
    vulnerability: $("#rsVuln").value.trim(), github_credential_id: ghCredId("rsCred"), ref: $("#rsRef").value.trim() };
  const missing = [["repository", "the repository"], ["file_path", "the file"], ["asset_key", "the asset"], ["vulnerability", "what is wrong"],
    ["github_credential_id", "the GitHub credential"]].filter(([k]) => !body[k]).map(([, label]) => label);
  if (missing.length) return notSent(`Still needed: ${missing.join(", ")}.`);
  const r = await safe("/remediations/suggest", { method: "POST", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Remediation suggested"); retry();
};
ACTIONS.remCleanup = async () => {
  const r = await safe("/remediations/branches/cleanup", { method: "POST", body: {} });
  r.ok ? (ok("Branch cleanup executed"), retry()) : err(r.err);
};
ACTIONS.remOpen = async (b) => {
  const id = b.dataset.id;
  // pr-readiness is the read for a fix's validation: /validate is POST only, and it starts one.
  const [one, val, sync] = await all([`/remediations/${encodeURIComponent(id)}`, `/remediations/${encodeURIComponent(id)}/pr-readiness`, `/remediations/${encodeURIComponent(id)}/ticket-sync`]);
  const d = one.ok ? one.data : { id };
  const tix = sync.ok ? rows(sync.data, "tickets") : [];
  drawer(String(id).slice(0, 26), "Remediation detail", `
    ${autoKV(d, { limit: 40 })}
    <div style="height:16px"></div>
    ${card("Lifecycle actions", `<div class="row">
      ${actBtn("Approve", "remAct", { cls: "btn sm pri", data: { id, op: "approve" } })}
      ${actBtn("Reject", "remAct", { cls: "btn sm danger", data: { id, op: "reject" } })}
      ${actBtn("Create PR", "remAct", { cls: "btn sm", data: { id, op: "create-pr" } })}
      ${actBtn("Validate", "remAct", { cls: "btn sm", data: { id, op: "validate" } })}
      ${actBtn("Mark merged", "remAct", { cls: "btn sm", data: { id, op: "mark-merged" } })}
      ${actBtn("Revalidate drift", "remAct", { cls: "btn sm", data: { id, op: "drift/revalidate" } })}
      ${actBtn("Ack drift", "remAct", { cls: "btn sm ghost", data: { id, op: "drift/acknowledge" } })}
      ${actBtn("Cleanup branch", "remAct", { cls: "btn sm ghost", data: { id, op: "branch/cleanup" } })}
    </div>`, { icon: I.wrench, lift: false })}
    ${val.ok ? `<div style="height:14px"></div>${card(val.data.ready ? "Ready for a pull request" : "Not ready for a pull request yet", `
      ${(val.data.blockers || []).length ? `<ul style="margin:0 0 12px;padding-left:18px;font-size:12.5px;line-height:1.7">${val.data.blockers.map(x => `<li>${H(x)}</li>`).join("")}</ul>` : ""}
      ${(val.data.warnings || []).length ? `<p style="font-size:12px;color:var(--ink3);line-height:1.6;margin:0 0 12px">${val.data.warnings.map(H).join(" ")}</p>` : ""}
      ${kvList([["Next step", val.data.next_action ? H(TITLE(val.data.next_action)) : ""],
        ["Latest validation", val.data.validation?.status ? pill(val.data.validation.status) : `<span class="pill">Never run</span>`],
        ["Validated", val.data.validation?.finished_at || val.data.validation?.created_at ? H(AGO(val.data.validation.finished_at || val.data.validation.created_at)) : ""],
        ["Branch or commit", val.data.validation?.ref ? `<span class="mono">${H(val.data.validation.ref)}</span>` : ""]])}`, { icon: I.check, lift: false })}` : ""}
    ${tix.length ? `<div style="height:14px"></div>${card("Ticket sync", table([
      { h: "Ticket", f: t => `<b class="m">${SAFEURL(t.ticket_url) ? `<a href="${H(SAFEURL(t.ticket_url))}" target="_blank" rel="noopener">${H(t.ticket_id)}</a>` : H(t.ticket_id)}</b><span class="sub">${H(TITLE(t.provider))}</span>` },
      { h: "Ticket status", f: t => t.external_status ? rawPill(t.external_status) : `<span class="pill">—</span>` },
      { h: "Sync", f: t => `${pill(t.last_outcome)}${t.verification_scan_id ? `<span class="sub mono">rescan ${H(String(t.verification_scan_id).slice(0, 8))}</span>` : ""}` },
      { h: "Last update", f: t => `<span class="m">${H(t.last_synced_at ? AGO(t.last_synced_at) : "never")}</span><span class="sub">${H(t.last_source || "")}</span>` },
    ], tix, { empty: "No linked tickets" }), { icon: I.link, lift: false, flush: true })}` : ""}
    ${String(d.status || "").toLowerCase() === "verified_closed" ? `<div style="height:14px"></div>${card("Proof of migration", `
      <p style="font-size:12.5px;line-height:1.6;margin:0 0 10px">A signed record that this asset was found vulnerable, fixed and re-verified clean, built from Morrow's own scans and audit journal. Anyone can check it without a Morrow account.</p>
      <div class="row">${actBtn("Download proof", "remProof", { cls: "btn sm pri", data: { id } })}</div>
      <p style="font-size:11.5px;line-height:1.6;margin:10px 0 0;color:var(--ink2)"><b>How to verify:</b> get the public keys from <a href="/.well-known/morrow-proof-keys.json" target="_blank" rel="noopener"><code>/.well-known/morrow-proof-keys.json</code></a>, then run <code>python scripts/verify_migration_proof.py proof.json --keys morrow-proof-keys.json</code> (needs only <code>pip install cryptography</code>). Add <code>--journal</code> with an audit journal export to check the cited journal entries too.</p>`, { icon: I.lock, lift: false })}` : ""}
    <div style="height:14px"></div>
    ${card("Raw record", `<pre class="out">${H(JSON.stringify(d, null, 2))}</pre>`, { lift: false })}`);
};
ACTIONS.remProof = async (b) => {
  const id = b.dataset.id;
  const r = await safe(`/remediations/${encodeURIComponent(id)}/migration-proof`, { method: "POST", body: {} });
  if (!r.ok) return err(r.err);
  const proof = r.data?.proof || r.data;
  const url = URL.createObjectURL(new Blob([JSON.stringify(proof, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `${proof?.document?.proof_id || `migration-proof-${id}`}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  ok("Proof downloaded");
};
/* Validation reads the repository with a stored GitHub credential: it asks which one. */
ACTIONS.remValidate = async (b) => {
  const creds = await ghCreds(GH_ANY);
  modal("Validate this fix", `<div class="col">
    <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0">Morrow checks the proposed change against the file as it stands in the repository, read with the credential you choose.</p>
    ${ghCredField("rvCred", creds)}
    <div class="field"><label for="rvRef">Branch or commit (optional)</label><input class="inp mono" id="rvRef" maxlength="200" placeholder="empty: the default branch"></div>
  </div>`, ghCredFoot("remValidateGo", "Validate", creds, { id: b.dataset.id }));
};
ACTIONS.remValidateGo = async (b) => {
  const github_credential_id = ghCredId("rvCred");
  if (!github_credential_id) return notSent("Choose the GitHub credential to read the repository with.");
  const r = await safe(`/remediations/${encodeURIComponent(b.dataset.id)}/validate`, { method: "POST", body: { github_credential_id, ref: $("#rvRef").value.trim() } });
  if (!r.ok) return err(r.err);
  ok(r.data?.status ? `Validation ${String(r.data.status).replace(/_/g, " ")}` : "Validation started");
  $("#overlay").innerHTML = ""; retry();
};
ACTIONS.remAct = async (b) => {
  const { id, op } = b.dataset;
  if (op === "validate") return ACTIONS.remValidate(b);
  const r = await safe(`/remediations/${encodeURIComponent(id)}/${op}`, { method: "POST", body: {} });
  if (!r.ok) {
    if (op === "create-pr" && /Connect a code host/.test(r.err || "")) {
      return modal("Connect your code host first", `<p style="font-size:13px;line-height:1.6;margin:0">${H(r.err)}</p>`,
        `<button class="btn" data-close type="button">Cancel</button><a class="btn pri" href="/ui/code-hosts.html">Connect a code host</a>`);
    }
    return err(r.err);
  }
  if (op === "create-pr" && r.data?.pr?.html_url) {
    ok(`${TITLE(r.data.pr.request_name || "pull request")} opened`);
    if (SAFEURL(r.data.pr.html_url)) window.open(SAFEURL(r.data.pr.html_url), "_blank", "noopener");
    $("#overlay").innerHTML = ""; retry();
    return;
  }
  ok(`${TITLE(op.replace("/", " "))} succeeded`);
  $("#overlay").innerHTML = ""; retry();
};
ACTIONS.taskNew = () => modal("New migration task", `<div class="col">
  <div class="field"><label for="mtT">Title</label><input class="inp" id="mtT" placeholder="Enable hybrid TLS on edge fleet"></div>
  <div class="field"><label for="mtA">Asset key</label><input class="inp mono" id="mtA" placeholder="api.example.com:443"></div>
  <div class="g g2">
    <div class="field"><label for="mtO">Owner</label><input class="inp" id="mtO" placeholder="platform-team"></div>
    <div class="field"><label for="mtD">Due date</label><input class="inp" id="mtD" type="date"></div>
  </div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="taskNewGo" type="button">Create task</button>`);
ACTIONS.taskNewGo = async () => {
  const r = await safe("/migration-tasks", { method: "POST", body: {
    title: $("#mtT").value, asset_key: $("#mtA").value, owner: $("#mtO").value, due_date: $("#mtD").value || null } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Task created"); retry();
};
ACTIONS.taskAdv = async (b) => {
  const r = await safe(`/migration-tasks/${encodeURIComponent(b.dataset.id)}`, { method: "PATCH", body: { status: "in_progress" } });
  r.ok ? (ok("Task advanced"), retry()) : err(r.err);
};
ACTIONS.playOpen = async (b) => {
  const r = await safe(`/playbooks/${encodeURIComponent(b.dataset.id)}`);
  if (!r.ok) return err(r.err);
  const p = r.data.playbook || r.data;
  const steps = rows(p, "steps");
  drawer(p.name || b.dataset.id, `Playbook · ${p.stack || ""}`, `
    <p style="font-size:12.5px;color:var(--ink2);line-height:1.6;margin:0 0 16px">${H(p.description || "")}</p>
    ${steps.length ? `<div class="tl">${steps.map((s, i) => `<div class="tli next">
      <div class="ty">Step ${i + 1}${s.title ? ` — ${H(s.title)}` : ""}</div>
      <div class="te">${H(s.description || s.instruction || s.body || "")}</div>
      ${s.command || s.code ? `<pre class="out" style="margin-top:8px;--pmax:200px">${H(s.command || s.code)}</pre>` : ""}
      <div class="row" style="margin-top:8px">${actBtn("Mark done", "playStep", { cls: "btn xs", data: { id: p.id, step: i } })}</div>
    </div>`).join("")}</div>` : autoKV(p)}`);
};
ACTIONS.playStep = async (b) => {
  const r = await safe("/playbooks/step", { method: "POST", body: { playbook_id: b.dataset.id, step_index: Number(b.dataset.step), status: "done" } });
  r.ok ? ok("Step recorded") : err(r.err);
};
ACTIONS.playRec = async () => {
  const box = $("#playRec"); if (!box) return;
  box.innerHTML = skel(2, 30);
  const r = await safe("/playbooks/recommend");
  box.innerHTML = bind(r, (d) => {
    const list = rows(d, "recommendations", "playbooks");
    return list.length ? table([
      { h: "Playbook", f: x => `<b>${H(x.name || x.playbook_id || x.id)}</b>` },
      { h: "Why", f: x => `<span style="font-size:11.5px">${H(String(x.reason || x.rationale || "").slice(0, 110))}</span>` },
      { h: "Assets", num: true, f: x => NUM(x.asset_count ?? x.matches ?? 0) },
    ], list) : emptyBox("No playbook recommendations — scan assets first.", I.book);
  }, "/playbooks/recommend");
  wire(box);
};
ACTIONS.playProg = async () => {
  const box = $("#playProg"); if (!box) return;
  box.innerHTML = skel(2, 30);
  const r = await safe("/playbooks/progress/assets");
  box.innerHTML = bind(r, (d) => {
    const list = rows(d);
    return list.length ? table([
      { h: "Asset", f: x => `<b class="m">${H(x.asset_key || x.id)}</b>` },
      { h: "Playbook", f: x => H(x.playbook_id || x.playbook || "—") },
      { h: "Progress", f: x => `<div class="bar" style="min-width:70px"><i style="width:${clamp(Number(x.progress_pct ?? 0), 0, 100)}%"></i></div>` },
      { h: "Steps", num: true, f: x => `${NUM(x.steps_done ?? 0)}/${NUM(x.step_count ?? 0)}` },
    ], list) : emptyBox("No playbook progress recorded yet.", I.chart);
  }, "/playbooks/progress/assets");
  wire(box);
};
/* Migration Autopilot: pick a scanned endpoint, generate its post-quantum TLS settings, then open
   them as a pull request (merge request on GitLab) on the organization's connected code host. */
ACTIONS.autoAnalyze = async () => {
  const box = $("#autoOut"); box.innerHTML = skel(2, 30);
  const hist = await safe("/scans?limit=25");
  const last = hist.ok ? rows(hist.data).find(s => /complete/i.test(String(s.status || ""))) : null;
  const res = last ? await safe(`/scans/${encodeURIComponent(last.id)}/results`) : null;
  const found = (res?.ok ? rows(res.data, "results") : []).filter(x => x && x.host && !/not_permitted|dns_error/.test(String(x.scan_status || "")));
  S.autoResults = found;
  if (!found.length) {
    box.innerHTML = `<p style="font-size:12.5px;color:var(--ink2)">No completed scan with reachable endpoints yet. Run a scan in TLS Scanner first.</p>`;
    return;
  }
  box.innerHTML = `<p style="font-size:12.5px;color:var(--ink2);margin:0 0 8px">Endpoints from your latest scan. Choose one to get its fix as a pull request.</p>
    <div class="col">${found.slice(0, 25).map((x, i) => `<div class="row" style="justify-content:space-between;gap:10px">
      <span class="mono" style="font-size:12px">${H(x.host)}:${H(x.port || 443)} <span style="color:var(--ink3)">${H(x.tls_version || "")} ${x.pq_ready ? "· post-quantum ready" : ""}</span></span>
      ${actBtn("Propose fix", "autoPropose", { cls: "btn xs", data: { i } })}</div>`).join("")}</div>`;
  wire(box);
};
ACTIONS.autoPropose = async (b) => {
  const result = (S.autoResults || [])[Number(b.dataset.i)];
  if (!result) return;
  const box = $("#autoOut");
  const r = await safe("/autopilot/analyze", { method: "POST", body: { scan_result: result } });
  if (!r.ok) return err(r.err);
  S.autoTask = r.data;
  box.innerHTML = `<p style="font-size:12.5px;color:var(--ink2);margin:0 0 8px">Proposed settings for <b class="mono">${H(r.data.asset_key || result.host)}</b> (${H(r.data.server_type || "server")}):</p>
    <pre class="mono" style="font-size:11.5px;white-space:pre-wrap;max-height:260px;overflow:auto">${H(r.data.config_patch || "")}</pre>
    ${actBtn("Open pull request", "autoDeploy", { cls: "btn sm pri block", icon: I.play })}`;
  wire(box);
};
ACTIONS.autoDeploy = async () => {
  const task = S.autoTask;
  if (!task) return ACTIONS.autoAnalyze();
  const hosts = await safe("/code-hosts");
  const list = hosts.ok ? (hosts.data.connections || []) : [];
  if (!list.length) {
    return modal("Connect your code host first", `<p style="font-size:13px;line-height:1.6;margin:0">Morrow opens fixes as pull requests on GitHub, GitLab, Bitbucket, Azure DevOps or Gitea. Connect yours once; it takes a minute.</p>`,
      `<button class="btn" data-close type="button">Cancel</button><a class="btn pri" href="/ui/code-hosts.html">Connect a code host</a>`);
  }
  requestForm("Open a pull request", "Nothing is applied to a live system: your team reviews and merges it.", [
    { name: "connection", label: "Code host", type: "select", value: (list.find(c => c.is_default) || list[0]).id,
      options: list.map(c => [c.id, `${c.provider_name}${c.account ? " · " + c.account : ""}${c.label && c.label !== c.provider_name ? " · " + c.label : ""}`]) },
    { name: "repo", label: "Repository", mono: true, placeholder: "owner/repository", help: "The repository that holds this server's configuration. A pasted repository URL works too." },
    { name: "path", label: "File to add (optional)", mono: true, required: false, placeholder: `morrow/pq-tls/${task.server_type || "nginx"}-….conf`,
      help: "Leave empty to add the settings as a new file; the pull request says where to include it." },
    { name: "base", label: "Target branch (optional)", mono: true, required: false, placeholder: "default branch" },
  ], async v => {
    const r = await safe("/autopilot/deploy", { method: "POST", body: { task_id: task.task_id || task.id, repository: v.repo, file_path: v.path, base_branch: v.base, connection_id: v.connection } });
    if (!r.ok) return err(r.err);
    const box = $("#autoOut");
    if (box) {
      box.innerHTML = `<p style="font-size:13px;margin:0">${H(TITLE(r.data.request_name || "pull request"))} opened on ${H(r.data.provider_name || "your code host")}: ${SAFEURL(r.data.pr_url) ? `<a href="${H(SAFEURL(r.data.pr_url))}" target="_blank" rel="noopener">${H(r.data.pr_url)}</a>` : H(r.data.pr_url)}</p>`;
    }
    ok(`${TITLE(r.data.request_name || "pull request")} opened`);
  });
};
ACTIONS.codegen = async () => {
  let ctx = {};
  const raw = $("#cgCtx").value.trim();
  if (raw) { try { ctx = JSON.parse(raw); } catch { return err("Context is not valid JSON"); } }
  const r = await safe("/pq-codegen/generate", { method: "POST", body: { target: $("#cgTarget").value, ...ctx } });
  const box = $("#genOut");
  box.innerHTML = bind(r, (d) => {
    const code = d.code || d.snippet || d.content || (typeof d === "string" ? d : "");
    return card("Generated code", code
      ? `<pre class="out" style="--pmax:520px">${H(code)}</pre>`
      : autoKV(d), { icon: I.terminal, sub: H(d.target || $("#cgTarget").value),
        act: code ? `<button class="btn xs" data-copy="${H(code)}">Copy</button>` : "" });
  }, "/pq-codegen/generate");
  wire(box);
};
ACTIONS.hcCsr = async () => {
  const r = await safe("/hybrid-cert/csr", { method: "POST", body: { common_name: $("#hcCn").value } });
  const box = $("#genOut");
  box.innerHTML = bind(r, (d) => card("Hybrid CSR", `<pre class="out">${H(d.csr || d.pem || JSON.stringify(d, null, 2))}</pre>`,
    { icon: I.lock, act: `<button class="btn xs" data-copy="${H(d.csr || d.pem || "")}">Copy</button>` }), "/hybrid-cert/csr");
  wire(box);
};
ACTIONS.hcGen = async () => {
  const r = await safe("/hybrid-cert/generate", { method: "POST", body: { common_name: $("#hcCn").value } });
  const box = $("#genOut");
  box.innerHTML = bind(r, (d) => card("Hybrid certificate", autoKV(d, { limit: 24 })
    + (d.certificate || d.pem ? `<pre class="out" style="margin-top:12px">${H(d.certificate || d.pem)}</pre>` : ""), { icon: I.lock }), "/hybrid-cert/generate");
  wire(box);
};
ACTIONS.hcLibs = async () => {
  const r = await safe("/hybrid-cert/libraries");
  r.ok ? drawer("Post-quantum library support", "/hybrid-cert/libraries", table([
    { h: "Library", f: x => `<b>${H(x.name || x.id)}</b>` },
    { h: "Language", f: x => H(x.language || "—") },
    { h: "Algorithms", f: x => `<span class="m">${H((x.algorithms || []).join(", ").slice(0, 60))}</span>` },
    { h: "Status", f: x => pill(x.status || x.maturity) },
  ], rows(r.data, "libraries"), { empty: "No library data" })) : err(r.err);
};

/* ==========================================================================
   VIEW: DEEP SCANNERS — SAST, secrets, deps, binary, mobile/IoT, IaC
   ========================================================================== */
VIEWS.scanners = async (host) => {
  const [sast, deps, bin, mob, mobStats, dev] = await all([
    "/sast/rules", "/dep-scan/signatures", "/binary/scans", "/mobile-iot/scans", "/mobile-iot/stats", "/dev/findings",
  ]);

  host.innerHTML = `
    <div class="g g5">
      ${kpi("SAST rules", NUM(sast.ok ? rows(sast.data, "rules").length : 0), { icon: I.bug, tone: "var(--brand)", sub: "crypto anti-patterns detected in source" })}
      ${kpi("Dependency signatures", NUM(deps.ok ? (deps.data.count ?? rows(deps.data, "packages").length) : 0), { icon: I.box, tone: "var(--warn)" })}
      ${kpi("Binary scans", NUM(bin.ok ? (bin.data.count ?? rows(bin.data, "scans").length) : 0), { icon: I.terminal, tone: "var(--accent)" })}
      ${kpi("Mobile / IoT scans", NUM(mobStats.ok ? mobStats.data.total_scans ?? 0 : 0), { icon: I.plug, tone: "var(--brand2)" })}
      ${kpi("Developer findings", NUM(dev.ok ? rows(dev.data, "findings").length : 0), { icon: I.users, tone: "var(--bad)" })}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="sn">
        ${[["sast", "Source (SAST)"], ["secrets", "Secrets"], ["deps", "Dependencies"], ["bin", "Binaries"], ["mob", "Mobile / IoT"], ["vpn", "VPN (IKEv2)"], ["iac", "Infrastructure as code"], ["dev", "Developer portal"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
    </div>

    <div data-pane="sn" data-key="sast">
      <div class="g g-1-2">
        ${card("Run a source scan", `
          <div class="tabs" data-tabs="sa" style="margin-bottom:12px">
            <button class="tab on" data-key="repo">Repository</button>
            <button class="tab" data-key="gh">GitHub</button>
            <button class="tab" data-key="file">Single file</button>
          </div>
          <div data-pane="sa" data-key="repo">
            <div class="field"><label for="saPath">Local repository path</label><input class="inp mono" id="saPath" placeholder="/srv/app"></div>
            <div class="row" style="margin-top:12px">${actBtn("Scan repository", "sastRepo", { cls: "btn sm pri", icon: I.play })}</div>
          </div>
          <div data-pane="sa" data-key="gh" hidden>
            <div class="field"><label for="saRepo">owner/repo</label><input class="inp mono" id="saRepo" placeholder="acme/payments-api"></div>
            <div class="field" style="margin-top:10px"><label for="saRef">Branch or ref</label><input class="inp mono" id="saRef" placeholder="main"></div>
            <div class="row" style="margin-top:12px">${actBtn("Scan GitHub repo", "sastGh", { cls: "btn sm pri", icon: I.git })}</div>
          </div>
          <div data-pane="sa" data-key="file" hidden>
            <div class="field"><label for="saName">Filename</label><input class="inp mono" id="saName" placeholder="crypto_utils.py"></div>
            <div class="field" style="margin-top:10px"><label for="saCode">File content</label>
              <textarea class="inp" id="saCode" placeholder="from Crypto.PublicKey import RSA&#10;key = RSA.generate(2048)"></textarea></div>
            <div class="row" style="margin-top:12px">${actBtn("Scan file", "sastFile", { cls: "btn sm pri", icon: I.file })}</div>
          </div>`, { icon: I.bug, sub: "Detect classical crypto in source code" })}
        ${bind(sast, (d) => card("Detection rules", table([
          { h: "Rule", f: r => `<b class="m">${H(r.rule_id)}</b><span class="sub">${H(r.name)}</span>` },
          { h: "Severity", f: r => pill(r.severity) },
          { h: "CWE", f: r => `<span class="m">${H(r.cwe || "—")}</span>` },
          { h: "Description", f: r => `<span style="font-size:11.5px">${H(String(r.description || "").slice(0, 110))}</span>` },
        ], rows(d, "rules"), { max: "440px" }), { icon: I.shield, flush: true, sub: `${NUM(rows(d, "rules").length)} active rules` }), "/sast/rules")}
      </div>
      <div style="height:14px"></div><div id="sastOut"></div>
    </div>

    <div data-pane="sn" data-key="secrets" hidden>
      <div class="g g2">
        ${card("Scan a secret store", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Find long-lived classical keys sitting in secret managers — the material most exposed to
            harvest-now-decrypt-later attacks.</p>
          <div class="g g2">
            ${actBtn("Scan environment", "secScan", { cls: "btn sm block", data: { p: "env" } })}
            ${actBtn("Scan AWS", "secScan", { cls: "btn sm block", data: { p: "aws" } })}
            ${actBtn("Scan Azure", "secScan", { cls: "btn sm block", data: { p: "azure" } })}
            ${actBtn("Scan Vault", "secScan", { cls: "btn sm block", data: { p: "vault" } })}
          </div>`, { icon: I.key, sub: "Environment, AWS, Azure and HashiCorp Vault" })}
        ${card("Cloud discovery", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Enumerate TLS endpoints, load balancers and KMS keys directly from your cloud accounts.</p>
          <div class="g g3">
            ${actBtn("AWS", "cloudDisc", { cls: "btn sm block", data: { p: "aws" } })}
            ${actBtn("Azure", "cloudDisc", { cls: "btn sm block", data: { p: "azure" } })}
            ${actBtn("GCP", "cloudDisc", { cls: "btn sm block", data: { p: "gcp" } })}
          </div>
          <a href="/ui/cert-sources.html" style="display:block;margin-top:12px;font-size:12px;color:var(--ink2)">Certificate managers &amp; KMS inventory: Keyfactor, Venafi, DigiCert, AWS, Azure, Google Cloud &#8599;</a>`, { icon: I.cloud, sub: "Agentless asset discovery" })}
      </div>
      <div style="height:14px"></div><div id="secOut"></div>
    </div>

    <div data-pane="sn" data-key="deps" hidden>
      <div class="g g-1-2">
        ${card("Scan dependencies", `
          <div class="field"><label for="dpMan">Manifest content</label>
            <textarea class="inp" id="dpMan" placeholder="pycryptodome==3.19.0&#10;paramiko==3.4.0&#10;cryptography==42.0.0"></textarea></div>
          <div class="field" style="margin-top:10px"><label for="dpKind">Ecosystem</label>
            <select class="inp" id="dpKind">${["requirements.txt", "package.json", "go.mod", "pom.xml", "Cargo.toml", "Gemfile"].map(x => `<option>${x}</option>`).join("")}</select></div>
          <div class="row" style="margin-top:12px">${actBtn("Scan manifest", "depScan", { cls: "btn sm pri", icon: I.play })}</div>`,
          { icon: I.box, sub: "Flag packages without post-quantum support" })}
        ${bind(deps, (d) => card("Known-risky packages", table([
          { h: "Package", f: r => `<b class="m">${H(r.name)}</b>` },
          { h: "Severity", f: r => pill(r.severity) },
          { h: "Reason", f: r => `<span style="font-size:11.5px">${H(r.reason || "")}</span>` },
        ], rows(d, "packages"), { max: "440px" }), { icon: I.alert, flush: true, sub: `${NUM(d.count ?? 0)} signatures` }), "/dep-scan/signatures")}
      </div>
      <div style="height:14px"></div><div id="depOut"></div>
    </div>

    <div data-pane="sn" data-key="bin" hidden>
      <div class="g g-1-2">
        ${card("Scan a binary", `
          <div class="field"><label for="bnPath">Binary path or URL</label><input class="inp mono" id="bnPath" placeholder="/usr/local/bin/app"></div>
          <div class="row" style="margin-top:12px">${actBtn("Scan binary", "binScan", { cls: "btn sm pri", icon: I.play })}</div>
          <div class="banner info" style="margin-top:12px">${I.info}<div><span class="bx">
            Extracts embedded certificates, hardcoded keys and linked crypto libraries from compiled artifacts.</span></div></div>`,
          { icon: I.terminal, sub: "Static analysis of compiled artifacts" })}
        ${bind(bin, (d) => card("Binary scan history", table([
          { h: "Artifact", f: r => `<b class="m">${H(String(r.path || r.name || r.id).slice(0, 30))}</b><span class="sub">${H(AGO(r.created_at))}</span>` },
          { h: "Findings", num: true, f: r => NUM(r.finding_count ?? rows(r, "findings").length) },
          { h: "Risk", f: r => pill(r.risk || r.severity) },
        ], rows(d, "scans"), { max: "380px", empty: "No binaries scanned yet" }), { icon: I.clock, flush: true }), "/binary/scans")}
      </div>
      <div style="height:14px"></div><div id="binOut"></div>
    </div>

    <div data-pane="sn" data-key="mob" hidden>
      <div class="g g-1-2">
        ${card("Scan a mobile app or IoT firmware", `
          <div class="field"><label for="moPath">Package path or URL</label><input class="inp mono" id="moPath" placeholder="app-release.apk"></div>
          <div class="field" style="margin-top:10px"><label for="moPlat">Platform</label>
            <select class="inp" id="moPlat">${["android", "ios", "iot_firmware", "embedded"].map(x => `<option value="${x}">${TITLE(x)}</option>`).join("")}</select></div>
          <div class="row" style="margin-top:12px">${actBtn("Scan package", "mobScan", { cls: "btn sm pri", icon: I.play })}</div>`,
          { icon: I.plug, sub: "Pinned certificates, embedded keys and TLS configuration" })}
        <div class="col">
          ${bind(mobStats, (d) => card("By platform", (d.by_platform || []).length
            ? barChart(d.by_platform.map(p => ({ k: p.platform || p.k, v: p.count ?? p.v ?? 0 })), { horizontal: true })
            : emptyBox("No mobile or IoT scans recorded", I.plug), { icon: I.chart, sub: `${NUM(d.total_scans ?? 0)} total scans` }), "/mobile-iot/stats")}
          ${bind(mob, (d) => card("Scan history", table([
            { h: "Package", f: r => `<b class="m">${H(String(r.name || r.path || r.id).slice(0, 26))}</b>` },
            { h: "Platform", f: r => pill(r.platform) },
            { h: "Findings", num: true, f: r => NUM(r.finding_count ?? 0) },
            { h: "", w: "1%", f: r => actBtn("Delete", "mobDel", { cls: "btn xs danger", data: { id: r.id } }) },
          ], rows(d, "scans"), { max: "280px", empty: "No scans" }), { icon: I.clock, flush: true }), "/mobile-iot/scans")}
        </div>
      </div>
      <div style="height:14px"></div><div id="mobOut"></div>
    </div>

    <div data-pane="sn" data-key="iac" hidden>
      ${card("Infrastructure-as-code security check", `
        <div class="field"><label for="iacBody">Terraform, CloudFormation or Kubernetes manifest</label>
          <textarea class="inp" id="iacBody" style="min-height:220px" placeholder='resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}'></textarea></div>
        <div class="row" style="margin-top:12px">${actBtn("Check manifest", "iacCheck", { cls: "btn sm pri", icon: I.shield })}</div>
        <div id="iacOut" style="margin-top:14px"></div>`,
        { icon: I.file, sub: "Catch weak TLS policies and classical-only crypto before deployment" })}
    </div>

    <div data-pane="sn" data-key="vpn" hidden>
      ${card("Scan an IPsec VPN gateway", `
        <div class="field"><label for="ikeTg">Gateways, one per line (host, host:500 or host:4500 for NAT-T)</label>
          <textarea class="inp mono" id="ikeTg" style="min-height:96px" placeholder="vpn.example.com&#10;gw.example.com:4500"></textarea></div>
        <label class="chk" style="margin-top:10px"><input type="checkbox" id="ikeV1" checked>Also check whether IKEv1 is still accepted</label>
        <div class="row" style="margin-top:12px">${actBtn("Scan VPN", "ikeScan", { cls: "btn sm pri", icon: I.play })}</div>
        <div class="banner info" style="margin-top:12px">${I.info}<div><span class="bx">
          Sends unauthenticated IKE_SA_INIT offers only: no credentials, no tunnel. Reports the encryption, PRF, integrity and
          key-exchange transforms the gateway accepts, including RFC 9370 additional key exchanges with ML-KEM.
          Up to ten gateways per run, about a minute each; hosts must be under your verified domains.</span></div></div>`,
        { icon: I.network, sub: "IKEv2 proposals and post-quantum key exchange" })}
      <div style="height:14px"></div><div id="ikeOut"></div>
    </div>

    <div data-pane="sn" data-key="dev" hidden>
      <div class="g g-2-1">
        ${bind(dev, (d) => card("Findings assigned to developers", table([
          { h: "Finding", f: r => `<b class="m">${H(String(r.id || r.finding_id).slice(0, 16))}</b><span class="sub">${H(r.asset_key || r.file_path || "")}</span>` },
          { h: "Severity", f: r => pill(r.severity) },
          { h: "Team", f: r => H(r.team || r.team_id || "unassigned") },
          { h: "Status", f: r => pill(r.status) },
          { h: "Detail", f: r => `<span style="font-size:11.5px">${H(String(r.title || r.description || "").slice(0, 80))}</span>` },
        ], rows(d, "findings"), { max: "440px", empty: "No developer-assigned findings" }), { icon: I.users, flush: true }), "/dev/findings")}
        <div class="col">
          ${card("Developer portal", `<div id="devStats">${skel(3, 26)}</div>`, { icon: I.chart, act: actBtn("Load", "devStats", { cls: "btn xs" }) })}
          ${card("Teams", `<div id="devTeams">${skel(2, 26)}</div>`, { icon: I.users, act: actBtn("New team", "devTeamNew", { cls: "btn xs", icon: I.plus }) })}
          ${card("Fix requests", `<div id="devReqs">${skel(2, 26)}</div>`, { icon: I.inbox })}
        </div>
      </div>
    </div>`;
  ACTIONS.devStats(); loadDevSide();
  navBadge("scanners", dev.ok ? rows(dev.data, "findings").length || "" : "");
};
async function loadDevSide() {
  const [t, q] = await all(["/dev/teams", "/dev/requests"]);
  const tb = $("#devTeams"), qb = $("#devReqs");
  if (tb) {
    tb.innerHTML = bind(t, (d) => {
      const list = rows(d, "teams");
      return list.length ? `<div class="stack">${list.map(x => `<div class="lrow">
        <div class="grow"><b style="font-size:12.5px">${H(x.name || x.id)}</b>
        <div style="font-size:11px;color:var(--ink3)">${H(x.slack_channel || x.contact || "")} ${x.member_count != null ? `· ${NUM(x.member_count)} members` : ""}</div></div>
        ${actBtn("Delete", "devTeamDel", { cls: "btn xs danger", data: { id: x.id } })}</div>`).join("")}</div>`
        : emptyBox("No teams registered", I.users);
    }, "/dev/teams");
    wire(tb);
  }
  if (qb) {
    qb.innerHTML = bind(q, (d) => {
      const list = rows(d, "requests");
      return list.length ? table([
        { h: "Request", f: x => `<b class="m">${H(String(x.id).slice(0, 12))}</b>` },
        { h: "Status", f: x => pill(x.status) },
        { h: "", w: "1%", f: x => actBtn("Ack", "devReqAck", { cls: "btn xs", data: { id: x.id } }) },
      ], list, { max: "200px" }) : emptyBox("No fix requests", I.inbox);
    }, "/dev/requests");
    wire(qb);
  }
}
const scanOut = (sel, r, path, title) => {
  const box = $(sel); if (!box) return;
  box.innerHTML = bind(r, (d) => {
    const list = rows(d, "findings", "issues", "results", "matches", "violations");
    return card(title, list.length ? table([
      { h: "Severity", f: x => pill(x.severity || x.risk || x.level) },
      { h: "Rule", f: x => `<span class="m">${H(x.rule_id || x.rule || x.check || x.id || "—")}</span>` },
      { h: "Location", f: x => `<b class="m">${H(String(x.file_path || x.file || x.location || x.asset_key || x.package || x.name || "—").slice(0, 44))}</b>${x.line ? `<span class="sub">line ${H(x.line)}</span>` : ""}` },
      { h: "Detail", f: x => `<span style="font-size:11.5px">${H(String(x.message || x.description || x.reason || x.title || "").slice(0, 130))}</span>` },
    ], list, { max: "420px" }) : autoKV(d, { limit: 30 }),
      { icon: I.bug, flush: !!list.length, sub: `${NUM(list.length)} finding${list.length === 1 ? "" : "s"} · ${path}`,
        act: `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy JSON</button>` });
  }, path);
  wire(box);
};
ACTIONS.sastRepo = async () => scanOut("#sastOut", await safe("/sast/scan-repo", { method: "POST", body: { path: $("#saPath").value } }), "/sast/scan-repo", "Repository scan");
ACTIONS.sastGh   = async () => scanOut("#sastOut", await safe("/sast/scan-github", { method: "POST", body: { repo: $("#saRepo").value, ref: $("#saRef").value || "main" } }), "/sast/scan-github", "GitHub scan");
ACTIONS.sastFile = async () => scanOut("#sastOut", await safe("/sast/scan-file", { method: "POST", body: { filename: $("#saName").value, content: $("#saCode").value } }), "/sast/scan-file", "File scan");
ACTIONS.secScan  = async (b) => scanOut("#secOut", await safe(`/secrets-scanner/${b.dataset.p}`, { method: "POST", body: {} }), `/secrets-scanner/${b.dataset.p}`, `${TITLE(b.dataset.p)} secret scan`);
ACTIONS.cloudDisc = async (b) => scanOut("#secOut", await safe(`/cloud-discovery/${b.dataset.p}`, { method: "POST", body: {} }), `/cloud-discovery/${b.dataset.p}`, `${b.dataset.p.toUpperCase()} discovery`);
ACTIONS.depScan  = async () => scanOut("#depOut", await safe("/dep-scan", { method: "POST", body: { manifest: $("#dpMan").value, manifest_type: $("#dpKind").value } }), "/dep-scan", "Dependency scan");
ACTIONS.binScan  = async () => scanOut("#binOut", await safe("/binary/scan", { method: "POST", body: { path: $("#bnPath").value } }), "/binary/scan", "Binary scan");
ACTIONS.mobScan  = async () => scanOut("#mobOut", await safe("/mobile-iot/scan", { method: "POST", body: { path: $("#moPath").value, platform: $("#moPlat").value } }), "/mobile-iot/scan", "Mobile / IoT scan");
ACTIONS.iacCheck = async () => scanOut("#iacOut", await safe("/iac/security/check", { method: "POST", body: { content: $("#iacBody").value } }), "/iac/security/check", "IaC findings");
ACTIONS.mobDel   = async (b) => { const r = await safe(`/mobile-iot/scans/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Scan deleted"), retry()) : err(r.err); };
/* IKEv2 / IPsec VPN scan (ike_scanner.py via /v1/scan/ike). One card per gateway. */
ACTIONS.ikeScan = async () => {
  const targets = ($("#ikeTg")?.value || "").split(/[\s,]+/).map(s => s.trim()).filter(Boolean).slice(0, 10);
  if (!targets.length) return err("Add at least one VPN gateway");
  const box = $("#ikeOut"); if (!box) return;
  box.innerHTML = `<p class="qtMsg">Scanning ${NUM(targets.length)} gateway${targets.length === 1 ? "" : "s"}… about a minute each.</p>`;
  const r = await safe("/v1/scan/ike", { method: "POST", body: { targets, probe_ikev1: !!$("#ikeV1")?.checked }, timeout: 660000 });
  const names = xs => (xs || []).map(x => x.name).join(", ") || "—";
  box.innerHTML = bind(r, (d) => rows(d, "results").map(x => {
    const sel = x.selected_proposal || {};
    const addke = Object.entries(x.accepted_additional_key_exchange || {}).map(([k, v]) => `${k}: ${names(v)}`).join(" · ") || "none";
    const body = x.error && !x.responded ? `<div class="banner warn">${I.alert}<div><span class="bx">${H(x.error)}</span></div></div>` : `
      <dl class="qtFacts cbomFacts">
        <div><dt>Quantum risk</dt><dd>${pill(x.quantum_risk_level)}</dd></div>
        <div><dt>Post-quantum key exchange</dt><dd>${H((x.pq_key_exchange || []).join(", ") || "none")}${x.pq_required ? " (required)" : x.pq_ready ? " (optional)" : ""}</dd></div>
        <div><dt>Selected proposal</dt><dd class="m">${H(Object.values(sel).map(v => v.name).join(" / ") || "—")}</dd></div>
        <div><dt>Additional key exchanges</dt><dd class="m">${H(addke)}</dd></div>
        <div><dt>Key exchange</dt><dd class="m">${H(names(x.accepted_key_exchange))}</dd></div>
        <div><dt>Encryption</dt><dd class="m">${H(names(x.accepted_encryption))}</dd></div>
        <div><dt>PRF / integrity</dt><dd class="m">${H(names(x.accepted_prf))} · ${H(names(x.accepted_integrity))}</dd></div>
        <div><dt>IKEv1</dt><dd>${x.ikev1?.probed ? (x.ikev1.enabled ? "accepted" : "not accepted") : "not checked"}</dd></div>
      </dl>
      ${x.error ? `<p class="qtMsg">${H(x.error)}</p>` : ""}
      ${(x.findings || []).length ? table([
        { h: "Severity", f: f => pill(f.severity) },
        { h: "Rule", f: f => `<span class="m">${H(f.rule_id)}</span>` },
        { h: "Finding", f: f => `<b>${H(f.title)}</b><span class="sub">${H(f.fix || "")}</span>` },
      ], x.findings) : ""}`;
    return card(`${x.host}:${x.port ?? 500}`, body, { icon: I.network, sub: `${NUM(x.probes_sent ?? 0)} probes${x.nat_t ? " · NAT-T" : ""}`,
      act: `<button class="btn xs" data-copy='${H(JSON.stringify(x))}'>Copy JSON</button>` });
  }).join(`<div style="height:12px"></div>`) || emptyBox("No results", I.network), "/v1/scan/ike");
  wire(box);
};
ACTIONS.devStats = async () => {
  const box = $("#devStats"); if (!box) return;
  const r = await safe("/dev/stats");
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 16 }), "/dev/stats");
  wire(box);
};
ACTIONS.devTeamNew = () => modal("Register a team", `<div class="col">
  <div class="field"><label for="dtName">Team name</label><input class="inp" id="dtName" placeholder="platform-team"></div>
  <div class="field"><label for="dtChan">Slack channel</label><input class="inp" id="dtChan" placeholder="#platform-security"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="devTeamGo" type="button">Create</button>`);
ACTIONS.devTeamGo = async () => {
  const r = await safe("/dev/teams", { method: "POST", body: { name: $("#dtName").value, slack_channel: $("#dtChan").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Team registered"); loadDevSide();
};
ACTIONS.devTeamDel = async (b) => { const r = await safe(`/dev/teams/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Team removed"), loadDevSide()) : err(r.err); };
ACTIONS.devReqAck = async (b) => { const r = await safe(`/dev/requests/${encodeURIComponent(b.dataset.id)}/status`, { method: "PUT", body: { status: "acknowledged" } }); r.ok ? (ok("Request acknowledged"), loadDevSide()) : err(r.err); };

/* ==========================================================================
   VIEW: OPERATIONS — observatory, drift, SLA, schedules, telemetry, alerting
   ========================================================================== */
VIEWS.operations = async (host) => {
  const [obs, drift, driftEv, sla, sched, scanSched, tel, kpis, trends, kms] = await all([
    "/observatory/dashboard", "/drift/status", "/drift/events", "/sla/status",
    "/schedules", "/scan-schedules", "/telemetry/stats", "/telemetry/kpis", "/metrics/trends", "/kms/history",
  ]);
  const O = obs.ok ? obs.data : null;
  const SL = sla.ok ? sla.data : null;
  const K = kpis.ok ? kpis.data : {};

  host.innerHTML = `
    <div class="g g6">
      ${kpi("Observatory", H(TITLE(O?.health || "—")), { icon: I.eye, tone: TONE(O?.health) === "ok" ? "var(--ok)" : "var(--accent)", sub: `${NUM(O?.total_monitored_assets ?? 0)} assets` })}
      ${kpi("Scans 24h", NUM(O?.scans_last_24h ?? 0), { icon: I.radar, tone: "var(--brand)" })}
      ${kpi("Drift events 24h", NUM(O?.drift_events_24h ?? (drift.ok ? drift.data.drift_events_24h ?? 0 : 0)), { icon: I.activity, tone: "var(--warn)" })}
      ${kpi("Unacked alerts", NUM(O?.unacknowledged_alerts ?? 0), { icon: I.bell, tone: "var(--bad)" })}
      ${kpi("SLA breached", NUM(SL?.summary?.breached ?? 0), { icon: I.clock, tone: "var(--bad)", sub: `${NUM(SL?.summary?.at_risk ?? 0)} at risk` })}
      ${kpi("Telemetry events", NUM(tel.ok ? tel.data.total_events ?? 0 : 0), { icon: I.chart, tone: "var(--brand2)", sub: `buffer ${NUM(tel.ok ? tel.data.buffer_size ?? 0 : 0)}` })}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="op">
        ${[["obs", "Observatory"], ["drift", "Drift"], ["sla", "SLA"], ["sched", "Schedules"], ["alert", "Alerting"], ["tel", "Telemetry"], ["kms", "KMS health"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
      <span class="grow"></span>
      ${actBtn("Trigger observatory scan", "obsScan", { cls: "btn sm pri", icon: I.play })}
      ${actBtn("Snapshot baseline", "obsBase", { cls: "btn sm" })}
    </div>

    <div data-pane="op" data-key="obs">
      <div class="g g-2-1">
        ${bind(obs, (d) => card("Recent alerts", table([
          { h: "When", f: a => `<span class="m">${H(AGO(a.created_at || a.timestamp))}</span>` },
          { h: "Severity", f: a => pill(a.severity) },
          { h: "Asset", f: a => `<b class="m">${H(a.asset_key || a.target || "—")}</b>` },
          { h: "Message", f: a => `<span style="font-size:11.5px">${H(String(a.message || a.detail || "").slice(0, 110))}</span>` },
          { h: "", w: "1%", f: a => a.acknowledged ? `<span class="pill ok">Acked</span>` : actBtn("Ack", "obsAck", { cls: "btn xs", data: { id: a.id || a.alert_id } }) },
        ], rows(d, "recent_alerts"), { max: "420px", empty: "No alerts — the estate is stable." }), { icon: I.bell, flush: true }), "/observatory/dashboard")}
        <div class="col">
          ${bind(obs, (d) => card("Risk distribution", Object.keys(d.risk_distribution || {}).length
            ? donut(Object.entries(d.risk_distribution).map(([k, v]) => ({ k, v, c: SEV_COLOR[k] })), { center: NUM(d.total_monitored_assets ?? 0), sub: "assets" })
            : emptyBox("No risk data yet", I.target), { icon: I.target }), "/observatory/dashboard")}
          ${bind(obs, (d) => card("Recent scans", table([
            { h: "Asset", f: s => `<b class="m">${H(String(s.asset_key || s.target || s.host || "—").slice(0, 24))}</b>` },
            { h: "Risk", f: s => pill(s.risk_level || s.risk) },
            { h: "When", f: s => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(s.scanned_at || s.created_at))}</span>` },
          ], rows(d, "recent_scans"), { max: "260px", empty: "No recent scans" }), { icon: I.radar, flush: true }), "/observatory/dashboard")}
        </div>
      </div>
    </div>

    <div data-pane="op" data-key="drift" hidden>
      <div class="g g-1-2">
        ${bind(drift, (d) => card("Drift sentinel", `
          <div class="banner ${TONE(d.status) || "info"}">${I.activity}<div><b>${H(TITLE(d.status || "unknown"))}</b>
            <span class="bx">${d.drift_events_24h ? `${NUM(d.drift_events_24h)} configuration changes detected in the last 24 hours.` : "No cryptographic configuration drift detected."}</span></div></div>
          <div style="margin-top:14px">${kvList([
            ["Last snapshot", d.last_snapshot_at ? `${DATE(d.last_snapshot_at)}<br><span style="font-size:11px;color:var(--ink3)">${AGO(d.last_snapshot_at)}</span>` : "never"],
            ["Snapshot hash", d.last_snapshot_hash ? `<span class="mono" style="font-size:10.5px">${H(String(d.last_snapshot_hash).slice(0, 28))}</span>` : "—"],
            ["Events 24h", NUM(d.drift_events_24h ?? 0)],
          ])}</div>
          <div class="row" style="margin-top:14px">
            ${actBtn("Check drift now", "driftCheck", { cls: "btn sm pri" })}
            ${actBtn("Prevention plan", "driftPlan", { cls: "btn sm" })}
          </div>`, { icon: I.activity, sub: "Detects unauthorized crypto configuration changes" }), "/drift/status")}
        ${bind(driftEv, (d) => card("Drift events", table([
          { h: "When", f: e => `<span class="m">${H(AGO(e.created_at || e.detected_at))}</span>` },
          { h: "Asset", f: e => `<b class="m">${H(e.asset_key || e.target || "—")}</b>` },
          { h: "Change", f: e => pill(e.change_type || e.event_type) },
          { h: "Detail", f: e => `<span style="font-size:11.5px">${H(String(e.detail || e.summary || e.message || "").slice(0, 110))}</span>` },
        ], rows(d, "events"), { max: "440px", empty: "No drift events recorded" }), { icon: I.clock, flush: true }), "/drift/events")}
      </div>
      <div style="height:14px"></div><div id="driftOut"></div>
    </div>

    <div data-pane="op" data-key="sla" hidden>
      ${bind(sla, (d) => `<div class="g g4" style="margin-bottom:14px">
        ${kpi("On track", NUM(d.summary?.on_track ?? 0), { icon: I.check, tone: "var(--ok)" })}
        ${kpi("At risk", NUM(d.summary?.at_risk ?? 0), { icon: I.alert, tone: "var(--warn)" })}
        ${kpi("Breached", NUM(d.summary?.breached ?? 0), { icon: I.fire, tone: "var(--bad)" })}
        ${kpi("Total tracked", NUM(d.summary?.total ?? 0), { icon: I.clock, tone: "var(--brand)" })}
      </div>
      <div class="g g2">
        ${card("Remediation deadlines by severity", barChart(Object.entries(d.config || {}).map(([k, v]) => ({ k, v, c: SEV_COLOR[k] })), { horizontal: true, fmt: v => `${NUM(v)}d` }), {
          icon: I.scale, sub: "Days allowed to remediate", act: actBtn("Edit policy", "slaCfg", { cls: "btn xs" }) })}
        ${card("Breach detail", `<div id="slaBreach">${skel(2, 30)}</div>`, { icon: I.fire })}
      </div>
      ${[["breached", "Breached", "bad"], ["at_risk", "At risk", "warn"], ["on_track", "On track", "ok"]].map(([k, l]) =>
        (d[k] || []).length ? `<div style="height:14px"></div>${card(l, table([
          { h: "Item", f: x => `<b class="m">${H(x.asset_key || x.id || x.finding_id || "—")}</b>` },
          { h: "Severity", f: x => pill(x.severity) },
          { h: "Due", f: x => x.due_date ? `${DAY(x.due_date)}<span class="sub">${AGO(x.due_date)}</span>` : "—" },
          { h: "Age", num: true, f: x => x.age_days != null ? `${NUM(x.age_days)}d` : "—" },
        ], d[k]), { flush: true, icon: I.clock })}` : "").join("")}`, "/sla/status")}
    </div>

    <div data-pane="op" data-key="sched" hidden>
      <div class="g g2">
        ${bind(scanSched, (d) => card("Scan schedules", table([
          { h: "Schedule", f: s => `<b>${H(s.name || s.id)}</b><span class="sub mono">${H((s.targets || []).join(", ").slice(0, 40))}</span>` },
          { h: "Cadence", f: s => `<span class="m">${H(s.cron || s.interval || s.cadence || "—")}</span>` },
          { h: "Enabled", f: s => s.enabled === false ? `<span class="pill">Paused</span>` : `<span class="pill ok">Active</span>` },
          { h: "Next run", f: s => s.next_run_at ? `<span style="font-size:11px">${H(AGO(s.next_run_at))}</span>` : "—" },
          { h: "", w: "1%", f: s => `<div class="row tight">${actBtn("Run", "schedRun", { cls: "btn xs", data: { id: s.id, k: "scan-schedules", op: "run" } })}
            ${actBtn("Delete", "schedDel", { cls: "btn xs danger", data: { id: s.id, k: "scan-schedules" } })}</div>` },
        ], rows(d, "schedules"), { max: "380px", empty: "No scan schedules. Create one to scan continuously." }), {
          icon: I.clock, flush: true, act: actBtn("New schedule", "schedNew", { cls: "btn sm", icon: I.plus }) }), "/scan-schedules")}
        ${bind(sched, (d) => card("Platform schedules", table([
          { h: "Job", f: s => `<b>${H(s.name || s.job || s.id)}</b>` },
          { h: "Cadence", f: s => `<span class="m">${H(s.cron || s.interval || "—")}</span>` },
          { h: "Status", f: s => pill(s.status || (s.enabled === false ? "paused" : "active")) },
          { h: "", w: "1%", f: s => actBtn("Run now", "schedRun", { cls: "btn xs", data: { id: s.id, k: "schedules", op: "run-now" } }) },
        ], rows(d), { max: "380px", empty: "No platform schedules configured" }), { icon: I.activity, flush: true }), "/schedules")}
      </div>
    </div>

    <div data-pane="op" data-key="alert" hidden>
      <div class="g g3">
        ${card("PagerDuty", `<div class="col">
          ${actBtn("Send test", "alertOp", { cls: "btn sm block", data: { p: "pagerduty/test" } })}
          ${actBtn("Trigger incident", "alertOp", { cls: "btn sm block", data: { p: "pagerduty/send" } })}
          ${actBtn("Resolve incident", "alertOp", { cls: "btn sm ghost block", data: { p: "pagerduty/resolve" } })}
        </div>`, { icon: I.bell })}
        ${card("Microsoft Teams", `<div class="col">
          ${actBtn("Send test", "alertOp", { cls: "btn sm block", data: { p: "teams/test" } })}
          ${actBtn("Post message", "alertOp", { cls: "btn sm block", data: { p: "teams/send" } })}
        </div>`, { icon: I.inbox })}
        ${card("Generic alert", `<div class="col">
          ${actBtn("Fire alert", "alertOp", { cls: "btn sm pri block", data: { p: "fire" } })}
          ${actBtn("Notification config", "notifCfg", { cls: "btn sm block" })}
          ${actBtn("Test notification", "notifTest", { cls: "btn sm ghost block" })}
        </div>`, { icon: I.zap })}
      </div>
      <div style="height:14px"></div>
      <div class="g g2">
        ${card("Notification log", `<div id="notifLog">${skel(3, 28)}</div>`, { icon: I.clock, act: actBtn("Load", "notifLog", { cls: "btn xs" }) })}
        ${card("Push subscriptions", `<div id="pushBox">${skel(3, 28)}</div>`, { icon: I.bell, act: actBtn("Load", "pushLoad", { cls: "btn xs" }) })}
      </div>
      <div style="height:14px"></div><div id="alertOut"></div>
    </div>

    <div data-pane="op" data-key="tel" hidden>
      <div class="g g-2-1">
        ${bind(trends, (d) => {
          const series = rows(d, "trends", "points").map(p => ({ k: p.date || p.day || p.k, v: p.value ?? p.count ?? p.v ?? 0 }));
          return card("Metric trends", series.length ? areaChart(series, { color: "var(--brand)" }) : emptyBox("No trend data recorded", I.chart), { icon: I.chart });
        }, "/metrics/trends")}
        <div class="col">
          ${bind(tel, (d) => card("Event types", Object.keys(d.by_type || {}).length
            ? barChart(Object.entries(d.by_type).map(([k, v]) => ({ k, v })), { horizontal: true })
            : emptyBox("No telemetry events yet", I.activity), { icon: I.activity, sub: `${NUM(d.total_events ?? 0)} events` }), "/telemetry/stats")}
          ${card("Telemetry KPIs", kvList([
            ["Scans last hour", NUM(K.scans_last_hour ?? 0)],
            ["Critical findings 24h", NUM(K.critical_findings_24h ?? 0)],
            ["Canary trips 24h", NUM(K.canary_trips_24h ?? 0)],
            ["HNDL alerts 24h", NUM(K.hndl_alerts_24h ?? 0)],
            ["Alerts fired 24h", NUM(K.alerts_fired_24h ?? 0)],
            ["Runtime proofs 24h", NUM(K.runtime_proofs_24h ?? 0)],
            ["Evidence events", NUM(K.evidence_event_count ?? 0)],
            ["Data mode", K.data_mode ? pill(K.data_mode) : "—"],
            ["Last scan host", K.last_scan_host ? `<span class="mono">${H(K.last_scan_host)}</span>` : "—"],
            ["Last scan risk", K.last_scan_risk ? pill(K.last_scan_risk) : "—"],
            ["Computed", K.computed_at ? AGO(K.computed_at) : "—"],
          ]), { icon: I.gauge, sub: "Computed from real evidence stores" })}
        </div>
      </div>
      <div style="height:14px"></div>
      ${card("Event stream", `<div id="telEvents">${skel(3, 28)}</div>`, { icon: I.terminal, act: actBtn("Load events", "telEvents", { cls: "btn xs" }) })}
    </div>

    <div data-pane="op" data-key="kms" hidden>
      <div class="g g-1-2">
        ${card("KMS health check", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Verify key-management backends are reachable, keys are rotating on schedule, and algorithms are post-quantum-capable.</p>
          <div class="row">${actBtn("Run health check", "kmsCheck", { cls: "btn sm pri", icon: I.key })}</div>
          <div id="kmsOut" style="margin-top:14px"></div>`, { icon: I.key })}
        ${bind(kms, (d) => card("Check history", table([
          { h: "When", f: x => `<span class="m">${H(AGO(x.created_at || x.checked_at))}</span>` },
          { h: "Backend", f: x => `<b>${H(x.backend || x.provider || "—")}</b>` },
          { h: "Status", f: x => pill(x.status || x.health) },
          { h: "Keys", num: true, f: x => NUM(x.key_count ?? 0) },
        ], rows(d, "results"), { max: "380px", empty: "No KMS checks recorded" }), { icon: I.clock, flush: true }), "/kms/history")}
      </div>
    </div>`;
  navBadge("operations", (O?.unacknowledged_alerts ?? 0) + (SL?.summary?.breached ?? 0) || "");
};
ACTIONS.obsScan  = async () => { const r = await safe("/observatory/trigger-scan", { method: "POST", body: {} }); r.ok ? (ok("Observatory scan triggered"), retry()) : err(r.err); };
ACTIONS.obsBase  = async () => { const r = await safe("/observatory/baseline", { method: "POST", body: {} }); r.ok ? ok("Baseline snapshot recorded") : err(r.err); };
ACTIONS.obsAck   = async (b) => { const r = await safe(`/observatory/acknowledge/${encodeURIComponent(b.dataset.id)}`, { method: "POST", body: {} }); r.ok ? (ok("Alert acknowledged"), retry()) : err(r.err); };
ACTIONS.driftCheck = async () => {
  const box = $("#driftOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/remediations/drift/check", { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => card("Drift check result", autoKV(d, { limit: 24 }), { icon: I.activity }), "/remediations/drift/check");
  wire(box);
};
ACTIONS.driftPlan = async () => {
  const r = await safe("/drift-prevention/plan");
  r.ok ? drawer("Drift prevention plan", "/drift-prevention/plan", autoKV(r.data, { limit: 40 })
    + `<div style="height:14px"></div><pre class="out">${H(JSON.stringify(r.data, null, 2))}</pre>`) : err(r.err);
};
ACTIONS.slaCfg = () => modal("SLA remediation policy", `<div class="col">
  ${["critical", "high", "medium", "low", "info"].map(s =>
    `<div class="field"><label for="sla_${s}">${TITLE(s)} — days to remediate</label><input class="inp" id="sla_${s}" type="number" min="1"></div>`).join("")}
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="slaCfgGo" type="button">Save policy</button>`);
ACTIONS.slaCfgGo = async () => {
  const body = {};
  ["critical", "high", "medium", "low", "info"].forEach(s => { const v = $("#sla_" + s).value; if (v) body[s] = Number(v); });
  const r = await safe("/sla/config", { method: "POST", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("SLA policy saved"); retry();
};
ACTIONS.schedNew = () => modal("New scan schedule", `<div class="col">
  <div class="field"><label for="scName">Name</label><input class="inp" id="scName" placeholder="Nightly edge sweep"></div>
  <div class="field"><label for="scTargets">Targets (one per line)</label><textarea class="inp" id="scTargets" placeholder="api.example.com:443"></textarea></div>
  <div class="field"><label for="scCron">Cron expression</label><input class="inp mono" id="scCron" placeholder="0 2 * * *" value="0 2 * * *"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="schedNewGo" type="button">Create schedule</button>`);
ACTIONS.schedNewGo = async () => {
  const r = await safe("/scan-schedules", { method: "POST", body: {
    name: $("#scName").value, cron: $("#scCron").value,
    targets: $("#scTargets").value.split(/\n+/).map(s => s.trim()).filter(Boolean) } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Schedule created"); retry();
};
ACTIONS.schedRun = async (b) => { const r = await safe(`/${b.dataset.k}/${encodeURIComponent(b.dataset.id)}/${b.dataset.op}`, { method: "POST", body: {} }); r.ok ? ok("Schedule triggered") : err(r.err); };
ACTIONS.schedDel = async (b) => { const r = await safe(`/${b.dataset.k}/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Schedule deleted"), retry()) : err(r.err); };
ACTIONS.alertOp = async (b) => {
  const box = $("#alertOut");
  const r = await safe(`/alerting/${b.dataset.p}`, { method: "POST", body: { summary: "Morrow console test", severity: "info" } });
  if (box) { box.innerHTML = bind(r, (d) => card(`/alerting/${b.dataset.p}`, autoKV(d, { limit: 20 }), { icon: I.bell }), `/alerting/${b.dataset.p}`); wire(box); }
  r.ok ? ok(`${TITLE(b.dataset.p.replace("/", " "))} dispatched`) : err(r.err);
};
ACTIONS.notifCfg = async () => {
  const r = await safe("/notifications/config");
  r.ok ? drawer("Notification configuration", "/notifications/config", autoKV(r.data, { limit: 40 })) : err(r.err);
};
ACTIONS.notifTest = async () => { const r = await safe("/notifications/test", { method: "POST", body: {} }); r.ok ? ok("Test notification sent") : err(r.err); };
ACTIONS.notifLog = async () => {
  const box = $("#notifLog"); if (!box) return;
  const r = await safe("/notifications/log");
  box.innerHTML = bind(r, (d) => table([
    { h: "When", f: x => `<span class="m">${H(AGO(x.created_at || x.sent_at))}</span>` },
    { h: "Channel", f: x => pill(x.channel || x.type) },
    { h: "Status", f: x => pill(x.status) },
    { h: "Subject", f: x => `<span style="font-size:11.5px">${H(String(x.subject || x.message || "").slice(0, 70))}</span>` },
  ], rows(d, "log"), { max: "280px", empty: "No notifications sent" }), "/notifications/log");
  wire(box);
};
ACTIONS.pushLoad = async () => {
  const box = $("#pushBox"); if (!box) return;
  const [subs, hooks] = await all(["/push/subscriptions", "/push/webhooks"]);
  box.innerHTML = `${bind(subs, (d) => table([
    { h: "Subscription", f: x => `<b class="m">${H(String(x.endpoint || x.id).slice(0, 34))}</b>` },
    { h: "Created", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
  ], rows(d, "subscriptions"), { max: "160px", empty: "No push subscriptions" }), "/push/subscriptions")}
  <div style="height:10px"></div>
  ${bind(hooks, (d) => table([
    { h: "Webhook", f: x => `<b class="m">${H(String(x.url || x.id).slice(0, 34))}</b>` },
    { h: "", w: "1%", f: x => `<div class="row tight">${actBtn("Test", "pushTest", { cls: "btn xs", data: { id: x.id } })}
      ${actBtn("Del", "pushDel", { cls: "btn xs danger", data: { id: x.id } })}</div>` },
  ], rows(d, "webhooks"), { max: "160px", empty: "No push webhooks" }), "/push/webhooks")}`;
  wire(box);
};
ACTIONS.pushTest = async (b) => { const r = await safe(`/push/webhooks/${encodeURIComponent(b.dataset.id)}/test`, { method: "POST", body: {} }); r.ok ? ok("Test delivered") : err(r.err); };
ACTIONS.pushDel  = async (b) => { const r = await safe(`/push/webhooks/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Webhook removed"), ACTIONS.pushLoad()) : err(r.err); };
ACTIONS.telEvents = async () => {
  const box = $("#telEvents"); if (!box) return;
  const r = await safe("/telemetry/events");
  box.innerHTML = bind(r, (d) => table([
    { h: "When", f: x => `<span class="m">${H(AGO(x.created_at || x.timestamp))}</span>` },
    { h: "Type", f: x => pill(x.event_type || x.type) },
    { h: "Payload", f: x => `<span class="m" style="font-size:10.5px;color:var(--ink3)">${H(JSON.stringify(x.payload || x.data || x).slice(0, 110))}</span>` },
  ], rows(d, "events"), { max: "360px", empty: "No telemetry events buffered" }), "/telemetry/events");
  wire(box);
};
ACTIONS.kmsCheck = async () => {
  const box = $("#kmsOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/kms/check", { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 26 }), "/kms/check");
  wire(box);
};

/* ==========================================================================
   VIEW: GOVERNANCE — policies, enforcement, compliance, evidence, maturity
   ========================================================================== */
VIEWS.governance = async (host) => {
  const [pol, tmpl, active, cmap, frames, evFrames, reg, filings, matD, matA, intents, zk] = await all([
    "/policies", "/policies/templates", "/policies/active", "/compliance-mapping",
    "/compliance/frameworks", "/evidence/frameworks", "/regulatory/frameworks", "/regulatory/filings",
    "/maturity/domains", "/maturity/assessments", "/security-intents", "/zk-compliance/proofs",
  ]);
  const P = pol.ok ? rows(pol.data, "policies") : [];
  const RF = reg.ok ? rows(reg.data, "frameworks") : [];
  const MD = matD.ok ? rows(matD.data, "domains") : [];
  const MA = matA.ok ? rows(matA.data, "assessments") : [];
  const latest = MA[0];

  host.innerHTML = `
    <div class="g g5">
      ${kpi("Policies", NUM(P.length), { icon: I.scale, tone: "var(--brand)", sub: `${NUM(tmpl.ok ? rows(tmpl.data, "templates").length : 0)} templates available` })}
      ${kpi("Compliance frameworks", NUM(frames.ok ? rows(frames.data, "frameworks").length : 0), { icon: I.check, tone: "var(--ok)" })}
      ${kpi("Regulatory regimes", NUM(RF.length), { icon: I.building, tone: "var(--warn)",
        sub: `${NUM(RF.filter(f => /effective/i.test(f.status || "")).length)} in force` })}
      ${kpi("Evidence packs", NUM(evFrames.ok ? rows(evFrames.data, "frameworks").length : 0), { icon: I.file, tone: "var(--accent)" })}
      ${kpi("Maturity level", H(latest?.level ?? "—"), { icon: I.gauge, tone: "var(--brand2)",
        sub: latest ? `assessed ${AGO(latest.created_at)}` : "not assessed" })}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="gv">
        ${[["pol", "Policies"], ["enf", "Enforcement"], ["comp", "Compliance"], ["ev", "Evidence"], ["reg", "Regulatory"], ["mat", "Maturity"], ["int", "Security intents"], ["zk", "Zero-knowledge proofs"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
    </div>

    <div data-pane="gv" data-key="pol">
      <div class="g g-2-1">
        ${bind(pol, () => card("Policy set", table([
          { h: "Policy", w: "24%", f: p => `<b>${H(p.name || p.id)}</b><span class="sub mono">${H(String(p.id).slice(0, 20))}</span>` },
          { h: "Profile", f: p => pill(p.profile || p.template || "custom") },
          { h: "Enabled", f: p => p.enabled === false ? `<span class="pill">Disabled</span>` : `<span class="pill ok">Active</span>` },
          { h: "Rules", num: true, f: p => NUM(p.rule_count ?? rows(p, "rules").length) },
          { h: "Updated", f: p => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(p.updated_at || p.created_at))}</span>` },
          { h: "", w: "1%", f: p => `<div class="row tight">${actBtn("Evaluate", "polEval", { cls: "btn xs", data: { id: p.id } })}
            ${actBtn("Delete", "polDel", { cls: "btn xs danger", data: { id: p.id } })}</div>` },
        ], P, { max: "420px", empty: "No policies defined. Start from a template to enforce minimum cryptographic standards." }), {
          icon: I.scale, flush: true, act: actBtn("New policy", "polNew", { cls: "btn sm pri", icon: I.plus }) }), "/policies")}
        <div class="col">
          ${bind(tmpl, (d) => card("Templates", `<div class="stack">${rows(d, "templates").map(t => `<div class="lrow">
            <div class="grow"><b style="font-size:12.5px">${H(t.name || t.id)}</b>
            <div style="font-size:11px;color:var(--ink3);line-height:1.45">${H(String(t.description || "").slice(0, 90))}</div></div>
            ${actBtn("Use", "polFromTmpl", { cls: "btn xs", data: { id: t.id } })}</div>`).join("") || emptyBox("No templates", I.file)}</div>`,
            { icon: I.file }), "/policies/templates")}
          ${bind(active, (d) => card("Active profile", autoKV(d, { limit: 18 }), { icon: I.check }), "/policies/active")}
          ${card("Evaluation history", `<div id="polHist">${skel(2, 26)}</div>`, { icon: I.clock, act: actBtn("Load", "polHist", { cls: "btn xs" }) })}
        </div>
      </div>
      <div style="height:14px"></div><div id="polOut"></div>
    </div>

    <div data-pane="gv" data-key="enf" hidden>
      <div class="g g2">
        ${card("Evaluate a change", `
          <div class="field"><label for="enBody">Proposed configuration (JSON)</label>
            <textarea class="inp" id="enBody" placeholder='{"asset_key":"api.example.com:443","tls_version":"TLSv1.2"}'></textarea></div>
          <div class="row" style="margin-top:12px">
            ${actBtn("Evaluate against policy", "enfEval", { cls: "btn sm pri", icon: I.scale })}
            ${actBtn("Guardrail check", "guardrail", { cls: "btn sm" })}
          </div>`, { icon: I.scale, sub: "Pre-merge policy decision" })}
        ${card("Enforcement controls", `<div class="col">
          ${actBtn("Trip circuit breaker", "enfBreaker", { cls: "btn sm danger block", icon: I.zap })}
          ${actBtn("Configure GitHub required check", "enfGh", { cls: "btn sm block", icon: I.git })}
          ${actBtn("Compliance gate status", "compGate", { cls: "btn sm block" })}
        </div>
        <div class="banner warn" style="margin-top:12px">${I.alert}<div><b>Circuit breaker halts automation</b>
          <span class="bx">Tripping the breaker stops autopilot deployments and PR creation until it is manually reset.</span></div></div>`,
          { icon: I.shield })}
      </div>
      <div style="height:14px"></div><div id="enfOut"></div>
    </div>

    <div data-pane="gv" data-key="comp" hidden>
      <div class="g g-2-1">
        ${bind(cmap, (d) => {
          /* No scan, no grade. A new customer has not failed a framework. */
          if (unmeasured(d)) return card("Control mapping", notEnoughData(d, { title: "Framework alignment not assessed yet" }),
            { icon: I.scale, sub: "How your posture maps to each framework control" });
          const list = rows(d, "mappings", "controls");
          return card("Control mapping", list.length ? table([
            { h: "Framework", f: x => `<b>${H(x.framework || x.framework_id || "—")}</b>` },
            { h: "Control", f: x => `<span class="m">${H(x.control_id || x.control || "—")}</span>` },
            { h: "Requirement", f: x => `<span style="font-size:11.5px">${H(String(x.requirement || x.title || x.description || "").slice(0, 120))}</span>` },
            { h: "Status", f: x => pill(x.status || x.compliance_status) },
          ], list, { max: "460px" }) : autoKV(d, { limit: 30 }), { icon: I.scale, flush: !!list.length,
            sub: "How your posture maps to each framework control" });
        }, "/compliance-mapping")}
        <div class="col">
          ${bind(frames, (d) => card("Frameworks", `<div class="stack">${rows(d, "frameworks").map(f => `<div class="lrow">
            <div class="grow"><b style="font-size:12.5px">${H(f.name)}</b>
            <div class="mono" style="font-size:10.5px;color:var(--ink3)">${H(f.id)}</div></div>
            ${actBtn("Report", "compReport", { cls: "btn xs", data: { id: f.id } })}</div>`).join("")}</div>
            <div class="row" style="margin-top:12px">
              <a class="btn sm block" href="${H(S.base)}/compliance/export.csv" target="_blank" rel="noopener">${I.dl}Export CSV</a></div>`,
            { icon: I.check }), "/compliance/frameworks")}
          ${card("Organization report", `<div class="col">
            <a class="btn sm block" href="${H(S.base)}/org/compliance-report" target="_blank" rel="noopener">${I.file}Compliance report (JSON)</a>
            <a class="btn sm block" href="${H(S.base)}/org/quantum-readiness-report.html" target="_blank" rel="noopener">${I.file}Quantum readiness report (HTML)</a>
            <a class="btn sm block" href="${H(S.base)}/readiness/e2e/export" target="_blank" rel="noopener">${I.dl}End-to-end readiness export</a>
          </div>`, { icon: I.briefcase })}
        </div>
      </div>
      <div style="height:14px"></div><div id="compOut"></div>
    </div>

    <div data-pane="gv" data-key="ev" hidden>
      <div class="g g-1-2">
        ${bind(evFrames, (d) => card("Evidence frameworks", `<div class="stack">${rows(d, "frameworks").map(f => `
          <div class="card" style="background:var(--surface2);padding:12px">
            <div class="spread"><div class="grow"><b style="font-size:12.5px">${H(f.name)}</b>
              <div style="font-size:11px;color:var(--ink3);line-height:1.45;margin-top:2px">${H(f.description || "")}</div></div>
              <span class="pill mono">${NUM(f.controls ?? 0)} controls</span></div>
            <div class="row" style="margin-top:10px">${actBtn("Build evidence pack", "evBuild", { cls: "btn xs pri", data: { k: f.key || f.id } })}</div>
          </div>`).join("")}</div>`, { icon: I.file, sub: "Auditor-ready control evidence" }), "/evidence/frameworks")}
        ${card("Generated evidence", `<div id="evOut">${emptyBox("Build an evidence pack to see the collected control artifacts, timestamps and hash chain.", I.file, "No pack generated")}</div>`,
          { icon: I.lock, sub: "Tamper-evident audit artifacts" })}
      </div>
    </div>

    <div data-pane="gv" data-key="reg" hidden>
      ${bind(reg, () => card("Regulatory regimes", table([
        { h: "Regime", w: "22%", f: f => `<b>${H(f.name)}</b><span class="sub mono">${H(f.id)}</span>` },
        { h: "Authority", f: f => `<span style="font-size:11.5px">${H(f.authority || "—")}</span>` },
        { h: "Jurisdiction", f: f => `<span style="font-size:11.5px">${H(f.jurisdiction || "—")}</span>` },
        { h: "Status", f: f => pill(f.status) },
        { h: "Effective", f: f => f.effective_date ? DAY(f.effective_date) : "—" },
        { h: "Soft deadline", f: f => f.soft_deadline ? `${DAY(f.soft_deadline)}<span class="sub">${AGO(f.soft_deadline)}</span>` : "—" },
        { h: "Hard deadline", f: f => f.hard_deadline ? `${DAY(f.hard_deadline)}<span class="sub">${AGO(f.hard_deadline)}</span>` : "—" },
      ], RF, { max: "420px" }), { icon: I.building, flush: true, sub: `${NUM(RF.length)} tracked regimes` }), "/regulatory/frameworks")}
      <div style="height:14px"></div>
      <div class="g g2">
        ${card("Gap analysis", `<p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
          Compare your current posture against each regime's requirements and surface the specific controls still outstanding.</p>
          <div class="row">${actBtn("Run gap analysis", "regGap", { cls: "btn sm pri", icon: I.target })}
          ${actBtn("Generate filing", "regFile", { cls: "btn sm" })}</div>
          <div id="regOut" style="margin-top:14px"></div>`, { icon: I.target })}
        ${bind(filings, (d) => card("Filings", table([
          { h: "Filing", f: x => `<b class="m">${H(String(x.id || x.filing_id).slice(0, 18))}</b><span class="sub">${H(x.framework || "")}</span>` },
          { h: "Status", f: x => pill(x.status) },
          { h: "Created", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
        ], rows(d, "filings"), { max: "300px", empty: "No regulatory filings generated" }), { icon: I.file, flush: true }), "/regulatory/filings")}
      </div>
    </div>

    <div data-pane="gv" data-key="mat" hidden>
      <div class="g g-2-1">
        ${bind(matD, () => card("Maturity domains", `<div class="stack">${MD.map(dm => {
          const scored = latest?.domain_scores?.[dm.id] ?? latest?.scores?.[dm.id];
          return `<div class="card" style="background:var(--surface2);padding:13px">
            <div class="spread"><div class="grow">
              <b style="font-size:12.5px">${H(dm.id)} · ${H(dm.name)}</b>
              <div style="font-size:11px;color:var(--ink3);line-height:1.45;margin-top:2px">${H(dm.description || "")}</div></div>
              <span class="pill mono">weight ${PCT((dm.weight || 0) * 100)}</span></div>
            ${scored != null ? `<div style="margin-top:10px"><div class="spread" style="font-size:11px;margin-bottom:4px">
              <span style="color:var(--ink3)">Assessed level</span><b class="mono">${H(scored)}/5</b></div>
              <div class="bar"><i style="width:${(Number(scored) / 5 * 100).toFixed(0)}%"></i></div></div>` : ""}
            <details style="margin-top:10px"><summary style="font-size:11px;color:var(--accent);cursor:pointer;font-weight:600">Level definitions</summary>
              <div class="stack" style="margin-top:9px">${Object.entries(dm.levels || {}).map(([lv, txt]) =>
                `<div style="font-size:11.5px;line-height:1.5"><b class="mono" style="color:var(--brand)">L${H(lv)}</b> ${H(txt)}</div>`).join("")}</div>
            </details></div>`;
        }).join("")}</div>`, { icon: I.gauge, sub: `${NUM(MD.length)} weighted domains` }), "/maturity/domains")}
        <div class="col">
          ${card("Run an assessment", `
            <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">
              Score each domain 1–5. The weighted composite produces your organizational maturity level.</p>
            <div class="col">${MD.map(dm => `<div class="field">
              <label for="ma_${H(dm.id)}">${H(dm.id)} — ${H(dm.name)}</label>
              <select class="inp" id="ma_${H(dm.id)}">${[1, 2, 3, 4, 5].map(n => `<option value="${n}">Level ${n}</option>`).join("")}</select>
            </div>`).join("")}</div>
            <div class="row" style="margin-top:12px">${actBtn("Submit assessment", "matAssess", { cls: "btn sm pri block", icon: I.check })}</div>`,
            { icon: I.check })}
          ${bind(matA, () => card("Assessment history", table([
            { h: "When", f: a => `<span class="m">${H(AGO(a.created_at))}</span>` },
            { h: "Level", f: a => `<b>${H(a.level ?? "—")}</b>` },
            { h: "Score", num: true, f: a => NUM(a.composite_score ?? a.score ?? 0, 1) },
          ], MA, { max: "240px", empty: "No assessments recorded" }), { icon: I.clock, flush: true }), "/maturity/assessments")}
        </div>
      </div>
      <div style="height:14px"></div><div id="matOut"></div>
    </div>

    <div data-pane="gv" data-key="int" hidden>
      <div class="g g-2-1">
        ${bind(intents, (d) => card("Security intents", table([
          { h: "Intent", f: x => `<b class="m">${H(String(x.id || x.intent_id).slice(0, 20))}</b><span class="sub">${H(x.name || x.title || "")}</span>` },
          { h: "Status", f: x => pill(x.status) },
          { h: "Statement", f: x => `<span style="font-size:11.5px">${H(String(x.statement || x.description || "").slice(0, 100))}</span>` },
          { h: "", w: "1%", f: x => `<div class="row tight">
            ${actBtn("Publish", "intAct", { cls: "btn xs", data: { id: x.id, op: "publish" } })}
            ${actBtn("Disable", "intAct", { cls: "btn xs ghost", data: { id: x.id, op: "disable" } })}</div>` },
        ], rows(d, "intents"), { max: "400px", empty: "No security intents declared. Intents express desired cryptographic posture declaratively." }), {
          icon: I.target, flush: true, act: actBtn("New intent", "intNew", { cls: "btn sm", icon: I.plus }) }), "/security-intents")}
        <div class="col">
          ${card("Evaluate intent", `
            <div class="field"><label for="siBody">Intent or state (JSON)</label>
              <textarea class="inp" id="siBody" placeholder='{"asset_key":"api.example.com:443"}'></textarea></div>
            <div class="row" style="margin-top:12px">${actBtn("Evaluate", "intEval", { cls: "btn sm pri block" })}</div>`, { icon: I.scale })}
          ${card("Intent bundle", `<div class="col">
            ${actBtn("Load signed bundle", "intBundle", { cls: "btn sm block", icon: I.lock })}
            ${actBtn("Stored intents", "intStored", { cls: "btn sm block" })}
            ${actBtn("Security truth policy bundle", "truthBundle", { cls: "btn sm block" })}
          </div>`, { icon: I.file })}
        </div>
      </div>
      <div style="height:14px"></div><div id="intOut"></div>
    </div>

    <div data-pane="gv" data-key="zk" hidden>
      <div class="g g2">
        ${card("Generate a zero-knowledge compliance proof", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Prove to a customer or regulator that your estate meets a cryptographic standard —
            without disclosing your asset inventory.</p>
          <div class="field"><label for="zkClaim">Claim</label>
            <input class="inp" id="zkClaim" placeholder="100% of tier-1 assets support hybrid TLS"></div>
          <div class="row" style="margin-top:12px">${actBtn("Generate proof", "zkGen", { cls: "btn sm pri", icon: I.lock })}</div>`,
          { icon: I.lock })}
        ${bind(zk, (d) => card("Issued proofs", table([
          { h: "Proof", f: x => `<b class="m">${H(String(x.id || x.proof_id).slice(0, 20))}</b>` },
          { h: "Claim", f: x => `<span style="font-size:11.5px">${H(String(x.claim || "").slice(0, 60))}</span>` },
          { h: "Created", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
        ], rows(d, "proofs"), { max: "300px", empty: "No proofs issued yet" }), { icon: I.shield, flush: true }), "/zk-compliance/proofs")}
      </div>
      <div style="height:14px"></div><div id="zkOut"></div>
    </div>`;
  navBadge("governance", RF.filter(f => f.days_remaining != null && f.days_remaining < 90).length || "");
};
ACTIONS.polNew = () => modal("New policy", `<div class="col">
  <div class="field"><label for="pnName">Name</label><input class="inp" id="pnName" placeholder="Tier-1 minimum crypto"></div>
  <div class="field"><label for="pnBody">Policy document (JSON)</label>
    <textarea class="inp" id="pnBody" style="min-height:180px" placeholder='{"min_tls_version":"TLSv1.3","require_hybrid_kex":true}'></textarea></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="polNewGo" type="button">Create policy</button>`);
ACTIONS.polNewGo = async () => {
  let doc = {};
  const raw = $("#pnBody").value.trim();
  if (raw) { try { doc = JSON.parse(raw); } catch { return err("Policy document is not valid JSON"); } }
  const r = await safe("/policies", { method: "POST", body: { name: $("#pnName").value, ...doc } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Policy created"); retry();
};
ACTIONS.polFromTmpl = async (b) => {
  const r = await safe("/policies", { method: "POST", body: { template: b.dataset.id, name: `From template ${b.dataset.id}` } });
  r.ok ? (ok("Policy created from template"), retry()) : err(r.err);
};
ACTIONS.polDel = async (b) => { const r = await safe(`/policies/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Policy deleted"), retry()) : err(r.err); };
ACTIONS.polEval = async (b) => {
  const box = $("#polOut"); box.innerHTML = skel(2, 30);
  const r = await safe(`/policies/${encodeURIComponent(b.dataset.id)}/evaluate`, { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => {
    const v = rows(d, "violations", "findings");
    return card("Policy evaluation", v.length ? table([
      { h: "Severity", f: x => pill(x.severity) },
      { h: "Asset", f: x => `<b class="m">${H(x.asset_key || x.target || "—")}</b>` },
      { h: "Rule", f: x => `<span class="m">${H(x.rule || x.rule_id || "—")}</span>` },
      { h: "Detail", f: x => `<span style="font-size:11.5px">${H(String(x.message || x.detail || "").slice(0, 110))}</span>` },
    ], v) : `<div class="banner ok">${I.check}<div><b>No violations</b><span class="bx">Every asset satisfies this policy.</span></div></div>`,
      { icon: I.scale, flush: !!v.length });
  }, "/policies/{id}/evaluate");
  wire(box);
};
ACTIONS.polHist = async () => {
  const box = $("#polHist"); if (!box) return;
  const r = await safe("/policies/results/history");
  box.innerHTML = bind(r, (d) => table([
    { h: "When", f: x => `<span class="m">${H(AGO(x.created_at || x.evaluated_at))}</span>` },
    { h: "Policy", f: x => `<span class="m">${H(String(x.policy_id || "").slice(0, 14))}</span>` },
    { h: "Violations", num: true, f: x => NUM(x.violation_count ?? 0) },
  ], rows(d, "history", "results"), { max: "220px", empty: "No evaluations run" }), "/policies/results/history");
  wire(box);
};
ACTIONS.enfEval = async () => {
  const box = $("#enfOut"); box.innerHTML = skel(2, 30);
  let body = {};
  try { body = JSON.parse($("#enBody").value || "{}"); } catch { box.innerHTML = ""; return err("Configuration is not valid JSON"); }
  const r = await safe("/enforcement/evaluate", { method: "POST", body });
  box.innerHTML = bind(r, (d) => card("Enforcement decision", `
    ${d.decision || d.allowed !== undefined ? `<div class="banner ${d.allowed === false || /deny|block/i.test(d.decision || "") ? "bad" : "ok"}">
      ${d.allowed === false ? I.x : I.check}<div><b>${H(TITLE(d.decision || (d.allowed ? "allow" : "deny")))}</b>
      <span class="bx">${H(d.reason || d.rationale || "")}</span></div></div><div style="height:12px"></div>` : ""}
    ${autoKV(d, { limit: 26 })}`, { icon: I.scale }), "/enforcement/evaluate");
  wire(box);
};
ACTIONS.guardrail = async () => {
  const box = $("#enfOut"); box.innerHTML = skel(2, 30);
  let body = {};
  try { body = JSON.parse($("#enBody").value || "{}"); } catch { body = {}; }
  const r = await safe("/guardrails/evaluate-change", { method: "POST", body });
  box.innerHTML = bind(r, (d) => card("Guardrail result", autoKV(d, { limit: 26 }), { icon: I.shield }), "/guardrails/evaluate-change");
  wire(box);
};
ACTIONS.enfBreaker = async () => {
  const r = await safe("/enforcement/circuit-breaker", { method: "POST", body: { action: "trip" } });
  r.ok ? ok("Circuit breaker tripped — automation halted") : err(r.err);
};
ACTIONS.enfGh = async () => {
  const r = await safe("/enforcement/github-required-check", { method: "POST", body: {} });
  r.ok ? drawer("GitHub required check", "/enforcement/github-required-check", autoKV(r.data, { limit: 24 })) : err(r.err);
};
ACTIONS.compGate = async () => {
  const r = await safe("/api/v1/compliance/gate");
  r.ok ? drawer("Compliance gate", "/api/v1/compliance/gate", autoKV(r.data, { limit: 30 })
    + `<div style="height:14px"></div><pre class="out">${H(JSON.stringify(r.data, null, 2))}</pre>`) : err(r.err);
};
ACTIONS.compReport = async (b) => {
  const box = $("#compOut"); box.innerHTML = skel(2, 30);
  const r = await safe(`/compliance/${encodeURIComponent(b.dataset.id)}`);
  box.innerHTML = bind(r, (d) => card(`Compliance report — ${b.dataset.id}`, autoKV(d, { limit: 34 })
    + `<div style="height:12px"></div><pre class="out">${H(JSON.stringify(d, null, 2))}</pre>`, { icon: I.check }), `/compliance/${b.dataset.id}`);
  wire(box);
};
ACTIONS.evBuild = async (b) => {
  const box = $("#evOut"); box.innerHTML = skel(3, 30);
  const r = await safe("/evidence/build", { method: "POST", body: { framework: b.dataset.k } });
  box.innerHTML = bind(r, (d) => {
    const ctrls = rows(d, "controls", "evidence");
    return `${ctrls.length ? table([
      { h: "Control", f: x => `<b class="m">${H(x.control_id || x.id)}</b><span class="sub">${H(String(x.title || x.name || "").slice(0, 44))}</span>` },
      { h: "Status", f: x => pill(x.status || x.result) },
      { h: "Evidence", f: x => `<span style="font-size:11.5px">${H(String(x.evidence || x.detail || "").slice(0, 90))}</span>` },
    ], ctrls, { max: "360px" }) : autoKV(d, { limit: 24 })}
    <div style="height:12px"></div>
    <div class="row"><button class="btn sm" data-copy='${H(JSON.stringify(d))}'>Copy evidence pack</button></div>`;
  }, "/evidence/build");
  if (r.ok) ok("Evidence pack built");
  wire(box);
};
ACTIONS.regGap = async () => {
  const box = $("#regOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/regulatory/gap-analysis", { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => {
    const gaps = rows(d, "gaps", "findings");
    return gaps.length ? table([
      { h: "Regime", f: x => `<b>${H(x.framework || x.regime || "—")}</b>` },
      { h: "Requirement", f: x => `<span style="font-size:11.5px">${H(String(x.requirement || x.control || "").slice(0, 90))}</span>` },
      { h: "Gap", f: x => pill(x.severity || x.status) },
    ], gaps, { max: "300px" }) : autoKV(d, { limit: 26 });
  }, "/regulatory/gap-analysis");
  wire(box);
};
ACTIONS.regFile = async () => {
  const box = $("#regOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/regulatory/generate-filing", { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 26 }), "/regulatory/generate-filing");
  if (r.ok) ok("Filing generated");
  wire(box);
};
ACTIONS.matAssess = async () => {
  const scores = {};
  $$('[id^="ma_"]').forEach(s => scores[s.id.slice(3)] = Number(s.value));
  const box = $("#matOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/maturity/assess", { method: "POST", body: { domain_scores: scores, scores } });
  box.innerHTML = bind(r, (d) => card("Assessment result", `
    <div class="g g2" style="align-items:center">
      ${gauge(d.composite_score ?? d.score ?? 0, { label: `Level ${d.level ?? "—"}`, max: 100 })}
      ${autoKV(d, { limit: 20 })}
    </div>`, { icon: I.gauge }), "/maturity/assess");
  if (r.ok) ok(`Maturity assessed — level ${r.data.level ?? "?"}`);
  wire(box);
};
ACTIONS.intNew = () => modal("Declare a security intent", `<div class="col">
  <div class="field"><label for="siName">Name</label><input class="inp" id="siName" placeholder="All tier-1 assets use hybrid KEX"></div>
  <div class="field"><label for="siStmt">Intent statement (JSON or text)</label>
    <textarea class="inp" id="siStmt" placeholder='{"scope":"criticality=tier-1","require":"hybrid_kex"}'></textarea></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="intNewGo" type="button">Declare intent</button>`);
ACTIONS.intNewGo = async () => {
  let stmt = $("#siStmt").value;
  try { stmt = JSON.parse(stmt); } catch {}
  const r = await safe("/security-intents/stored", { method: "POST", body: { name: $("#siName").value, statement: stmt } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Intent declared"); retry();
};
ACTIONS.intAct = async (b) => {
  const r = await safe(`/security-intents/${encodeURIComponent(b.dataset.id)}/${b.dataset.op}`, { method: "POST", body: {} });
  r.ok ? (ok(`Intent ${b.dataset.op}ed`), retry()) : err(r.err);
};
ACTIONS.intEval = async () => {
  const box = $("#intOut"); box.innerHTML = skel(2, 30);
  let body = {};
  try { body = JSON.parse($("#siBody").value || "{}"); } catch { box.innerHTML = ""; return err("Not valid JSON"); }
  const r = await safe("/security-intents/evaluate", { method: "POST", body });
  box.innerHTML = bind(r, (d) => card("Intent evaluation", autoKV(d, { limit: 26 }), { icon: I.target }), "/security-intents/evaluate");
  wire(box);
};
ACTIONS.intBundle  = async () => { const r = await safe("/security-intents/bundle"); r.ok ? drawer("Signed intent bundle", "/security-intents/bundle", `<pre class="out">${H(JSON.stringify(r.data, null, 2))}</pre>`) : err(r.err); };
ACTIONS.intStored  = async () => { const r = await safe("/security-intents/stored"); r.ok ? drawer("Stored intents", "/security-intents/stored", `<pre class="out">${H(JSON.stringify(r.data, null, 2))}</pre>`) : err(r.err); };
ACTIONS.truthBundle = async () => { const r = await safe("/security-truth/policy-bundle"); r.ok ? drawer("Security truth policy bundle", "/security-truth/policy-bundle", `<pre class="out">${H(JSON.stringify(r.data, null, 2))}</pre>`) : err(r.err); };
ACTIONS.zkGen = async () => {
  const box = $("#zkOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/zk-compliance/generate", { method: "POST", body: { claim: $("#zkClaim").value } });
  box.innerHTML = bind(r, (d) => card("Zero-knowledge proof", autoKV(d, { limit: 20 })
    + `<div style="height:12px"></div><pre class="out">${H(JSON.stringify(d, null, 2))}</pre>`,
    { icon: I.lock, act: `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy proof</button>` }), "/zk-compliance/generate");
  if (r.ok) ok("Proof generated");
  wire(box);
};

/* ==========================================================================
   VIEW: BOARD & ROI — board risk, ROI modelling, benchmarks, actuarial
   ========================================================================== */
VIEWS.board = async (host) => {
  const [board, lead, regw, sectors, effort, bench, benchSec, act, exec] = await all([
    "/board-risk", "/board-risk/leaderboard", "/board-risk/regulatory", "/roi-calculator/sectors",
    "/roi-calculator/effort-catalog", "/peer-benchmark", "/peer-benchmark/sectors", "/actuarial/individual", "/executive-dashboard",
  ]);
  const B = board.ok ? board.data : null;
  const comps = B?.components || [];

  host.innerHTML = `
    <div class="g g4">
      ${kpi("Board risk score", (B && B.score != null) ? `${NUM(B.score)}` : "—", { icon: I.briefcase,
        tone: B?.score == null ? "var(--ink3)" : B.score >= 70 ? "var(--ok)" : B.score >= 40 ? "var(--warn)" : "var(--bad)",
        unit: (B && B.score != null) ? "/100" : "",
        sub: !B ? "unavailable"
          : B.score == null ? "Not enough data yet — run a scan"
          : `maturity: <b>${H(TITLE(B.maturity || ""))}</b> · higher is better` })}
      ${kpi("Weighted components", NUM(comps.length), { icon: I.scale, tone: "var(--brand)", sub: "contributing factors" })}
      ${kpi("Regulatory pressure", NUM(regw.ok ? rows(regw.data, "deadlines", "frameworks").length : 0), { icon: I.building, tone: "var(--warn)",
        sub: exec.ok && exec.data.regulatory?.days_remaining != null ? `${NUM(exec.data.regulatory.days_remaining)} days to nearest` : "" })}
      ${kpi("Peer benchmark", "—", { icon: I.chart, tone: "var(--ink3)",
        sub: "Not available: no other organization's posture is held, so no percentile or sector average exists" })}
    </div>

    <div class="row" style="margin:16px 0;flex-wrap:wrap;gap:10px">
      <div class="tabs" data-tabs="bd">
        ${[["score", "Risk score"], ["roi", "ROI model"], ["bench", "Peer benchmark"], ["act", "Actuarial"], ["report", "Board pack"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
      <span style="flex:1"></span>${boardSlideBtns()}
    </div>

    <div data-pane="bd" data-key="score">
      <div class="g g-2-1">
        ${bind(board, (d) => card("Score composition", unmeasured(d) ? notEnoughData(d, { title: "Board risk not measured yet" }) : `
          <div class="stack">${comps.map(c => `<div>
            <div class="spread" style="margin-bottom:4px">
              <span style="font-size:12.5px;font-weight:560">${H(c.label)}</span>
              <span class="row tight" style="flex:none"><b class="mono" style="font-size:11.5px">${c.score == null ? "—" : `${NUM(c.score)}/100`}</b>
                <span class="pill mono">${c.weighted_points == null ? "not measured" : `${NUM(c.weighted_points, 1)} pts`}</span>
                <span class="pill mono">w ${NUM(c.weight)}</span></span></div>
            ${c.score == null ? "" : `<div class="bar"><i style="width:${clamp(Number(c.score), 0, 100)}%;background:${
              c.score >= 70 ? "var(--ok)" : c.score >= 40 ? "var(--warn)" : "var(--bad)"}"></i></div>`}
            ${c.detail ? `<div style="font-size:11px;color:var(--ink3);margin-top:4px">${H(c.detail)}</div>` : ""}
          </div>`).join("")}</div>`, {
          icon: I.scale, sub: `Scale ${H(B?.scale || "0-100")} · ${B?.higher_is_better ? "higher is better" : "lower is better"}` }), "/board-risk")}
        <div class="col">
          ${(B && B.score != null) ? card("Composite", gauge(B.score, { label: TITLE(B.maturity || ""), max: 100, size: 190 }), { icon: I.gauge }) : ""}
          ${bind(lead, (d) => card("Leaderboard", table([
            { h: "Entity", f: x => `<b>${H(x.name || x.owner || x.team || x.org || "—")}</b>` },
            { h: "Score", num: true, f: x => `<b>${NUM(x.score)}</b>` },
            { h: "Trend", f: x => x.trend ? `<span class="trend ${x.trend === "up" ? "up" : x.trend === "down" ? "dn" : "flat"}">${H(TITLE(x.trend))}</span>` : "—" },
          ], rows(d, "leaderboard", "entries"), { max: "300px", empty: "No leaderboard data" }), { icon: I.chart, flush: true }), "/board-risk/leaderboard")}
        </div>
      </div>
      <div style="height:14px"></div>
      ${bind(regw, (d) => card("Regulatory exposure", table([
        { h: "Regime", f: x => `<b>${H(x.name || x.framework || x.id)}</b>` },
        { h: "Deadline", f: x => x.deadline || x.hard_deadline ? `${DAY(x.deadline || x.hard_deadline)}<span class="sub">${AGO(x.deadline || x.hard_deadline)}</span>` : "—" },
        { h: "Days left", num: true, f: x => x.days_remaining != null ? NUM(x.days_remaining) : "—" },
        { h: "Status", f: x => pill(x.status || x.compliance_status) },
        { h: "Exposure", f: x => x.penalty || x.exposure ? `<b>${H(x.penalty || x.exposure)}</b>` : "—" },
      ], rows(d, "deadlines", "frameworks", "regulatory"), { max: "340px", empty: "No regulatory exposure recorded" }), {
        icon: I.building, flush: true, sub: "Deadlines with financial or licensing consequences" }), "/board-risk/regulatory")}
    </div>

    <div data-pane="bd" data-key="roi" hidden>
      <div class="g g-1-2">
        ${card("Model your migration", `
          <div class="field"><label for="roSec">Sector</label>
            <select class="inp" id="roSec">${(sectors.ok ? rows(sectors.data, "sectors") : []).map(s =>
              `<option value="${H(s.id)}">${H(s.label || s.id)}</option>`).join("") || `<option value="">No sectors loaded</option>`}</select></div>
          <div class="g g2" style="margin-top:10px">
            <div class="field"><label for="roAssets">Asset count</label><input class="inp" id="roAssets" type="number" min="1" required placeholder="Assets in scope"></div>
            <div class="field"><label for="roRev">Annual revenue (USD)</label><input class="inp" id="roRev" type="number" min="0" required placeholder="Your annual revenue"></div>
          </div>
          <div class="g g2" style="margin-top:10px">
            <div class="field"><label for="roEng">Engineers available</label><input class="inp" id="roEng" type="number" min="1" required placeholder="Engineers on migration"></div>
            <div class="field"><label for="roYears">Migration window (years)</label><input class="inp" id="roYears" type="number" min="1" required placeholder="Years"></div>
          </div>
          <div class="row" style="margin-top:14px">${actBtn("Calculate ROI", "roiCalc", { cls: "btn sm pri block", icon: I.chart })}</div>`,
          { icon: I.briefcase, sub: "Cost of migrating now versus breach exposure later" })}
        <div id="roiOut">${emptyBox("Run the model to see projected cost, avoided loss, payback period and net present value.", I.chart, "No model run")}</div>
      </div>
      <div style="height:14px"></div>
      ${bind(effort, (d) => card("Effort catalog", table([
        { h: "Task", f: x => `<b>${H(x.name || x.task || x.id)}</b>` },
        { h: "Effort", f: x => x.hours != null ? `<span class="m">${NUM(x.hours)}h</span>` : (x.effort ? pill(x.effort) : "—") },
        { h: "Complexity", f: x => pill(x.complexity || x.difficulty) },
        { h: "Notes", f: x => `<span style="font-size:11.5px">${H(String(x.description || x.notes || "").slice(0, 100))}</span>` },
      ], rows(d, "catalog", "tasks", "effort"), { max: "340px", empty: "No effort catalog available" }), {
        icon: I.wrench, flush: true, sub: "Baseline engineering estimates behind the model" }), "/roi-calculator/effort-catalog")}
    </div>

    <div data-pane="bd" data-key="bench" hidden>
      <div class="g g-2-1">
        ${bind(bench, (d) => card("Your position versus peers", d.available === false || d.percentile == null
          ? `<div class="empty">${I.chart}<b>No peer data</b>
              <p>${H(d.reason || "Peer comparison appears only when real comparison data is available. This workspace does not have any.")}</p></div>`
          : `<div style="text-align:center;margin-bottom:16px">${gauge(d.percentile, { label: "sector percentile", max: 100, size: 200 })}</div>
            ${autoKV(d, { limit: 28, skip: ["model_basis"] })}`,
          { icon: I.chart, sub: d.sector ? H(d.sector) : "", act: basisBadge(d) }), "/peer-benchmark")}
        <div class="col">
          ${bind(benchSec, (d) => card("Compare a sector", `
            <div class="field"><label for="pbSec">Sector</label>
              <select class="inp" id="pbSec">${rows(d, "sectors").map(s =>
                `<option value="${H(s.id || s)}">${H(s.label || s.name || s)}</option>`).join("")}</select></div>
            <div class="row" style="margin-top:12px">${actBtn("Load comparison", "benchLoad", { cls: "btn sm pri block" })}</div>`,
            { icon: I.building }), "/peer-benchmark/sectors")}
          ${card("Vendor scorecard comparison", `<div class="col">
            ${actBtn("Open vendor scorecards", "nav", { cls: "btn sm block", data: { to: "vendors" } })}
            ${actBtn("Maturity model", "nav", { cls: "btn sm block", data: { to: "governance" } })}
          </div>`, { icon: I.truck })}
        </div>
      </div>
      <div style="height:14px"></div><div id="benchOut"></div>
    </div>

    <div data-pane="bd" data-key="act" hidden>
      <div class="g g2">
        ${card("Individual asset actuarial model", `
          <div class="field"><label for="acAsset">Asset key</label><input class="inp mono" id="acAsset" placeholder="api.example.com:443"></div>
          <div class="g g2" style="margin-top:10px">
            <div class="field"><label for="acValue">Data value (USD)</label><input class="inp" id="acValue" type="number" min="0" required placeholder="Value of the data at risk"></div>
            <div class="field"><label for="acLife">Data lifetime (years)</label><input class="inp" id="acLife" type="number" min="1" required placeholder="Years it must stay secret"></div>
          </div>
          <div class="row" style="margin-top:12px">${actBtn("Model asset", "actIndiv", { cls: "btn sm pri block", icon: I.scale })}</div>`,
          { icon: I.scale, sub: "Expected-loss model for one asset" })}
        ${card("Portfolio model", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Aggregate expected loss across the whole estate, with correlation between assets sharing a
            certificate authority or algorithm class.</p>
          <div class="row">${actBtn("Model portfolio", "actPortfolio", { cls: "btn sm pri block", icon: I.layers })}</div>`,
          { icon: I.layers })}
      </div>
      <div style="height:14px"></div>
      <div id="actOut">${act.ok
        ? card("Current individual model",
            unmeasured(act.data) ? notEnoughData(act.data, { title: "No exposure to model yet" }) : autoKV(act.data, { limit: 26 }),
            { icon: I.scale })
        : errBox(act.err, "/actuarial/individual")}</div>
    </div>

    <div data-pane="bd" data-key="report" hidden>
      <div class="g g2">
        ${card("Executive artifacts", `<div class="col">
          <a class="btn sm block" href="${H(S.base)}/org/quantum-readiness-report.html" target="_blank" rel="noopener">${I.file}Quantum readiness report (HTML)</a>
          <a class="btn sm block" href="${H(S.base)}/org/compliance-report" target="_blank" rel="noopener">${I.file}Compliance report (JSON)</a>
          <a class="btn sm block" href="${H(S.base)}/readiness/e2e/export" target="_blank" rel="noopener">${I.dl}Readiness export</a>
          <a class="btn sm block" href="${H(S.base)}/cbom" target="_blank" rel="noopener">${I.dl}CBOM (CycloneDX)</a>
          <a class="btn sm block" href="${H(S.base)}/audit/logs/export.csv" target="_blank" rel="noopener">${I.dl}Audit log (CSV)</a>
        </div>`, { icon: I.briefcase, sub: "Everything a board or auditor asks for" })}
        ${card("Digest & distribution", `<div class="col">
          ${actBtn("Digest configuration", "digCfg", { cls: "btn sm block" })}
          ${actBtn("Send digest now", "digSend", { cls: "btn sm pri block", icon: I.inbox })}
          ${actBtn("Digest snapshots", "digSnaps", { cls: "btn sm block" })}
          ${actBtn("Public readiness badge", "badge", { cls: "btn sm block", icon: I.shield })}
        </div>`, { icon: I.inbox, sub: "Recurring executive summaries" })}
      </div>
      <div style="height:14px"></div>
      ${bind(exec, (d) => card("Board pack preview", autoKV(d, { limit: 40 })
        + `<div style="height:12px"></div><pre class="out" style="--pmax:380px">${H(JSON.stringify(d, null, 2))}</pre>`,
        { icon: I.file, sub: "Live executive dashboard payload",
          act: `<button class="btn xs" data-copy='${H(JSON.stringify(exec.data || {}))}'>Copy</button>` }), "/executive-dashboard")}
      <div style="height:14px"></div><div id="repOut"></div>
    </div>`;
  navBadge("board", "");
};
ACTIONS.roiCalc = async () => {
  const box = $("#roiOut"); box.innerHTML = skel(3, 40);
  const body = {
    sector: $("#roSec").value, asset_count: Number($("#roAssets").value) || 0,
    annual_revenue: Number($("#roRev").value) || 0, engineers: Number($("#roEng").value) || 1,
    migration_years: Number($("#roYears").value) || 1,
  };
  const r = await safe("/roi-calculator", { method: "POST", body });
  box.innerHTML = bind(r, (d) => {
    const money = Object.entries(d).filter(([k, v]) => typeof v === "number" && /cost|loss|saving|value|npv|benefit|exposure|revenue/i.test(k));
    return card("ROI model", `
      ${money.length ? `<div class="g g2" style="margin-bottom:16px">${money.slice(0, 6).map(([k, v]) =>
        miniStat(TITLE(k), USD(v))).join("")}</div>` : ""}
      ${autoKV(d, { limit: 34 })}`, { icon: I.chart, sub: H(body.sector || ""),
        act: `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy</button>` });
  }, "/roi-calculator");
  if (r.ok) ok("ROI model calculated");
  wire(box);
};
ACTIONS.benchLoad = async () => {
  const box = $("#benchOut"); box.innerHTML = skel(2, 30);
  const r = await safe(`/peer-benchmark?sector=${encodeURIComponent($("#pbSec").value)}`);
  box.innerHTML = bind(r, (d) => card("Sector comparison", autoKV(d, { limit: 30 }), { icon: I.chart }), "/peer-benchmark");
  wire(box);
};
ACTIONS.actIndiv = async () => {
  const box = $("#actOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/actuarial/individual", { method: "POST", body: {
    asset_key: $("#acAsset").value, data_value_usd: Number($("#acValue").value) || 0,
    data_lifetime_years: Number($("#acLife").value) || 0 } });
  box.innerHTML = bind(r, (d) => card("Individual actuarial model", autoKV(d, { limit: 30, skip: ["model_basis"] }), { icon: I.scale, act: basisBadge(d) }), "/actuarial/individual");
  wire(box);
};
ACTIONS.actPortfolio = async () => {
  const box = $("#actOut"); box.innerHTML = skel(2, 30);
  const r = await safe("/actuarial/portfolio", { method: "POST", body: {} });
  box.innerHTML = bind(r, (d) => card("Portfolio actuarial model", autoKV(d, { limit: 34, skip: ["model_basis"] }), { icon: I.layers, act: basisBadge(d) }), "/actuarial/portfolio");
  wire(box);
};
ACTIONS.digCfg   = async () => { const r = await safe("/digest/config"); r.ok ? drawer("Digest configuration", "/digest/config", autoKV(r.data, { limit: 30 })) : err(r.err); };
ACTIONS.digSend  = async () => { const r = await safe("/digest/send", { method: "POST", body: {} }); r.ok ? ok("Digest sent") : err(r.err); };
ACTIONS.digSnaps = async () => {
  const r = await safe("/digest/snapshots");
  r.ok ? drawer("Digest snapshots", "/digest/snapshots", table([
    { h: "When", f: x => `<span class="m">${H(AGO(x.created_at))}</span>` },
    { h: "Recipients", num: true, f: x => NUM(x.recipient_count ?? 0) },
    { h: "Status", f: x => pill(x.status) },
  ], rows(r.data, "snapshots"), { empty: "No snapshots" })) : err(r.err);
};
ACTIONS.badge = async () => {
  const r = await safe("/badge/token");
  if (!r.ok) return err(r.err);
  const tok = r.data.token || r.data.badge_token || "";
  const url = `${S.base}/badge/${encodeURIComponent(tok)}.svg`;
  drawer("Public readiness badge", "/badge/token", `
    <p style="font-size:12.5px;color:var(--ink2);line-height:1.6;margin:0 0 14px">
      Embed this badge on your public site or README to show customers your post-quantum readiness posture.
      The token exposes only the score — never your inventory.</p>
    ${kvList([["Token", `<span class="mono" style="font-size:11px">${H(tok)}</span>`], ["Badge URL", `<span class="mono" style="font-size:11px">${H(url)}</span>`]])}
    <div style="height:14px"></div>
    ${card("Markdown", `<pre class="out">![Post-quantum readiness](${H(url)})</pre>`, { lift: false,
      act: `<button class="btn xs" data-copy="![Post-quantum readiness](${H(url)})">Copy</button>` })}`);
};

/* ==========================================================================
   VIEW: VENDORS — assessments, scorecards, attestations
   ========================================================================== */
/* Third Party renders one ranked readiness matrix rather than a card per vendor:
 * with twenty-odd suppliers the question is "who is behind, and on what", and a
 * wall of identical cards answers neither. Dimension scores become heat cells so
 * a weak column reads across every vendor at once. */
const VENDOR_DIM_SHORT = {
  "Algorithm Support": "Algorithms", "TLS / Key Exchange": "Key exchange", "HSM / KMS Support": "HSM / KMS",
  "Roadmap Clarity": "Roadmap", "Standards Participation": "Standards", "Customer Tooling": "Tooling",
};
const vendorDimShort = label => VENDOR_DIM_SHORT[label] || label;
function vendorDimensions(list) {
  const seen = new Map();
  list.forEach(v => Object.entries(v.scores || {}).forEach(([k, s]) => { if (!seen.has(k)) seen.set(k, s?.label || TITLE(k)); }));
  return [...seen];
}
const vendorScore = (v, k) => { const s = v.scores?.[k]; const n = Number(s?.score ?? s); return Number.isFinite(n) ? n : null; };
const vendorSortValue = (v, key) => key === "name" ? String(v.name || "").toLowerCase()
  : key === "composite" ? Number(v.composite_score) || 0 : vendorScore(v, key) ?? -1;
// Tier colour comes from our tokens, not the server's tier_color, so it holds contrast in both themes.
const vendorTierTone = tier => /ready/i.test(tier || "") ? "tOk" : /progress|partial/i.test(tier || "") ? "tInfo"
  : /early/i.test(tier || "") ? "tWarn" : "tBad";
const vendorHeat = s => s == null ? "" : s >= 90 ? "h4" : s >= 75 ? "h3" : s >= 50 ? "h2" : s >= 35 ? "h1" : "h0";
// Some upstream vendor notes arrive double-encoded (UTF-8 read as Latin-1); repair the common marks.
const vendorText = s => String(s ?? "").replace(/â€”/g, "—").replace(/â€“/g, "–").replace(/â€™/g, "’").replace(/â€œ|â€/g, "\"");
function vendorRows(list, dims) {
  return list.map((v, i) => {
    const tone = vendorTierTone(v.readiness_tier);
    const composite = Number(v.composite_score) || 0;
    return `<tr>
      <td class="num rank">${i + 1}</td>
      <td><b>${H(v.name)}</b><span class="sub">${H(v.category_label || v.category || "")}</span></td>
      <td><span class="tierChip ${tone}"><i></i>${H(v.readiness_tier || "—")}</span></td>
      <td class="num"><span class="vendScore ${tone}"><b>${NUM(composite, 1)}</b><span class="dimMeter"><i style="width:${clamp(composite, 0, 100)}%"></i></span></span></td>
      ${dims.map(([k, label]) => { const s = vendorScore(v, k);
        return `<td class="num vHeat ${vendorHeat(s)}" title="${H(label)}: ${s == null ? "not scored" : NUM(s, 0)}">${s == null ? "—" : NUM(s, 0)}</td>`; }).join("")}
      <td class="num">${actBtn("Detail", "vendDetail", { cls: "btn xs ghost", data: { id: v.id || v.name } })}</td></tr>`;
  }).join("");
}

VIEWS.vendors = async (host) => {
  const [assess, score, att, prov] = await all([
    "/vendor-assessments", "/vendor-scorecard", "/vendor-attestations/invites",
    "/providers/capabilities",
  ]);
  const A = assess.ok ? rows(assess.data, "assessments") : [];
  const V = score.ok ? rows(score.data, "vendors") : [];
  const invites = att.ok ? rows(att.data, "invites").length : 0;
  S.vendorIndex = Object.fromEntries(V.map(v => [String(v.id || v.name), v]));
  const dims = vendorDimensions(V);
  const tierCounts = ["Post-Quantum Ready", "In Progress", "Early Stage", "Not Started"].map(t => [t, V.filter(v => v.readiness_tier === t).length]);
  const avg = V.length ? V.reduce((a, v) => a + (Number(v.composite_score) || 0), 0) / V.length : null;
  const dimAvg = dims.map(([k, label]) => [k, label, V.reduce((a, v) => a + (vendorScore(v, k) ?? 0), 0) / Math.max(1, V.length)]);
  const weakest = [...dimAvg].sort((a, b) => a[2] - b[2])[0];
  const categories = [...new Set(V.map(v => v.category_label || v.category).filter(Boolean))].sort();

  host.innerHTML = `${viewLead("Supply Chain / Third Party", "Which suppliers can carry the migration with you.",
    "Post-quantum readiness for the vendors your cryptography depends on: algorithm support, key exchange, HSM and KMS, roadmap, standards work and customer tooling.",
    [["Vendors scored", NUM(V.length)], ["Post-quantum ready", NUM(V.filter(v => /ready/i.test(v.readiness_tier || "")).length)], ["Average score", avg == null ? "—" : NUM(avg, 1)]])}

    ${V.length ? `<section class="vendSummary">
      <div>
        <span class="vendLabel">Readiness split · ${NUM(V.length)} vendors</span>
        <div class="tierBar" role="img" aria-label="${H(tierCounts.map(([t, n]) => `${n} ${t}`).join(", "))}">
          ${tierCounts.filter(([, n]) => n).map(([t, n]) => `<i class="${vendorTierTone(t)}" style="flex:${n}"></i>`).join("")}</div>
        <ul class="tierLegend">${tierCounts.map(([t, n]) => `<li class="${vendorTierTone(t)}"><i></i>${H(t)}<b>${NUM(n)}</b></li>`).join("")}</ul>
      </div>
      <div class="vendDims">
        <span class="vendLabel">Average by dimension · weakest in amber</span>
        ${dimAvg.map(([k, label, a]) => `<div class="dimRow${k === weakest?.[0] ? " weak" : ""}"><span>${H(label)}</span>
          <span class="dimMeter"><i style="width:${clamp(a, 0, 100)}%"></i></span><b>${NUM(a, 0)}</b></div>`).join("")}
      </div>
    </section>` : ""}

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="vd">
        ${[["score", "Scorecards", V.length], ["assess", "Assessments", A.length], ["att", "Attestations", invites], ["prov", "Provider capabilities", 0]]
          .map(([k, l, n], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}${n ? `<span class="tabCount">${NUM(n)}</span>` : ""}</button>`).join("")}
      </div>
      <span class="grow"></span>
      ${actBtn("Compare vendors", "vendCompare", { cls: "btn sm", icon: I.chart })}
      ${actBtn("New assessment", "vendNew", { cls: "btn sm pri", icon: I.plus })}
    </div>

    <div data-pane="vd" data-key="score">
      ${bind(score, () => V.length ? `<div class="vendTools">
          <input class="inp" id="vendQ" type="search" placeholder="Filter by vendor or category" aria-label="Filter vendors">
          <div class="vendCats" id="vendCats">
            <button class="chip on" type="button" data-cat="">All<b>${NUM(V.length)}</b></button>
            ${categories.map(c => `<button class="chip" type="button" data-cat="${H(c)}">${H(c)}<b>${NUM(V.filter(v => (v.category_label || v.category) === c).length)}</b></button>`).join("")}
          </div></div>
        <div class="vendMatrixWrap"><table class="vendMatrix">
          <thead><tr><th class="num">#</th><th><button type="button" data-sort="name">Vendor</button></th><th>Readiness</th>
            <th class="num" aria-sort="descending"><button type="button" data-sort="composite">Score</button></th>
            ${dims.map(([k, label]) => `<th class="num"><button type="button" data-sort="${H(k)}" title="${H(label)}">${H(vendorDimShort(label))}</button></th>`).join("")}
            <th><span class="sr">Actions</span></th></tr></thead>
          <tbody id="vendRows"></tbody></table></div>`
        : emptyBox(score.data?.model_basis?.summary || "Vendor scores come from your own assessments and attestations. Send an assessment to a supplier to start scoring them.", I.truck, "No vendor scores yet"), "/vendor-scorecard")}
      <div id="vendOut"></div>
    </div>

    <div data-pane="vd" data-key="assess" hidden>
      ${bind(assess, () => card("", table([
        { h: "Vendor", w: "22%", f: x => `<b>${H(x.vendor_name || x.vendor || x.name || "—")}</b><span class="sub mono">${H(String(x.id || "").slice(0, 18))}</span>` },
        { h: "Status", f: x => pill(x.status) },
        { h: "Score", num: true, f: x => x.score != null ? `<b>${NUM(x.score, 1)}</b>` : "—" },
        { h: "Contact", f: x => `<span style="font-size:11.5px">${H(x.contact_email || x.email || "—")}</span>` },
        { h: "Sent", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.sent_at || x.created_at))}</span>` },
        { h: "", w: "1%", f: x => `<div class="row tight">
          ${actBtn("Send", "vendAct", { cls: "btn xs", data: { id: x.id, op: "send" } })}
          ${actBtn("Score", "vendAct", { cls: "btn xs", data: { id: x.id, op: "score" } })}
          ${actBtn("Del", "vendDel", { cls: "btn xs danger", data: { id: x.id } })}</div>` },
      ], A, { max: "460px", empty: "No vendor assessments. Send a questionnaire to gather post-quantum readiness evidence from suppliers." }),
        { flush: true, lift: false }), "/vendor-assessments")}
    </div>

    <div data-pane="vd" data-key="att" hidden>
      <div class="g g-2-1">
        ${bind(att, (d) => card("Attestation invites", table([
          { h: "Vendor", f: x => `<b>${H(x.vendor_name || x.vendor || "—")}</b><span class="sub mono">${H(String(x.token || x.id || "").slice(0, 22))}</span>` },
          { h: "Status", f: x => pill(x.status) },
          { h: "Sent", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
          { h: "Link", f: x => x.token ? `<button class="btn xs" data-copy="${H(S.base)}/vendor-attestation/${H(x.token)}">Copy link</button>` : "—" },
        ], rows(d, "invites"), { max: "400px", empty: "No attestation invites sent" }), {
          icon: I.file, flush: true, act: actBtn("Invite vendor", "attInvite", { cls: "btn sm", icon: I.plus }) }), "/vendor-attestations/invites")}
        <div class="col">
          ${card("Score an attestation", `
            <div class="field"><label for="atBody">Attestation payload (JSON)</label>
              <textarea class="inp" id="atBody" placeholder='{"vendor":"acme","hybrid_tls":true}'></textarea></div>
            <div class="row" style="margin-top:12px">${actBtn("Score attestation", "attScore", { cls: "btn sm pri block" })}</div>`,
            { icon: I.scale })}
          ${card("Private proofs", `
            <p style="font-size:12px;color:var(--ink2);line-height:1.5;margin:0 0 12px">
              A vendor can prove they meet a cryptographic standard without disclosing their asset
              inventory. Submit a proof to record it, then verify it independently.</p>
            <div class="field"><label for="ppBody">Proof payload (JSON)</label>
              <textarea class="inp" id="ppBody" placeholder='{"vendor":"acme","claim":"all tier-1 assets hybrid","proof":"..."}'></textarea></div>
            <div class="row" style="margin-top:12px">
              ${actBtn("Submit proof", "proofSubmit", { cls: "btn sm pri" })}
              ${actBtn("Verify proof", "proofVerifyBody", { cls: "btn sm" })}
            </div>
            <div id="ppOut" style="margin-top:12px"></div>`, { icon: I.lock })}
        </div>
      </div>
      <div style="height:14px"></div><div id="attOut"></div>
    </div>

    <div data-pane="vd" data-key="prov" hidden>
      ${bind(prov, (d) => {
        const list = Object.entries(d.providers || {});
        return card("Provider post-quantum capability matrix", list.length ? table([
          { h: "Provider", w: "16%", f: ([k, p]) => `<b>${H(TITLE(k))}</b><span class="sub">${H(TITLE(p.category || ""))}</span>` },
          { h: "Hybrid TLS", w: "18%", f: ([, p]) => rawPill(p.hybrid_tls) },
          { h: "What you can do now", f: ([, p]) => `<span class="provText">${H(p.direct_customer_action || "—")}</span>` },
          { h: "If it is not available yet", f: ([, p]) => `<span class="provText">${H(p.fallback_action || "—")}</span>` },
        ], list, { empty: "No provider capabilities" }) : autoKV(d, { limit: 30 }),
          { icon: I.cloud, flush: list.length > 0, sub: "What each CDN, cloud and edge provider supports today" });
      }, "/providers/capabilities")}
    </div>`;

  // Filter, category and sort all redraw the same rows from V; nothing refetches.
  const body = $("#vendRows");
  if (body) {
    let sortKey = "composite", dir = -1, cat = "", q = "";
    const draw = () => {
      const list = V.filter(v => (!cat || (v.category_label || v.category) === cat)
          && (!q || `${v.name} ${v.category_label || v.category || ""}`.toLowerCase().includes(q)))
        .sort((a, b) => { const x = vendorSortValue(a, sortKey), y = vendorSortValue(b, sortKey); return (x < y ? -1 : x > y ? 1 : 0) * dir; });
      body.innerHTML = list.length ? vendorRows(list, dims)
        : `<tr><td class="vendNone" colspan="${dims.length + 5}">No vendors match this filter.</td></tr>`;
      wire(body);
    };
    $$("[data-sort]", host).forEach(b => { b.onclick = () => {
      const key = b.dataset.sort;
      dir = key === sortKey ? -dir : key === "name" ? 1 : -1;
      sortKey = key;
      $$("th[aria-sort]", host).forEach(th => th.removeAttribute("aria-sort"));
      b.closest("th").setAttribute("aria-sort", dir > 0 ? "ascending" : "descending");
      draw();
    }; });
    $("#vendQ").oninput = e => { q = e.target.value.trim().toLowerCase(); draw(); };
    $$("#vendCats [data-cat]", host).forEach(b => { b.onclick = () => {
      cat = b.dataset.cat;
      $$("#vendCats [data-cat]", host).forEach(x => x.classList.toggle("on", x === b));
      draw();
    }; });
    draw();
  }
  navBadge("vendors", A.filter(x => /pending|sent/i.test(x.status || "")).length || "");
};
ACTIONS.vendDetail = (b) => {
  const v = S.vendorIndex?.[b.dataset.id] || (b.dataset.v ? JSON.parse(b.dataset.v) : null);
  if (!v) return;
  const dims = vendorDimensions([v]);
  const notes = (items, cls) => `<ul class="vendNotes ${cls}">${items.map(x => `<li>${H(vendorText(x))}</li>`).join("")}</ul>`;
  drawer(v.name, `${v.category_label || v.category || "Vendor"}${v.last_updated ? ` · assessed ${v.last_updated}` : ""}`, `
    <div style="text-align:center;margin-bottom:16px">${gauge(v.composite_score, { label: v.readiness_tier, max: 100, size: 200, tone: HEXCOLOR(v.tier_color) || undefined })}</div>
    ${dims.length ? card("Dimension scores", `<div class="stack">${dims.map(([k, label]) => { const s = vendorScore(v, k); return `
      <div><div class="spread" style="margin-bottom:4px">
        <span style="font-size:12.5px;font-weight:560">${H(label)}</span>
        <b class="mono" style="font-size:11.5px">${s == null ? "—" : NUM(s, 0)}/100</b></div>
        <div class="bar"><i style="width:${clamp(s ?? 0, 0, 100)}%"></i></div></div>`; }).join("")}</div>`,
      { lift: false, icon: I.chart }) : ""}
    ${v.highlights?.length ? `<div style="height:14px"></div>${card("What they have shipped", notes(v.highlights, "good"), { lift: false, icon: I.check })}` : ""}
    ${v.gaps?.length ? `<div style="height:14px"></div>${card("Open gaps", notes(v.gaps, "gap"), { lift: false, icon: I.alert })}` : ""}
    ${SAFEURL(v.website) ? `<div class="row" style="margin-top:14px"><a class="btn sm" href="${H(SAFEURL(v.website))}" target="_blank" rel="noopener">${I.link}Vendor website</a></div>` : ""}
    <details class="vendRaw"><summary>Raw record</summary><pre class="out">${H(JSON.stringify(v, null, 2))}</pre></details>`);
};
ACTIONS.vendCompare = async () => {
  const box = $("#vendOut");
  const r = await safe("/vendor-scorecard/compare", { method: "POST", body: {} });
  if (box) { box.innerHTML = bind(r, (d) => card("Vendor comparison", autoKV(d, { limit: 30 })
    + `<div style="height:12px"></div><pre class="out">${H(JSON.stringify(d, null, 2))}</pre>`, { icon: I.chart }), "/vendor-scorecard/compare"); wire(box); }
  if (!r.ok) err(r.err);
};
ACTIONS.vendNew = () => modal("New vendor assessment", `<div class="col">
  <div class="field"><label for="vnName">Vendor name</label><input class="inp" id="vnName" placeholder="Acme Cloud"></div>
  <div class="field"><label for="vnEmail">Contact email</label><input class="inp" id="vnEmail" type="email" placeholder="security@acme.com"></div>
  <div class="field"><label for="vnCat">Category</label><input class="inp" id="vnCat" placeholder="cdn_security"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="vendNewGo" type="button">Create assessment</button>`);
ACTIONS.vendNewGo = async () => {
  const r = await safe("/vendor-assessments", { method: "POST", body: {
    vendor_name: $("#vnName").value, contact_email: $("#vnEmail").value, category: $("#vnCat").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Assessment created"); retry();
};
ACTIONS.vendAct = async (b) => {
  const r = await safe(`/vendor-assessments/${encodeURIComponent(b.dataset.id)}/${b.dataset.op}`, { method: "POST", body: {} });
  r.ok ? (ok(`Assessment ${b.dataset.op} succeeded`), retry()) : err(r.err);
};
ACTIONS.vendDel = async (b) => { const r = await safe(`/vendor-assessments/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Assessment deleted"), retry()) : err(r.err); };
ACTIONS.attInvite = () => modal("Invite a vendor to attest", `<div class="col">
  <div class="field"><label for="aiName">Vendor name</label><input class="inp" id="aiName" placeholder="Acme Cloud"></div>
  <div class="field"><label for="aiEmail">Contact email</label><input class="inp" id="aiEmail" type="email" placeholder="security@acme.com"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="attInviteGo" type="button">Send invite</button>`);
ACTIONS.attInviteGo = async () => {
  const r = await safe("/vendor-attestations/invites", { method: "POST", body: {
    vendor_name: $("#aiName").value, contact_email: $("#aiEmail").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Attestation invite created"); retry();
};
ACTIONS.attScore = async () => {
  const box = $("#attOut"); box.innerHTML = skel(2, 30);
  let body = {};
  try { body = JSON.parse($("#atBody").value || "{}"); } catch { box.innerHTML = ""; return err("Not valid JSON"); }
  const r = await safe("/vendor-attestations/score", { method: "POST", body });
  box.innerHTML = bind(r, (d) => card("Attestation score", autoKV(d, { limit: 26 }), { icon: I.scale }), "/vendor-attestations/score");
  wire(box);
};
/* /vendor-private-proofs is POST-only — there is no listing endpoint, so the UI submits and
   verifies rather than trying to enumerate stored proofs. */
ACTIONS.proofSubmit = async () => {
  const box = $("#ppOut"); box.innerHTML = skel(2, 26);
  let body; try { body = JSON.parse($("#ppBody").value || "{}"); } catch { box.innerHTML = ""; return err("Not valid JSON"); }
  const r = await safe("/vendor-private-proofs", { method: "POST", body });
  box.innerHTML = bind(r, (d) => card("Proof recorded", autoKV(d, { limit: 20 }), { icon: I.lock, lift: false }), "/vendor-private-proofs");
  if (r.ok) ok("Private proof recorded");
  wire(box);
};
ACTIONS.proofVerifyBody = async () => {
  const box = $("#ppOut"); box.innerHTML = skel(2, 26);
  let body; try { body = JSON.parse($("#ppBody").value || "{}"); } catch { box.innerHTML = ""; return err("Not valid JSON"); }
  const r = await safe("/vendor-private-proofs/verify", { method: "POST", body });
  box.innerHTML = bind(r, (d) => card("Verification result", autoKV(d, { limit: 20 }), { icon: I.check, lift: false }), "/vendor-private-proofs/verify");
  wire(box);
};

/* ==========================================================================
   VIEW: INTEGRATIONS
   ========================================================================== */
VIEWS.integrations = async (host) => {
  const [set, gh, ghApp, cf, cfZones, slack, hooks, hookFail, rules, findings, tickets, gate] = await all([
    "/integrations/settings", "/integrations/github/status-publishes", "/integrations/github-app/status",
    "/integrations/cloudflare/status", "/integrations/cloudflare/zones", "/integrations/slack/settings",
    "/integrations/webhooks", "/integrations/webhooks/failures", "/integrations/rules",
    "/integrations/findings", "/tickets/config", "/cicd-gate/scans",
  ]);
  const CF = cf.ok ? cf.data : null;
  const ST = set.ok ? set.data : {};
  const connected = [
    ["GitHub", !!(ST.github_token_present || ST.github_connected_at || gh.ok && rows(gh.data, "publishes").length), I.git, "gh"],
    ["GitHub App", ghApp.ok && !!(ghApp.data.installed || ghApp.data.app_configured || rows(ghApp.data, "installations").length), I.git, "ghapp"],
    ["Cloudflare", !!(CF && (CF.connected || CF.status === "connected")) || !!ST.cloudflare_connected_at, I.cloud, "cf"],
    ["Slack", slack.ok && !!(slack.data.webhook_url || slack.data.enabled), I.inbox, "slack"],
  ];

  host.innerHTML = `
    <div class="g g4">
      ${connected.map(([n, on, ic, k]) => `<div class="kpi lift" style="--tone:${on ? "var(--ok)" : "var(--ink3)"}">
        <div class="kh">${ic}<small>${H(n)}</small></div>
        <b style="font-size:17px">${on ? "Connected" : "Not connected"}</b>
        <div class="sub"><span class="pill ${on ? "ok" : ""}"><i class="pd"></i>${on ? "active" : "idle"}</span>
          ${actBtn(on ? "Manage" : "Connect", "intGo", { cls: "btn xs ghost", data: { k } })}</div></div>`).join("")}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="ig">
        ${[["git", "Source control"], ["cf", "Cloudflare"], ["chat", "Chat & tickets"], ["hooks", "Webhooks"], ["rules", "Routing rules"], ["gate", "CI/CD gate"], ["find", "Ingested findings"], ["vault", "Secrets backend"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
    </div>

    <div data-pane="ig" data-key="git">
      <div id="codeWatchEntry"></div>
      <div class="g g2">
        ${card("GitHub (token)", kvList([
            ["Connection", connected[0][1] ? `<span class="pill ok">Connected</span>` : `<span class="pill">Not connected</span>`],
            ["Connected at", ST.github_connected_at ? DATE(ST.github_connected_at) : ""],
            ["Status publishes", gh.ok ? NUM(rows(gh.data, "publishes").length) : "—"],
          ]) + `
          <div class="row" style="margin-top:14px">
            ${actBtn("Connect token", "ghToken", { cls: "btn sm pri" })}
            ${actBtn("Sync repositories", "ghSync", { cls: "btn sm" })}
            ${actBtn("PR events", "ghPrEvents", { cls: "btn sm ghost" })}
          </div>`, { icon: I.git, sub: "Personal access token integration" })}
        ${bind(ghApp, (d) => card("GitHub App", autoKV(d, { limit: 18 }) + `
          <div class="row" style="margin-top:14px">
            ${actBtn("Sync installations", "ghaSync", { cls: "btn sm pri", data: { p: "sync-installations" } })}
            ${actBtn("Sync repositories", "ghaSync", { cls: "btn sm", data: { p: "sync-repositories" } })}
            ${actBtn("Diagnostics", "ghaDiag", { cls: "btn sm ghost" })}
            ${actBtn("Installations", "ghaInst", { cls: "btn sm ghost" })}
          </div>`, { icon: I.git, sub: "Organization-wide App installation" }), "/integrations/github-app/status")}
      </div>
      <div style="height:14px"></div>
      <div class="g g2">
        ${card("Pull request review", `
          <div class="field"><label for="prRepo">owner/repo</label><input class="inp mono" id="prRepo" placeholder="acme/payments-api"></div>
          <div class="field" style="margin-top:10px"><label for="prNum">PR number</label><input class="inp" id="prNum" type="number" placeholder="42"></div>
          <div class="row" style="margin-top:12px">
            ${actBtn("Preview review", "prPreview", { cls: "btn sm" })}
            ${actBtn("Post review", "prReview", { cls: "btn sm pri" })}
          </div>
          <p style="font-size:11.5px;color:var(--ink3);line-height:1.55;margin:12px 0 0">Read with your organization's connected GitHub. Preview posts nothing.</p>`, { icon: I.eye, sub: "Automated crypto review comments on PRs" })}
        ${card("Status checks", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Publish a commit status so pull requests introducing classical-only crypto can be blocked at merge time.</p>
          <div class="row">${actBtn("Publish status check", "ciStatus", { cls: "btn sm pri" })}
          ${actBtn("Status publish history", "ciHistory", { cls: "btn sm ghost" })}</div>`, { icon: I.check })}
      </div>
      <div style="height:14px"></div><div id="gitOut"></div>
    </div>

    <div data-pane="ig" data-key="cf" hidden>
      <div class="g g-1-2">
        ${bind(cf, (d) => card("Cloudflare connection", autoKV(d, { limit: 20 }) + `
          <div class="col" style="margin-top:14px">
            ${actBtn("Connect API token", "cfConnect", { cls: "btn sm pri block" })}
            ${actBtn("Verify credentials", "cfOp", { cls: "btn sm block", data: { p: "verify" } })}
            ${actBtn("Rotate token", "cfOp", { cls: "btn sm block", data: { p: "rotate" } })}
            ${actBtn("Summary", "cfGet", { cls: "btn sm ghost block", data: { p: "summary" } })}
            ${actBtn("Audit log", "cfGet", { cls: "btn sm ghost block", data: { p: "audit" } })}
            ${actBtn("My IP", "cfGet", { cls: "btn sm ghost block", data: { p: "my-ip" } })}
          </div>`, { icon: I.cloud }), "/integrations/cloudflare/status")}
        <div class="col">
          ${bind(cfZones, (d) => card("Zones", table([
            { h: "Zone", f: z => `<b>${H(z.name || z.zone || z.id)}</b><span class="sub mono">${H(String(z.id || "").slice(0, 20))}</span>` },
            { h: "Status", f: z => pill(z.status) },
            { h: "post-quantum", f: z => z.pq_enabled != null ? (z.pq_enabled ? `<span class="pill ok">Enabled</span>` : `<span class="pill bad">Off</span>`) : "—" },
            { h: "", w: "1%", f: z => actBtn("Apply policy", "cfApply", { cls: "btn xs pri", data: { id: z.id } }) },
          ], rows(d, "zones", "result"), { max: "320px", empty: "No zones — connect a Cloudflare token first" }), {
            icon: I.layers, flush: true, act: actBtn("Mock apply", "cfMock", { cls: "btn xs ghost" }) }), "/integrations/cloudflare/zones")}
          ${card("Edge policy", `<div class="col">
            ${actBtn("Current policy", "cfGet", { cls: "btn sm block", data: { p: "policy" } })}
            ${actBtn("Policy preview", "cfGet", { cls: "btn sm block", data: { p: "policy-preview" } })}
            ${actBtn("Enforcement state", "cfGet", { cls: "btn sm block", data: { p: "enforcement" } })}
            ${actBtn("Clear audit log", "cfOp", { cls: "btn sm danger block", data: { p: "audit/clear" } })}
          </div>`, { icon: I.shield })}
        </div>
      </div>
      <div style="height:14px"></div><div id="cfOut"></div>
    </div>

    <div data-pane="ig" data-key="chat" hidden>
      <div class="g g3">
        ${bind(slack, (d) => card("Slack", autoKV(d, { limit: 12 }) + `
          <div class="col" style="margin-top:12px">
            ${actBtn("Configure", "slackCfg", { cls: "btn sm pri block" })}
            ${actBtn("Send test", "slackTest", { cls: "btn sm block" })}
          </div>`, { icon: I.inbox }), "/integrations/slack/settings")}
        ${bind(tickets, (d) => card("Ticketing", autoKV(d, { limit: 12 }) + `
          <div class="col" style="margin-top:12px">
            ${actBtn("Configure", "tikCfg", { cls: "btn sm pri block" })}
            ${actBtn("Create ticket", "tikNew", { cls: "btn sm block" })}
            ${actBtn("List tickets", "tikList", { cls: "btn sm ghost block" })}
            ${actBtn("Status sync setup", "tikSync", { cls: "btn sm ghost block" })}
          </div>`, { icon: I.file }), "/tickets/config")}
        ${card("Jira & ServiceNow", `<div class="col">
          ${actBtn("Jira template", "jiraTmpl", { cls: "btn sm block" })}
          ${actBtn("Create Jira issue", "jiraNew", { cls: "btn sm block" })}
          ${actBtn("Bulk create Jira issues", "jiraBulk", { cls: "btn sm block" })}
          ${actBtn("ServiceNow incidents", "snowBulk", { cls: "btn sm block" })}
        </div>`, { icon: I.link })}
      </div>
      <div style="height:14px"></div><div id="chatOut"></div>
    </div>

    <div data-pane="ig" data-key="hooks" hidden>
      <div class="g g-2-1">
        ${bind(hooks, (d) => card("Outbound webhooks", table([
          { h: "Endpoint", w: "34%", f: w => `<b class="m">${H(String(w.url || w.endpoint || "").slice(0, 42))}</b><span class="sub">${H((w.events || []).join(", ").slice(0, 40))}</span>` },
          { h: "Status", f: w => w.enabled === false ? `<span class="pill">Disabled</span>` : `<span class="pill ok">Active</span>` },
          { h: "Failures", num: true, f: w => NUM(w.failure_count ?? 0) },
          { h: "", w: "1%", f: w => `<div class="row tight">
            ${actBtn("Test", "hookOp", { cls: "btn xs", data: { id: w.id, op: "test" } })}
            ${actBtn("Rotate", "hookOp", { cls: "btn xs", data: { id: w.id, op: "rotate-secret" } })}
            ${actBtn("Del", "hookDel", { cls: "btn xs danger", data: { id: w.id } })}</div>` },
        ], rows(d, "webhooks"), { max: "400px", empty: "No webhooks registered. Add one to stream findings to your own systems." }), {
          icon: I.plug, flush: true, act: actBtn("New webhook", "hookNew", { cls: "btn sm pri", icon: I.plus }) }), "/integrations/webhooks")}
        <div class="col">
          ${bind(hookFail, (d) => card("Delivery failures", table([
            { h: "When", f: x => `<span class="m">${H(AGO(x.created_at || x.failed_at))}</span>` },
            { h: "Code", f: x => pill(x.status_code || x.error || "error") },
          ], rows(d, "failures"), { max: "220px", empty: "No delivery failures" }), {
            icon: I.alert, flush: true, act: actBtn("Retry all", "hookRetry", { cls: "btn xs" }) }), "/integrations/webhooks/failures")}
          ${card("Webhook events", `<div id="hookEv">${skel(2, 26)}</div>`, { icon: I.clock, act: actBtn("Load", "hookEv", { cls: "btn xs" }) })}
        </div>
      </div>
    </div>

    <div data-pane="ig" data-key="rules" hidden>
      <div class="g g-2-1">
        ${bind(rules, (d) => card("Routing rules", table([
          { h: "Rule", f: x => `<b>${H(x.name || x.id)}</b><span class="sub mono">${H(String(x.condition || x.match || "").slice(0, 44))}</span>` },
          { h: "Action", f: x => pill(x.action || x.destination) },
          { h: "Enabled", f: x => x.enabled === false ? `<span class="pill">Off</span>` : `<span class="pill ok">On</span>` },
          { h: "", w: "1%", f: x => actBtn("Delete", "ruleDel", { cls: "btn xs danger", data: { id: x.rule_id || x.id } }) },
        ], rows(d, "rules"), { max: "400px", empty: "No routing rules. Rules decide which findings go to which destination." }), {
          icon: I.link, flush: true, act: actBtn("New rule", "ruleNew", { cls: "btn sm pri", icon: I.plus }) }), "/integrations/rules")}
        ${card("Test a rule", `
          <div class="field"><label for="rtBody">Sample finding (JSON)</label>
            <textarea class="inp" id="rtBody" placeholder='{"severity":"critical","asset_key":"api.example.com:443"}'></textarea></div>
          <div class="row" style="margin-top:12px">${actBtn("Test routing", "ruleTest", { cls: "btn sm pri block" })}</div>
          <div id="ruleOut" style="margin-top:12px"></div>`, { icon: I.target })}
      </div>
    </div>

    <div data-pane="ig" data-key="gate" hidden>
      <div class="g g-1-2">
        ${card("Generate pipeline config", `<div class="col">
          <a class="btn sm block" href="${H(S.base)}/cicd-gate/generate-yaml" target="_blank" rel="noopener">${I.dl}GitHub Actions YAML</a>
          <a class="btn sm block" href="${H(S.base)}/cicd-gate/generate-script" target="_blank" rel="noopener">${I.dl}Shell gate script</a>
        </div>
        <div class="banner info" style="margin-top:12px">${I.info}<div><b>Fail the build on crypto regressions</b>
          <span class="bx">The gate scans the diff and blocks merges that introduce classical-only cryptography.</span></div></div>
        <div style="height:12px"></div>
        <div class="field"><label for="gtDiff">Test a diff</label>
          <textarea class="inp" id="gtDiff" placeholder="+ key = RSA.generate(2048)"></textarea></div>
        <div class="row" style="margin-top:12px">${actBtn("Scan diff", "gateDiff", { cls: "btn sm pri" })}</div>`,
        { icon: I.shield, sub: "Shift crypto policy left into CI" })}
        ${bind(gate, (d) => card("Gate scan history", table([
          { h: "When", f: x => `<span class="m">${H(AGO(x.created_at))}</span>` },
          { h: "Repo", f: x => `<b class="m">${H(String(x.repository || x.repo || "—").slice(0, 26))}</b>` },
          { h: "Result", f: x => pill(x.result || x.status || (x.passed ? "pass" : "fail")) },
          { h: "Findings", num: true, f: x => NUM(x.finding_count ?? 0) },
        ], rows(d, "scans"), { max: "400px", empty: "No CI gate scans recorded" }), { icon: I.clock, flush: true }), "/cicd-gate/scans")}
      </div>
      <div style="height:14px"></div><div id="gateOut"></div>
    </div>

    <div data-pane="ig" data-key="find" hidden>
      ${bind(findings, (d) => card("", table([
        { h: "Finding", w: "20%", f: x => `<b class="m">${H(String(x.id || x.finding_id).slice(0, 18))}</b><span class="sub">${H(x.source || x.scanner || "")}</span>` },
        { h: "Severity", f: x => pill(x.severity) },
        { h: "Asset", f: x => `<span class="m">${H(x.asset_key || x.target || "—")}</span>` },
        { h: "Title", f: x => `<span style="font-size:11.5px">${H(String(x.title || x.description || "").slice(0, 100))}</span>` },
        { h: "Ingested", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
        { h: "", w: "1%", f: x => actBtn("Write path", "findWrite", { cls: "btn xs", data: { id: x.id || x.finding_id } }) },
      ], rows(d, "findings"), { max: "480px", empty: "No externally-ingested findings. Push findings from other scanners via /integrations/findings/ingest." }), {
        flush: true, lift: false, act: actBtn("Ingest finding", "findIngest", { cls: "btn sm", icon: I.plus }) }), "/integrations/findings")}
      <div style="height:14px"></div>
      ${card("Asset correlation", `<p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">
        Match ingested findings to inventory assets so they inherit ownership, criticality and SLA.</p>
        <div class="row">${actBtn("Correlate assets", "corrAssets", { cls: "btn sm pri", icon: I.link })}</div>
        <div id="findOut" style="margin-top:12px"></div>`, { icon: I.link })}
    </div>

    <div data-pane="ig" data-key="vault" hidden>
      <div class="g g2">
        ${card("Secrets backend", `<div id="vbBox">${skel(2, 30)}</div>`, { icon: I.lock, act: actBtn("Load", "vbLoad", { cls: "btn xs" }) })}
        ${card("Stored credentials", `<div id="vcBox">${skel(2, 30)}</div>`, { icon: I.key, act: actBtn("New credential", "vcNew", { cls: "btn xs", icon: I.plus }) })}
      </div>
      <div style="height:14px"></div>
      ${bind(set, (d) => card("Integration settings", autoKV(d, { limit: 40 }), { icon: I.plug,
        act: actBtn("Edit", "setEdit", { cls: "btn sm" }) }), "/integrations/settings")}
    </div>`;
  ACTIONS.vbLoad();
  if (window.codeWatchEntry) codeWatchEntry($("#codeWatchEntry"), "integrations");  /* code-watch.js: the two switches, and the way in */
  navBadge("integrations", hookFail.ok ? rows(hookFail.data, "failures").length || "" : "");
};
const igOut = (sel, r, path, title, icon = I.plug) => {
  const box = $(sel); if (!box) return;
  box.innerHTML = bind(r, (d) => card(title, autoKV(d, { limit: 30 })
    + `<div style="height:12px"></div><pre class="out" style="--pmax:340px">${H(JSON.stringify(d, null, 2))}</pre>`,
    { icon, sub: path, act: `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy</button>` }), path);
  wire(box);
};
ACTIONS.intGo = (b) => {
  const map = { gh: "git", ghapp: "git", cf: "cf", slack: "chat" };
  const key = map[b.dataset.k] || "git";
  const box = $('[data-tabs="ig"]');
  const tab = $$(".tab", box).find(t => t.dataset.key === key);
  if (tab) tab.click();
};
ACTIONS.ghToken = () => modal("Connect a GitHub token", `
  <div class="field"><label for="ghTok">Personal access token</label><input class="inp mono" id="ghTok" placeholder="ghp_…" type="password"></div>
  <div class="banner info" style="margin-top:12px">${I.info}<div><span class="bx">Needs <span class="mono">repo</span> and
    <span class="mono">read:org</span> scopes. Stored encrypted server-side.</span></div></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="ghTokenGo" type="button">Connect</button>`);
ACTIONS.ghTokenGo = async () => {
  const r = await safe("/integrations/github/connect-token", { method: "POST", body: { token: $("#ghTok").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("GitHub connected"); retry();
};
/* Several routes here are told which stored GitHub credential to use (credential_id). Each asks
   for it first, from the organization's vault: a token ("github") or a GitHub App ("github_app"). */
const GH_TOKEN = ["github"], GH_APP = ["github_app"], GH_ANY = ["github", "github_app"];
async function ghCreds(kinds) {
  const r = await safe("/vault/credentials");
  if (!r.ok) return { ok: false, list: [], err: String(r.err || "").replace(/^\d{3} · /, "") };
  return { ok: true, list: rows(r.data, "items", "credentials").filter(c => kinds.includes(String(c.provider || "").toLowerCase())) };
}
function ghCredField(id, creds, what = "GitHub credential") {
  if (!creds.ok) return `<div class="banner warn">${I.alert}<div><b>The stored credentials cannot be listed</b>
    <span class="bx">${H(creds.err || "No answer from the vault.")}</span></div></div>`;
  if (!creds.list.length) return `<div class="banner warn">${I.alert}<div><b>No ${H(what)} is stored yet</b>
    <span class="bx">Store one first: Connect token on this page, or New credential under Secrets backend.</span></div></div>`;
  return `<div class="field"><label for="${id}">${H(what)}</label><select class="inp" id="${id}">${creds.list.map(c =>
    `<option value="${H(c.id)}">${H(c.name || "credential " + c.id)} · ${String(c.provider).toLowerCase() === "github_app" ? "GitHub App" : "GitHub token"}</option>`).join("")}</select></div>`;
}
const ghCredId = (id) => Number($("#" + id)?.value || 0);
const ghCredFoot = (act, label, creds, data = {}) => `<button class="btn" data-close type="button">Cancel</button>
  <button class="btn pri" data-act="${act}" type="button" ${Object.entries(data).map(([k, v]) => `data-${k}="${H(v)}"`).join(" ")} ${creds.list.length ? "" : "disabled"}>${H(label)}</button>`;
const REPO_NAME_RX = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const notSent = (m) => err(m, "Nothing was sent");

ACTIONS.ghSync = async () => {
  const creds = await ghCreds(GH_TOKEN);
  modal("Sync repositories", `<div class="col">
    ${ghCredField("gsCred", creds, "GitHub token")}
    <div class="field"><label for="gsOrg">GitHub organization (optional)</label><input class="inp mono" id="gsOrg" maxlength="100" placeholder="empty: everything the token can see"></div>
    <div class="field"><label for="gsVis">Repositories</label><select class="inp" id="gsVis">
      <option value="all">Public and private</option><option value="private">Private only</option><option value="public">Public only</option></select></div>
  </div>`, ghCredFoot("ghSyncGo", "Sync repositories", creds));
};
ACTIONS.ghSyncGo = async () => {
  const credential_id = ghCredId("gsCred");
  if (!credential_id) return notSent("Choose the GitHub token to sync with.");
  const r = await safe("/integrations/github/sync", { method: "POST", body: { credential_id, org: $("#gsOrg").value.trim(), visibility: $("#gsVis").value } });
  $("#overlay").innerHTML = "";
  igOut("#gitOut", r, "/integrations/github/sync", "Repository sync", I.git);
};
ACTIONS.ghPrEvents = async () => igOut("#gitOut", await safe("/integrations/github/pr-events"), "/integrations/github/pr-events", "Pull request events", I.git);
ACTIONS.ghaSync = async (b) => {
  const repos = b.dataset.p === "sync-repositories";
  const [creds, inst] = await Promise.all([ghCreds(GH_APP), repos ? safe("/integrations/github-app/installations") : null]);
  const known = inst?.ok ? rows(inst.data, "items") : [];
  const pick = !repos ? "" : known.length
    ? `<div class="field"><label for="gaInst">Installation</label><select class="inp" id="gaInst">${known.map(x =>
        `<option value="${H(x.installation_id)}">${H(x.account_login || "installation")} · ${H(x.installation_id)}</option>`).join("")}</select></div>`
    : `<div class="banner info">${I.info}<div><b>No installation is known yet</b><span class="bx">${H(inst?.ok ? "Run Sync installations first, then come back." : String(inst?.err || "").replace(/^\d{3} · /, ""))}</span></div></div>`;
  modal(repos ? "Sync the App's repositories" : "Sync the App's installations", `<div class="col">
    ${ghCredField("gaCred", creds, "GitHub App credential")}${pick}</div>`,
    ghCredFoot("ghaSyncGo", TITLE(b.dataset.p), repos && !known.length ? { ok: true, list: [] } : creds, { p: b.dataset.p }));
};
ACTIONS.ghaSyncGo = async (b) => {
  const body = { credential_id: ghCredId("gaCred") };
  if (!body.credential_id) return notSent("Choose the GitHub App credential.");
  if (b.dataset.p === "sync-repositories") {
    body.installation_id = Number($("#gaInst")?.value || 0);
    if (!body.installation_id) return notSent("Choose the installation whose repositories to sync.");
  }
  const r = await safe(`/integrations/github-app/${b.dataset.p}`, { method: "POST", body });
  $("#overlay").innerHTML = "";
  igOut("#gitOut", r, `/integrations/github-app/${b.dataset.p}`, TITLE(b.dataset.p), I.git);
};
ACTIONS.ghaDiag = async () => {
  const creds = await ghCreds(GH_APP);
  modal("Repository diagnostics", `<div class="col">
    ${ghCredField("gdCred", creds, "GitHub App credential")}
    <div class="field"><label for="gdRepo">Repository (owner/name)</label><input class="inp mono" id="gdRepo" maxlength="201" placeholder="acme/payments-api"></div>
    <label class="row" style="gap:8px;font-size:12.5px"><input type="checkbox" id="gdLive"> Ask GitHub now, as well as reading what is stored</label>
  </div>`, ghCredFoot("ghaDiagGo", "Run diagnostics", creds));
};
ACTIONS.ghaDiagGo = async () => {
  const body = { credential_id: ghCredId("gdCred"), repository: $("#gdRepo").value.trim(), check_live_repo: $("#gdLive").checked };
  if (!body.credential_id) return notSent("Choose the GitHub App credential.");
  if (!REPO_NAME_RX.test(body.repository)) return notSent("Name the repository as owner/name, for example acme/payments-api.");
  const r = await safe("/integrations/github-app/repo-diagnostics", { method: "POST", body });
  $("#overlay").innerHTML = "";
  igOut("#gitOut", r, "/integrations/github-app/repo-diagnostics", "Repository diagnostics", I.git);
};
ACTIONS.ghaInst    = async () => igOut("#gitOut", await safe("/integrations/github-app/installations"), "/integrations/github-app/installations", "App installations", I.git);
/* The review reads the pull request with the organization's connected GitHub (Code hosts); the
   two fields are all it needs. head_sha is left out: the server looks the current head up. */
const prTarget = () => {
  const repo = $("#prRepo").value.trim(), pr_number = Number($("#prNum").value);
  if (!REPO_NAME_RX.test(repo)) { notSent("Name the repository as owner/name, for example acme/payments-api."); return null; }
  if (!Number.isInteger(pr_number) || pr_number < 1) { notSent("Enter the pull request's number."); return null; }
  return { repo, pr_number };
};
ACTIONS.prPreview  = async () => { const body = prTarget(); if (body) igOut("#gitOut", await safe("/github-pr-review/preview", { method: "POST", body }), "/github-pr-review/preview", "Review preview", I.eye); };
ACTIONS.prReview   = async () => { const body = prTarget(); if (body) igOut("#gitOut", await safe("/github-pr-review/review", { method: "POST", body }), "/github-pr-review/review", "Review posted", I.eye); };
ACTIONS.ciStatus = async () => {
  const creds = await ghCreds(GH_ANY);
  modal("Status check", `<div class="col">
    <div class="field"><label for="csRepo">Repository (owner/name)</label><input class="inp mono" id="csRepo" maxlength="201" placeholder="acme/payments-api"></div>
    <div class="field"><label for="csRef">Commit or branch</label><input class="inp mono" id="csRef" maxlength="200" placeholder="needed only to publish"></div>
    <label class="row" style="gap:8px;font-size:12.5px"><input type="checkbox" id="csPub" ${creds.list.length ? "" : "disabled"}> Publish the decision on that commit in GitHub</label>
    ${creds.list.length ? ghCredField("csCred", creds, "Publish with") : `<p style="font-size:12px;color:var(--ink3);line-height:1.55;margin:0">
      ${H(creds.ok ? "Publishing needs a stored GitHub credential, and none is stored yet." : "Publishing needs a stored GitHub credential: " + (creds.err || "the vault did not answer."))}
      The decision itself is worked out without one.</p>`}
  </div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="ciStatusGo" type="button">Evaluate</button>`);
};
ACTIONS.ciStatusGo = async () => {
  const body = { repo: $("#csRepo").value.trim(), ref: $("#csRef").value.trim() };
  if (!REPO_NAME_RX.test(body.repo)) return notSent("Name the repository as owner/name, for example acme/payments-api.");
  if ($("#csPub").checked) {
    if (!body.ref) return notSent("Name the commit or branch to publish the decision on.");
    Object.assign(body, { publish_to_github: true, github_credential_id: ghCredId("csCred") });
    if (!body.github_credential_id) return notSent("Choose the GitHub credential to publish with.");
  }
  const r = await safe("/integrations/ci/status-check", { method: "POST", body });
  $("#overlay").innerHTML = "";
  igOut("#gitOut", r, "/integrations/ci/status-check", "Status check", I.check);
};
ACTIONS.ciHistory  = async () => igOut("#gitOut", await safe("/integrations/github/status-publishes"), "/integrations/github/status-publishes", "Status publish history", I.clock);
ACTIONS.cfConnect  = () => modal("Connect Cloudflare", `
  <div class="field"><label for="cfTok">API token</label><input class="inp mono" id="cfTok" type="password" placeholder="Cloudflare API token"></div>
  <div class="banner info" style="margin-top:12px">${I.info}<div><span class="bx">Requires
    <span class="mono">Zone:Read</span> and <span class="mono">SSL and Certificates:Edit</span>.</span></div></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="cfConnectGo" type="button">Connect</button>`);
ACTIONS.cfConnectGo = async () => {
  const r = await safe("/integrations/cloudflare/connect", { method: "POST", body: { api_token: $("#cfTok").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Cloudflare connected"); retry();
};
ACTIONS.cfOp   = async (b) => igOut("#cfOut", await safe(`/integrations/cloudflare/${b.dataset.p}`, { method: "POST", body: {} }), `/integrations/cloudflare/${b.dataset.p}`, TITLE(b.dataset.p.replace("/", " ")), I.cloud);
ACTIONS.cfGet  = async (b) => igOut("#cfOut", await safe(`/integrations/cloudflare/${b.dataset.p}`), `/integrations/cloudflare/${b.dataset.p}`, TITLE(b.dataset.p), I.cloud);
ACTIONS.cfApply = async (b) => igOut("#cfOut", await safe(`/integrations/cloudflare/zones/${encodeURIComponent(b.dataset.id)}/apply-policy`, { method: "POST", body: {} }), "apply-policy", "Policy applied", I.cloud);
ACTIONS.cfMock  = async () => igOut("#cfOut", await safe("/integrations/cloudflare/zones/mock/apply-policy", { method: "POST", body: {} }), "mock/apply-policy", "Mock policy apply", I.cloud);
ACTIONS.slackCfg = () => modal("Slack configuration", `
  <div class="field"><label for="slHook">Incoming webhook URL</label><input class="inp mono" id="slHook" placeholder="https://hooks.slack.com/services/…"></div>
  <div class="field" style="margin-top:10px"><label for="slChan">Default channel</label><input class="inp" id="slChan" placeholder="#security-alerts"></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="slackCfgGo" type="button">Save</button>`);
ACTIONS.slackCfgGo = async () => {
  const r = await safe("/integrations/slack/settings", { method: "POST", body: { webhook_url: $("#slHook").value, channel: $("#slChan").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Slack configured"); retry();
};
ACTIONS.slackTest = async () => { const r = await safe("/integrations/slack/test", { method: "POST", body: {} }); r.ok ? ok("Slack test sent") : err(r.err); };
ACTIONS.tikCfg = () => modal("Ticketing configuration", `
  <div class="field"><label for="tkProv">Provider</label>
    <select class="inp" id="tkProv">${["jira", "servicenow", "linear", "github"].map(p => `<option value="${p}">${TITLE(p)}</option>`).join("")}</select></div>
  <div class="field" style="margin-top:10px"><label for="tkUrl">Base URL</label><input class="inp mono" id="tkUrl" placeholder="https://acme.atlassian.net"></div>
  <div class="field" style="margin-top:10px"><label for="tkProj">Project key</label><input class="inp mono" id="tkProj" placeholder="SEC"></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="tikCfgGo" type="button">Save</button>`);
ACTIONS.tikCfgGo = async () => {
  const r = await safe("/tickets/config", { method: "POST", body: {
    provider: $("#tkProv").value, base_url: $("#tkUrl").value, project_key: $("#tkProj").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Ticketing configured"); retry();
};
ACTIONS.tikNew  = async () => igOut("#chatOut", await safe("/tickets/create", { method: "POST", body: { title: "Post-quantum remediation required", severity: "high" } }), "/tickets/create", "Ticket created", I.file);
ACTIONS.tikList = async () => igOut("#chatOut", await safe("/tickets"), "/tickets", "Tickets", I.file);
/* Inbound status sync: Jira / ServiceNow tell Morrow when a ticket is resolved or reopened.
 * A resolved ticket only moves the remediation to awaiting verification; a clean rescan closes it. */
ACTIONS.tikSync = async () => {
  const r = await safe("/tickets/sync/settings");
  if (!r.ok) return err(r.err);
  const d = r.data || {};
  const block = (p) => `
    <div style="margin-bottom:18px">
      <div class="row" style="justify-content:space-between"><b>${H(TITLE(p.provider))}</b>
        ${p.configured ? `<span class="pill ok">Secret set ${H(p.secret_hint)}</span>` : `<span class="pill">No secret yet</span>`}</div>
      <div class="field" style="margin-top:8px"><label>Webhook URL</label>
        <div class="row tight"><input class="inp mono" readonly value="${H(p.webhook_url)}"><button class="btn xs" data-copy="${H(p.webhook_url)}" type="button">Copy</button></div></div>
      <ol style="font-size:12.5px;line-height:1.6;margin:8px 0 0 18px;padding:0">${(p.setup_steps || []).map(x => `<li>${H(x)}</li>`).join("")}</ol>
      ${p.servicenow_business_rule ? `<pre class="out" style="margin-top:8px">${H(p.servicenow_business_rule)}</pre>
        <button class="btn xs" data-copy="${H(p.servicenow_business_rule)}" type="button">Copy business rule</button>` : ""}
      <div class="sub" style="margin-top:6px">Last event: ${H(p.last_event_at ? AGO(p.last_event_at) : "never")}${p.last_outcome ? ` · ${H(TITLE(p.last_outcome))}` : ""}
        · refused: ${NUM(p.rejected_auth_count || 0)} bad signature, ${NUM(p.rejected_unknown_count || 0)} unknown ticket</div>
      <div class="row" style="margin-top:8px">
        ${actBtn(p.configured ? "Rotate secret" : "Generate secret", "tikSyncSecret", { cls: "btn sm pri", data: { p: p.provider } })}
        ${actBtn(p.poll_enabled ? "Disable polling" : "Enable polling", "tikSyncPoll", { cls: "btn sm ghost", data: { p: p.provider, on: p.poll_enabled ? "0" : "1" } })}
      </div>
    </div>`;
  modal("Ticket status sync", `
    <p style="font-size:13px;line-height:1.6;margin:0 0 14px">${H(d.rule || "")}</p>
    ${(d.providers || []).map(block).join("")}
    <p class="sub" style="margin:0">Polling is a fallback for teams that cannot add a webhook${d.polling_available ? "" : " and is switched off on this server (MORROW_TICKET_SYNC_POLL)"}.</p>`,
    `<button class="btn" data-close type="button">Close</button>`);
};
ACTIONS.tikSyncSecret = async (b) => {
  const r = await safe("/tickets/sync/secret", { method: "POST", body: { provider: b.dataset.p } });
  if (!r.ok) return err(r.err);
  modal("Copy this secret now", `
    <p style="font-size:13px;line-height:1.6;margin:0 0 10px">It is shown once. Paste it into ${H(TITLE(r.data.provider))}; the previous secret stops working immediately.</p>
    <div class="row tight"><input class="inp mono" readonly value="${H(r.data.secret)}"><button class="btn xs pri" data-copy="${H(r.data.secret)}" type="button">Copy</button></div>
    <div class="sub mono" style="margin-top:10px">${H(r.data.webhook_url)}</div>`,
    `<button class="btn" data-close type="button">Done</button>`);
};
ACTIONS.tikSyncPoll = async (b) => {
  const r = await safe("/tickets/sync/settings", { method: "POST", body: { provider: b.dataset.p, poll_enabled: b.dataset.on === "1" } });
  if (!r.ok) return err(r.err);
  ok(r.data.poll_enabled ? "Polling enabled" : "Polling disabled"); ACTIONS.tikSync();
};
ACTIONS.jiraTmpl = async () => igOut("#chatOut", await safe("/integrations/jira/template"), "/integrations/jira/template", "Jira issue template", I.file);
ACTIONS.jiraNew  = async () => igOut("#chatOut", await safe("/integrations/jira/create-issue", { method: "POST", body: {} }), "/integrations/jira/create-issue", "Jira issue", I.file);
ACTIONS.jiraBulk = async () => igOut("#chatOut", await safe("/integrations/jira/create-issues", { method: "POST", body: {} }), "/integrations/jira/create-issues", "Jira bulk create", I.file);
ACTIONS.snowBulk = async () => igOut("#chatOut", await safe("/integrations/servicenow/create-incidents", { method: "POST", body: {} }), "/integrations/servicenow/create-incidents", "ServiceNow incidents", I.file);
ACTIONS.hookNew = () => modal("New webhook", `<div class="col">
  <div class="field"><label for="whUrl">Endpoint URL</label><input class="inp mono" id="whUrl" placeholder="https://example.com/morrow-hook"></div>
  <div class="field"><label for="whEvents">Events (comma separated)</label><input class="inp mono" id="whEvents" placeholder="scan.completed,finding.created"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="hookNewGo" type="button">Create webhook</button>`);
ACTIONS.hookNewGo = async () => {
  const r = await safe("/integrations/webhooks", { method: "POST", body: {
    url: $("#whUrl").value, events: $("#whEvents").value.split(",").map(s => s.trim()).filter(Boolean) } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Webhook created"); retry();
};
ACTIONS.hookOp  = async (b) => { const r = await safe(`/integrations/webhooks/${encodeURIComponent(b.dataset.id)}/${b.dataset.op}`, { method: "POST", body: {} }); r.ok ? (ok(`Webhook ${b.dataset.op} succeeded`), retry()) : err(r.err); };
ACTIONS.hookDel = async (b) => { const r = await safe(`/integrations/webhooks/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Webhook removed"), retry()) : err(r.err); };
ACTIONS.hookRetry = async () => { const r = await safe("/integrations/webhook-events/retry", { method: "POST", body: {} }); r.ok ? (ok("Failed deliveries requeued"), retry()) : err(r.err); };
ACTIONS.hookEv = async () => {
  const box = $("#hookEv"); if (!box) return;
  const r = await safe("/integrations/webhook-events");
  box.innerHTML = bind(r, (d) => table([
    { h: "When", f: x => `<span class="m">${H(AGO(x.created_at))}</span>` },
    { h: "Event", f: x => pill(x.event_type || x.event) },
    { h: "Status", f: x => pill(x.status || x.status_code) },
  ], rows(d, "events"), { max: "220px", empty: "No webhook deliveries" }), "/integrations/webhook-events");
  wire(box);
};
ACTIONS.ruleNew = () => modal("New routing rule", `<div class="col">
  <div class="field"><label for="rlName">Name</label><input class="inp" id="rlName" placeholder="Critical to PagerDuty"></div>
  <div class="field"><label for="rlCond">Condition</label><input class="inp mono" id="rlCond" placeholder="severity == 'critical'"></div>
  <div class="field"><label for="rlAct">Destination</label><input class="inp" id="rlAct" placeholder="pagerduty"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="ruleNewGo" type="button">Create rule</button>`);
ACTIONS.ruleNewGo = async () => {
  const r = await safe("/integrations/rules", { method: "POST", body: {
    name: $("#rlName").value, condition: $("#rlCond").value, action: $("#rlAct").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Rule created"); retry();
};
ACTIONS.ruleDel = async (b) => { const r = await safe(`/integrations/rules/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" }); r.ok ? (ok("Rule deleted"), retry()) : err(r.err); };
ACTIONS.ruleTest = async () => {
  const box = $("#ruleOut"); box.innerHTML = skel(2, 26);
  let body = {};
  try { body = JSON.parse($("#rtBody").value || "{}"); } catch { box.innerHTML = ""; return err("Not valid JSON"); }
  const r = await safe("/integrations/rules/test", { method: "POST", body });
  box.innerHTML = bind(r, (d) => autoKV(d, { limit: 20 }), "/integrations/rules/test");
  wire(box);
};
ACTIONS.gateDiff = async () => igOut("#gateOut", await safe("/cicd-gate/scan-diff", { method: "POST", body: { diff_text: $("#gtDiff").value } }), "/cicd-gate/scan-diff", "Gate decision", I.shield);
ACTIONS.findIngest = () => modal("Ingest an external finding", `
  <div class="field"><label for="fiBody">Finding (JSON)</label>
    <textarea class="inp" id="fiBody" style="min-height:170px" placeholder='{"severity":"high","asset_key":"api.example.com:443","title":"RSA-2048 in use","source":"custom-scanner"}'></textarea></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="findIngestGo" type="button">Ingest</button>`);
ACTIONS.findIngestGo = async () => {
  let body; try { body = JSON.parse($("#fiBody").value); } catch { return err("Not valid JSON"); }
  const r = await safe("/integrations/findings/ingest", { method: "POST", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Finding ingested"); retry();
};
ACTIONS.findWrite  = async (b) => igOut("#findOut", await safe(`/integrations/findings/${encodeURIComponent(b.dataset.id)}/write-path`, { method: "POST", body: {} }), "write-path", "Write path", I.link);
ACTIONS.corrAssets = async () => igOut("#findOut", await safe("/integrations/correlate-assets", { method: "POST", body: {} }), "/integrations/correlate-assets", "Correlation result", I.link);
ACTIONS.vbLoad = async () => {
  const vb = $("#vbBox"), vc = $("#vcBox");
  if (!vb) return;
  const [b, c] = await all(["/integrations/secret-backend", "/vault/credentials"]);
  vb.innerHTML = bind(b, (d) => autoKV(d, { limit: 16 }), "/integrations/secret-backend");
  if (vc) {
    vc.innerHTML = bind(c, (d) => table([
      { h: "Credential", f: x => `<b class="m">${H(String(x.id || x.name).slice(0, 22))}</b><span class="sub">${H(x.provider || x.kind || "")}</span>` },
      { h: "Rotated", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.rotated_at || x.created_at))}</span>` },
      { h: "", w: "1%", f: x => actBtn("Rotate", "vcRotate", { cls: "btn xs", data: { id: x.id } }) },
    ], rows(d, "credentials"), { max: "240px", empty: "No stored credentials" }), "/vault/credentials");
    wire(vc);
  }
  wire(vb);
};
ACTIONS.vcNew = () => modal("Store a credential", `<div class="col">
  <div class="field"><label for="vnName2">Name</label><input class="inp" id="vnName2" placeholder="cloudflare-prod"></div>
  <div class="field"><label for="vnSecret">Secret value</label><input class="inp mono" id="vnSecret" type="password"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="vcNewGo" type="button">Store</button>`);
ACTIONS.vcNewGo = async () => {
  const r = await safe("/vault/credentials", { method: "POST", body: { name: $("#vnName2").value, secret: $("#vnSecret").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Credential stored"); ACTIONS.vbLoad();
};
ACTIONS.vcRotate = async (b) => { const r = await safe(`/vault/credentials/${encodeURIComponent(b.dataset.id)}/rotate`, { method: "POST", body: {} }); r.ok ? (ok("Credential rotated"), ACTIONS.vbLoad()) : err(r.err); };
ACTIONS.setEdit = async () => {
  const r = await safe("/integrations/settings");
  if (!r.ok) return err(r.err);
  modal("Edit integration settings", `<div class="field"><label for="stBody">Settings (JSON)</label>
    <textarea class="inp" id="stBody" style="min-height:260px">${H(JSON.stringify(r.data, null, 2))}</textarea></div>`,
    `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="setEditGo" type="button">Save settings</button>`);
};
ACTIONS.setEditGo = async () => {
  let body; try { body = JSON.parse($("#stBody").value); } catch { return err("Not valid JSON"); }
  const r = await safe("/integrations/settings", { method: "PUT", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Settings saved"); retry();
};

/* ==========================================================================
   VIEW: KNOWLEDGE — KB, search, assistant, FIPS classification
   ========================================================================== */
VIEWS.knowledge = async (host) => {
  const [kb, prov, fips] = await all(["/kb/articles", "/providers/capabilities", "/fips-pq/report"]);
  const A = kb.ok ? rows(kb.data, "articles") : [];
  const cats = {};
  A.forEach(a => { const c = a.category || "General"; cats[c] = (cats[c] || 0) + 1; });

  host.innerHTML = `
    ${card("Search everything", `
      <div class="row">
        <input class="inp" id="gq" placeholder="Search assets, findings, remediations, knowledge base…" style="flex:1;min-width:200px;height:38px;font-size:14px">
        ${actBtn("Search", "globalSearch", { cls: "btn pri", icon: I.search })}
      </div>
      <div id="gqOut" style="margin-top:14px"></div>`, { icon: I.search, sub: "Federated search across the platform" })}

    <div class="row" style="margin:18px 0 14px">
      <div class="tabs" data-tabs="kn">
        ${[["kb", "Knowledge base"], ["ask", "Post-quantum assistant"], ["fips", "FIPS classification"], ["prov", "Provider matrix"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
    </div>

    <div data-pane="kn" data-key="kb">
      <div class="g g-3-2">
        <div class="col">
          <div class="chipRow" style="margin-bottom:12px">
            <button class="chip on" data-act="kbCat" data-c="">All (${NUM(A.length)})</button>
            ${Object.entries(cats).map(([c, n]) => `<button class="chip" data-act="kbCat" data-c="${H(c)}">${H(c)} (${NUM(n)})</button>`).join("")}
          </div>
          <div id="kbList">${kbCards(A)}</div>
        </div>
        <div class="col">
          ${card("Why this matters", `
            <div class="stack" style="font-size:12.5px;line-height:1.6;color:var(--ink2)">
              <p style="margin:0"><b style="color:var(--ink)">ML-KEM (FIPS 203)</b> replaces RSA and ECDH for key exchange.
              Deploy it as a hybrid with X25519 so you keep classical security guarantees during transition.</p>
              <p style="margin:0"><b style="color:var(--ink)">ML-DSA (FIPS 204)</b> replaces RSA and ECDSA signatures.
              Certificate chains need both endpoints and CAs to support it.</p>
              <p style="margin:0"><b style="color:var(--ink)">Harvest now, decrypt later</b> means today's encrypted traffic
              can be recorded and broken after Q-Day. Anything with a long confidentiality lifetime is already at risk.</p>
            </div>`, { icon: I.info })}
          ${card("Standards quick reference", table([
            { h: "Standard", f: x => `<b class="m">${H(x.k)}</b>` },
            { h: "Purpose", f: x => `<span style="font-size:11.5px">${H(x.v)}</span>` },
          ], [
            { k: "FIPS 203", v: "ML-KEM — key encapsulation (was CRYSTALS-Kyber)" },
            { k: "FIPS 204", v: "ML-DSA — digital signatures (was CRYSTALS-Dilithium)" },
            { k: "FIPS 205", v: "SLH-DSA — hash-based signatures (was SPHINCS+)" },
            { k: "SP 800-208", v: "Stateful hash-based signatures (LMS, XMSS)" },
            { k: "CNSA 2.0", v: "NSA commercial algorithm suite with post-quantum deadlines" },
          ]), { icon: I.book, flush: true })}
        </div>
      </div>
    </div>

    <div data-pane="kn" data-key="ask" hidden>
      ${card("Post-quantum assistant", `
        <div id="chatLog" style="min-height:180px;max-height:420px;overflow-y:auto;display:grid;gap:11px;margin-bottom:14px">
          <div class="banner info">${I.info}<div><b>Ask about your own estate</b>
            <span class="bx">The assistant has context on your inventory, findings and policies — try
            "which assets are most exposed to HNDL?" or "what should I fix first?"</span></div></div>
        </div>
        <div class="row">
          <input class="inp" id="chatIn" placeholder="Ask a question…" style="flex:1;min-width:180px">
          ${actBtn("Send", "askSend", { cls: "btn pri", icon: I.zap })}
        </div>`, { icon: I.atom, sub: "Grounded in your organization's data" })}
    </div>

    <div data-pane="kn" data-key="fips" hidden>
      <div class="g g-1-2">
        ${card("Classify an algorithm", `
          <div class="field"><label for="fpAlgo">Algorithm string</label>
            <input class="inp mono" id="fpAlgo" placeholder="ecdsa-with-SHA256"></div>
          <div class="row" style="margin-top:12px">${actBtn("Classify", "fipsClassify", { cls: "btn sm pri block", icon: I.scale })}</div>
          <div id="fipsOut" style="margin-top:12px"></div>`, { icon: I.scale, sub: "Is it FIPS-approved and quantum-safe?" })}
        ${bind(fips, (d) => card("FIPS posture report", autoKV(d, { limit: 30 })
          + `<div style="height:12px"></div><pre class="out" style="--pmax:300px">${H(JSON.stringify(d, null, 2))}</pre>`,
          { icon: I.shield, sub: "Estate-wide FIPS and post-quantum conformance" }), "/fips-pq/report")}
      </div>
    </div>

    <div data-pane="kn" data-key="prov" hidden>
      ${bind(prov, (d) => {
        const list = Object.entries(d.providers || {});
        return card("Provider capability matrix", list.length ? table([
          { h: "Provider", f: ([k]) => `<b>${H(TITLE(k))}</b>` },
          { h: "Category", f: ([, p]) => pill(p.category) },
          { h: "Hybrid TLS", f: ([, p]) => rawPill(p.hybrid_tls) },
          { h: "Recommended action", f: ([, p]) => `<span style="font-size:11.5px">${H(String(p.direct_customer_action || "").slice(0, 130))}</span>` },
          { h: "Fallback", f: ([, p]) => `<span style="font-size:11.5px;color:var(--ink3)">${H(String(p.fallback_action || "").slice(0, 110))}</span>` },
        ], list, { max: "520px" }) : autoKV(d), { icon: I.cloud, flush: true, sub: `${NUM(list.length)} providers tracked` });
      }, "/providers/capabilities")}
    </div>`;
  S.kb = A;
  navBadge("knowledge", A.length || "");
};
function kbCards(list) {
  return list.length ? `<div class="g gWide">${list.map(a => `
    <div class="card lift"><div class="cardHead"><div class="grow">
      <h3>${I.book}${H(a.title)}</h3><p>${H(a.category || "")} · updated ${H(DAY(a.updated_at))}</p></div>
      ${a.severity_relevance ? pill(a.severity_relevance) : ""}</div>
      <div class="cardBody tight">
        <p style="font-size:12px;color:var(--ink2);line-height:1.55;margin:0 0 10px">${H(String(a.summary || "").slice(0, 220))}</p>
        <div class="chipRow">${(a.tags || []).slice(0, 4).map(t => `<span class="pill mono">${H(t)}</span>`).join("")}</div>
        <div class="row" style="margin-top:11px">${actBtn("Read article", "kbRead", { cls: "btn xs pri", data: { slug: a.slug } })}</div>
      </div></div>`).join("")}</div>` : emptyBox("No knowledge base articles available", I.book);
}
ACTIONS.kbCat = (b) => {
  $$('[data-act="kbCat"]').forEach(x => x.classList.toggle("on", x === b));
  const c = b.dataset.c;
  const list = c ? (S.kb || []).filter(a => (a.category || "General") === c) : (S.kb || []);
  $("#kbList").innerHTML = kbCards(list);
  wire($("#kbList"));
};
ACTIONS.kbRead = async (b) => {
  const r = await safe(`/kb/articles/${encodeURIComponent(b.dataset.slug)}`);
  if (!r.ok) return err(r.err);
  const a = r.data.article || r.data;
  drawer(a.title || b.dataset.slug, `${a.category || ""} · updated ${DAY(a.updated_at)}`, `
    ${a.severity_relevance ? `<div class="banner ${TONE(a.severity_relevance) || "info"}" style="margin-bottom:14px">${I.alert}
      <div><b>Relevance: ${H(a.severity_relevance)}</b><span class="bx">${H(a.summary || "")}</span></div></div>` : ""}
    <div style="font-size:13px;line-height:1.7;color:var(--ink2);white-space:pre-wrap">${H(a.body || a.content || a.summary || "No body content.")}</div>
    ${(a.tags || []).length ? `<div class="chipRow" style="margin-top:16px">${a.tags.map(t => `<span class="pill mono">${H(t)}</span>`).join("")}</div>` : ""}
    ${a.references || a.links ? `<div style="height:14px"></div>${card("References", `<div class="stack">${(a.references || a.links).map(l =>
      `<a href="${H(SAFEURL(l.url || l))}" target="_blank" rel="noopener" style="font-size:12px">${H(l.title || l.url || l)}</a>`).join("")}</div>`, { lift: false })}` : ""}`);
};
ACTIONS.globalSearch = async () => {
  const q = $("#gq").value.trim();
  if (!q) return toast("Enter a search term");
  const box = $("#gqOut"); box.innerHTML = skel(3, 32);
  const [gen, kbq] = await all([`/search?q=${encodeURIComponent(q)}`, `/kb/search?q=${encodeURIComponent(q)}`]);
  const res = gen.ok ? rows(gen.data, "results") : [];
  const kres = kbq.ok ? rows(kbq.data, "results", "articles") : [];
  box.innerHTML = `
    ${res.length ? table([
      { h: "Type", f: x => pill(x.type || x.kind || x.resource_type) },
      { h: "Match", f: x => `<b class="m">${H(String(x.id || x.asset_key || x.title || x.name || "—").slice(0, 44))}</b>` },
      { h: "Detail", f: x => `<span style="font-size:11.5px">${H(String(x.summary || x.description || x.detail || "").slice(0, 120))}</span>` },
    ], res, { max: "300px" }) : ""}
    ${kres.length ? `<div style="margin-top:${res.length ? "14px" : "0"}">
      <div style="font-size:9.5px;text-transform:uppercase;letter-spacing:.12em;color:var(--ink3);font-weight:700;margin-bottom:8px">Knowledge base</div>
      ${table([
        { h: "Article", f: x => `<b>${H(x.title)}</b>` },
        { h: "Category", f: x => pill(x.category) },
        { h: "", w: "1%", f: x => actBtn("Read", "kbRead", { cls: "btn xs", data: { slug: x.slug } }) },
      ], kres, { max: "240px" })}</div>` : ""}
    ${!res.length && !kres.length ? emptyBox(`Nothing matched "${q}". Try an asset hostname, algorithm name or framework ID.`, I.search, "No results") : ""}`;
  wire(box);
};
ACTIONS.askSend = async () => {
  const input = $("#chatIn"), log = $("#chatLog");
  const q = input.value.trim();
  if (!q) return;
  input.value = "";
  log.insertAdjacentHTML("beforeend", `<div style="justify-self:end;max-width:82%;background:var(--brand);color:#03121a;
    padding:9px 13px;border-radius:0;font-size:12.5px;line-height:1.5">${H(q)}</div>`);
  const id = "a" + Date.now();
  log.insertAdjacentHTML("beforeend", `<div id="${id}" class="sk" style="height:52px;max-width:82%;border-radius:0"></div>`);
  log.scrollTop = log.scrollHeight;
  let r = await safe("/agent/chat", { method: "POST", body: { message: q, question: q } });
  if (!r.ok) r = await safe("/assistant/chat", { method: "POST", body: { message: q, question: q } });
  const node = $("#" + id);
  const text = r.ok ? (r.data.reply || r.data.answer || r.data.response || r.data.message
    || (typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 2))) : `Assistant unavailable — ${r.err}`;
  node.className = "";
  node.style.cssText = `max-width:82%;background:var(--surface2);border:1px solid var(--line);padding:11px 13px;
    border-radius:0;font-size:12.5px;line-height:1.6;white-space:pre-wrap;${r.ok ? "" : "color:var(--bad)"}`;
  node.textContent = text;
  log.scrollTop = log.scrollHeight;
};
ACTIONS.fipsClassify = async () => {
  const box = $("#fipsOut"); box.innerHTML = skel(1, 30);
  const r = await safe("/fips-pq/classify", { method: "POST", body: { algorithm: $("#fpAlgo").value } });
  box.innerHTML = bind(r, (d) => `<div class="banner ${d.quantum_safe || d.pq ? "ok" : "bad"}">
    ${d.quantum_safe || d.pq ? I.check : I.alert}<div><b>${H(TITLE(d.classification || d.category || (d.quantum_safe ? "quantum safe" : "classical")))}</b>
    <span class="bx">${H(d.rationale || d.detail || d.note || "")}</span></div></div>
    <div style="height:12px"></div>${autoKV(d, { limit: 20 })}`, "/fips-pq/classify");
  wire(box);
};

/* ==========================================================================
   VIEW: ADMIN — orgs, identity, audit, platform
   ========================================================================== */
VIEWS.admin = async (host) => {
  const [ctx, cfg, users, mem, orgs, adminOrgs, audit, plat, rls, health, e2e] = await all([
    "/auth/context", "/auth/config", "/auth/users", "/auth/memberships", "/organizations",
    "/admin/orgs", "/audit/logs", "/platform/health", "/admin/postgres-rls/plan", "/health/full", "/readiness/e2e",
  ]);
  const C = ctx.ok ? ctx.data : {};
  const U = users.ok ? rows(users.data, "users") : [];
  /* Who owns the organization and who is asking: the server decides; this only hides what it would refuse. */
  const OWNER = users.ok ? String(users.data.owner_id || "") : "";
  const ME = users.ok ? String(users.data.you || "") : "";
  const O = orgs.ok ? rows(orgs.data) : [];
  const AL = audit.ok ? rows(audit.data) : [];
  const platOff = plat.ok === false || /disabled/i.test(JSON.stringify(plat.data || ""));
  /* Only the server tells us our org id — never invent one. */
  const orgId = C.organization_id || S.org || "";
  /* The vendor portal link is operator-only, like the Administrator Guide: shown only once the server
   * has accepted this tab's platform key (verifyOperator). Customers never see it. */
  if (S.platKey && !S.operator) await verifyOperator();

  host.innerHTML = `
    ${(S.warns || []).length ? `<div class="banner warn" style="margin-bottom:16px">${I.alert}
      <div><b>${S.warns.length} security advisory from the running server</b>
      <ul style="margin:6px 0 0;padding-left:18px;line-height:1.6" class="bx">${S.warns.map(w => `<li>${H(w)}</li>`).join("")}</ul></div></div>` : ""}
    <div class="banner info" style="margin-bottom:16px">${I.shield}<div>
      <b>Enterprise admin layer</b>
      <span class="bx">Use this screen for customer-console administration. Use
      <a href="/enterprise-admin" target="_blank" rel="noopener">/enterprise-admin</a> for the buyer-facing admin overview${S.operator ? ` and
      <a href="/vendor-admin/" target="_blank" rel="noopener" data-operator-link>/vendor-admin/</a> for private vendor operations` : ""}.</span>
    </div></div>

    <div class="g g5">
      ${kpi("Auth mode", H(TITLE(C.auth_mode || "—")), { icon: I.lock, tone: C.auth_mode === "jwt" ? "var(--ok)" : "var(--warn)",
        sub: C.authenticated ? `<span class="pill ok">authenticated</span>` : `<span class="pill warn">anonymous</span>` })}
      ${kpi("Your role", H(TITLE(C.actor_role || "—")), { icon: I.shield, tone: "var(--brand)", sub: H(C.actor_id || "") })}
      ${kpi("Organizations", NUM(O.length), { icon: I.building, tone: "var(--accent)" })}
      ${kpi("Users", NUM(U.length), { icon: I.users, tone: "var(--brand2)", sub: `${NUM(mem.ok ? rows(mem.data, "memberships").length : 0)} memberships` })}
      ${kpi("Audit entries", NUM(AL.length), { icon: I.file, tone: "var(--ok)", sub: "hash-chained" })}
    </div>

    <div class="row" style="margin:16px 0">
      <div class="tabs" data-tabs="ad">
        ${[["ready", "Launch readiness"], ["ident", "Users & access"], ["orgs", "Organizations"], ["invites", "Invitations"],
           ["audit", "Audit trail"], ["support", "Support access"], ["wall", "Display links"], ["plat", "Platform"], ["health", "Health"], ["data", "Data & isolation"]]
          .map(([k, l], i) => `<button class="tab ${i ? "" : "on"}" data-key="${k}">${l}</button>`).join("")}
      </div>
    </div>

    <div data-pane="ad" data-key="ready">
      ${readinessPanel(C, cfg, health, e2e, plat)}
    </div>

    
    <div data-pane="ad" data-key="invites" hidden>
      <div class="g g-2-1 alignTop">
        ${card("Invitations", `<div id="invList">${skel(3, 30)}</div>`, {
          icon: I.inbox, sub: "Outstanding invitations for the active organization",
          act: `${actBtn("Refresh", "invLoad", { cls: "btn xs ghost" })}${actBtn("Invite", "orgInvite", { cls: "btn sm pri", icon: I.plus })}` })}
        ${card("Accept an invitation", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">
            Paste an invitation token to join the organization it was issued for.</p>
          <div class="field"><label for="acTok">Invitation token</label>
            <input class="inp mono" id="acTok" placeholder="paste token" spellcheck="false"></div>
          <div class="row" style="margin-top:12px">${actBtn("Accept invitation", "acceptInvite", { cls: "btn sm pri block", icon: I.check })}</div>
          <div id="acOut" style="margin-top:12px"></div>`, { icon: I.check })}
      </div>
    </div>

    <div data-pane="ad" data-key="ident">
      <div class="g g-2-1">
        ${bind(users, () => card("Users", table([
          { h: "User", w: "26%", f: u => `<b>${H(u.email || u.full_name || u.username || u.id)}</b><span class="sub mono">${H(String(u.id || "").slice(0, 20))}</span>` },
          { h: "Role", f: u => `${pill(u.role)}${OWNER && u.id === OWNER ? ` <span class="pill ok">Owner</span>` : ""}` },
          { h: "Status", f: u => u.is_active === false || u.active === false ? `<span class="pill">Deactivated</span>` : `<span class="pill ok">Active</span>` },
          { h: "Created", f: u => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(u.created_at))}</span>` },
          { h: "", w: "1%", f: u => { const no = memberLimits(u, OWNER, ME); return `<div class="row tight">
            ${no.role ? offBtn("Role", no.role) : actBtn("Role", "userRole", { cls: "btn xs", data: { id: u.id, admin: OWNER && ME !== OWNER ? "" : "1" } })}
            ${authCfg().passkeys_enabled ? (no.recover ? offBtn("Recovery link", no.recover) : actBtn("Recovery link", "userRecover", { cls: "btn xs", data: { id: u.id, name: u.full_name || u.email || "" } })) : ""}
            ${no.owner ? "" : actBtn("Make owner", "userOwner", { cls: "btn xs", data: { id: u.id, name: u.full_name || u.email || "" } })}
            ${no.off ? offBtn("Disable", no.off, "btn xs danger") : actBtn("Disable", "userOff", { cls: "btn xs danger", data: { id: u.id } })}</div>`; } },
        ], U, { max: "420px", empty: "No users — the server is running in header-auth mode." }) + (users.ok && U.length ? `<p class="sub" style="margin:0;padding:10px 14px;font-size:11.5px;color:var(--ink3)">${H(ownerNote(OWNER, ME))}</p>` : ""), {
          icon: I.users, flush: true, act: `${authCfg().invite_links_enabled ? actBtn("Invite link", "inviteLink", { cls: "btn sm pri", icon: I.link }) : ""}${authCfg().passkeys_enabled ? actBtn("Set up account", "userSetup", { cls: "btn sm", icon: I.link }) : ""}${authCfg().passkeys_only ? "" : actBtn("Register user", "userNew", { cls: "btn sm pri", icon: I.plus })}` }), "/auth/users")}
        <div class="col">
          ${card("Your context", kvList([
            ["Authenticated", C.authenticated ? `<span class="pill ok">Yes</span>` : `<span class="pill warn">No</span>`],
            ["Auth mode", `<span class="mono">${H(C.auth_mode || "—")}</span>`],
            ["Actor", `<span class="mono">${H(C.actor_id || "—")}</span>`],
            ["Role", pill(C.actor_role)],
            ["Organization", `<span class="mono" style="font-size:10.5px">${H(C.organization_id || "—")}</span>`],
            ["Allowed actions", (C.allowed_actions || []).map(a => `<span class="pill">${H(a)}</span>`).join(" ") || "—"],
            ["Auth error", C.auth_error ? `<span style="color:var(--bad)">${H(C.auth_error)}</span>` : "none"],
            ["Access token", S.token ? `<span class="pill ok">set</span>` : `<span class="pill">none</span>`],
            ["Refresh token", S.refresh ? `<span class="pill ok">set</span>` : `<span class="pill">none</span>`],
          ]), { icon: I.key, act: `${actBtn("Identity", "openLogin", { cls: "btn xs pri" })}${actBtn("Connection", "openConn", { cls: "btn xs" })}` })}
          ${bind(cfg, (d) => card("Identity providers", autoKV(d, { limit: 20 }) + `
            <div class="col" style="margin-top:12px">
              ${actBtn("SAML status", "authGet", { cls: "btn sm block", data: { p: "saml/status" } })}
              ${actBtn("OIDC config", "authGet", { cls: "btn sm block", data: { p: "oidc/config" } })}
              ${actBtn("GitHub OAuth connect", "authGet", { cls: "btn sm block", data: { p: "github/connect" } })}
              <a class="btn sm block" href="${H(S.base)}/auth/saml/metadata" target="_blank" rel="noopener">SAML metadata XML</a>
            </div>`, { icon: I.lock }), "/auth/config")}
          ${bind(mem, (d) => card("Memberships", table([
            { h: "Org", f: m => `<span class="m">${H(String(m.organization_id || m.org_id || "").slice(0, 18))}</span>` },
            { h: "Role", f: m => pill(m.role) },
          ], rows(d, "memberships"), { max: "200px", empty: "No memberships" }), { icon: I.users, flush: true }), "/auth/memberships")}
        </div>
      </div>
      <div style="height:14px"></div><div id="identOut"></div>
    </div>

    <div data-pane="ad" data-key="orgs" hidden>
      <div class="g g-2-1">
        ${bind(orgs, () => card("Organizations", table([
          { h: "Name", w: "24%", f: o => `<b>${H(o.name)}</b><span class="sub mono">${H(String(o.id).slice(0, 22))}</span>` },
          { h: "Plan", f: o => pill(o.plan_type) },
          { h: "Subscription", f: o => pill(o.subscription_status) },
          { h: "Created", f: o => `<span style="font-size:11px;color:var(--ink3)">${H(DAY(o.created_at))}</span>` },
          { h: "", w: "1%", f: o => `<div class="row tight">
            ${actBtn("Use", "orgUse", { cls: "btn xs", data: { id: o.id } })}
            ${actBtn("Detail", "orgUsage", { cls: "btn xs ghost", data: { id: o.id } })}
            ${actBtn("Members", "orgMembers", { cls: "btn xs ghost", data: { id: o.id } })}
            ${actBtn("Archive", "orgArchive", { cls: "btn xs danger", data: { id: o.id } })}</div>` },
        ], O, { max: "420px", empty: "No organizations" }), {
          icon: I.building, flush: true, act: actBtn("New organization", "orgNew", { cls: "btn sm pri", icon: I.plus }) }), "/organizations")}
        <div class="col">
          ${bind(adminOrgs, (d) => card("Admin org view", table([
            { h: "Org", f: o => `<b class="m">${H(String(o.id || o.name).slice(0, 20))}</b>` },
            { h: "Assets", num: true, f: o => NUM(o.asset_count ?? 0) },
          ], rows(d, "orgs"), { max: "220px", empty: "No admin org records" }), { icon: I.shield, flush: true }), "/admin/orgs")}
          ${card("Bulk operations", `<div class="col">
            ${actBtn("Bulk onboard", "bulkOnboard", { cls: "btn sm block", icon: I.plus })}
            ${actBtn("Invite to org", "orgInvite", { cls: "btn sm block" })}
            ${actBtn("Rate limits", "orgLimits", { cls: "btn sm block" })}
            ${actBtn("Org policy", "orgPolicy", { cls: "btn sm block" })}
          </div>`, { icon: I.layers })}
        </div>
      </div>
      <div style="height:14px"></div><div id="orgOut"></div>
    </div>

    <div data-pane="ad" data-key="audit" hidden>
      ${card("", table([
        { h: "When", f: a => `<span class="m">${H(DATE(a.created_at || a.timestamp))}</span><span class="sub">${H(AGO(a.created_at || a.timestamp))}</span>` },
        { h: "Actor", f: a => `<b>${H(a.actor_id || "—")}</b><span class="sub">${H(a.actor_role || "")}</span>` },
        { h: "Action", f: a => `<span class="m">${H(a.action)}</span>` },
        { h: "Resource", f: a => `<span class="m">${H(a.resource_type || "—")}</span><span class="sub mono">${H(String(a.resource_id || "").slice(0, 22))}</span>` },
        { h: "Decision", f: a => pill(a.decision) },
        { h: "Chain", f: a => a.prev_hash ? `<span class="mono" style="font-size:9.5px;color:var(--ink3)">${H(String(a.prev_hash).slice(0, 12))}…</span>` : "—" },
      ], AL, { max: "600px", empty: "No audit entries" }), {
        flush: true, lift: false,
        act: `<a class="btn sm" href="${H(S.base)}/audit/logs/export.csv" target="_blank" rel="noopener">${I.dl}Export CSV</a>` })}
    </div>

    <div data-pane="ad" data-key="plat" hidden>
      ${platOff ? `<div class="banner warn" style="margin-bottom:14px">${I.lock}<div><b>Platform admin endpoints are unavailable</b>
        <span class="bx">These need <span class="mono">MORROW_PLATFORM_ADMIN_KEY</span> set on the server <b>and</b> the matching
        key supplied here — they are gated by their own <span class="mono">x-platform-key</span> header rather than your user
        identity. ${S.platKey ? "A key is currently set in this browser; the server rejected it or has none configured."
          : "No key is set in this browser."}</span>
        <div class="row" style="margin-top:10px">${actBtn(S.platKey ? "Change operator key" : "Enter operator key", "platKey", { cls: "btn sm pri", icon: I.key })}</div>
        </div></div>` : `<div class="banner ok" style="margin-bottom:14px">${I.check}<div>
        <b>Platform operator access active</b><span class="bx">Requests carry your
        <span class="mono">x-platform-key</span>.</span>
        <div class="row" style="margin-top:10px">${actBtn("Change operator key", "platKey", { cls: "btn xs" })}</div></div></div>`}
      <div class="g g3">
        ${["health", "metrics", "readiness", "customers", "incidents", "abuse", "logins", "admin-events", "autopatches", "observability", "go-live-gate", "security-truth", "rls-plan", "admin-mode", "retention/policy"]
          .map(p => `<div class="card lift"><div class="cardBody tight">
            <div class="spread"><b style="font-size:12.5px">${H(TITLE(p.replace("/", " ")))}</b>
            ${actBtn("Fetch", "platGet", { cls: "btn xs", data: { p } })}</div>
            <div class="mono" style="font-size:10px;color:var(--ink3);margin-top:3px">/platform/${H(p)}</div></div></div>`).join("")}
      </div>
      <div style="height:14px"></div><div id="platOut"></div>
    </div>

    <div data-pane="ad" data-key="health" hidden>
      <div class="g g2">
        ${bind(health, (d) => {
          /* /health/full returns checks as an array of probes; /health returns a flat map. */
          const probes = Array.isArray(d.checks)
            ? d.checks.map(c => ({ name: c.name, status: c.status, detail: c.detail || "" }))
            : Object.entries(d.checks || {}).filter(([k]) => k !== "security_warnings")
                .map(([k, v]) => ({ name: k, status: Array.isArray(v) ? `${v.length} items` : String(v), detail: "" }));
          const bad = probes.filter(p => TONE(p.status) !== "ok");
          return card("Deep health check", `
          <div class="banner ${TONE(d.status) || "info"}">${TONE(d.status) === "ok" ? I.check : I.alert}
            <div><b>${H(TITLE(d.status || "unknown"))}</b><span class="bx">${NUM(d.services_ok ?? probes.filter(p => TONE(p.status) === "ok").length)} healthy${
              d.services_warn ? ` · ${NUM(d.services_warn)} warning` : ""}${bad.length ? ` · ${bad.map(p => H(p.name)).join(", ")}` : ""}${
              d.elapsed_ms != null ? ` · probed in ${NUM(d.elapsed_ms)} ms` : ""}</span></div></div>
          <div style="margin-top:14px">${table([
            { h: "Probe", f: p => `<b class="m">${H(p.name)}</b>` },
            { h: "Status", f: p => pill(p.status) },
            { h: "Detail", f: p => p.detail ? `<span style="font-size:11.5px">${H(p.detail)}</span>` : "—" },
          ], probes, { max: "300px", empty: "No probe data returned" })}</div>
          <div class="row" style="margin-top:14px">
            <a class="btn sm" href="${H(S.base)}/health/deep" target="_blank" rel="noopener">Deep</a>
            <a class="btn sm" href="${H(S.base)}/health/full" target="_blank" rel="noopener">Full</a>
            <a class="btn sm" href="${H(S.base)}/status" target="_blank" rel="noopener">Status</a>
            <a class="btn sm" href="${H(S.base)}/metrics" target="_blank" rel="noopener">Metrics</a>
          </div>`, { icon: I.activity });
        }, "/health/full")}
        ${bind(e2e, (d) => card("End-to-end readiness", autoKV(d, { limit: 30 }), { icon: I.check,
          sub: "Can the platform complete a full scan-to-remediation cycle?",
          act: `<a class="btn xs" href="${H(S.base)}/readiness/e2e/export" target="_blank" rel="noopener">Export</a>` }), "/readiness/e2e")}
      </div>
      <div style="height:14px"></div>
      ${card("Diagnostics", `<div class="g g4">
        ${[["Sandbox profile", "/validation/sandbox-profile"], ["Work feed", "/work/remediation-feed"], ["Security truth bundle", "/security-truth/policy-bundle"],
           ["ZK standards", "/zk-compliance/standards"],
           /* org-scoped: only offered once the server has told us which org we're in */
           ...(orgId ? [["Flight recorder", `/org/${orgId}/flight-recorder`]] : []),
           ["Metric trends", "/metrics/trends"], ["Compliance gate", "/api/v1/compliance/gate"], ["Deep health", "/health/deep"]]
          .map(([l, p]) => actBtn(l, "rawGet", { cls: "btn sm block", data: { p } })).join("")}
      </div>
      <div id="diagOut" style="margin-top:14px"></div>`, { icon: I.terminal })}
    </div>

    <div data-pane="ad" data-key="data" hidden>
      <div class="g g2">
        ${bind(rls, (d) => card("Postgres row-level security plan", `<pre class="out" style="--pmax:400px">${H(
          typeof d === "string" ? d : JSON.stringify(d, null, 2))}</pre>`, {
          icon: I.lock, sub: "Tenant isolation enforced at the database layer" }), "/admin/postgres-rls/plan")}
        ${card("Tenant isolation", `
          <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 14px">
            Verify that no query can read across organization boundaries — the core multi-tenancy guarantee.</p>
          <div class="col">
            ${actBtn("Verify tenant isolation", "isoVerify", { cls: "btn sm pri block", icon: I.shield })}
            ${actBtn("Run retention policy", "retRun", { cls: "btn sm block" })}
            ${actBtn("Retention policy config", "platGet", { cls: "btn sm ghost block", data: { p: "retention/policy" } })}
          </div>
          <div id="isoOut" style="margin-top:14px"></div>`, { icon: I.shield })}
      </div>
    </div>

    <div data-pane="ad" data-key="support" hidden>
      <div id="supportAccessPane">${skel(3, 30)}</div>
    </div>

    <div data-pane="ad" data-key="wall" hidden>
      <div id="wallLinks"></div>
    </div>`;
  ACTIONS.invLoad();
  ACTIONS.supportAccessLoad();
  if (window.wallLinksMount) wallLinksMount($("#wallLinks"));  /* wall-links.js: display links for wall mode */
  navBadge("admin", (S.warns || []).length || "");
};
/* ---- Vendor support access: the customer's own control over "view as customer", and its history. ---- */
ACTIONS.supportAccessLoad = async () => {
  const pane = $("#supportAccessPane"); if (!pane) return;
  const [setting, history, ctx] = await all(["/org/support-access", "/org/support-access/history", "/auth/context"]);
  const isAdmin = ctx.ok && ctx.data.actor_role === "admin" && !SUPPORT.active;
  const on = setting.ok ? setting.data.allowed !== false : true;
  const items = history.ok ? rows(history.data) : [];
  const dur = (s) => s == null ? "—" : s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
  pane.innerHTML = `<div class="g g-2-1 alignTop">
    ${card("Vendor support sessions", history.ok ? table([
      { h: "Started", f: x => `<span class="m">${H(DATE(x.started_at))}</span><span class="sub">${H(AGO(x.started_at))}</span>` },
      { h: "Vendor support", f: x => `<b>${H(x.operator || "—")}</b>${x.ticket_ref ? `<span class="sub mono">ticket ${H(x.ticket_ref)}</span>` : ""}` },
      { h: "Reason", f: x => `${H(x.reason || "—")}${x.break_glass ? ` <span class="pill bad">break-glass</span>` : ""}` },
      { h: "Duration", f: x => x.duration_seconds != null ? H(dur(x.duration_seconds)) : x.status === "active" ? `<span class="pill warn">in progress</span>` : `${H(x.minutes || "—")} min limit` },
      { h: "Ended", f: x => x.status === "revoked" ? `<span class="pill">ended early</span>` : x.status === "expired" ? `<span class="pill">time limit</span>` : pill(x.status) },
      { h: "Pages viewed", f: x => {
        const reqs = Array.isArray(x.requests) ? x.requests : [];
        if (!reqs.length) return `<span class="sub">none</span>`;
        return `<details class="supportPages"><summary>${NUM(x.requests_total ?? reqs.length)} request${(x.requests_total ?? reqs.length) === 1 ? "" : "s"}</summary>
          <ol style="margin:6px 0 0;padding-left:18px;max-height:220px;overflow:auto">${reqs.map(r => `<li><span class="m">${H(DATE(r.at))}</span> <span class="mono">${H(r.path)}</span></li>`).join("")}</ol>
          ${x.requests_truncated ? `<span class="sub">First ${NUM(reqs.length)} shown</span>` : ""}</details>`;
      } },
    ], items, { max: "420px", empty: "Vendor support has never viewed this workspace." }) : errBox(history.err, "/org/support-access/history"), {
      icon: I.users, flush: true, sub: "Every time vendor support viewed your workspace, read-only, with the reason they gave and every page they requested",
      act: actBtn("Refresh", "supportAccessLoad", { cls: "btn xs ghost" }) })}
    ${card("Allow vendor support access", `
      <p style="font-size:12.5px;color:var(--ink2);line-height:1.55;margin:0 0 12px">
        When on, vendor support can open a <b>read-only</b> view of this workspace for up to 60 minutes, with a stated reason.
        Secrets, vault credentials, exports and settings stay blocked, and every session is listed here.
        When off, support cannot open a session. Platform owners cannot override customer consent.</p>
      ${setting.ok ? `<div class="banner ${on ? "ok" : "warn"}">${on ? I.check : I.lock}<div><b>Vendor support access is ${on ? "allowed" : "turned off"}</b>
        ${setting.data.updated_at ? `<span class="bx">Changed ${H(AGO(setting.data.updated_at))}${setting.data.updated_by ? ` by ${H(setting.data.updated_by)}` : ""}</span>` : `<span class="bx">Default setting</span>`}</div></div>
      <div class="row" style="margin-top:12px">${isAdmin
        ? `<button class="btn sm ${on ? "danger" : "pri"}" type="button" data-act="supportAccessToggle" data-on="${on ? "0" : "1"}" role="switch" aria-checked="${on}">${on ? "Turn off vendor support access" : "Allow vendor support access"}</button>`
        : `<span class="pill">Only organization admins can change this</span>`}</div>` : errBox(setting.err, "/org/support-access")}`, { icon: I.lock })}
  </div>`;
  wire(pane);
};
ACTIONS.supportAccessToggle = async (b) => {
  const allowed = b.dataset.on === "1";
  await api("/org/support-access", { method: "PUT", body: { allowed, reason: allowed ? "Allowed from the console" : "Turned off from the console" } });
  ok(allowed ? "Vendor support can request read-only access again." : "Vendor support access is off. Any session in progress was ended.", "Support access updated");
  await ACTIONS.supportAccessLoad();
};
/* ---- Launch readiness: evaluated from what the server actually reports, not a static list. ---- */
function chkRow(state, title, detail) {
  const ic = state === "ok" ? I.check : state === "warn" ? I.alert : I.x;
  return `<div class="chk-row"><span class="chk-ico chk-${state}">${ic}</span>
    <div class="grow"><b>${H(title)}</b><div class="cd">${detail}</div></div></div>`;
}
function readinessPanel(C, cfg, health, e2e, plat) {
  const warns = S.warns || [];
  const hv = health.ok ? health.data : null;
  const probes = Array.isArray(hv?.checks) ? hv.checks : [];
  const failing = probes.filter(p => TONE(p.status) !== "ok");
  const platOff = plat.ok === false || /disabled/i.test(JSON.stringify(plat.data || ""));
  const w = (re) => warns.find(x => re.test(x));

  const authModeWarn = w(/MORROW_AUTH_MODE=headers/i);
  const roleWarn     = w(/MORROW_DEFAULT_ROLE=admin/i);
  const sentryWarn   = w(/SENTRY_DSN/i);
  const hs256Warn    = w(/HS256/i);
  const corsWarn     = w(/CORS/i);
  const redisWarn    = w(/BROKER_URL|redis/i);

  const items = [
    authModeWarn
      ? chkRow("bad", "Authentication mode",
          `Running in <code>headers</code> mode: any caller can choose their own role. Set <code>MORROW_AUTH_MODE=jwt</code> and <code>MORROW_AUTH_REQUIRED=1</code>.`)
      : chkRow("ok", "Authentication mode",
          `<code>${H(C.auth_mode || cfg.mode || "jwt")}</code>${cfg.required ? " and required" : ""}.`),
    roleWarn
      ? chkRow("bad", "Default role for anonymous requests",
          `<code>MORROW_DEFAULT_ROLE=admin</code> — unauthenticated requests inherit admin. Set it to <code>viewer</code>.`)
      : chkRow("ok", "Default role", "Anonymous requests do not inherit admin."),
    hs256Warn
      ? chkRow("warn", "JWT signing algorithm",
          `HS256 is a shared secret. Production expects RS256 with a JWKS URL — see <code>MORROW_AUTH_JWT_ALGORITHMS</code>.`)
      : chkRow("ok", "JWT signing algorithm", `Accepted: <code>${H((cfg.mode === "jwt" ? "configured" : "n/a"))}</code>.`),
    corsWarn
      ? chkRow("bad", "CORS", `Wildcard CORS is set. Restrict <code>MORROW_CORS_ORIGINS</code> to approved domains.`)
      : chkRow("ok", "CORS", "No wildcard origin configured."),
    sentryWarn
      ? chkRow("warn", "Error reporting", `<code>SENTRY_DSN</code> is unset, so runtime exceptions are not reported anywhere.`)
      : chkRow("ok", "Error reporting", "Sentry DSN configured."),
    redisWarn
      ? chkRow("warn", "Broker credentials", `The Celery broker URL has no password. Set <code>REDIS_PASSWORD</code> and include it in the URL.`)
      : chkRow("ok", "Task broker", "Broker URL configured with credentials, or not in use."),
    failing.length
      ? chkRow("warn", `Subsystem probes (${NUM(failing.length)} not OK)`,
          failing.map(p => `<code>${H(p.name)}</code>`).join(" ") + (failing.some(p => p.detail) ? `<br>${H(failing.find(p => p.detail).detail)}` : ""))
      : chkRow("ok", "Subsystem probes", `${NUM(probes.length || 0)} checks reporting healthy.`),
    platOff
      ? chkRow("warn", "Platform admin endpoints",
          `Disabled. Set <code>MORROW_PLATFORM_ADMIN_KEY</code> to enable customer management, incidents and autopatch review.`)
      : chkRow("ok", "Platform admin endpoints", "Enabled."),
    e2e.ok
      ? chkRow("ok", "End-to-end readiness", "The scan-to-remediation cycle reports reachable.")
      : chkRow("warn", "End-to-end readiness", `<code>/readiness/e2e</code> unavailable: ${H(String(e2e.err || "").slice(0, 90))}`),
  ];
  const bad = (items.join("").match(/chk-bad/g) || []).length;
  const warn = (items.join("").match(/chk-warn/g) || []).length;
  const okc = (items.join("").match(/chk-ok/g) || []).length;

  return `<div class="g g4" style="margin-bottom:14px">
      ${kpi("Blocking", NUM(bad), { icon: I.x, tone: "var(--bad)", sub: bad ? "must fix before launch" : "none" })}
      ${kpi("Advisories", NUM(warn), { icon: I.alert, tone: "var(--warn)", sub: "recommended before launch" })}
      ${kpi("Passing", NUM(okc), { icon: I.check, tone: "var(--ok)" })}
      ${kpi("Verdict", bad ? "Not ready" : warn ? "Ready with caveats" : "Launch ready",
        { icon: I.flag, tone: bad ? "var(--bad)" : warn ? "var(--warn)" : "var(--ok)" })}
    </div>
    ${bad ? `<div class="banner bad" style="margin-bottom:14px">${I.alert}<div>
      <b>${NUM(bad)} blocking issue${bad === 1 ? "" : "s"} for a public deployment</b>
      <span class="bx">These let an unauthenticated caller act as an administrator. Fix them before
      exposing this server to a network you do not control.</span></div></div>` : ""}
    ${card("Pre-launch checklist", items.join(""), {
      icon: I.shield, sub: "Derived from this server's own /health advisories and probes",
      act: actBtn("Re-check", "retry", { cls: "btn xs ghost" }) })}
    <div style="height:14px"></div>
    <div class="g g2">
      ${card("Recommended production environment", `<pre class="out" style="--pmax:320px">${H(
`MORROW_ENVIRONMENT=production
MORROW_AUTH_MODE=jwt
MORROW_AUTH_REQUIRED=1
MORROW_DEFAULT_ROLE=viewer
MORROW_AUTH_JWT_ALGORITHMS=RS256
MORROW_AUTH_JWT_ISSUER=https://your-idp/
MORROW_AUTH_JWT_AUDIENCE=morrow
MORROW_AUTH_JWT_JWKS_URL=https://your-idp/.well-known/jwks.json
MORROW_ADMIN_PASSWORD=<strong unique value>
MORROW_VAULT_MASTER_KEY=<Fernet key>
MORROW_PLATFORM_ADMIN_KEY=<random value>
MORROW_CORS_ORIGINS=https://console.example.com
DATABASE_URL=postgresql://...
CELERY_BROKER_URL=redis://:PASSWORD@host:6379/0
SENTRY_DSN=https://...`)}</pre>`,
        { icon: I.terminal, sub: "The server refuses to boot in production without most of these",
          act: `<button class="btn xs" data-copy="MORROW_ENVIRONMENT=production">Copy first line</button>` })}
      ${card("Server advisories", warns.length
        ? `<div class="stack">${warns.map(x => `<div class="banner warn" style="font-size:11.5px;padding:9px 11px">${I.alert}
            <div><span class="bx">${H(x)}</span></div></div>`).join("")}</div>`
        : `<div class="banner ok">${I.check}<div><b>No advisories</b><span class="bx">This server reports no security warnings.</span></div></div>`,
        { icon: I.alert, sub: "Verbatim from GET /health" })}
    </div>`;
}

const adOut = (sel, r, path, title, icon = I.terminal) => {
  const box = $(sel); if (!box) return;
  box.innerHTML = bind(r, (d) => card(title, (isObj(d) ? autoKV(d, { limit: 34 }) + `<div style="height:12px"></div>` : "")
    + `<pre class="out" style="--pmax:400px">${H(typeof d === "string" ? d : JSON.stringify(d, null, 2))}</pre>`,
    { icon, sub: path, act: `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy</button>` }), path);
  wire(box);
};
ACTIONS.platKey = () => modal("Platform operator key", `
  <div class="col">
    <div class="banner info">${I.info}<div><b>Separate from your user identity</b>
      <span class="bx"><span class="mono">/platform/*</span> endpoints manage the whole deployment
      (customers, incidents, abuse, autopatches) and are gated by
      <span class="mono">MORROW_PLATFORM_ADMIN_KEY</span> on the server, sent as
      <span class="mono">x-platform-key</span>. Being an org admin is not sufficient.</span></div></div>
    <div class="field"><label for="pkVal">Operator key</label>
      <input class="inp mono" id="pkVal" type="password" autocomplete="off" data-autofocus value="${H(S.platKey)}" placeholder="Platform credential for this tab" spellcheck="false"></div>
  </div>`,
  `${S.platKey ? `<button class="btn danger" data-act="platKeyClear" type="button">Clear</button>` : ""}
   <span style="flex:1"></span>
   <button class="btn" data-close type="button">Cancel</button>
   <button class="btn pri" data-act="platKeySave" type="button">Save</button>`);
ACTIONS.platKeySave = async () => {
  S.platKey = $("#pkVal").value.trim(); saveAuth();
  await verifyOperator();
  $("#overlay").innerHTML = "";
  ok(S.platKey ? "Platform operator key saved for this tab" : "Platform operator key cleared");
  retry();
};
ACTIONS.platKeyClear = async () => {
  S.platKey = ""; saveAuth();
  await verifyOperator();
  $("#overlay").innerHTML = ""; ok("Platform operator key cleared"); retry();
};
ACTIONS.platGet = async (b) => adOut("#platOut", await safe(`/platform/${b.dataset.p}`), `/platform/${b.dataset.p}`, TITLE(b.dataset.p.replace("/", " ")), I.shield);
ACTIONS.rawGet  = async (b) => adOut("#diagOut", await safe(b.dataset.p), b.dataset.p, TITLE(b.dataset.p.replace(/\//g, " ")), I.terminal);
ACTIONS.authGet = async (b) => adOut("#identOut", await safe(`/auth/${b.dataset.p}`), `/auth/${b.dataset.p}`, TITLE(b.dataset.p.replace("/", " ")), I.lock);
/** An account with a display name only (email optional), set up by the person with a passkey from a
    single-use link the admin hands over. Nothing is emailed. */
ACTIONS.userSetup = () => modal("Set up an account", `<div class="col">
  <p style="margin:0;font-size:12.5px;color:var(--ink2);line-height:1.6">You get a link to give to the person. They open it and create a passkey; they never need a password, and an email is optional.</p>
  <div class="field"><label for="usName">Name</label><input class="inp" id="usName" maxlength="200" placeholder="Alice Martin"></div>
  <div class="field"><label for="usEmail">Email <span style="color:var(--ink3);font-weight:400">(optional)</span></label><input class="inp" id="usEmail" type="email" placeholder="alice@acme.com"></div>
  <div class="field"><label for="usRole">Role</label>
    <select class="inp" id="usRole">${ROLES.map(r => `<option value="${r}">${TITLE(r)}</option>`).join("")}</select></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="userSetupGo" type="button">Create setup link</button>`);
ACTIONS.userSetupGo = async () => {
  const r = await safe("/auth/accounts", { method: "POST", body: {
    full_name: $("#usName").value, email: $("#usEmail").value, role: $("#usRole").value } });
  if (!r.ok) return err(r.err);
  const days = Math.round((r.data.expires_in || 0) / 86400);
  modal("Setup link", `<div class="col">
    <p style="margin:0;line-height:1.6">Give this link to <b>${H(r.data.user?.full_name || "the person")}</b>. It works once${days ? ` and expires in ${days} day${days === 1 ? "" : "s"}` : ""}. Anyone who has it can set up this account, so send it privately.</p>
    <input class="inp mono" readonly value="${H(r.data.setup_link)}" data-select>
  </div>`, `<button class="btn" data-copy="${H(r.data.setup_link)}" type="button">Copy link</button><span style="flex:1"></span><button class="btn pri" data-close type="button">Done</button>`);
  retry();
};
/** A single-use invite link into this organization (POST /auth/invite-links). Nothing is emailed: the
    admin hands it over. Whoever opens it creates a passkey and joins as a viewer. Open links are
    listed below it and can be revoked. */
const inviteLinkRows = (links) => links.length ? `<div class="col" style="gap:6px">${links.map(l => `<div class="row tight" style="justify-content:space-between;font-size:12px">
    <span class="mono">${H(l.id)}</span><span style="color:var(--ink3)">expires ${H(new Date(l.expires_at * 1000).toLocaleDateString())}</span>
    ${actBtn("Revoke", "inviteLinkRevoke", { cls: "btn xs danger", data: { id: l.id } })}</div>`).join("")}</div>`
  : `<span style="font-size:12px;color:var(--ink3)">No other open invite links.</span>`;
ACTIONS.inviteLink = async () => {
  const r = await safe("/auth/invite-links", { method: "POST", body: {} });
  if (!r.ok) return err(r.err);
  const open = await safe("/auth/invite-links");
  const others = (open.ok ? open.data.invite_links || [] : []).filter(l => l.id !== r.data.id);
  const days = Math.round((r.data.expires_in || 0) / 86400);
  modal("Invite link", `<div class="col">
    <p style="margin:0;line-height:1.6">Give this link to the person who should join. It works once${days ? ` and expires in ${days} day${days === 1 ? "" : "s"}` : ""}. They create a passkey when they open it and join as a <b>viewer</b>; change their role here afterwards. Morrow sends nothing, so send it privately.</p>
    <input class="inp mono" readonly value="${H(r.data.invite_link)}" data-select>
    <b style="font-size:12px;margin-top:6px">Other open invite links</b>
    <div id="inviteLinkList">${inviteLinkRows(others)}</div>
  </div>`, `<button class="btn" data-copy="${H(r.data.invite_link)}" type="button">Copy link</button><span style="flex:1"></span><button class="btn pri" data-close type="button">Done</button>`);
};
ACTIONS.inviteLinkRevoke = async (b) => {
  const r = await safe(`/auth/invite-links/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
  if (!r.ok) return err(r.err);
  const list = $("#inviteLinkList");
  if (list) list.innerHTML = inviteLinkRows(r.data.invite_links || []);
  ok("Invite link revoked");
};
/** A member lost every passkey and recovery code: a single-use recovery link to hand over. */
ACTIONS.userRecover = async (b) => {
  const r = await safe(`/auth/accounts/${encodeURIComponent(b.dataset.id)}/recovery-link`, { method: "POST", body: {} });
  if (!r.ok) return err(r.err);
  const mins = Math.round((r.data.expires_in || 0) / 60);
  modal("Recovery link", `<div class="col">
    <p style="margin:0;line-height:1.6">Give this link to <b>${H(b.dataset.name || r.data.user?.full_name || "the person")}</b>, and only after you've checked it's really them. It works once${mins ? ` and expires in ${mins} minutes` : ""}: they create a new passkey, and every other session of the account is signed out. Morrow sends nothing.</p>
    <input class="inp mono" readonly value="${H(r.data.recovery_link)}" data-select>
  </div>`, `<button class="btn" data-copy="${H(r.data.recovery_link)}" type="button">Copy link</button><span style="flex:1"></span><button class="btn pri" data-close type="button">Done</button>`);
};
ACTIONS.userNew = () => modal("Register a user", `<div class="col">
  <div class="field"><label for="unEmail">Email</label><input class="inp" id="unEmail" type="email" placeholder="alice@acme.com"></div>
  <div class="field"><label for="unPass">Password</label><input class="inp" id="unPass" type="password"></div>
  <div class="field"><label for="unRole">Role</label>
    <select class="inp" id="unRole">${ROLES.map(r => `<option value="${r}">${TITLE(r)}</option>`).join("")}</select></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="userNewGo" type="button">Register</button>`);
ACTIONS.userNewGo = async () => {
  const r = await safe("/auth/register", { method: "POST", body: {
    email: $("#unEmail").value, password: $("#unPass").value, role: $("#unRole").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("User registered"); retry();
};
/** What the caller can't do to this member, each with its one-line reason ("" when they can).
 *  Mirrors services/member_policy.py; the server still decides and refuses the rest. */
function memberLimits(u, owner, me) {
  const isMe = !!me && u.id === me, isOwner = !!owner && u.id === owner, iOwn = !!owner && me === owner;
  const admin = isOwner || ["admin", "owner", "org_admin", "platform_admin"].includes(String(u.role || "").toLowerCase());
  const active = !(u.is_active === false || u.active === false);
  return {
    role: isMe ? "You can't change your own role." + (iOwn ? " Make another admin the owner first." : "")
      : isOwner ? "The owner keeps the admin role."
      : owner && !iOwn && admin ? "Only the organization's owner can change an admin's role." : "",
    off: isOwner ? "The owner can't be deactivated." + (iOwn ? " Make another admin the owner first." : "")
      : owner && !iOwn && admin ? "Only the organization's owner can deactivate an admin." : "",
    recover: isMe ? "Use one of your recovery codes."
      : admin && !iOwn ? "Only the organization's owner can make a recovery link for an admin." : "",
    owner: !(iOwn && !isMe && active && String(u.role || "").toLowerCase() === "admin") ? "not offered" : "",
  };
}
function ownerNote(owner, me) {
  if (!owner) return "No owner is recorded for this organization: admins manage each other, nobody changes their own role, and Morrow support can record an owner.";
  if (me === owner) return "You own this organization. Only you change or remove admins. To step down, make another admin the owner first.";
  return "Only the organization's owner changes or removes admins. You manage members who aren't admins.";
}
const offBtn = (label, why, cls = "btn xs") => `<button class="${cls}" type="button" disabled title="${H(why)}" aria-label="${H(label + ": " + why)}">${H(label)}</button>`;
ACTIONS.userOwner = (b) => modal("Make owner", `<div class="col">
  <p style="margin:0;line-height:1.6">Make <b>${H(b.dataset.name || "this admin")}</b> the owner of this organization? They will decide who is an admin, and you will stay an admin they can manage. Only they can hand it back. If you signed in a while ago, Morrow asks you to sign in again first.</p>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="userOwnerGo" data-id="${H(b.dataset.id)}" type="button">Make owner</button>`);
ACTIONS.userOwnerGo = async (b) => {
  const r = await safe("/auth/organization/owner/transfer", { method: "POST", body: { user_id: b.dataset.id } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Ownership transferred"); retry();
};
ACTIONS.userRole = (b) => modal("Change user role", `
  <div class="field"><label for="urRole">New role</label>
    <select class="inp" id="urRole">${ROLES.filter(r => b.dataset.admin || r !== "admin").map(r => `<option value="${r}">${TITLE(r)}</option>`).join("")}</select></div>
  ${b.dataset.admin ? "" : `<p class="sub" style="margin:8px 0 0;font-size:11.5px">Only the organization's owner can make someone an admin.</p>`}`,
  `<button class="btn" data-close type="button">Cancel</button>
   <button class="btn pri" data-act="userRoleGo" data-id="${H(b.dataset.id)}" type="button">Update role</button>`);
ACTIONS.userRoleGo = async (b) => {
  const r = await safe(`/auth/users/${encodeURIComponent(b.dataset.id)}/role`, { method: "PUT", body: { role: $("#urRole").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Role updated"); retry();
};
ACTIONS.userOff = async (b) => {
  const r = await safe(`/auth/users/${encodeURIComponent(b.dataset.id)}/deactivate`, { method: "POST", body: {} });
  r.ok ? (ok("User deactivated"), retry()) : err(r.err);
};
ACTIONS.orgNew = () => modal("New organization", `<div class="col">
  <div class="field"><label for="onName">Name</label><input class="inp" id="onName" placeholder="Acme Corporation"></div>
  <div class="field"><label for="onPlan">Plan</label>
    <select class="inp" id="onPlan">${["starter", "growth", "enterprise"].map(p => `<option value="${p}">${TITLE(p)}</option>`).join("")}</select></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="orgNewGo" type="button">Create</button>`);
ACTIONS.orgNewGo = async () => {
  const r = await safe("/organizations", { method: "POST", body: { name: $("#onName").value, plan_type: $("#onPlan").value } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Organization created"); await loadOrgs(); retry();
};
ACTIONS.orgUse = async (b) => {
  S.org = b.dataset.id; LS.set("pq_org", S.org);
  ok("Active organization switched"); await loadOrgs(); retry();
};
ACTIONS.orgMembers = async (b) => {
  const id = b.dataset.id;
  const r = await safe(`/organizations/${encodeURIComponent(id)}/members`);
  drawer("Organization members", id, bind(r, (d) => table([
    { h: "User", f: m => `<b>${H(m.email || m.user_id)}</b>` },
    { h: "Role", f: m => pill(m.role) },
    { h: "", w: "1%", f: m => actBtn("Remove", "memDel", { cls: "btn xs danger", data: { org: id, uid: m.user_id } }) },
  ], rows(d, "members"), { empty: "No members" }), `/organizations/${id}/members`));
};
ACTIONS.memDel = async (b) => {
  const r = await safe(`/organizations/${encodeURIComponent(b.dataset.org)}/members/${encodeURIComponent(b.dataset.uid)}`, { method: "DELETE" });
  r.ok ? (ok("Member removed"), $("#overlay").innerHTML = "") : err(r.err);
};
ACTIONS.orgArchive = async (b) => {
  const r = await safe(`/organizations/${encodeURIComponent(b.dataset.id)}/archive`, { method: "POST", body: {} });
  r.ok ? (ok("Organization archived"), retry()) : err(r.err);
};
ACTIONS.orgInvite = () => modal("Invite to organization", `<div class="col">
  <div class="field"><label for="oiOrg">Organization ID</label><input class="inp mono" id="oiOrg" value="${H(S.org)}"></div>
  <div class="field"><label for="oiEmail">Email</label><input class="inp" id="oiEmail" type="email"></div>
  <div class="field"><label for="oiRole">Role</label>
    <select class="inp" id="oiRole">${[["viewer", "Viewer"], ["analyst", "Analyst (operator)"], ["org_admin", "Organization admin"]].map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="orgInviteGo" type="button">Create invite</button>`);
ACTIONS.orgInviteGo = async () => {
  const org = $("#oiOrg").value.trim();
  const r = await safe(`/admin/orgs/${encodeURIComponent(org)}/invite`, { method: "POST",
    body: { org_id: org, email: $("#oiEmail").value.trim(), role: $("#oiRole").value, invited_by: S.actor || "console-admin" } });
  if (!r.ok) return err(r.err);
  if (r.data?.ok === false) return err(r.data.error || "The invitation was not created");
  const link = r.data?.invite_link || "";
  modal("Invitation created", `<div class="col">
    <p style="margin:0">Send this link to <b>${H(r.data?.email || "")}</b> over a trusted channel. It works once, expires ${H(r.data?.expires_at || "")}, and is shown only now.</p>
    <div class="field"><label for="oiLink">Invite link</label><input class="inp mono" id="oiLink" readonly value="${H(link)}"></div>
  </div>`, `<button class="btn" data-close type="button">Done</button><button class="btn pri" data-copy="${H(link)}" type="button">Copy invite link</button>`);
  wire($("#overlay"));
};
ACTIONS.orgLimits = () => modal("Rate limits", `<div class="col">
  <div class="field"><label for="olOrg">Organization ID</label><input class="inp mono" id="olOrg" value="${H(S.org)}"></div>
  <div class="field"><label for="olRpm">Requests per minute</label><input class="inp" id="olRpm" type="number" value="600"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="orgLimitsGo" type="button">Apply</button>`);
ACTIONS.orgLimitsGo = async () => {
  const r = await safe(`/admin/orgs/${encodeURIComponent($("#olOrg").value)}/rate-limits`, { method: "POST",
    body: { requests_per_minute: Number($("#olRpm").value) } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Rate limits applied");
};
ACTIONS.orgPolicy = async () => {
  const r = await safe(`/org/${encodeURIComponent(S.org)}/policy`);
  modal("Organization policy", `<div class="field"><label for="opBody">Policy (JSON)</label>
    <textarea class="inp" id="opBody" style="min-height:240px">${H(JSON.stringify(r.ok ? r.data : {}, null, 2))}</textarea></div>`,
    `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="orgPolicyGo" type="button">Save policy</button>`);
};
ACTIONS.orgPolicyGo = async () => {
  let body; try { body = JSON.parse($("#opBody").value); } catch { return err("Not valid JSON"); }
  const r = await safe(`/org/${encodeURIComponent(S.org)}/policy`, { method: "PUT", body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Organization policy saved");
};
ACTIONS.bulkOnboard = () => modal("Bulk onboard organizations", `
  <div class="field"><label for="boBody">Organizations (JSON array)</label>
    <textarea class="inp" id="boBody" style="min-height:200px" placeholder='[{"name":"Acme","plan_type":"enterprise"}]'></textarea></div>`,
  `<button class="btn" data-close type="button">Cancel</button><button class="btn pri" data-act="bulkOnboardGo" type="button">Onboard</button>`);
ACTIONS.bulkOnboardGo = async () => {
  let body; try { body = JSON.parse($("#boBody").value); } catch { return err("Not valid JSON"); }
  const r = await safe("/enterprise/bulk-onboard", { method: "POST", body: Array.isArray(body) ? { organizations: body } : body });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Bulk onboarding submitted"); retry();
};
ACTIONS.invLoad = async () => {
  const box = $("#invList"); if (!box) return;
  const org = S.ctx?.organization_id || S.org;
  if (!org) { box.innerHTML = emptyBox("No active organization.", I.building); return; }
  const r = await safe(`/admin/orgs/${encodeURIComponent(org)}/invitations`);
  box.innerHTML = bind(r, (d) => {
    const list = rows(d, "invitations", "invites");
    return list.length ? table([
      { h: "Email", f: x => `<b>${H(x.email || x.invitee_email || "—")}</b>` },
      { h: "Role", f: x => pill(x.role) },
      { h: "Status", f: x => pill(x.status || (x.accepted_at ? "accepted" : "pending")) },
      { h: "Sent", f: x => `<span style="font-size:11px;color:var(--ink3)">${H(AGO(x.created_at))}</span>` },
      { h: "Invite ID", f: x => `<span class="mono" style="font-size:11px">${H(x.invite_id || "—")}</span>` },
    ], list, { max: "380px" }) : emptyBox("No outstanding invitations for this organization.", I.inbox, "No invitations");
  }, "/admin/orgs/{org}/invitations");
  wire(box);
};
ACTIONS.acceptInvite = async () => {
  const box = $("#acOut");
  const raw = $("#acTok").value.trim();
  const tok = (/[#&?]token=([A-Za-z0-9_-]+)/.exec(raw) || [null, raw])[1];   // a pasted invite link works too
  if (!tok) return err("Paste an invitation token");
  const r = await safe("/admin/accept-invite", { method: "POST", body: { token: tok } });
  box.innerHTML = bind(r, (d) => `<div class="banner ok">${I.check}<div><b>Invitation accepted</b>
    <span class="bx">${H(JSON.stringify(d).slice(0, 160))}</span></div></div>`, "/admin/accept-invite");
  if (r.ok) { ok("Invitation accepted"); await loadOrgs(); }
  wire(box);
};
ACTIONS.orgUsage = async (b) => {
  const id = b.dataset.id;
  const [usage, limits, users] = await all([
    `/admin/orgs/${encodeURIComponent(id)}/usage`,
    `/admin/orgs/${encodeURIComponent(id)}/rate-limits`,
    `/admin/orgs/${encodeURIComponent(id)}/users`,
  ]);
  drawer("Organization detail", id, `
    ${bind(usage, (d) => card("Usage", autoKV(d, { limit: 24 }), { icon: I.chart, lift: false }), "usage")}
    <div style="height:14px"></div>
    ${bind(limits, (d) => card("Rate limits", autoKV(d, { limit: 16 }), { icon: I.gauge, lift: false,
      act: actBtn("Edit", "orgLimits", { cls: "btn xs" }) }), "rate-limits")}
    <div style="height:14px"></div>
    ${bind(users, (d) => card("Members", table([
      { h: "User", f: u => `<b>${H(u.email || u.user_id || u.id)}</b>` },
      { h: "Role", f: u => pill(u.role) },
      { h: "Status", f: u => pill(u.status || (u.is_active === false ? "inactive" : "active")) },
    ], rows(d, "users", "members"), { max: "300px", empty: "No members" }), { icon: I.users, flush: true, lift: false }), "users")}
    <div style="height:14px"></div>
    ${card("Export", `<div class="col">
      <a class="btn sm block" href="${H(S.base)}/organizations/${encodeURIComponent(id)}/export" target="_blank" rel="noopener">${I.dl}Export organization data (JSON)</a>
    </div>`, { icon: I.dl, lift: false })}`);
};
ACTIONS.isoVerify = async () => adOut("#isoOut", await safe("/platform/tenant-isolation/verify", { method: "POST", body: {} }), "/platform/tenant-isolation/verify", "Isolation verification", I.shield);
ACTIONS.retRun    = async () => adOut("#isoOut", await safe("/platform/retention/run", { method: "POST", body: {} }), "/platform/retention/run", "Retention run", I.file);

/* ==========================================================================
   VIEW: API EXPLORER — reach every route
   ========================================================================== */
const CATALOG = [
  ["Core", ["/health", "/health/deep", "/health/full", "/healthz", "/status", "/metrics/trends", "/", "/auth/context", "/auth/config", "/auth/memberships", "/auth/users"]],
  ["Scans & assets", ["/scans", "/assets", "/baselines", "/collections", "/repositories", "/tags", "/search?q=example", "/scan-schedules", "/schedules"]],
  ["Inventory & CBOM", ["/cbom", "/cbom.csv", "/cbom/webhook/setup", "/cbom/webhook/ingests", "/sbom/imports", "/crypto-inventory", "/security-graph", "/timeline/data"]],
  ["Quantum Airlock", ["/airlock/architecture", "/airlock/enterprise-readiness", "/airlock/policy", "/airlock/agent-package", "/airlock/evidence", "/airlock/flight-recorder", "/airlock/flight-recorder/submit", "/airlock/change-simulator", "/airlock/remediation-pr-factory", "/trust-passport", "/trust-passport/share", "/privacy-cbom/fingerprint", "/remediation/proof-package", "/firmware/proof", "/compliance-ledger/credential", "/crypto-kill-switch/policy", "/runtime-handshake/proof", "/vendor-trust/passport", "/sovereign-copilot/redaction-policy", "/sovereign-copilot/redact"]],
  ["Autonomous Mesh", ["/autonomous-mesh/blueprint", "/autonomous-mesh/capability-truth", "/autonomous-mesh/ebpf-package", "/binary/entropy-hunt", "/autonomous-mesh/contagion/multi-hop", "/q-intel/dynamic-countdown", "/autopilot/multi-variant-pr", "/autopilot/canary-traffic-shift", "/hardware/hsm-virtualization", "/hardware/hsm-collector-package", "/hardware/crypto-bridge/collector-package", "/hardware/crypto-drift/observations", "/hardware/crypto-drift/enforce", "/crypto-anomaly/detect", "/crypto-anomaly/siem-package", "/zk-compliance/continuous-proof", "/insurance/underwriting-export", "/insurance/proof-of-agility", "/insurance/proof-of-agility/verify"]],
  ["Quantum risk", ["/hndl/dashboard", "/hndl/timeline", "/hndl-canaries", "/qday/countdown", "/qday-forecast", "/qday-forecast/milestones", "/qday-forecast/threat-actors", "/q-intel/feed", "/q-intel/model", "/dark-matter/map", "/quantum-sim/graph", "/contagion/graph", "/blast-radius/graph", "/blast-radius/custom-edges", "/blast-radius/export"]],
  ["Remediation", ["/remediations", "/remediation-feed", "/fix-next", "/migration-tasks", "/migration-velocity", "/playbooks", "/playbooks/progress/assets", "/autopilot/tasks", "/pq-codegen/targets", "/hybrid-cert/libraries", "/remediations/branches/cleanup/status", "/validation/sandbox-profile", "/work/remediation-feed"]],
  ["Governance", ["/policies", "/policies/active", "/policies/templates", "/policies/results/history", "/compliance/frameworks", "/compliance/export.csv", "/compliance-mapping", "/compliance-mapping/frameworks", "/evidence/frameworks", "/regulatory/frameworks", "/regulatory/filings", "/maturity/domains", "/maturity/assessments", "/security-intents", "/security-intents/stored", "/security-intents/bundle", "/security-truth/policy-bundle", "/governance/certificates", "/governance/shadow-it"]],
  ["Board & analytics", ["/executive-dashboard", "/board-risk", "/board-risk/weather", "/board-risk/leaderboard", "/board-risk/regulatory", "/crypto-agility", "/crypto-mesh", "/crypto-mesh/profiles", "/peer-benchmark", "/peer-benchmark/sectors", "/roi-calculator/sectors", "/roi-calculator/effort-catalog", "/actuarial/individual", "/observatory/dashboard", "/qtisn/dashboard", "/qtisn/history", "/qtisn/membership", "/canaries", "/canaries/dashboard", "/canaries/tiers", "/badge/token"]],
  ["Scanners", ["/sast/rules", "/dep-scan/signatures", "/binary/scans", "/mobile-iot/scans", "/mobile-iot/stats", "/dev/findings", "/dev/stats", "/dev/teams", "/dev/requests"]],
  ["Operations", ["/drift/status", "/drift/events", "/drift-prevention/plan", "/sla/status", "/sla/config", "/sla/breaches", "/telemetry/stats", "/telemetry/kpis", "/telemetry/events", "/notifications/config", "/notifications/log", "/push/subscriptions", "/push/webhooks", "/push/log", "/kms/history", "/digest/config", "/digest/snapshots", "/tickets", "/tickets/config"]],
  ["Integrations", ["/integrations/settings", "/integrations/github/pr-events", "/integrations/github/status-publishes", "/integrations/github-app/status", "/integrations/github-app/installations", "/integrations/cloudflare/status", "/integrations/cloudflare/zones", "/integrations/cloudflare/summary", "/integrations/cloudflare/policy", "/integrations/cloudflare/policy-preview", "/integrations/cloudflare/enforcement", "/integrations/cloudflare/audit", "/integrations/cloudflare/my-ip", "/integrations/slack/settings", "/integrations/jira/template", "/integrations/webhooks", "/integrations/webhooks/failures", "/integrations/webhook-events", "/integrations/rules", "/integrations/findings", "/integrations/secret-backend", "/webhooks", "/cicd-gate/scans", "/cicd-gate/generate-yaml", "/cicd-gate/generate-script", "/vault/credentials"]],
  ["Third party", ["/vendor-assessments", "/vendor-scorecard", "/vendor-attestations/invites", "/providers/capabilities", "/zk-compliance/proofs", "/zk-compliance/standards"]],
  ["Knowledge", ["/kb/articles", "/kb/search?q=kyber", "/fips-pq/report"]],
  ["Admin & platform", ["/organizations", "/admin/orgs", "/admin/platform", "/admin/audit-log", "/admin/postgres-rls/plan", "/audit/logs", "/audit/logs/export.csv", "/auth/access-policy", "/platform/health", "/platform/metrics", "/platform/readiness", "/platform/customers", "/platform/incidents", "/platform/abuse", "/platform/traffic/summary", "/platform/traffic/events", "/platform/traffic/export.ndjson", "/platform/traffic/otel", "/platform/state/coverage", "/platform/state/migrate", "/platform/logins", "/platform/admin-events", "/platform/admin-mode", "/platform/autopatches", "/platform/observability", "/platform/go-live-gate", "/platform/security-truth", "/platform/rls-plan", "/platform/retention/policy", "/readiness/e2e", "/readiness/e2e/export", "/org/compliance-report", "/org/quantum-readiness-report.html"]],
];
/* ==========================================================================
   VIEW: GUIDE — embedded tutorial. What each screen does, how to use it, why.
   ========================================================================== */
const GUIDE = [
  { g: "Getting started", items: [
    { id: "start", n: "First run in 5 steps", i: I.play, body: `
      <p>Nothing here needs configuration to try. The fastest path from an empty console to a real
      finding is:</p>
      <div class="stepList">
        <div class="stepItem"><div>Open <b>TLS Scanner</b>. Leave execution mode on <b>Auto</b> — it
          uses the durable worker queue when one is running and falls back to scanning in-process
          when it is not, so it works either way.</div></div>
        <div class="stepItem"><div>Put one or more of your hostnames in the target box (<code>your-company.com</code>
          or <code>api.your-company.com:8443</code>), or press <b>Use my inventory</b>, then press
          <b>Start scan</b>.</div></div>
        <div class="stepItem"><div>When it finishes, read the <b>Posture</b> tab. Each row is one
          endpoint: its risk, TLS version, public-key algorithm, quantum risk score and whether it
          is harvest-now-decrypt-later exposed. Press <b>Detail</b> on any row for the full
          certificate chain, findings and migration plan.</div></div>
        <div class="stepItem"><div>Press <b>Set baseline</b>. From now on every rescan is diffed
          against this snapshot, so <b>Operations › Drift</b> can tell you when something changes
          without a ticket.</div></div>
        <div class="stepItem"><div>Go to <b>Remediation</b> and press <b>Suggest remediations</b>.
          That turns findings into a prioritized fix queue, and — if GitHub is connected — into
          pull requests.</div></div>
      </div>
      <p style="margin-top:14px">Everything else in this console reads from that same scan data.
      An empty inventory is why a panel might say "no data" rather than being broken.</p>` },
    { id: "concepts", n: "The five ideas behind it", i: I.atom, body: `
      <p>The whole product rests on a small number of ideas. Understanding them makes every screen
      obvious.</p>
      <ul>
        <li><b>Q-Day</b> — the date a quantum computer can break RSA and elliptic-curve
          cryptography. Nobody knows it; it is a probability distribution, which is why you see a
          range rather than a date.</li>
        <li><b>Harvest now, decrypt later (HNDL)</b> — an adversary records your encrypted traffic
          today and decrypts it after Q-Day. This is why data with a long confidentiality lifetime
          is <em>already</em> at risk, even though nothing is broken yet.</li>
        <li><b>Cryptographic inventory (CBOM)</b> — you cannot migrate what you cannot see. A CBOM
          is a bill of materials for cryptography rather than for software packages.</li>
        <li><b>Crypto-agility</b> — how fast you could change algorithm if you had to. A system that
          takes eighteen months to swap a cipher has a problem no matter which cipher it uses. The
          <b>CryptoFlex score</b> measures this from your own scans, remediations and tooling; it is
          never compared against a sector or industry average, because the platform holds no other
          organization's posture. Until you have scanned something it reads "not enough data yet".</li>
        <li><b>Hybrid key exchange</b> — combining a classical algorithm with a post-quantum one, so
          the connection is safe if <em>either</em> holds. It is the standard migration path,
          because it does not require trusting the new algorithm alone.</li>
      </ul>` },
    { id: "nav", n: "Getting around", i: I.grid, body: `
      <p>The sidebar is grouped by what you are trying to do: <b>Command</b> (see what you have),
      <b>Quantum Risk</b> (understand exposure), <b>Enterprise Airlock</b> (the minimum-access
      onboarding guides), <b>Act</b> (fix it), <b>Assure</b> (prove it), <b>System</b> (run it) and
      <b>Help</b> (this guide).</p>
      <ul>
        <li><b>Ctrl K</b> (or <b>/</b>) opens the command palette. Type to jump to any screen or run an
          action, including <b>Open CipherLens</b>.</li>
        <li><b>R</b> refreshes the current screen when you are not typing in a field.</li>
        <li>Tab groups are keyboard navigable: arrow keys, <code>Home</code>, <code>End</code>.</li>
        <li>The badge on a sidebar item is a live count: open findings, alerts, pending items.</li>
        <li>The top bar holds <b>CipherLens</b> (the assistant), the API health dot, refresh, feedback
          and the theme switch. The hamburger collapses the sidebar.</li>
        <li>Nothing on screen moves on its own: no animated background and no looping effects. The
          only motion is a loading indicator while data is on its way.</li>
      </ul>` },
    { id: "reading-charts", n: "Reading charts", i: I.chart, body: `
      <p><b>What it is:</b> the console's charts are flat bars, rings, gauges, radar shapes, the risk
      map and the HNDL timelines, drawn from the same figures the page lists beside them.</p>
      <ul>
        <li><b>Hover</b> over a bar, slice or point to see its exact value.</li>
        <li>A chart with fewer than two data points is not drawn; the panel says what data is missing instead.</li>
      </ul>
      <p><b>Model badges.</b> A small badge next to a figure tells you where it comes from:</p>
      <ul>
        <li><b>Model</b>: computed from stated assumptions. A scenario, not a measurement from your
          environment.</li>
        <li><b>Reference data</b>: curated guidance or public facts, such as regulatory dates, correct as of
          the date shown.</li>
        <li><b>Seed data</b>: starter records shipped with the product, not your own data.</li>
      </ul>
      <p>Hover over or focus the badge to read its summary, the month it is current as of ("As of"), its
      sources and its assumptions. If a figure cannot be sourced, the console says it is not available
      rather than showing an invented number.</p>` },
    { id: "ask-cipherlens", n: "Ask CipherLens", i: I.zap, body: `
      <p><b>What it is:</b> an assistant that answers questions about your workspace: what blocks
      go-live, what to fix first, how to explain your position to a board.</p>
      <div class="stepList">
        <div class="stepItem"><div>Press <b>CipherLens</b> in the top bar, pick <b>Open CipherLens</b> in
          the command palette, or press an <b>Ask CipherLens</b> button on a screen. Those buttons start
          with a question already filled in.</div></div>
        <div class="stepItem"><div>Pick a starter prompt (<b>Go-live blockers</b>, <b>Next best fix</b>,
          <b>Differentiation pitch</b>, <b>7-day launch plan</b>) or type your own, then press
          <b>Send</b>.</div></div>
        <div class="stepItem"><div>When an answer is based on workspace data, open <b>Evidence</b> under
          it to see what it used.</div></div>
      </div>
      <p><b>Which model answered.</b> Every answer carries a line underneath naming the provider and
      model that produced it, or saying that the built-in rules answered and no model was called. That
      line comes from the code that made the call, not from the configuration, so it cannot claim a
      model that did not reply.</p>
      <p><b>Any model provider.</b> The assistant is provider-agnostic: Anthropic, OpenAI, Azure OpenAI,
      Google Gemini, any OpenAI-compatible endpoint (Groq, OpenRouter, Together, vLLM, LM Studio,
      llama.cpp), a local Ollama, or an operator's own adapter. The operator picks one with
      <code>MORROW_LLM_PROVIDER</code>; with none of those variables set, the server keeps its original
      behaviour: Claude when <code>ANTHROPIC_API_KEY</code> is present, otherwise OpenAI with
      <code>OPENAI_API_KEY</code>, otherwise the built-in rules. Your organization can supply its own
      provider and key under <b>Data Control &gt; Model provider</b>, and prove it works with <b>Send a
      test prompt</b>. The same page lists exactly what reaches a model and what never does.</p>
      <p><b>When tools are not available.</b> Some providers do not support tool calling. The assistant
      then answers from stored evidence without live tools and says so, rather than failing.</p>
      <p><b>Good to know:</b> the assistant runs on the server. With no provider configured, or when
      the provider is unreachable, CipherLens still answers with built-in guidance (status summary,
      quantum-safety basics, where to go next) and adds a small note under the answer saying why. An
      operator can turn model calls off entirely with <code>MORROW_LLM_DISABLED=1</code>, which no
      organization setting can override. Treat answers as advice: check them against the screens they
      refer to. Full configuration reference: <code>docs/AI_PROVIDERS.md</code>.</p>` },
    { id: "notices", n: "Notices and maintenance", i: I.alert, body: `
      <p><b>What it is:</b> messages from the team that runs this platform, shown as banners under the
      top bar. The console checks for new ones every minute.</p>
      <ul>
        <li><b>Info</b> and <b>warning</b> notices have a <b>×</b> button. Dismissing one hides it in this
          browser. If the notice is edited later, it appears again.</li>
        <li><b>Critical</b> notices cannot be dismissed. Read them: they usually mean something affects
          your work right now.</li>
        <li><b>Maintenance in progress</b> appears while the platform is in maintenance mode, with the
          expected end time when one was given. It cannot be dismissed.</li>
      </ul>
      <p><b>During maintenance</b> you can still sign in and read data. Anything that changes data
      (starting a scan, saving, deleting) is refused with the maintenance message until the team
      turns maintenance off. The expected end time is a guide, not a promise: try again later.</p>` },
    { id: "enterprise-ready", n: "Enterprise-ready launch path", i: I.shield, body: `
      <p><b>What it is:</b> the exact path from a first local evaluation to a controlled enterprise pilot. The
      workflow runs locally, but external go-live requires production
      identity, storage, isolation, observability and legal approval.</p>
      <div class="stepList">
        <div class="stepItem"><div>Open <b>Administration - Launch readiness</b>. Resolve every
          blocking item before any buyer traffic reaches the server.</div></div>
        <div class="stepItem"><div>Open the public <b>Enterprise Admin</b> page at
          <code>/enterprise-admin</code>. It explains what the vendor admin layer owns. It deliberately
          does not link to the private operator console, whose address your deployment team
          publishes behind SSO or a VPN.</div></div>
        <div class="stepItem"><div>Generate <code>.env.prod</code> with
          <code>scripts/new-prod-env.ps1</code>, then replace the values only you can provide:
          domain, JWT issuer/JWKS, managed Postgres, managed Redis, Sentry, admin email and legal
          contacts.</div></div>
        <div class="stepItem"><div>Run
          <code>scripts/market-ready-check.ps1 -EnvFile .env.prod -BaseUrl https://YOUR-DOMAIN</code>
          against staging or production and archive the JSON/Markdown report.</div></div>
        <div class="stepItem"><div>Only claim "production ready" when the target environment passes
          the go-live gate, Airlock signature smoke, browser smoke, backup/restore drill and RLS
          verification.</div></div>
      </div>` },
  ]},
  { g: "Command", items: [
    { id: "g-overview", n: "Overview", i: I.grid, body: `
      <p><b>What it is:</b> the one screen to open first, and the one to show a leadership team.</p>
      <p><b>What it shows, top to bottom:</b></p>
      <ul>
        <li>Shortcuts to <b>Start a TLS scan</b> and <b>Open Quantum Airlock</b>, and a row of headline
          counts: inventory, open remediations, modelled exposure and more.</li>
        <li>A live panel tagged <b>live · latest scan</b> that replays the most recent completed scan
          against your inventory.</li>
        <li><b>Your risk landscape</b>: the risk map and evidence panels. They refresh every 20 seconds
          while the page is open, and pause when the tab is hidden.</li>
        <li><b>Move the work forward</b>: next best actions and a timeline of recent evidence.</li>
        <li>Three folded sections you open when you need them: <b>Models &amp; executive perspective</b>
          (model Q-Day, maturity, modelled board score, modelled HNDL exposure, nearest deadline, board
          risk weather, CryptoFlex agility score, migration velocity, executive story mode),
          <b>Platform capabilities</b> and <b>Operating runway</b>.</li>
      </ul>
      <p><b>How to read it:</b> counts such as inventory and open remediations are observed. Anything
      labelled "model" or "modeled" is a forecast; most of those live in <b>Models &amp; executive
      perspective</b>. The model Q-Day is an estimate, not a deadline. If a source cannot be read, its
      figure shows as "—" with a note such as "Inventory source unavailable", never as zero.</p>
      <p><b>On a new workspace</b> the scored tiles — <b>Crypto-agility</b>, <b>Modeled board score</b>,
      migration progress — read "—" and "Not enough data yet", not a number. Nothing here is computed
      from an empty estate: a workspace with no scanned asset is unmeasured, not low-scoring. Each
      panel names the minimum it needs (usually one scanned asset) and links to the screen that
      produces it. Run a TLS scan and the scores appear on the next load.</p>
      <p><b>Use it when</b> you want a status answer in ten seconds, or you are preparing a board
      update. Every panel links to the screen that explains it.</p>` },
    { id: "g-scans", n: "TLS Scanner", i: I.radar, body: `
      <p><b>What it is:</b> the primary way data enters the platform. It connects to a host, performs
      a TLS handshake, and records everything it can observe.</p>
      <p><b>What it finds:</b> protocol versions, cipher suites and weak ciphers, the full
      certificate chain, expiry, public-key algorithm and size, signature algorithm, OCSP stapling,
      SAN entries, forward secrecy — then derives quantum risk, HNDL exposure and a migration plan.</p>
      <p><b>Execution modes:</b></p>
      <ul>
        <li><b>Auto</b> (recommended) — try the durable queue, fall back to in-process.</li>
        <li><b>Queued worker</b> — requires Redis and a Celery worker. Survives an API restart.</li>
        <li><b>Direct</b> — runs inside the API process. Simple, but not restart-safe.</li>
      </ul>
      <p><b>Targets:</b> the target box starts empty. Type one host per line, or press <b>Use my
      inventory</b> to fill it from your asset inventory. A scan takes up to 500 targets. On a local
      development server only, <b>Seed local sample</b> adds a tagged sample asset for trying things out;
      it does not appear on staging or production servers.</p>
      <p><b>Tabs:</b> Posture (one row per endpoint) · Findings (rule hits with remediation) ·
      Certificates · TLS support matrix · post-quantum guidance · Baseline diff · Migration plan · Raw JSON.</p>
      <p><b>Baselines:</b> press <b>Set baseline</b> after a scan you consider correct. Later scans
      diff against it, which is what turns drift detection on.</p>` },
    { id: "g-assets", n: "Asset Inventory", i: I.server, body: `
      <p><b>What it is:</b> the registry of every cryptographic asset, plus the business context the
      scanner cannot discover on its own.</p>
      <p><b>Why the metadata matters:</b> owner, environment, criticality and
      <b>data lifetime</b> are what make the risk models meaningful. HNDL exposure is
      literally a function of confidentiality lifetime — an asset with no lifetime recorded
      cannot be modelled. Set it on your important assets first.</p>
      <p><b>How to use it:</b> filter with the search box, press <b>Edit</b> to set ownership, or
      <b>Import CSV</b> for bulk load. <b>Collections</b> group assets so you can scan them
      together; <b>Repositories</b> links assets to source control.</p>` },
    { id: "g-cbom", n: "CBOM / SBOM", i: I.layers, body: `
      <p><b>What it is:</b> your cryptographic bill of materials in CycloneDX format — the
      machine-readable answer to "what cryptography do you run?"</p>
      <p><b>How to use it:</b> download JSON or CSV for auditors and customers, ingest a CBOM from
      another tool, or import an SBOM to inherit dependency data. The <b>Quantum</b> column marks
      each component post-quantum or Classical.</p>
      <p><b>Use it when</b> a customer security questionnaire asks for a cryptographic inventory.
      This is the artifact to send.</p>` },
  ]},
  { g: "Quantum Risk", items: [
    { id: "g-hndl", n: "HNDL Exposure", i: I.hourglass, body: `
      <p><b>What it is:</b> the screen that converts "quantum is scary" into a dollar figure you can
      put in a budget request.</p>
      <p><b>How the model works:</b> exposure = data value × P(broken by Q-Day) × criticality
      multiplier × harvest-window factor. Press <b>Why</b> on any row to see the exact arithmetic for
      that asset — no black box. The Q-Day year used here comes from the console's own quantum model;
      the expert estimate Morrow quotes elsewhere, with its sources, is on the quantum threat board.</p>
      <p><b>What you see:</b></p>
      <ul>
        <li><b>Risk tiers</b>: a ring showing how many assets are critical, high, medium or low.</li>
        <li><b>Exposure by algorithm class</b>: bars per algorithm (RSA-2048, ECC P-256 and so on); the
          largest is in amber.</li>
        <li><b>Priority queue</b>: every modelled asset, ordered by dollar exposure, with tier, algorithm,
          chance of being broken, data category and how long traffic has already been recorded.</li>
        <li><b>Exposure by year</b>: columns for each year. A translucent wall marked
          <b>MODEL Q-DAY</b> splits them: amber columns are "captured, still sealed", red columns are
          "readable after model Q-Day".</li>
        <li><b>Chance each algorithm is broken</b>: one probability ribbon per algorithm, cut by the same
          Q-Day wall. The legend gives the year each reaches a 50% chance.</li>
        <li><b>Keys exposed to collection</b>: keys actually observed on your public endpoints. It does
          not name or guess which adversary is collecting them.</li>
        <li><b>Quantum threat model</b>: the inputs behind P(broken), including the best published
          hardware milestone.</li>
        <li><b>Canary tokens</b>: decoy secrets that reveal if harvested traffic is ever decrypted.</li>
      </ul>
      <p>Charts can be turned and inspected (see <b>Reading charts</b>), and each modelled panel carries a
      badge listing its sources and assumptions.</p>
      <p><b>How to use it:</b> work the priority queue top-down; it is already ordered by modelled
      exposure.</p>
      <p><b>If it says nothing:</b> add data-lifetime and criticality metadata in Asset Inventory —
      the model has nothing to work with otherwise.</p>` },
    { id: "g-qday", n: "Quantum threat board", i: I.clock, body: `
      <p><b>What it is:</b> the public page at <a href="/threat">/threat</a> that shows how close a
      quantum computer able to break RSA is, and why Morrow says the year it does. It replaced the
      Q-Day Forecast screen; the old address forwards there.</p>
      <p><b>What it shows:</b> one headline estimate from a cited expert survey, then three sections:
      the machines (physical and logical qubits over time), the attack cost (published estimates of
      what breaking RSA-2048 and 256-bit elliptic curves would take) and the deadlines governments
      have set. Every number links its primary source and quote; vendor figures are labelled as claims.</p>
      <p><b>Where the numbers come from:</b> one reviewed, versioned dataset in git. Nothing is scraped;
      the estimate changes only when that file is edited. The risk sentence, the harvest clock and the
      public grade read their year from it.</p>` },
    { id: "g-graph", n: "Blast Radius", i: I.network, body: `
      <p><b>What it is:</b> the relationship map. Cryptographic risk is rarely isolated — one
      certificate authority can underpin hundreds of services.</p>
      <p><b>Three views:</b> <b>Security graph</b> (assets, repositories, remediations),
      <b>Certificate blast radius</b> (what breaks if a CA fails), <b>CA contagion</b> (how a single
      CA compromise spreads across organizations).</p>
      <p><b>How to use it:</b> use <b>Simulate</b> to compromise a node and see what falls over.
      Node size reflects risk score; hover for detail. Add <b>custom edges</b> to model dependencies
      the scanner cannot observe.</p>` },
    { id: "g-canaries", n: "Canaries & QTISN", i: I.bird, body: `
      <p><b>What it is:</b> an early-warning system. A cryptographic canary is a deliberately weak
      key that should never be breakable — if it trips, that capability now exists.</p>
      <p><b>Tripwire ladder:</b> five tiers, Alpha, Beta, Gamma, Delta and Omega (the control tier).
      Each card shows the algorithm, and whether it is <b>Not deployed</b>, <b>Armed</b> or
      <b>Tripped</b>. Select a tier for its detail and its "If it trips" playbook, because the correct response differs by
      tier.</p>
      <p><b>QTISN</b> (quantum threat intelligence sharing network) records canary signals. On this
      server it covers <b>this deployment</b>: the organizations hosted here, not an outside network of
      other companies. <b>Network status</b> shows the threat level and signals in the last 24 hours and
      7 days, <b>Your membership</b> shows how your organization is registered, and <b>Emit a signal</b>
      (<b>Broadcast signal</b>) records a trip. The status panel carries a badge explaining its scope.</p>
      <p><b>How to use it:</b> deploy a tier, then let it sit. Silence is the expected state. If the
      Omega banner ever appears, follow your emergency response runbook.</p>` },
  ]},
  { g: "Act", items: [
    { id: "g-remediation", n: "Remediation", i: I.wrench, body: `
      <p><b>What it is:</b> where findings become changes.</p>
      <p><b>Tabs:</b> <b>Fix queue</b> (lifecycle from proposed to merged) · <b>Next best fix</b>
      (highest-leverage actions) · <b>Migration tasks</b> (owners and due dates) ·
      <b>Playbooks</b> (step-by-step per stack) · <b>Autopilot</b> (proposes changes and opens PRs) ·
      <b>Code generation</b> (hybrid-crypto snippets and hybrid certificates) · <b>Activity feed</b>.</p>
      <p><b>Lifecycle:</b> suggest → approve → validate → create PR → merged. Each step is audited,
      and validation runs in a sandbox before anything reaches a pull request.</p>
      <p><b>Start with</b> Next best fix. It is ordered by risk reduction per unit of effort.</p>` },
    { id: "g-scanners", n: "Deep Scanners", i: I.bug, body: `
      <p><b>What it is:</b> everything beyond TLS. Classical cryptography hides in source code,
      dependencies, binaries, mobile apps and infrastructure definitions.</p>
      <p><b>Scanners:</b> <b>SAST</b> (hardcoded keys, weak primitives) · <b>Secrets</b> (long-lived
      keys in AWS/Azure/Vault/env) · <b>Dependencies</b> (packages with no post-quantum path) ·
      <b>Binaries</b> (embedded certs and linked crypto libraries) · <b>Mobile/IoT</b> (pinned certs
      in APKs and firmware) · <b>IaC</b> (weak TLS policies before deployment) ·
      <b>Developer portal</b> (route findings to the team that owns the code).</p>
      <p><b>Use IaC checks in CI</b> — catching a weak TLS policy in review is far cheaper than
      finding it in production.</p>` },
    { id: "g-signing", n: "Signing", i: I.lock, body: `
      <p><b>What it is:</b> post-quantum signatures for your releases and your website. You sign on
      your own machines with <code>morrow-sign</code>; each signature is ML-DSA-65 (FIPS 204) and
      Ed25519 together, and is valid only when both verify. Morrow never sees your private keys or
      your files.</p>
      <p><b>Steps:</b> verify your domain under Domains · <code>morrow-sign keygen --domain
      example.com</code> · <b>Register a key</b> with its <code>.morrow-pub.json</code> file ·
      optionally <b>Upload keys › Create</b> for your CI (it can only upload signatures) ·
      <code>morrow-sign sign FILE --upload</code> or <code>morrow-sign sign-site DIR --upload</code> ·
      put the badge next to your downloads. Visitors drop a file at <code>/verify/&lt;domain&gt;</code>
      and it is checked in their browser.</p>
      <p><b>Rotate</b> registers a new key and retires the old one: what it signed before stays valid.
      <b>Revoke</b> when a key may have leaked: from the time you name, only signatures already on
      Morrow's record stay valid. <b>Withdraw</b> takes back one signature. Nothing is deleted, and
      every key change is in the audit log. Details: docs/PQ_SIGNING.md.</p>` },
    { id: "g-operations", n: "Operations", i: I.activity, body: `
      <p><b>What it is:</b> the day-two screen. Posture decays unless something watches it.</p>
      <p><b>Tabs:</b> <b>Observatory</b> (continuous monitoring and alerts) · <b>Drift</b>
      (unauthorized crypto config changes) · <b>SLA</b> (remediation deadlines by severity) ·
      <b>Schedules</b> (recurring scans) · <b>Alerting</b> (PagerDuty, Teams, notifications) ·
      <b>Telemetry</b> · <b>KMS health</b>.</p>
      <p><b>Set this up once:</b> a nightly scan schedule, an SLA policy, and one alert destination.
      That converts the platform from something you visit into something that tells you.</p>` },
  ]},
  { g: "Assure", items: [
    { id: "g-governance", n: "Governance", i: I.scale, body: `
      <p><b>What it is:</b> turning intent into enforcement, and enforcement into evidence.</p>
      <p><b>Tabs:</b> <b>Policies</b> (minimum standards, evaluated against the estate) ·
      <b>Enforcement</b> (pre-merge decisions, circuit breaker, GitHub required checks) ·
      <b>Compliance</b> (control mapping per framework) · <b>Evidence</b> (auditor-ready packs) ·
      <b>Regulatory</b> (regimes with real deadlines and gap analysis) · <b>Maturity</b>
      (weighted 1–5 self-assessment) · <b>Security intents</b> (declarative posture) ·
      <b>Zero-knowledge proofs</b> (prove compliance without disclosing your inventory).</p>
      <p><b>The circuit breaker</b> halts all automation. Use it when something is wrong and you want
      changes to stop immediately.</p>` },
    { id: "g-board", n: "Board & ROI", i: I.briefcase, body: `
      <p><b>What it is:</b> the money screen — for funding conversations rather than engineering ones.</p>
      <p><b>Tabs:</b> <b>Risk score</b> (how the board risk score is built, component by component, plus
      regulatory exposure) · <b>ROI model</b> (enter your sector, asset count, revenue, engineers and
      migration window, then <b>Calculate ROI</b>; nothing is pre-filled) · <b>Peer benchmark</b> ·
      <b>Actuarial</b> (expected-loss models per asset or across the portfolio) · <b>Board pack</b>.</p>
      <p><b>Risk score:</b> the board risk score is computed only from your own assets, remediations
      and drift records. Until at least one asset is on record the tile reads "—" and
      <b>Not enough data yet</b>, and every component shows <b>not measured</b> with its weight still
      visible so you can see how the score would be built. A component with no evidence — validated
      execution before any remediation is tracked, day-2 governance before any drift event — is left
      out and the remaining weights are renormalized, rather than scored as a zero.</p>
      <p><b>Peer benchmark:</b> there is no peer comparison, and there will not be one until a real
      comparison data source exists. The platform receives no other organization's posture, so it
      publishes no percentile, quartile or sector average. The tab says <b>No peer data</b> and the
      <b>Peer benchmark</b> tile shows "—". The console does not generate a simulated peer group.</p>
      <p><b>Actuarial:</b> premiums and losses are an illustrative model built from stated planning
      assumptions, listed under <b>model basis</b> on the response. With no assets on record it
      models nothing and says so, rather than pricing a placeholder asset.</p>
      <p><b>Board pack</b> collects every artifact a board or auditor asks for: readiness report,
      compliance report, CBOM, audit log. The public <b>readiness badge</b> exposes only a score,
      never your inventory.</p>` },
    { id: "g-vendors", n: "Third Party", i: I.truck, body: `
      <p><b>What it is:</b> your suppliers' cryptography is part of your risk surface.</p>
      <p><b>What it does:</b> scores your vendors on post-quantum readiness, sends assessment questionnaires,
      collects signed attestations, and shows a provider capability matrix (what each CDN and cloud
      actually supports today — often the real constraint on your own migration).</p>
      <p><b>Where scores come from:</b> only your own assessments and attestations. The screen starts
      empty (<b>No vendor scores yet</b>); it does not ship with scores for named companies. Press
      <b>New assessment</b> to send a questionnaire, or <b>Invite vendor</b> on the <b>Attestations</b>
      tab to request a signed attestation.</p>
      <p><b>Tabs:</b> <b>Scorecards</b> (readiness split into post-quantum Ready, In Progress, Early Stage and Not
      Started, with averages per dimension; the weakest is in amber) · <b>Assessments</b> ·
      <b>Attestations</b> · <b>Provider capabilities</b>. Use <b>Compare vendors</b> to put scores side
      by side.</p>
      <p><b>Private proofs</b> let a vendor prove compliance without revealing their inventory.</p>` },
  ]},
  { g: "System", items: [
    { id: "g-integrations", n: "Integrations", i: I.plug, body: `
      <p><b>What it is:</b> how the platform reaches into your existing tooling.</p>
      <p><b>Available:</b> GitHub (token or App) for repository sync, PR review and status checks ·
      Cloudflare for edge TLS policy · Slack, Jira, ServiceNow, PagerDuty, Teams · outbound
      webhooks with routing rules · CI/CD gate config generation · findings ingest from other
      scanners · secret backends (Vault, AWS, Azure).</p>
      <p><b>Start with</b> the CI/CD gate and one alert destination. Those two change behaviour;
      the rest is convenience.</p>` },
    { id: "g-knowledge", n: "Knowledge", i: I.book, body: `
      <p><b>What it is:</b> federated search across your estate, plus reference material.</p>
      <p><b>What it has:</b> a knowledge base on post-quantum algorithms and migration, an assistant grounded
      in <em>your</em> data (ask "which assets are most exposed to HNDL?"), FIPS algorithm
      classification, and the provider capability matrix.</p>` },
    { id: "g-admin", n: "Administration", i: I.shield, body: `
      <p><b>What it is:</b> running the platform itself.</p>
      <p><b>Launch readiness</b> is the tab to check before exposing this server to a network you do
      not control. It evaluates the server's own advisories and tells you which are blocking.</p>
      <p><b>Other tabs:</b> Users &amp; access (create users, change roles, deactivate) ·
      Organizations (multi-tenancy, usage, rate limits) · Invitations (see <b>Joining through an
      invite</b>) · Audit trail (hash-chained, CSV exportable) · Support access (see <b>Vendor support
      access</b>) · Platform · Health ·
      Data &amp; isolation (verify no query crosses a tenant boundary).</p>
      <p><b>Roles:</b> <code>viewer</code> reads, <code>operator</code> runs scans and remediations,
      <code>admin</code> manages users and organizations.</p>` },
    { id: "g-api", n: "API Explorer", i: I.terminal, body: `
      <p><b>What it is:</b> direct access to the backend, so nothing in the product is unreachable
      from this console.</p>
      <p><b>How to use it:</b> pick an endpoint from the catalog or type any path, choose a method,
      add a JSON body, and send. Responses are rendered as a table when they are a list of records
      and as raw JSON always. Every request uses your current identity headers.</p>
      <p><b>Note:</b> the catalog is a curated shortlist, not the full route table — this server
      disables <code>/openapi.json</code>, so the console cannot enumerate routes at runtime.</p>` },
  ]},
  { g: "Account & plan", items: [
    { id: "g-invite", n: "Joining through an invite", i: I.inbox, body: `
      <p><b>What it is:</b> how a new colleague joins your organization. An invitation is a link that
      works once, expires, and can only be accepted by someone signed in with the invited email
      address.</p>
      <p><b>If you are an organization admin sending one:</b></p>
      <div class="stepList">
        <div class="stepItem"><div>Open <b>Administration › Invitations</b> and press <b>Invite</b>. Only
          organization admins can create invitations.</div></div>
        <div class="stepItem"><div>Check the <b>Organization ID</b>, enter the person's <b>Email</b>, pick a
          <b>Role</b> (<b>Viewer</b>, <b>Analyst (operator)</b> or <b>Organization admin</b>) and press
          <b>Create invite</b>.</div></div>
        <div class="stepItem"><div>The <b>Invitation created</b> window shows the invite link once, with its
          expiry. Press <b>Copy invite link</b> and send it over a channel you trust, such as your company
          chat or email. You cannot see the link again later.</div></div>
      </div>
      <p><b>If you received one:</b></p>
      <div class="stepList">
        <div class="stepItem"><div>Open the whole link. It ends in <code>#token=</code> followed by a long
          code. The page shows the organization, the role, the invited address (partly hidden) and when
          it expires.</div></div>
        <div class="stepItem"><div>Not signed in? Press <b>Sign in to accept</b>. You sign in to the console
          and come back to the invitation. This server has no self sign-up: if you have no account for the
          invited address, ask the person who invited you.</div></div>
        <div class="stepItem"><div>Press <b>Accept invitation</b>. The console opens with "You joined …".</div></div>
      </div>
      <details class="faq" open><summary>"You're signed in with a different email"</summary>
        <p>The invitation belongs to another address. Press <b>Sign out</b> and sign in with the invited
        address.</p></details>
      <details class="faq"><summary>"This invitation has expired", "already been used" or "was revoked"</summary>
        <p>Ask your administrator for a new invitation. Each link works once.</p></details>
      <details class="faq"><summary>"We couldn't find this invitation"</summary>
        <p>The link is probably incomplete. If your email split it across lines, copy the whole thing into
        the address bar.</p></details>
      <p><b>Why the link is safe to share once:</b> the code after <code>#</code> stays in your browser and
      is not sent to servers or other sites as part of the address. You can also paste the link into
      <b>Administration › Invitations › Accept an invitation</b>.</p>` },
        { id: "g-support-access", n: "Vendor support access", i: I.users, body: `
      <p><b>What it is:</b> with your permission, the vendor's support staff can open a <b>read-only</b>
      view of your workspace to help with a problem, for 5 to 60 minutes at a time, with a reason you can
      see. It is off by default; a customer admin can approve or revoke it at any time.</p>
      <p><b>What support can and cannot do:</b></p>
      <ul>
        <li>They see what a <b>viewer</b> in your organization sees: dashboards, assets, scans, risk views,
          remediation, policies and similar pages.</li>
        <li>They cannot change anything. Buttons that would change data are greyed out, and the server
          refuses changes anyway.</li>
        <li>They cannot see stored credentials or secrets, manage users or passwords, download exports or
          evidence bundles, or reach any other organization.</li>
      </ul>
      <p><b>What the support person sees:</b> a dark orange bar pinned to the top of the console reading
      <b>Support view · read-only</b>, with their name, the reason, a countdown ("ends in mm:ss") and an
      <b>End session</b> button. It cannot be dismissed.</p>
      <p><b>See every visit:</b> open <b>Administration › Support access</b>. <b>Vendor support
      sessions</b> lists when each visit started, who it was (and the ticket, if any), the reason, how long
      it lasted and whether it ended early or at the time limit. Emergency visits carry a red
      <b>break-glass</b> label. <b>Pages viewed</b> opens the full list of every page and data request the
      session made, with times, including requests the server refused. Only your organization's sessions
      are listed. The <b>Audit trail</b> tab also records when a session started, was opened, was revoked or
      expired, and the role-checked data support loaded, under an actor named <code>support:</code> followed
      by the session id.</p>
      <p><b>Turn it off (organization admins):</b></p>
      <div class="stepList">
        <div class="stepItem"><div>Open <b>Administration › Support access</b>.</div></div>
        <div class="stepItem"><div>In <b>Allow vendor support access</b>, press <b>Turn off vendor support
          access</b>. Any session in progress ends immediately.</div></div>
        <div class="stepItem"><div>To allow it again, press <b>Allow vendor support access</b>. The banner shows
          who changed the setting and when.</div></div>
      </div>
      <p>Other roles can see the setting but not change it, and support can never change it. While access is
      off, only a vendor platform owner can override it in an emergency ("break-glass"). That visit is
      recorded as high severity and appears in your list with the break-glass label.</p>` },
    { id: "g-rate-limits", n: "Rate limits", i: I.gauge, body: `
      <p><b>What it is:</b> your organization may have limits on how many API calls it makes per minute and
      how many scans it starts per hour. Limits protect the service for everyone, and one organization
      reaching its limit never slows down another.</p>
      <p><b>What you see when you reach one:</b> the request fails with HTTP <code>429 Too Many
      Requests</code> and a message such as "Organization API rate limit exceeded: … requests per minute …
      Retry after 12 s." or "Organization scan limit exceeded: … scans per hour …". In the console the
      panel shows that message.</p>
      <ul>
        <li><b>Wait the number of seconds given</b> in the message (the <code>Retry-After</code> header),
          then try again. The windows slide: the last 60 seconds for API calls, the last hour for
          scans.</li>
        <li><b>Scripts and integrations</b> can read <code>X-RateLimit-Limit</code> and
          <code>X-RateLimit-Remaining</code> on normal responses and slow down before reaching the limit.
          Retry after the <code>Retry-After</code> delay instead of retrying immediately.</li>
        <li>Signing in has its own separate limit, so a busy script does not lock people out of the
          console.</li>
        <li>Limits come from a limit set for your organization, or
          the platform default. If you regularly hit a limit for legitimate work, ask your account team;
          they can tell you which applies and change it.</li>
      </ul>` },
  ]},
  { g: "Reference", items: [
    { id: "g-auth", n: "Authentication & roles", i: I.lock, body: `
      <p>The console adapts to whatever the server advertises at <code>/auth/config</code> — it never
      offers a sign-in method the server does not support.</p>
      <ul>
        <li><b>headers mode</b> — identity comes from request headers. Convenient locally,
          <b>unsafe in production</b>: any caller can claim any role.</li>
        <li><b>jwt mode</b> — a bearer token carries identity. Set
          <code>MORROW_AUTH_REQUIRED=1</code> to reject unauthenticated requests.</li>
        <li><b>SAML / OIDC</b> — used when an external identity provider is configured.</li>
      </ul>
      <p>Expired access tokens are refreshed transparently once; if that fails you are returned to
      the sign-in screen. The identity chip in the header shows who the <em>server</em> thinks you
      are, which is the only opinion that matters.</p>` },
    { id: "g-trouble", n: "Troubleshooting", i: I.alert, body: `
      <details class="faq" open><summary>A panel says "Endpoint unavailable"</summary>
        <p>That feature is disabled or misconfigured server-side. The message includes the status and
        path. Common causes: <code>/platform/*</code> needs <code>MORROW_PLATFORM_ADMIN_KEY</code>;
        vault-backed features need <code>DATABASE_URL</code> (Postgres) and
        <code>MORROW_VAULT_MASTER_KEY</code>. Panels degrade individually and never take the screen down.</p></details>
      <details class="faq"><summary>"429 · Organization API rate limit exceeded" or "scan limit exceeded"</summary>
        <p>Your organization reached a limit. Wait the number of seconds in the message and try again. See
        <b>Rate limits</b>.</p></details>
      <details class="faq"><summary>Changes answer 503 with a maintenance message</summary>
        <p>The platform is in maintenance mode. Reading still works; try the change again after the
        maintenance banner disappears. See <b>Notices and maintenance</b>.</p></details>
      <details class="faq"><summary>Scans fail or stay queued forever</summary>
        <p>The queued path needs Redis and a running Celery worker. Switch execution mode to
        <b>Auto</b> or <b>Direct</b> to scan in-process instead.</p></details>
      <details class="faq"><summary>Everything is empty</summary>
        <p>There is no scan data yet. Run a scan on the TLS Scanner screen, or import assets in
        Asset Inventory.</p></details>
      <details class="faq"><summary>Changing organization does nothing</summary>
        <p>If your token carries an organization claim, it takes precedence over the header and the
        console will tell you so. Sign in as a user belonging to the other organization instead.</p></details>
      <details class="faq"><summary>"Cross-origin API base" warning</summary>
        <p>The page is served with a Content-Security-Policy that restricts <code>connect-src</code>,
        so the browser blocks requests to other origins. Serve the console from the same origin as
        the API, or widen <code>MORROW_CSP_VALUE</code>.</p></details>
      <details class="faq"><summary>I cannot sign in — password sign-in unavailable</summary>
        <p>With authentication enforced, this server does not exempt <code>/auth/login</code> from the
        auth wall on older builds. Use single sign-on, paste a token from your identity provider, or
        update the server.</p></details>` },
  ]},
];
/* ---------------------------------------------------------------- Signing (routers/pq_signing.py)
   Post-quantum signatures for the customer's releases and pages. The customer signs with
   morrow-sign on their own machine (ML-DSA-65 + Ed25519); this view registers the public keys,
   lists what was put on the public record, and handles rotation, revocation and withdrawals.
   Answer first: the sentence comes from the server (pq_signing.summary_sentence). */
const SIGN = { data: null };
function signPill(status) {
  const tone = status === "active" || status === "recorded" ? "ok" : status === "retired" ? "warn" : "bad";
  return `<span class="pill ${tone}"><i class="pd"></i>${H(status)}</span>`;
}
function signKeyStatus(k) { return k.state.domain_verified ? k.state.status : "domain unverified"; }
VIEWS.signing = async (host) => {
  const r = await safe("/pq-signing");
  if (!r.ok) { host.innerHTML = errBox(r.err, "/pq-signing"); return; }
  const D = SIGN.data = r.data;
  const keys = D.keys || [], sigs = D.signatures || [], base = D.public_base || location.origin;
  const verified = (D.domains || []).filter(d => d.verified).map(d => d.domain);
  const activeDomains = [...new Set(keys.filter(k => k.state.usable).map(k => k.domain))];
  const firstDomain = activeDomains[0] || verified[0] || "your-domain.com";
  const next = !verified.length ? "Verify a domain first, under Domains: Morrow accepts a signing key only for a domain you have shown you control."
    : !keys.length ? `Make a key on your own machine with morrow-sign keygen --domain ${firstDomain}, then register its .morrow-pub.json file here.`
    : activeDomains.length ? `Visitors check your files at ${base}/verify/${activeDomains[0]}${activeDomains.length > 1 ? ` and ${activeDomains.length - 1} more` : ""}.`
    : "No key is active. Register a new one to sign again.";
  const admin = !!D.can_admin;
  const hero = `<section class="consoleHero">
    <div class="overviewEyebrow"><span>Signing</span><span>Read at ${H(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</span></div>
    <div class="overviewHeading"><h2>${H(D.summary)}</h2><p>${H(next)}</p>
      <div class="overviewActions">
        ${admin && verified.length ? actBtn("Register a key", "signRegister", { cls: "btn pri", icon: I.lock }) : ""}
        ${activeDomains.length ? `<a class="btn" href="/verify/${encodeURIComponent(activeDomains[0])}" target="_blank" rel="noopener">${I.link || ""}Public page</a>` : ""}
        ${!verified.length ? `<a class="btn pri" href="/ui/domains.html">Verify a domain</a>` : ""}
      </div></div></section>`;

  const keyRows = keys.map(k => ({ ...k }));
  const keysCard = card("Keys", table([
    { h: "Domain", f: k => `<b>${H(k.domain)}</b>` },
    { h: "Key", f: k => `${H(k.label || "unnamed")}<div class="mono small">${H(k.key_id)}</div>
        <pre class="out">ML-DSA-65 ${H(k.ml_dsa_65)}\nEd25519   ${H(k.ed25519)}</pre>` },
    { h: "State", f: k => signPill(signKeyStatus(k)) + (k.state.status === "revoked" ? `<div class="sub">untrusted from ${H(DT(k.state.compromised_since))}</div>`
        : k.state.status === "retired" ? `<div class="sub">retired ${H(DT(k.state.retired_at))}</div>` : "") },
    { h: "Registered", f: k => `${H(DT(k.registered_at))}${k.registered_by && k.registered_by !== "unknown" ? `<div class="sub">${H(k.registered_by)}</div>` : ""}` },
    { h: "", f: k => admin && k.state.status !== "revoked" ? `<div class="row" style="gap:6px;justify-content:flex-end">
        ${k.state.status === "active" ? actBtn("Rotate", "signRegister", { cls: "btn xs", data: { rotates: k.key_id, domain: k.domain } }) : ""}
        ${k.state.status === "active" ? actBtn("Retire", "signRetire", { cls: "btn xs", data: { key: k.key_id, domain: k.domain } }) : ""}
        ${actBtn("Revoke", "signRevoke", { cls: "btn xs", data: { key: k.key_id, domain: k.domain } })}</div>` : "" },
  ], keyRows, { empty: verified.length ? "No key registered yet." : "Verify a domain first." }),
    { icon: I.lock, sub: "Public keys only: the private keys stay on your machines. Each key signs for one verified domain." });

  const sigCard = card("Signatures on the public record", table([
    { h: "File", f: s => `${H(s.name)}${s.type === "manifest" ? `<div class="sub">site manifest, ${NUM(s.entry_count)} files</div>` : ""}
        <div class="mono small">sha512 ${H(s.sha512.slice(0, 32))}…</div>` },
    { h: "Domain", f: s => H(s.domain) },
    { h: "Size", num: true, f: s => H(signBytes(s.size)) },
    { h: "Recorded", f: s => `${H(DT(s.recorded_at))}<div class="sub">signed ${H(DT(s.signed_at))}</div>` },
    { h: "State", f: s => s.withdrawn ? `${signPill("withdrawn")}<div class="sub">${H(s.withdrawn.note)}</div>` : signPill("recorded") },
    { h: "", f: s => `<div class="row" style="gap:6px;justify-content:flex-end">
        <a class="btn xs" href="/verify/${encodeURIComponent(s.domain)}?sha512=${H(s.sha512)}&file=${encodeURIComponent(s.name)}" target="_blank" rel="noopener">Verify link</a>
        ${admin && !s.withdrawn ? actBtn("Withdraw", "signWithdraw", { cls: "btn xs", data: { id: s.id, name: s.name } }) : ""}</div>` },
  ], sigs, { empty: "Nothing on the record yet. Sign with morrow-sign sign FILE --upload, or check signature files without uploading them." }),
    { icon: I.file, sub: `Signatures, hashes and manifest file lists only; never the files. At most ${NUM(D.daily_limit)} per 24 hours.` });

  const events = keys.flatMap(k => (k.events || []).filter(e => e.event !== "registered")
    .map(e => ({ at: e.created_at, what: `${e.event === "revoked" ? "Key revoked" : "Key retired"}: ${k.label || k.key_id}`, domain: k.domain, note: e.note,
      detail: e.event === "revoked" ? `untrusted from ${DT(e.effective_at)}` : "" })))
    .concat((D.withdrawals || []).map(w => ({ at: w.at, what: `Signature withdrawn: ${w.name || w.signature_id}`, domain: w.domain, note: w.note, detail: "" })))
    .sort((a, b) => String(b.at).localeCompare(String(a.at)));
  const revCard = card("Revocations and withdrawals", table([
    { h: "When", f: e => H(DT(e.at)) },
    { h: "What", f: e => `${H(e.what)}${e.detail ? `<div class="sub">${H(e.detail)}</div>` : ""}` },
    { h: "Domain", f: e => H(e.domain) },
    { h: "Reason", f: e => H(e.note || "") },
  ], events, { empty: "Nothing retired, revoked or withdrawn." }), { icon: I.alert, sub: "Kept for good: a revocation is a new record, nothing is deleted." });

  const upload = Array.isArray(D.upload_keys) ? card("Upload keys", table([
    { h: "Name", f: k => `${H(String(k.name).replace(/^morrow-sign: /, ""))}<div class="mono small">${H(k.prefix)}…</div>` },
    { h: "State", f: k => signPill(k.status === "active" ? "active" : k.status) },
    { h: "Expires", f: k => H(DT(k.expires_at)) },
    { h: "Last used", f: k => H(k.last_used_at ? DT(k.last_used_at) : "never") },
    { h: "", f: k => k.status === "active" ? actBtn("Revoke", "signUploadRevoke", { cls: "btn xs", data: { id: k.id } }) : "" },
  ], D.upload_keys, { empty: "No upload key. Create one for your release pipeline: it can only put signatures on the record." }),
    { icon: I.plug, sub: "For morrow-sign --upload in CI (MORROW_SIGN_UPLOAD_KEY). It can do nothing else.", act: actBtn("Create", "signUploadCreate", { cls: "btn xs pri" }) }) : "";

  const badgeDomain = activeDomains[0] || firstDomain;
  const snippet = `<a href="${base}/verify/${badgeDomain}"><img src="${base}/verify/${badgeDomain}/badge.svg" alt="Post-quantum signed. Verify on Morrow" height="20"></a>`;
  const badge = card("Badge for your downloads", `
    <p class="sub" style="margin-top:0">Put this next to your downloads. It links to the page where visitors drop a file and check it in their browser.</p>
    ${activeDomains.length ? `<p><img src="/verify/${encodeURIComponent(badgeDomain)}/badge.svg" alt="Post-quantum signed badge for ${H(badgeDomain)}" height="20"></p>` : ""}
    <pre class="mono" style="white-space:pre-wrap;word-break:break-all;font-size:12px">${H(snippet)}</pre>
    <div class="row">${`<button class="btn xs" data-copy="${H(snippet)}">Copy</button>`}</div>
    <p class="sub">For one file, link to <span class="mono">/verify/${H(badgeDomain)}?sha512=&lt;its SHA-512&gt;</span>; <span class="mono">morrow-sign badge --domain ${H(badgeDomain)} --file FILE</span> prints it.</p>`,
    { icon: I.shield });

  const how = card("Sign on your machine", `<pre class="mono" style="white-space:pre-wrap;font-size:12px">morrow-sign keygen --domain ${H(firstDomain)}
morrow-sign sign dist/app-1.0.tar.gz --key ${H(firstDomain)}-mk-….morrow-key --upload
morrow-sign sign-site ./public --key ${H(firstDomain)}-mk-….morrow-key --upload
morrow-sign verify app-1.0.tar.gz --domain ${H(firstDomain)}</pre>
    <p class="sub">Each signature is ML-DSA-65 (FIPS 204) and Ed25519 together; it is valid only when both verify. Rotating registers the new key and retires the old one: what it signed before stays valid. Revoking says the key may be in someone else's hands: from the time you name, only signatures already on this record stay valid.</p>`,
    { icon: I.terminal });

  host.innerHTML = hero + `<div class="g-2-1">${keysCard}${badge}</div>` + sigCard + `<div class="g-2-1">${revCard}${upload || how}</div>` + (upload ? how : "");
};
function signBytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0, v = Number(n || 0);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : String(v)) + " " + u[i];
}
const DT = (iso) => iso ? String(iso).replace("T", " ").replace(/:\d\dZ$/, " UTC") : "—";
ACTIONS.signRegister = (b) => {
  const rotates = b.dataset.rotates || "";
  modal(rotates ? "Rotate a signing key" : "Register a signing key", `
    <p style="margin-top:0">Make the key on your own machine: <span class="mono">morrow-sign keygen --domain ${H(b.dataset.domain || "example.com")}</span>.
    Then choose or paste its <b>.morrow-pub.json</b> file. Never the .morrow-key file: that is the private key.</p>
    ${rotates ? `<p class="sub">The new key replaces <span class="mono">${H(rotates)}</span>, which is retired: it signs nothing new, and what it signed before stays valid.</p>` : ""}
    <div class="field"><label for="sgFile">Public key file</label><input class="inp" type="file" id="sgFile" accept=".json,application/json"></div>
    <div class="field"><label for="sgPub">or paste it</label><textarea class="inp" id="sgPub" rows="5" spellcheck="false" placeholder='{"format": "morrow-public-key/1", ...}'></textarea></div>
    <div class="field"><label for="sgLabel">Name (shown to visitors)</label><input class="inp" id="sgLabel" maxlength="80" placeholder="Release key 2026"></div>`,
    `<button class="btn" data-close>Cancel</button>${actBtn(rotates ? "Rotate" : "Register", "signRegisterSubmit", { cls: "btn pri", data: { rotates } })}`);
  $("#sgFile").onchange = async (e) => { const f = e.target.files[0]; if (f && f.size < 32768) $("#sgPub").value = await f.text(); };
};
ACTIONS.signRegisterSubmit = async (b) => {
  let doc;
  try { doc = JSON.parse($("#sgPub").value); } catch { err("That is not a public key file (not JSON)."); return; }
  if (doc && (doc.secret || doc.encrypted)) { err("That is the PRIVATE key file. Register the .morrow-pub.json file; keep the private key on your machine."); return; }
  const body = { public_key: doc, label: $("#sgLabel").value.trim() };
  if (b.dataset.rotates) body.rotates = b.dataset.rotates;
  const r = await safe("/pq-signing/keys", { method: "POST", body });
  if (!r.ok) { err(r.err, "Key not registered"); return; }
  $("#overlay").innerHTML = "";
  ok(`${r.data.key.key_id} now signs for ${r.data.key.domain}`, r.data.retired ? "Key rotated" : "Key registered");
  retry();
};
ACTIONS.signRetire = (b) => modal("Retire this key", `
    <p style="margin-top:0">The key <span class="mono">${H(b.dataset.key)}</span> signs nothing new. Signatures dated before now stay valid. Destroy the private key afterwards; if it may have leaked, revoke it instead.</p>
    <div class="field"><label for="sgNote">Note (shown to visitors, optional)</label><input class="inp" id="sgNote" maxlength="500"></div>`,
  `<button class="btn" data-close>Cancel</button>${actBtn("Retire", "signRetireSubmit", { cls: "btn pri", data: { key: b.dataset.key, domain: b.dataset.domain } })}`);
ACTIONS.signRetireSubmit = async (b) => {
  const r = await safe(`/pq-signing/domains/${encodeURIComponent(b.dataset.domain)}/keys/${encodeURIComponent(b.dataset.key)}/retire`, { method: "POST", body: { note: $("#sgNote").value.trim() } });
  if (!r.ok) { err(r.err, "Not retired"); return; }
  $("#overlay").innerHTML = ""; ok("The key signs nothing new", "Key retired"); retry();
};
ACTIONS.signRevoke = (b) => modal("Revoke this key", `
    <p style="margin-top:0">Revoke when the private key of <span class="mono">${H(b.dataset.key)}</span> may be in someone else's hands. A signature's date is written by whoever holds the key, so it proves nothing now: from the moment below, only signatures already on Morrow's record from before it stay valid. This cannot be undone.</p>
    <label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:6px 0"><input type="radio" name="sgSince" value="all" checked> Since it was registered: nothing it signed stays valid (safest)</label>
    <label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:6px 0"><input type="radio" name="sgSince" value="at"> From this time, in your time zone:</label>
    <div class="field"><input class="inp" type="datetime-local" id="sgAt" aria-label="Untrusted from"></div>
    <div class="field"><label for="sgNote">Why (shown to visitors)</label><input class="inp" id="sgNote" maxlength="500" placeholder="Laptop with the key was lost"></div>`,
  `<button class="btn" data-close>Cancel</button>${actBtn("Revoke", "signRevokeSubmit", { cls: "btn pri", data: { key: b.dataset.key, domain: b.dataset.domain } })}`);
ACTIONS.signRevokeSubmit = async (b) => {
  const note = $("#sgNote").value.trim();
  if (!note) { err("Say why the key is revoked: visitors see it."); return; }
  const body = { note };
  if ($("input[name=sgSince]:checked").value === "at") {
    const at = $("#sgAt").value;
    if (!at) { err("Choose the time, or revoke since it was registered."); return; }
    body.compromised_since = new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  const r = await safe(`/pq-signing/domains/${encodeURIComponent(b.dataset.domain)}/keys/${encodeURIComponent(b.dataset.key)}/revoke`, { method: "POST", body });
  if (!r.ok) { err(r.err, "Not revoked"); return; }
  $("#overlay").innerHTML = ""; ok("Visitors now see the key as revoked", "Key revoked"); retry();
};
ACTIONS.signWithdraw = (b) => modal("Withdraw this signature", `
    <p style="margin-top:0"><b>${H(b.dataset.name)}</b> will no longer verify, here or in anyone's browser. The record stays, marked withdrawn, with your reason. This cannot be undone.</p>
    <div class="field"><label for="sgNote">Why (shown to visitors)</label><input class="inp" id="sgNote" maxlength="500" placeholder="Built from the wrong commit"></div>`,
  `<button class="btn" data-close>Cancel</button>${actBtn("Withdraw", "signWithdrawSubmit", { cls: "btn pri", data: { id: b.dataset.id } })}`);
ACTIONS.signWithdrawSubmit = async (b) => {
  const note = $("#sgNote").value.trim();
  if (!note) { err("Say why: visitors see it."); return; }
  const r = await safe(`/pq-signing/signatures/${encodeURIComponent(b.dataset.id)}/withdraw`, { method: "POST", body: { note } });
  if (!r.ok) { err(r.err, "Not withdrawn"); return; }
  $("#overlay").innerHTML = ""; ok("The signature no longer verifies", "Withdrawn"); retry();
};
ACTIONS.signUploadCreate = () => modal("Create an upload key", `
    <p style="margin-top:0">An API key that can only put signatures on the public record (POST /pq-signing/signatures). It expires in a year. Keep it in your CI secrets as <span class="mono">MORROW_SIGN_UPLOAD_KEY</span>.</p>
    <div class="field"><label for="sgName">Name</label><input class="inp" id="sgName" maxlength="60" placeholder="release pipeline"></div>`,
  `<button class="btn" data-close>Cancel</button>${actBtn("Create", "signUploadCreateSubmit", { cls: "btn pri" })}`);
ACTIONS.signUploadCreateSubmit = async () => {
  const r = await safe("/pq-signing/upload-keys", { method: "POST", body: { name: $("#sgName").value.trim() } });
  if (!r.ok) { err(r.err, "Not created"); return; }
  modal("Copy the upload key now", `<p style="margin-top:0">It is shown once and not stored.</p>
    <pre class="mono" style="white-space:pre-wrap;word-break:break-all">${H(r.data.secret)}</pre>`,
    `<button class="btn" data-copy="${H(r.data.secret)}">Copy</button><button class="btn pri" data-close>Done</button>`);
  retry();
};
ACTIONS.signUploadRevoke = async (b) => {
  const r = await safe(`/pq-signing/upload-keys/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
  if (!r.ok) { err(r.err, "Not revoked"); return; }
  ok("The upload key no longer works", "Revoked"); retry();
};

VIEWS.guide = async (host) => {
  const flat = GUIDE.flatMap(g => g.items);
  host.innerHTML = `
    <div class="banner info" style="margin-bottom:16px">${I.book}<div>
      <b>Everything in this console, explained</b>
      <span class="bx">${NUM(flat.length)} sections covering every screen: what it is, what it shows,
      and how to use it. Nothing here talks to the server, so it works offline.</span></div></div>
    <div class="tocGrid">
      <nav class="toc" aria-label="Guide contents">
        ${GUIDE.map(g => `<div class="tg">${H(g.g)}</div>
          ${g.items.map(x => `<a href="#guide" data-goto="${x.id}">${H(x.n)}</a>`).join("")}`).join("")}
      </nav>
      <div class="doc">
        ${flat.map(x => `<section class="docSec" id="doc-${x.id}">
          <h3 id="${x.id}">${x.i}${H(x.n)}</h3>
          <div style="margin-top:11px;display:grid;gap:11px">${x.body}</div>
        </section>`).join("")}
      </div>
    </div>`;
  /* TOC: smooth scroll + highlight the section currently on screen */
  const links = $$("[data-goto]", host);
  links.forEach(a => a.onclick = (e) => {
    e.preventDefault();
    const t = $("#doc-" + a.dataset.goto, host);
    if (t) t.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  /* Highlight the section on screen. Purely decorative, so skip it where unsupported. */
  if (typeof IntersectionObserver === "function") {
    const obs = new IntersectionObserver((entries) => {
      entries.filter(e => e.isIntersecting).forEach(e => {
        const id = e.target.id.replace(/^doc-/, "");
        links.forEach(a => a.classList.toggle("on", a.dataset.goto === id));
      });
    }, { rootMargin: "-80px 0px -70% 0px" });
    flat.map(x => $("#doc-" + x.id, host)).filter(Boolean).forEach(s => obs.observe(s));
  } else {
    links[0]?.classList.add("on");
  }
  navBadge("guide", "");
};

const CATALOG_COUNT = CATALOG.reduce((a, [, l]) => a + l.length, 0);
VIEWS.api = async (host) => {
  host.innerHTML = `
    <div class="banner info" style="margin-bottom:16px">${I.info}<div><b>Direct access to the backend</b>
      <span class="bx">The catalog below is a <b>hand-curated shortlist of ${NUM(CATALOG_COUNT)} GET endpoints</b>, not the
      full route table — this server disables <span class="mono">/openapi.json</span>, so the UI cannot enumerate routes
      at runtime. Use the request builder for anything not listed. Requests send organization
      <span class="mono">${H(S.ctx?.organization_id || S.org || "server default")}</span> and role
      <span class="mono">${H(S.ctx?.actor_role || S.role || "server default")}</span>.</span></div></div>
    <div id="axSpec" style="margin-bottom:16px"></div>

    ${card("Request builder", `
      <div class="row" style="align-items:flex-end">
        <div class="field" style="width:110px;flex:none"><label for="axM">Method</label>
          <select class="inp" id="axM">${["GET", "POST", "PUT", "PATCH", "DELETE"].map(m => `<option>${m}</option>`).join("")}</select></div>
        <div class="field grow"><label for="axP">Path</label>
          <input class="inp mono" id="axP" value="/executive-dashboard" spellcheck="false" placeholder="/scans"></div>
        <div class="field" style="flex:none"><label>&nbsp;</label>
          ${actBtn("Send", "axSend", { cls: "btn pri", icon: I.zap })}</div>
        <div class="field" style="flex:none"><label>&nbsp;</label>
          <label class="chk" style="height:34px"><input type="checkbox" id="axV1">Use <span class="mono">/v1</span></label></div>
      </div>
      <div class="field" id="axBodyWrap" style="margin-top:12px" hidden>
        <label for="axB">Request body (JSON)</label>
        <textarea class="inp" id="axB" placeholder="{}"></textarea></div>`,
      { icon: I.terminal, sub: "Compose any call against the running API" })}

    <div style="height:14px"></div>
    <div id="axOut">${emptyBox("Pick an endpoint from the catalog below or type a path above, then send.", I.terminal, "No request sent")}</div>

    ${sec("Endpoint catalog", `
      <div class="row" style="margin-bottom:12px">
        <input class="inp" id="axQ" placeholder="Filter endpoints…" style="max-width:300px">
        <span class="grow"></span>
        <span class="pill mono" id="axCount"></span>
      </div>
      <div id="axCat">${catalogHtml(CATALOG)}</div>`)}`;

  const m = $("#axM");
  m.onchange = () => $("#axBodyWrap").hidden = m.value === "GET" || m.value === "DELETE";
  $("#axP").onkeydown = (e) => { if (e.key === "Enter") ACTIONS.axSend(); };
  const q = $("#axQ");
  const setCount = (n) => $("#axCount").textContent = `${NUM(n)} of ${NUM(CATALOG_COUNT)} catalogued`;
  setCount(CATALOG_COUNT);
  q.oninput = () => {
    const s = q.value.trim().toLowerCase();
    const filtered = CATALOG.map(([g, list]) => [g, s ? list.filter(p => p.toLowerCase().includes(s)) : list]).filter(([, l]) => l.length);
    $("#axCat").innerHTML = catalogHtml(filtered);
    setCount(filtered.reduce((a, [, l]) => a + l.length, 0));
    wire($("#axCat"));
  };

  /* If the server ever re-enables its schema, enumerate the real route table instead of guessing. */
  const spec = await safe("/openapi.json");
  const box = $("#axSpec");
  if (spec.ok && isObj(spec.data?.paths)) {
    const paths = Object.entries(spec.data.paths);
    const ops = paths.reduce((a, [, v]) => a + Object.keys(v).filter(m => /^(get|post|put|patch|delete)$/.test(m)).length, 0);
    box.innerHTML = `<div class="banner ok">${I.check}<div><b>Live schema available — ${NUM(paths.length)} paths, ${NUM(ops)} operations</b>
      <span class="bx">Enumerated from <span class="mono">/openapi.json</span>, so this is the authoritative route table.</span></div></div>`;
  } else {
    box.innerHTML = `<div class="banner warn">${I.alert}<div><b>Schema endpoint disabled on this server</b>
      <span class="bx"><span class="mono">/openapi.json</span> returned <span class="mono">${H(String(spec.err || "no schema").slice(0, 80))}</span>,
      so route counts cannot be verified from the UI. Set <span class="mono">MORROW_ENABLE_DOCS=1</span> (or equivalent) to enable it.</span></div></div>`;
  }
  wire(box);
  navBadge("api", "");
};
function catalogHtml(cat) {
  return cat.length ? `<div class="g gWide">${cat.map(([g, list]) => `
    <div class="card"><div class="cardHead"><div class="grow"><h3>${I.terminal}${H(g)}</h3>
      <p>${NUM(list.length)} endpoint${list.length === 1 ? "" : "s"}</p></div></div>
      <div class="cardBody tight"><div class="stack" style="gap:4px">${list.map(p => `
        <button class="btn xs ghost" data-act="axPick" data-p="${H(p)}"
          style="justify-content:flex-start;width:100%;font-family:var(--mono);font-size:11px;height:25px">${H(p)}</button>`).join("")}
      </div></div></div>`).join("")}</div>`
    : emptyBox("No endpoints match that filter", I.search);
}
ACTIONS.axPick = (b) => {
  $("#axP").value = b.dataset.p;
  $("#axM").value = "GET";
  $("#axBodyWrap").hidden = true;
  ACTIONS.axSend();
  $("#axOut").scrollIntoView({ behavior: "smooth", block: "center" });
};
ACTIONS.axSend = async () => {
  const method = $("#axM").value;
  let path = $("#axP").value.trim();
  if (!path.startsWith("/")) path = "/" + path;
  if ($("#axV1").checked && !path.startsWith("/v1")) path = "/v1" + path;
  const box = $("#axOut");
  box.innerHTML = skel(3, 34);
  let body;
  if (method !== "GET" && method !== "DELETE") {
    const raw = ($("#axB").value || "").trim();
    if (raw) { try { body = JSON.parse(raw); } catch { box.innerHTML = errBox("Request body is not valid JSON"); return; } }
    else body = {};
  }
  const t0 = performance.now();
  const r = await safe(path, { method, body });
  const ms = Math.round(performance.now() - t0);
  const d = r.ok ? r.data : null;
  const list = r.ok ? rows(d) : [];
  box.innerHTML = card(`${method} ${path}`, `
    <div class="row" style="margin-bottom:14px">
      <span class="pill ${r.ok ? "ok" : "bad"}"><i class="pd"></i>${r.ok ? "200 OK" : H(String(r.err).slice(0, 44))}</span>
      <span class="pill mono">${ms} ms</span>
      ${r.ok ? `<span class="pill mono">${H(typeof d === "string" ? `${d.length} chars` : `${JSON.stringify(d).length} bytes`)}</span>` : ""}
      ${list.length ? `<span class="pill mono">${NUM(list.length)} records</span>` : ""}
      <span class="grow"></span>
      ${r.ok ? `<button class="btn xs" data-copy='${H(JSON.stringify(d))}'>Copy response</button>` : ""}
      <a class="btn xs ghost" href="${H(S.base + path)}" target="_blank" rel="noopener">Open raw</a>
    </div>
    ${!r.ok ? errBox(r.err, path)
      : list.length && isObj(list[0]) ? autoTable(list)
      : isObj(d) ? autoKV(d, { limit: 44 }) : ""}
    <div style="height:${r.ok ? "12px" : "0"}"></div>
    ${r.ok ? `<pre class="out" style="--pmax:480px">${H(typeof d === "string" ? d.slice(0, 40000) : JSON.stringify(d, null, 2))}</pre>` : ""}`,
    { icon: I.terminal, lift: false });
  wire(box);
};
/** Build a table from an array of like-shaped objects. */
function autoTable(list) {
  const sample = list.slice(0, 24);
  const keys = [...new Set(sample.flatMap(o => Object.keys(o)))]
    .filter(k => sample.some(o => o[k] !== null && o[k] !== "" && !isObj(o[k]) && !Array.isArray(o[k])))
    .slice(0, 8);
  if (!keys.length) return "";
  return table(keys.map(k => ({
    h: TITLE(k),
    num: sample.every(o => o[k] == null || typeof o[k] === "number"),
    f: (r) => {
      const v = r[k];
      if (v == null || v === "") return "—";
      if (typeof v === "number") return `<span class="mono">${NUM(v, v % 1 ? 2 : 0)}</span>`;
      if (typeof v === "boolean") return v ? `<span class="pill ok">true</span>` : `<span class="pill">false</span>`;
      const s = String(v);
      if (/^\d{4}-\d{2}-\d{2}T/.test(s)) return `<span style="font-size:11px">${H(AGO(s))}</span>`;
      if (TONE(s) && s.length < 24) return rawPill(s);
      return `<span class="${s.length > 26 ? "mono" : ""}" style="font-size:11.5px">${H(s.slice(0, 50))}</span>`;
    },
  })), list.slice(0, 200), { max: "420px" });
}
