"use strict";
/* ==========================================================================
   MORROW — Command Center
   Single-file vanilla SPA over the FastAPI backend. No build step.
   ========================================================================== */

/* ---------------------------------------------------------------- utils */
const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const H  = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
/* A link target taken from data: only an http(s) address is ever put in href or opened. */
const SAFEURL = (u) => /^https?:\/\//i.test(String(u ?? "").trim()) ? String(u).trim() : "";
/* A colour taken from data: a plain hex colour, or nothing. */
const HEXCOLOR = (c) => /^#[0-9a-f]{3,8}$/i.test(String(c ?? "")) ? String(c) : "";
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const isObj = (v) => v && typeof v === "object" && !Array.isArray(v);

/* The API sends null for "we did not measure this". Number(null) is 0, so without
   this guard every unmeasured figure would render as a confident 0, $0 or 0%. */
const UNSET = (v) => v === null || v === undefined || v === "" ||
  (typeof v === "number" && !isFinite(v)) ||
  (typeof v === "string" && !isFinite(Number(v)));

const NUM = (v, d = 0) => {
  if (UNSET(v)) return "—";
  const n = Number(v);
  if (!isFinite(n)) return "—";
  return n.toLocaleString(undefined, { minimumFractionDigits: d, maximumFractionDigits: d });
};
const COMPACT = (v) => {
  if (UNSET(v)) return "—";
  const n = Number(v);
  if (!isFinite(n)) return "—";
  if (Math.abs(n) >= 1e9) return (n / 1e9).toFixed(1).replace(/\.0$/, "") + "B";
  if (Math.abs(n) >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, "") + "M";
  if (Math.abs(n) >= 1e4) return (n / 1e3).toFixed(1).replace(/\.0$/, "") + "k";
  return n.toLocaleString();
};
const USD = (v) => {
  if (UNSET(v)) return "—";
  const n = Number(v);
  if (!isFinite(n)) return "—";
  if (Math.abs(n) >= 1e6) return "$" + (n / 1e6).toFixed(2).replace(/\.00$/, "") + "M";
  if (Math.abs(n) >= 1e3) return "$" + (n / 1e3).toFixed(1).replace(/\.0$/, "") + "k";
  return "$" + n.toFixed(0);
};
const PCT = (v, d = 0) => (UNSET(v) ? "—" : Number(v).toFixed(d) + "%");
const DATE = (v) => {
  if (!v) return "—";
  const d = new Date(v);
  return isNaN(d) ? H(String(v).slice(0, 19)) : d.toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
};
const DAY = (v) => {
  if (!v) return "—";
  const d = new Date(v);
  return isNaN(d) ? H(String(v).slice(0, 10)) : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" });
};
const AGO = (v) => {
  if (!v) return "never";
  const t = new Date(v).getTime();
  if (isNaN(t)) return H(String(v));
  const s = (Date.now() - t) / 1000;
  if (s < 0) return "in " + AGO(new Date(Date.now() * 2 - t));
  if (s < 60) return Math.floor(s) + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  if (s < 2592000) return Math.floor(s / 86400) + "d ago";
  return DAY(v);
};
/* Words that should stay upper-case when a snake_case key or status is humanised, so we render
   "TLS Version" and "JWT mode" rather than "Tls Version" and "Jwt mode". */
const ACRONYMS = new Set(["jwt", "saml", "oidc", "sso", "tls", "ssl", "api", "url", "id", "ip", "csv",
  "json", "xml", "html", "pq", "hndl", "cbom", "sbom", "sast", "kms", "sla", "roi", "ca", "crl",
  "ocsp", "san", "eku", "rsa", "ec", "ecdsa", "ecdh", "aes", "sha", "kem", "crqc", "qtisn", "zk",
  "fips", "nist", "cnsa", "rbac", "rls", "cors", "csp", "iac", "cicd", "pr", "hs256", "rs256", "e2e"]);
const TITLE = (s) => String(s ?? "")
  .replace(/[_\-.]+/g, " ")
  .split(/\s+/)
  .map(w => ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.charAt(0).toUpperCase() + w.slice(1))
  .join(" ")
  .trim();

/* severity / status ? tone */
const TONE = (v) => {
  const s = String(v ?? "").toLowerCase();
  if (!s) return "";
  if (/(critical|omega|breach|expired|fail|failed|error|broken|red|severe|danger|revoked|triggered|vulnerable|unsafe)/.test(s)) return "bad";
  if (/(high|warn|warning|medium|elevated|amber|degraded|at.?risk|pending|stale|deprecated|drift|partial|moderate)/.test(s)) return "warn";
  if (/(ok|low|safe|pass|passed|clear|clean|healthy|complete|completed|done|valid|green|active|ready|on.?track|approved|merged|success|resolved|quantum.?safe)/.test(s)) return "ok";
  if (/(info|monitoring|idle|new|open|queued|running|scanning|draft|planned|upcoming|unknown|not assessed)/.test(s)) return "info";
  return "";
};
const pill = (v, extra = "") => v == null || v === "" ? '<span class="pill">—</span>'
  : `<span class="pill ${TONE(v)} ${extra}">${H(TITLE(v))}</span>`;
const rawPill = (v, extra = "") => v == null || v === "" ? '<span class="pill">—</span>'
  : `<span class="pill ${TONE(v)} ${extra}">${H(v)}</span>`;

const SEV_COLOR = { critical:"var(--bad)", high:"var(--warn)", medium:"#f59e0b", low:"var(--info)", info:"var(--ink3)", unknown:"var(--ink3)" };
const PALETTE = ["var(--brand)","var(--brand2)","#f59e0b","#34d399","#fb7185","#60a5fa","#c084fc","#2dd4bf","#fbbf24","#f472b6"];

/* ---------------------------------------------------------------- icons */
const I = (() => {
  const p = (d, extra = "") => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" ${extra}>${d}</svg>`;
  return {
    grid:      p('<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>'),
    radar:     p('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2" fill="currentColor"/><path d="M12 12 19 7"/>'),
    server:    p('<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>'),
    layers:    p('<path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>'),
    clock:     p('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>'),
    hourglass: p('<path d="M7 3h10M7 21h10M8 3v4a4 4 0 0 0 4 4 4 4 0 0 0 4-4V3M8 21v-4a4 4 0 0 1 4-4 4 4 0 0 1 4 4v4"/>'),
    network:   p('<circle cx="5" cy="6" r="2.4"/><circle cx="19" cy="6" r="2.4"/><circle cx="12" cy="18" r="2.4"/><path d="M7 7.4 10.5 16M17 7.4 13.5 16M7.4 6h9.2"/>'),
    wrench:    p('<path d="M14.7 6.3a4 4 0 1 0 5 5L21 21H3l9.7-9.7a4 4 0 0 1 2-5Z"/>'),
    scale:     p('<path d="M12 3v18M6 7h12M4 21h16"/><path d="m6 7-3 7h6L6 7Zm12 0-3 7h6l-3-7Z"/>'),
    briefcase: p('<rect x="2" y="7" width="20" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M2 12h20"/>'),
    bird:      p('<path d="M20 4c-1.5 4-4 6-8 7l-2 4-2-3-4-1c3-3 6-4 8-5"/><path d="M13 8h.01"/><path d="M8 15l-2 5"/>'),
    activity:  p('<path d="M3 12h4l3 8 4-16 3 8h4"/>'),
    bug:       p('<rect x="8" y="6" width="8" height="14" rx="4"/><path d="M8 11H4m16 0h-4M8 16H4.5m15.5 0H16M9 6 7 3m8 3 2-3"/>'),
    truck:     p('<rect x="1" y="7" width="13" height="9" rx="1.5"/><path d="M14 10h4l3 3v3h-7"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="18" r="2"/>'),
    plug:      p('<path d="M9 2v6M15 2v6M6 8h12v3a6 6 0 0 1-12 0V8ZM12 17v5"/>'),
    book:      p('<path d="M4 4.5A2.5 2.5 0 0 1 6.5 2H20v18H6.5A2.5 2.5 0 0 0 4 22V4.5Z"/><path d="M8 7h8M8 11h6"/>'),
    shield:    p('<path d="M12 2 4 5.5v6c0 5 3.4 8.7 8 9.5 4.6-.8 8-4.5 8-9.5v-6L12 2Z"/><path d="m9 12 2 2 4-4"/>'),
    terminal:  p('<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m6 9 3 3-3 3M12 15h5"/>'),
    search:    p('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>'),
    play:      p('<path d="M6 3.5 20 12 6 20.5v-17Z"/>'),
    plus:      p('<path d="M12 5v14M5 12h14"/>'),
    dl:        p('<path d="M12 3v13m0 0-4.5-4.5M12 16l4.5-4.5M4 20h16"/>'),
    check:     p('<path d="M20 6 9 17l-5-5"/>'),
    x:         p('<path d="M18 6 6 18M6 6l12 12"/>'),
    alert:     p('<path d="M12 3 2 20h20L12 3Z"/><path d="M12 9v5M12 17h.01"/>'),
    info:      p('<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>'),
    eye:       p('<path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12Z"/><circle cx="12" cy="12" r="2.6"/>'),
    zap:       p('<path d="M13 2 4 14h6l-1 8 9-12h-6l1-8Z"/>'),
    lock:      p('<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'),
    key:       p('<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8 3 3-2 2-2-2M14 9l2 2"/>'),
    users:     p('<circle cx="9" cy="8" r="3.4"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0M17 5.3a3.4 3.4 0 0 1 0 6.4M18 20a6.4 6.4 0 0 0-2-4.6"/>'),
    file:      p('<path d="M14 2H7a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7l-5-5Z"/><path d="M14 2v5h5"/>'),
    git:       p('<circle cx="6" cy="6" r="2.4"/><circle cx="6" cy="18" r="2.4"/><circle cx="18" cy="12" r="2.4"/><path d="M6 8.4v7.2M8.4 6H13a3 3 0 0 1 3 3v.8"/>'),
    cloud:     p('<path d="M17.5 19a4.5 4.5 0 0 0 .3-9A6.5 6.5 0 0 0 5.4 11 3.9 3.9 0 0 0 6 19h11.5Z"/>'),
    bell:      p('<path d="M18 8a6 6 0 1 0-12 0c0 6-2.5 7-2.5 7h17S18 14 18 8Z"/><path d="M10.3 20a2 2 0 0 0 3.4 0"/>'),
    atom:      p('<circle cx="12" cy="12" r="1.6" fill="currentColor"/><ellipse cx="12" cy="12" rx="10" ry="4.4"/><ellipse cx="12" cy="12" rx="10" ry="4.4" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="10" ry="4.4" transform="rotate(120 12 12)"/>'),
    target:    p('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/>'),
    flask:     p('<path d="M9 3h6M10 3v6L4.5 19A1.5 1.5 0 0 0 6 21h12a1.5 1.5 0 0 0 1.4-2L14 9V3"/><path d="M7.5 15h9"/>'),
    map:       p('<path d="m1 6 7-3 8 3 7-3v15l-7 3-8-3-7 3V6Z"/><path d="M8 3v15M16 6v15"/>'),
    chart:     p('<path d="M3 3v18h18"/><path d="M7 15V9M12 17V6M17 13v-3"/>'),
    inbox:     p('<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 4h13l3.5 8v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6l3.5-8Z"/>'),
    sun:       p('<circle cx="12" cy="12" r="4.2"/><path d="M12 1.5v2.5M12 20v2.5M4.2 4.2l1.8 1.8M18 18l1.8 1.8M1.5 12H4M20 12h2.5M4.2 19.8 6 18M18 6l1.8-1.8"/>'),
    moon:      p('<path d="M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10Z"/>'),
    box:       p('<path d="M21 8 12 3 3 8v8l9 5 9-5V8Z"/><path d="m3 8 9 5 9-5M12 13v8"/>'),
    fire:      p('<path d="M12 2s5 5 5 9a5 5 0 0 1-10 0c0-1.5.8-3 .8-3S6 10 6 13a6 6 0 0 0 12 0c0-5-6-11-6-11Z"/>'),
    gauge:     p('<path d="M4 18a8 8 0 1 1 16 0"/><path d="m12 14 4-4"/><circle cx="12" cy="18" r="1.6" fill="currentColor"/>'),
    building:  p('<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h.01M15 7h.01M9 11h.01M15 11h.01M9 15h.01M15 15h.01M10 21v-3h4v3"/>'),
    flag:      p('<path d="M5 21V4h13l-2 4 2 4H5"/>'),
    link:      p('<path d="M9.5 13.5a4 4 0 0 0 5.7 0l3.3-3.3a4 4 0 1 0-5.7-5.7L11 6.3"/><path d="M14.5 10.5a4 4 0 0 0-5.7 0L5.5 13.8a4 4 0 1 0 5.7 5.7L13 17.7"/>'),
  };
})();

/* ---------------------------------------------------------------- state */
const LS = {
  get: (k, d = "") => { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
  set: (k, v) => { try { localStorage.setItem(k, v); } catch {} },
};
/** Roles the server accepts (backend: VALID_USER_ROLES). Single source of truth for the UI. */
const ROLES = ["viewer", "operator", "admin"];
const platformSessionKey = () => {
  try {
    localStorage.removeItem("morrow_platform_key");
    localStorage.removeItem("morrow_platform_admin_key");
    return sessionStorage.getItem("morrow_platform_admin_key") || "";
  } catch { return ""; }
};
/* The organization API key typed into the console is kept for this tab only (sessionStorage). A key
   an earlier version left in localStorage is moved here once and removed from there. A support view
   borrows nothing from the operator's own browser, so it leaves the key where it is. */
const tabApiKey = () => {
  try {
    if (/^#support=/.test(location.hash || "") || sessionStorage.getItem("pq_support_view")) return "";
    const old = localStorage.getItem("pq_api_key");
    if (old !== null) {
      localStorage.removeItem("pq_api_key");
      if (old && !sessionStorage.getItem("pq_api_key")) sessionStorage.setItem("pq_api_key", old);
    }
    return sessionStorage.getItem("pq_api_key") || "";
  } catch { return ""; }
};
const S = {
  navToken: 0,             // bumped by go(); a render whose token is stale stops instead of painting
  base:    LS.get("pq_api_base", location.origin).replace(/\/+$/, ""),
  key:     tabApiKey(),
  platKey: platformSessionKey(),   // Administrative credential is confined to this tab.
  token:   "",             // the access token: in memory only. boot() gets it from /ui/session.js
  refresh: "",             // in memory only, and only when the API is on another origin (no cookie there)
  pasted:  false,          // the token was pasted in: no session stands behind it, so it is never renewed
  org:     LS.get("pq_org", ""),
  actor:   LS.get("pq_actor", ""),
  role:    LS.get("morrow_role", ""),
  theme:   LS.get("morrow_theme", "dark"),
  enterprise: LS.get("morrow_enterprise", "") === "1",   // the Enterprise switch in Settings
  route:   "",
  poll:    null,
  scan:    { id: LS.get("pq_scan", ""), data: null, results: null },
  copilotHistory: [],
  ctx:     null,        // /auth/context
  authCfg: null,        // /auth/config — drives which auth affordances are shown
  refreshing: null,     // in-flight refresh promise (dedupes concurrent 401s)
};
const saveAuth = () => {
  if (SUPPORT.active) return;   // a support view never writes its token or identity to shared storage
  /* No sign-in token is written anywhere. The refresh token is in a cookie no script can read, and
     the access token is in S.token for as long as this page is open (/ui/session.js). */
  LS.set("pq_org", S.org);
  LS.set("pq_actor", S.actor); LS.set("morrow_role", S.role);
  try {
    if (S.key) sessionStorage.setItem("pq_api_key", S.key);
    else sessionStorage.removeItem("pq_api_key");
    localStorage.removeItem("pq_api_key");
    if (S.platKey) sessionStorage.setItem("morrow_platform_admin_key", S.platKey);
    else sessionStorage.removeItem("morrow_platform_admin_key");
    localStorage.removeItem("morrow_platform_key");
  } catch {}
};

/* ---------------------------------------------------------------- support view */
/* Vendor support "view as customer". The admin portal opens /ui/#support=<one-time code>; the code is
   exchanged once for a short-lived read-only token kept in THIS tab's sessionStorage only, and the
   fragment is stripped at once. The server enforces read-only access; the UI also disables writes. */
const SUPPORT = { active: false, session: null, token: "", code: "", clock: 0, poll: 0, ended: false };
const SUPPORT_KEY = "pq_support_view";
(() => {
  const m = /^#support=([A-Za-z0-9_-]{16,256})$/.exec(location.hash || "");
  if (m) {
    SUPPORT.code = m[1];
    history.replaceState(null, "", location.pathname + location.search);   // never leave the code in the URL
  }
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem(SUPPORT_KEY) || "null"); } catch { saved = null; }
  if (SUPPORT.code || (saved && saved.token)) supportApply(SUPPORT.code ? null : saved);
})();
function supportApply(saved) {
  SUPPORT.active = true;
  document.body.classList.add("supportMode");
  if (saved) { SUPPORT.token = saved.token; SUPPORT.session = saved.session || null; }
  /* Borrow nothing from the operator's own browser identity: no customer token, refresh token, API key,
     spoofable role headers, or platform key (a tab opened from the admin portal must not carry it). */
  S.token = SUPPORT.token; S.refresh = ""; S.key = ""; S.actor = ""; S.role = ""; S.platKey = "";
  S.org = SUPPORT.session?.organization_id || "";
  try { sessionStorage.removeItem("morrow_platform_admin_key"); } catch {}
}
async function supportBoot() {
  if (!SUPPORT.active) return true;
  if (SUPPORT.code) {
    const code = SUPPORT.code; SUPPORT.code = "";
    let res, data = null;
    try {
      res = await fetch(S.base + "/auth/support-session/exchange", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
      data = await res.json().catch(() => null);
    } catch { res = null; }
    if (!res || !res.ok || !data?.access_token) {
      supportEnd(data?.detail || "The support launch link could not be used. Start a new session from the admin portal.", "Support session could not start");
      return false;
    }
    try { sessionStorage.setItem(SUPPORT_KEY, JSON.stringify({ token: data.access_token, session: data.session })); } catch {}
    SUPPORT.token = data.access_token; SUPPORT.session = data.session;
    supportApply(null);
  } else {
    const cur = await safe("/support-session/current");
    if (!cur.ok) { supportEnd(cur.status === 401 ? "This support session has ended." : cur.err, "Support session ended"); return false; }
    SUPPORT.session = cur.data.session;
  }
  supportBanner();
  supportLock(document);
  let lockQueued = false;
  new MutationObserver(() => {
    if (lockQueued) return;
    lockQueued = true;
    requestAnimationFrame(() => { lockQueued = false; supportLock(document); });
  }).observe(document.body, { childList: true, subtree: true });
  SUPPORT.clock = setInterval(supportTick, 1000);
  SUPPORT.poll = setInterval(async () => {
    const cur = await safe("/support-session/current");
    if (!cur.ok && cur.status === 401) supportEnd("This support session was revoked or has expired.", "Support session ended");
  }, 20000);
  return true;
}
function supportRemaining() {
  const ms = Date.parse(SUPPORT.session?.expires_at || "") - Date.now();
  return Number.isFinite(ms) ? Math.max(0, ms) : 0;
}
function supportBanner() {
  const bar = $("#supportBar"); if (!bar) return;
  const s = SUPPORT.session || {};
  bar.hidden = false;
  bar.classList.remove("ended");
  bar.innerHTML = `<span class="sbText"><b>Support view · read-only</b> · ${H(s.operator || "Vendor support")} · ${H(s.reason || "")}${s.ticket_ref ? ` · ticket ${H(s.ticket_ref)}` : ""}</span>
    <span class="sbClock" id="supportClock" aria-live="off"></span>
    <button class="sbEnd" type="button" id="supportEndBtn">End session</button>`;
  $("#supportEndBtn").onclick = async () => {
    const b = $("#supportEndBtn"); b.disabled = true; b.textContent = "Ending…";
    await api("/support-session/end", { method: "POST" }).catch(() => null);
    supportEnd("You ended this support session. Nothing more can be viewed with it.", "Support session ended");
    setTimeout(() => { try { window.close(); } catch {} }, 1200);
  };
  supportTick();
}
function supportTick() {
  const left = supportRemaining();
  const el = $("#supportClock");
  if (el) {
    const m = Math.floor(left / 60000), sec = Math.floor((left % 60000) / 1000);
    el.textContent = `ends in ${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
  }
  if (left <= 0 && SUPPORT.active && !SUPPORT.ended) supportEnd("The time limit for this support session was reached.", "Support session ended");
}
function supportEnd(message, title) {
  if (SUPPORT.ended) return;
  SUPPORT.ended = true;
  clearInterval(SUPPORT.clock); clearInterval(SUPPORT.poll);
  if (S.poll) { clearInterval(S.poll); S.poll = null; }
  if (S.livePoll) { clearInterval(S.livePoll); S.livePoll = null; }
  try { sessionStorage.removeItem(SUPPORT_KEY); } catch {}
  S.token = ""; SUPPORT.token = "";
  const bar = $("#supportBar");
  if (bar) {
    bar.hidden = false; bar.classList.add("ended");
    bar.innerHTML = `<span class="sbText"><b>Support view ended</b> · read-only access is closed</span>`;
  }
  const app = $("#app"); if (app) app.style.display = "none";
  $("#overlay").innerHTML = `<div class="supportEnded" role="alert"><h2>${H(title || "Support session ended")}</h2>
    <p>${H(message || "This support session has ended.")}</p><p>Every page requested during the session is recorded, and the customer's organization can see the full list, with times, under Administration › Support access.</p>
    <button class="btn pri" type="button" id="supportCloseBtn">Close this tab</button></div>`;
  $("#supportCloseBtn").onclick = () => { try { window.close(); } catch {} };
}
const SUPPORT_WRITE_RX = /\b(add|new|create|register|invite|accept|delete|remove|archive|disable|enable|deactivate|revoke|rotate|run|scan|start|deploy|apply|import|upload|save|update|edit|set|connect|sync|send|test|generate|approve|reject|assign|acknowledge|trigger|seed|onboard|join|submit|record|build|prepare|simulate|evaluate|verify|change|switch|sign|turn|use|mark|request|share|dismiss|reset|clear|purge|cancel|retry|bulk|merge|close)\b/i;
/** Disable controls that would change data. The server refuses writes regardless; this keeps the UI honest. */
function supportLock(root) {
  if (!SUPPORT.active) return;
  $$("button, input[type=submit]", root || document).forEach(b => {
    if (b.closest("#supportBar, .supportEnded, .toast")) return;
    const label = `${b.textContent || ""} ${b.getAttribute("aria-label") || ""} ${b.title || ""}`.trim();
    const write = b.hasAttribute("data-support-write") || b.classList.contains("danger") || b.type === "submit"
      || (b.dataset.act && SUPPORT_WRITE_RX.test(label));
    if (!write || b.hasAttribute("data-support-read")) return;
    b.disabled = true;
    b.setAttribute("data-support-locked", "");
    b.title = "Read-only support view: changes are disabled.";
  });
  $$("#orgSel", root || document).forEach(sel => { sel.disabled = true; });
}

/* ---------------------------------------------------------------- api */
/* Header names must match what the backend actually reads (app.py):
   x-org-id, x-user-id, x-user-role, x-api-key, Authorization: Bearer.
   Sending X-Organization-Id / X-Actor-Role is silently ignored by the server. */
/** True when this page's session is the server's cookie (/ui/session.js): the console as served by
    the API it talks to, outside a support view. An API on another origin sets no cookie for this
    page, and a support view must not touch the operator's own session. */
function cookieSession() { return !!window.MorrowSession && !SUPPORT.active && !crossOrigin(); }
function headers(json = false) {
  const h = {};
  if (json)    h["Content-Type"]  = "application/json";
  /* Says the request comes from the server's own page: a sign-in then puts the refresh token in the
     cookie and leaves it out of the answer, and /auth/refresh and /auth/logout read the cookie. */
  if (cookieSession()) h["X-Morrow-Session"] = "cookie";
  if (S.key)   h["x-api-key"]     = S.key;
  if (S.token) h["Authorization"] = "Bearer " + S.token;
  if (S.org)   h["x-org-id"]      = S.org;
  if (S.actor) h["x-user-id"]     = S.actor;
  if (S.role)  h["x-user-role"]   = S.role;
  /* /platform/* is gated by a separate operator key (MORROW_PLATFORM_ADMIN_KEY) and rejects the
     normal user identity, so it needs its own header. Without it those endpoints answer 503/403. */
  if (S.platKey) h["x-platform-key"] = S.platKey;
  return h;
}
async function rawFetch(path, { method, body, timeout }) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeout);
  /* A FormData body is a multipart upload: the browser sets Content-Type with its boundary. */
  const form = typeof FormData !== "undefined" && body instanceof FormData;
  try {
    return await fetch(S.base + path, {
      method,
      headers: headers(body !== undefined && !form),
      body: body === undefined ? undefined : (form || typeof body === "string" ? body : JSON.stringify(body)),
      signal: ctl.signal,
    });
  } finally { clearTimeout(timer); }
}
/** A new access token after a 401, from the session cookie: the page cannot read it, the server
    answers /auth/refresh from it (/ui/session.js). Deduped across concurrent 401s. A pasted token
    has no session behind it and is not renewed. */
function refreshAccess() {
  if (S.refreshing) return S.refreshing;
  if (S.pasted || (!cookieSession() && !S.refresh)) return Promise.resolve(false);
  S.refreshing = (async () => {
    try {
      if (cookieSession()) { S.token = await MorrowSession.renew(); return !!S.token; }
      const res = await rawFetch("/auth/refresh", { method: "POST", body: { refresh_token: S.refresh }, timeout: 20000 });
      if (!res.ok) return false;
      const d = await res.json().catch(() => null);
      if (!d?.access_token) return false;
      S.token = d.access_token;
      return true;
    } catch { return false; }
    finally { S.refreshing = null; }
  })();
  return S.refreshing;
}
async function api(path, opts = {}) {
  const { method = "GET", body, raw = false, timeout = 45000, _retried = false } = opts;
  if (SUPPORT.active && !/^(GET|HEAD)$/i.test(method) && path !== "/support-session/end") {
    const e = new Error("403 · Support view is read-only: changes are disabled."); e.status = 403; throw e;
  }
  if (SUPPORT.active && SUPPORT.ended) { const e = new Error("401 · Support session has ended."); e.status = 401; throw e; }
  let res;
  try {
    res = await rawFetch(path, { method, body, timeout });
  } catch (e) {
    if (e.name === "AbortError") throw new Error("Request timed out");
    throw new Error(`Network error — cannot reach ${S.base}${crossOrigin() ? " (blocked by the page's CSP connect-src)" : ""}`);
  }
  if (SUPPORT.active && res.status === 401 && res.headers.get("x-support-session") === "ended") {
    const d = await res.json().catch(() => null);
    supportEnd(d?.detail || "This support session has ended.", "Support session ended");
    const e = new Error(`401 · ${d?.detail || "Support session has ended."}`); e.status = 401; throw e;
  }
  /* One transparent refresh-and-replay on 401, then surface it. */
  if (res.status === 401 && !_retried && !path.startsWith("/auth/") && !SUPPORT.active) {
    if (await refreshAccess()) return api(path, { ...opts, _retried: true });
    onAuthLost();
  }
  const ct = res.headers.get("content-type") || "";
  const payload = ct.includes("json") ? await res.json().catch(() => null) : await res.text();
    if (!res.ok) {
    const msg = isObj(payload) ? (payload.detail || payload.message || payload.error || JSON.stringify(payload)) : String(payload || "");
    const err = new Error(`${res.status} · ${String(msg).slice(0, 220)}`);
    err.status = res.status;
    throw err;
  }
  return raw ? { data: payload, res } : payload;
}
/** True when the configured API base is a different origin than the page.
    The server's CSP sets connect-src to 'self' + localhost, so cross-origin fetches are blocked. */
function crossOrigin() {
  try { return new URL(S.base, location.href).origin !== location.origin; }
  catch { return false; }
}
let authLostAt = 0;
function onAuthLost() {
  window.clearDataControlStrip?.();
  if (Date.now() - authLostAt < 5000) return;   // don't stack prompts on a burst of 401s
  authLostAt = Date.now();
  const hadSession = !!S.token;   // a first visit has nothing that could have expired
  S.token = ""; S.pasted = false; saveAuth();
  if (hadSession && S.demo) toast("Your demo workspace has ended and was deleted. Start a new one to keep exploring.", "info", "Demo ended");
  else if (hadSession) toast("Your session expired or is not valid. Sign in again to continue.", "bad", "Authentication required");
  showAuthGate();
}
/** Never-throws fetch — panels degrade instead of killing the view. */
async function safe(path, opts) {
  try { return { ok: true, data: await api(path, opts) }; }
  catch (e) { return { ok: false, err: e.message || String(e), status: e.status ?? statusOf(e) }; }
}
/** Recover the HTTP status from an error message like "401 · missing bearer token". */
const statusOf = (e) => { const m = /^(\d{3}) · /.exec(e?.message || ""); return m ? Number(m[1]) : undefined; };
/** Parallel safe fetch: all(["/a","/b"]) → [{ok,data},…] */
const all = (paths) => Promise.all(paths.map(p => typeof p === "string" ? safe(p) : safe(p[0], p[1])));
/** Pull an array out of whatever envelope the endpoint used. */
function rows(d, ...keys) {
  if (Array.isArray(d)) return d;
  if (!isObj(d)) return [];
  for (const k of [...keys, "items", "results", "data", "rows", "list", "entries"]) {
    if (Array.isArray(d[k])) return d[k];
  }
  const arrays = Object.values(d).filter(Array.isArray);
  return arrays.length === 1 ? arrays[0] : [];
}

/* ---------------------------------------------------------------- toasts */
let toastSeq = 0;
function toast(msg, kind = "info", title = "") {
  const id = "t" + (++toastSeq);
  const ic = kind === "ok" ? I.check : kind === "bad" ? I.alert : I.info;
  const box = document.createElement("div");
  box.className = "toast " + kind;
  box.id = id;
  box.innerHTML = `${ic}<div class="grow">${title ? `<b>${H(title)}</b>` : ""}<div class="tm">${H(msg)}</div></div>
    <button class="tx" type="button" aria-label="Dismiss">&times;</button>`;
  box.querySelector(".tx").onclick = () => kill();
  $("#toasts").append(box);
  const kill = () => { box.classList.add("out"); setTimeout(() => box.remove(), 220); };
  setTimeout(kill, kind === "bad" ? 8000 : 4200);
  return kill;
}
const ok  = (m, t) => toast(m, "ok", t);
const err = (m, t = "Request failed") => toast(m, "bad", t);

/* ---------------------------------------------------------------- charts (inline SVG) */
/* Charts are drawn flat, from the data passed to each helper. The 3D layer that
 * used to take over these blocks (charts3d.js) was decoration and is gone; the
 * helpers still pass their cfg here, which is now unused. */
function c3dWrap(type, cfg, inner) {
  return inner;
}
/* Modelled or reference output says so, with its date, sources and assumptions
 * one hover or focus away. Endpoints mark themselves with `model_basis`. */
function basisBadge(d) {
  const b = d?.model_basis;
  if (!b) return "";
  const kind = { model: "Model", reference: "Reference data", seed: "Seed data" }[b.kind] || "Model";
  const detail = [b.summary, b.as_of ? `As of ${b.as_of}` : "",
    ...(b.sources || []).map(s => `Source: ${s}`), ...(b.assumptions || []).slice(0, 8).map(a => `Assumes: ${a}`)].filter(Boolean).join("\n");
  return `<span class="basisBadge" tabindex="0" title="${H(detail)}" aria-label="${H(`${kind}. ${detail}`)}">${H(kind)}${b.as_of ? ` · ${H(b.as_of)}` : ""}</span>`;
}
function sparkline(vals, { w = 200, h = 30, color = "var(--brand)", fill = true, id = "sp" + Math.random().toString(36).slice(2, 8) } = {}) {
  const v = (vals || []).map(Number).filter(n => isFinite(n));
  if (v.length < 2) return `<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="height:${h}px"></svg>`;
  const mn = Math.min(...v), mx = Math.max(...v), sp = (mx - mn) || 1;
  const X = i => (i / (v.length - 1)) * w;
  const Y = n => h - 3 - ((n - mn) / sp) * (h - 6);
  const d = v.map((n, i) => `${i ? "L" : "M"}${X(i).toFixed(1)},${Y(n).toFixed(1)}`).join("");
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="height:${h}px">
    ${fill ? `<defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="${color}" stop-opacity=".32"/><stop offset="100%" stop-color="${color}" stop-opacity="0"/>
    </linearGradient></defs><path class="fillArea" d="${d}L${w},${h}L0,${h}Z" fill="url(#${id})"/>` : ""}
    <path class="ln" pathLength="1" d="${d}" stroke="${color}"/>
  </svg>`;
}

function areaChart(points, { h = 190, color = "var(--brand)", yFmt = COMPACT, label = "", zeroMsg = "" } = {}) {
  const pts = (points || []).filter(p => p && isFinite(Number(p.v)));
  if (pts.length < 2) return emptyBox("Not enough data points to plot", I.chart);
  const vs = pts.map(p => Number(p.v));
  /* an all-zero series carries no information — say so instead of drawing a fake axis */
  if (vs.every(v => v === 0)) {
    return emptyBox(zeroMsg || `Every point in this series is zero (${pts.length} intervals recorded). Nothing to plot yet.`,
      I.chart, "No activity recorded");
  }
  const w = 760, padL = 46, padR = 12, padT = 12, padB = 26;
  const rawMx = Math.max(...vs), rawMn = Math.min(...vs, 0);
  /* flat non-zero series: pad the range so the line sits mid-chart instead of on the axis */
  const flat = rawMx === rawMn;
  const mx = flat ? rawMx * 1.25 || 1 : rawMx, mn = flat ? 0 : rawMn, sp = (mx - mn) || 1;
  const X = i => padL + (i / (pts.length - 1)) * (w - padL - padR);
  const Y = n => padT + (1 - (n - mn) / sp) * (h - padT - padB);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${X(i).toFixed(1)},${Y(p.v).toFixed(1)}`).join("");
  const gid = "ac" + Math.random().toString(36).slice(2, 8);
  const step = Math.max(1, Math.round(pts.length / 7));
  /* build ticks, dropping any whose formatted label repeats (avoids "$1 $1 $1") */
  const ticks = [];
  const seen = new Set();
  for (let i = 0; i <= 4; i++) {
    const val = mn + (sp * i) / 4, lab = String(yFmt(val));
    if (seen.has(lab) && i !== 4) continue;
    seen.add(lab); ticks.push({ val, lab });
  }
  return c3dWrap("area", {
    label, color, h, mn, mx,
    pts: pts.map(p => ({ k: String(p.k), v: Number(p.v), f: String(yFmt(p.v)) })),
    ticks: ticks.map(t => ({ v: t.val, lab: t.lab })),
  }, `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="${H(label || "Trend chart")}">
    <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="${color}" stop-opacity=".30"/><stop offset="100%" stop-color="${color}" stop-opacity="0"/>
    </linearGradient></defs>
    ${ticks.map(({ val, lab }) => {
      const y = Y(val).toFixed(1);
      return `<line class="gl" x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}"/>
              <text class="ax" x="${padL - 7}" y="${y}" text-anchor="end" dominant-baseline="middle">${H(lab)}</text>`;
    }).join("")}
    <path class="fillArea" d="${line}L${X(pts.length - 1).toFixed(1)},${h - padB}L${padL},${h - padB}Z" fill="url(#${gid})"/>
    <path class="ln" pathLength="1" d="${line}" stroke="${color}"/>
    ${pts.map((p, i) => `<circle class="pt" cx="${X(i).toFixed(1)}" cy="${Y(p.v).toFixed(1)}" r="${pts.length > 30 ? 0 : 3}" fill="${color}"><title>${H(p.k)} · ${yFmt(p.v)}</title></circle>`).join("")}
    ${pts.map((p, i) => (i % step === 0 || i === pts.length - 1)
      ? `<text class="ax" x="${X(i).toFixed(1)}" y="${h - 8}" text-anchor="middle">${H(String(p.k).slice(0, 10))}</text>` : "").join("")}
  </svg>`);
}

function barChart(items, { h = 190, horizontal = false, fmt = COMPACT, color } = {}) {
  const list = (items || []).filter(x => x && isFinite(Number(x.v)));
  if (!list.length) return emptyBox("No data to chart", I.chart);
  const mx = Math.max(...list.map(x => Number(x.v)), 1);
  // Past fourteen categories columns get too thin to read, so long lists stay flat.
  const bars3d = list.length <= 14 ? {
    items: list.map((x, i) => ({ k: TITLE(x.k), v: Number(x.v), f: String(fmt(x.v)), c: x.c || color || PALETTE[i % PALETTE.length] })),
  } : null;
  if (horizontal) {
    return c3dWrap("bar", bars3d, `<div class="stack">${list.map((x, i) => `
      <div>
        <div class="spread" style="margin-bottom:4px">
          <span style="font-size:12px;font-weight:560;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${H(TITLE(x.k))}</span>
          <b class="mono" style="font-size:11.5px;flex:none">${fmt(x.v)}</b>
        </div>
        <div class="bar"><i style="width:${(Number(x.v) / mx * 100).toFixed(1)}%;background:${x.c || color || PALETTE[i % PALETTE.length]};animation-delay:${(i * 50)}ms"></i></div>
      </div>`).join("")}</div>`);
  }
  const w = 760, padL = 44, padR = 10, padT = 12, padB = 30;
  const bw = (w - padL - padR) / list.length;
  const seen = new Set();
  const ticks = Array.from({ length: 5 }, (_, i) => ({ i, lab: String(fmt(mx * i / 4)) }))
    .filter(({ i, lab }) => { if (seen.has(lab) && i !== 4) return false; seen.add(lab); return true; });
  return c3dWrap("bar", bars3d, `<svg class="chart" viewBox="0 0 ${w} ${h}">
    ${ticks.map(({ i, lab }) => {
      const y = (padT + (1 - i / 4) * (h - padT - padB)).toFixed(1);
      return `<line class="gl" x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}"/>
              <text class="ax" x="${padL - 7}" y="${y}" text-anchor="end" dominant-baseline="middle">${H(lab)}</text>`;
    }).join("")}
    ${list.map((x, i) => {
      const bh = (Number(x.v) / mx) * (h - padT - padB);
      const bx = padL + i * bw + bw * 0.18, by = h - padB - bh;
      return `<rect class="barRect" style="animation-delay:${(i * 45)}ms" x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${(bw * 0.64).toFixed(1)}" height="${Math.max(1, bh).toFixed(1)}"
        rx="3" fill="${x.c || color || PALETTE[i % PALETTE.length]}" opacity=".9"><title>${H(TITLE(x.k))}: ${fmt(x.v)}</title></rect>
        <text class="ax" x="${(padL + i * bw + bw / 2).toFixed(1)}" y="${h - 10}" text-anchor="middle">${H(String(x.k).slice(0, 9))}</text>`;
    }).join("")}
  </svg>`);
}

function donut(segs, { size = 138, thick = 15, center = "", sub = "" } = {}) {
  const list = (segs || []).map(s => ({ ...s, v: Number(s.v) || 0 })).filter(s => s.v > 0);
  const total = list.reduce((a, b) => a + b.v, 0);
  const r = (size - thick) / 2, C = 2 * Math.PI * r, cx = size / 2;
  let acc = 0;
  const arcs = total ? list.map((s, i) => {
    const frac = s.v / total, dash = `${(frac * C).toFixed(2)} ${(C - frac * C).toFixed(2)}`;
    const off = -acc * C; acc += frac;
    // --circ/--dash/--gap let the sweep keyframe end on exactly the arc computed here.
    return `<circle class="arcSeg" style="--circ:${C.toFixed(2)};--dash:${(frac * C).toFixed(2)};--gap:${(C - frac * C).toFixed(2)};animation-delay:${(i * 90)}ms"
      cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="${s.c || PALETTE[i % PALETTE.length]}"
      stroke-width="${thick}" stroke-dasharray="${dash}" stroke-dashoffset="${off.toFixed(2)}" stroke-linecap="butt"
      transform="rotate(-90 ${cx} ${cx})"><title>${H(TITLE(s.k))}: ${NUM(s.v)} (${PCT(frac * 100)})</title></circle>`;
  }).join("") : `<circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="var(--surface3)" stroke-width="${thick}"/>`;
  return c3dWrap("donut", total ? {
    center: String(center || COMPACT(total)), sub,
    segs: list.map((s, i) => ({ k: TITLE(s.k), v: s.v, f: NUM(s.v), p: PCT(s.v / total * 100), c: s.c || PALETTE[i % PALETTE.length] })),
  } : null, `<div class="donutWrap">
    <div style="position:relative;flex:none;width:${size}px;height:${size}px">
      <svg class="chart" viewBox="0 0 ${size} ${size}" style="height:${size}px">${arcs}</svg>
      <div style="position:absolute;inset:0;display:grid;place-content:center;text-align:center">
        <b style="font-size:22px;font-weight:700;letter-spacing:-.04em;line-height:1;font-variant-numeric:tabular-nums">${center || COMPACT(total)}</b>
        ${sub ? `<small style="font-size:9.5px;color:var(--ink3);text-transform:uppercase;letter-spacing:.12em;font-weight:700;margin-top:4px">${H(sub)}</small>` : ""}
      </div>
    </div>
    <div class="stack grow" style="min-width:130px">
      ${list.length ? list.map((s, i) => `<div class="spread" style="font-size:12px">
        <span class="row tight" style="min-width:0"><i class="mark" style="background:${s.c || PALETTE[i % PALETTE.length]}"></i>
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${H(TITLE(s.k))}</span></span>
        <b class="mono" style="font-size:11.5px;flex:none">${NUM(s.v)}</b></div>`).join("")
        : `<span style="font-size:12px;color:var(--ink3)">No distribution data</span>`}
    </div>
  </div>`);
}

function gauge(value, { label = "", max = 100, size = 168, tone } = {}) {
  const v = clamp(Number(value) || 0, 0, max), frac = v / max;
  const r = size / 2 - 14, cx = size / 2, cy = size / 2 + 6;
  const arc = (f) => {
    const a = Math.PI * (1 - f);
    return `${(cx + r * Math.cos(a)).toFixed(1)},${(cy - r * Math.sin(a)).toFixed(1)}`;
  };
  const col = tone || (frac >= .7 ? "var(--ok)" : frac >= .4 ? "var(--warn)" : "var(--bad)");
  const len = Math.PI * r;
  return c3dWrap("gauge", { frac, col, text: NUM(v, v % 1 ? 1 : 0), label, max }, `<div class="gaugeWrap" style="width:${size}px;height:${size * 0.66}px;margin-inline:auto">
    <svg class="chart" viewBox="0 0 ${size} ${size * 0.66}" style="height:${size * 0.66}px">
      <path d="M${arc(0)} A${r},${r} 0 0 1 ${arc(1)}" fill="none" stroke="var(--surface3)" stroke-width="12" stroke-linecap="round"/>
      <path class="gaugeArc" d="M${arc(0)} A${r},${r} 0 0 1 ${arc(1)}" fill="none" stroke="${col}" stroke-width="12" stroke-linecap="round"
        stroke-dasharray="${len.toFixed(1)}" stroke-dashoffset="${(len * (1 - frac)).toFixed(1)}"
        style="--len:${len.toFixed(1)};--off:${(len * (1 - frac)).toFixed(1)}"/>
    </svg>
    <div class="gaugeTxt"><b style="color:${col}">${NUM(v, v % 1 ? 1 : 0)}</b>${label ? `<small>${H(label)}</small>` : ""}</div>
  </div>`);
}

/* Crypto risk map — a real relationship map, built to be read.
 *
 * The first version was a scatter of bright balls with labels landing on top of
 * one another. This keeps the map: nodes sit in a sector per type, edges bundle
 * through the centre as hairline arcs, and the mark carries the risk. Only the
 * riskiest nodes are labelled, so nothing collides; everything else answers on
 * hover. */
const GRAPH_SECTORS = ["scan", "repository", "repo", "asset", "remediation", "fix", "next fix"];
function graphSectorRank(type) {
  const i = GRAPH_SECTORS.indexOf(String(type || "").toLowerCase());
  return i < 0 ? GRAPH_SECTORS.length : i;
}
function graphRiskTone(risk) {
  return risk >= 70 ? "var(--bad)" : risk >= 45 ? "var(--warn)" : risk >= 20 ? "var(--info)" : "var(--ink3)";
}
function forceGraph(nodes, edges, { h = 400, colorBy = "type", labelTop = 7 } = {}) {
  const N = (nodes || []).slice(0, 160);
  if (!N.length) return emptyBox("Graph has no nodes yet — run a scan to populate it", I.network);

  const riskOf = {}, labelOf = {};
  N.forEach(n => {
    riskOf[n.id] = clamp(Number(n.risk_score ?? n.risk ?? 0) || 0, 0, 100);
    labelOf[n.id] = String(n.label || n.id).replace(/^[a-z]+:/, "");
  });

  const byType = new Map();
  N.forEach(n => {
    const t = String(n[colorBy] ?? "node");
    if (!byType.has(t)) byType.set(t, []);
    byType.get(t).push(n);
  });
  const sectors = [...byType.entries()]
    .sort((a, b) => graphSectorRank(a[0]) - graphSectorRank(b[0]) || a[0].localeCompare(b[0]))
    .map(([type, list]) => ({ type, list: list.sort((x, y) => (riskOf[y.id] || 0) - (riskOf[x.id] || 0)) }));

  const w = 900, height = Math.max(340, Math.min(h, 500));
  const cx = w / 2, cy = height / 2;
  // An ellipse, not a circle: labels run sideways, so the map needs a wide band
  // free horizontally and only a little vertically. A circle sized for the
  // horizontal reserve would waste most of the canvas.
  const rx = cx - 152, ry = cy - 44;
  const TAU = Math.PI * 2, gap = sectors.length > 1 ? .10 : 0;

  // Each type owns an arc of the circle; nodes spread along it, and a crowded
  // type steps onto a second ring rather than piling up.
  const pos = {};
  sectors.forEach((sec, si) => {
    const from = si / sectors.length * TAU + gap / 2;
    const to = (si + 1) / sectors.length * TAU - gap / 2;
    const perRing = Math.max(1, Math.ceil(sec.list.length / Math.ceil(sec.list.length / 12)));
    sec.mid = (from + to) / 2;
    sec.list.forEach((n, i) => {
      const step = Math.floor(i / perRing) * 0.14;
      const k = sec.list.length === 1 ? .5 : (i % perRing) / Math.max(1, Math.min(perRing, sec.list.length) - 1);
      const a = from + (to - from) * (Number.isFinite(k) ? k : .5);
      pos[n.id] = { x: cx + Math.cos(a) * rx * (1 - step), y: cy + Math.sin(a) * ry * (1 - step), a };
    });
  });

  const E = (edges || []).filter(e => pos[e.source ?? e.from] && pos[e.target ?? e.to]).slice(0, 500);
  const peak = N.reduce((m, n) => Math.max(m, riskOf[n.id] || 0), 0);
  const QUIET = 18;
  const flowAt = Math.max(QUIET, peak * 0.62);
  const motionOn = peak >= QUIET;

  // Edges bundle toward the middle, which keeps the centre readable instead of
  // filling it with straight lines crossing at every angle.
  const edgeMarkup = E.map(e => {
    const sid = e.source ?? e.from, tid = e.target ?? e.to;
    const a = pos[sid], b = pos[tid];
    const d = `M${a.x.toFixed(1)},${a.y.toFixed(1)} Q${cx.toFixed(1)},${cy.toFixed(1)} ${b.x.toFixed(1)},${b.y.toFixed(1)}`;
    const r = Math.max(riskOf[sid] || 0, riskOf[tid] || 0);
    const tip = `<title>${H(labelOf[sid] || sid)} → ${H(labelOf[tid] || tid)} · risk ${NUM(Math.round(r))}</title>`;
    if (!motionOn || r < flowAt) return `<path class="gedge" d="${d}">${tip}</path>`;
    const rel = peak > flowAt ? (r - flowAt) / (peak - flowAt) : 1;
    return `<path class="gedge flow" style="--edge-speed:${(3.6 - rel * 1.1).toFixed(2)}s" d="${d}">${tip}</path>`;
  }).join("");

  const sectorKey = sectors.map(sec =>
    `<i><span class="gSectorDot" aria-hidden="true"></span>${H(TITLE(sec.type))}<b>${sec.list.length}</b></i>`).join("");

  // Label only what the reader came for; everything else answers on hover.
  const named = new Set([...N].sort((a, b) => (riskOf[b.id] || 0) - (riskOf[a.id] || 0))
    .slice(0, labelTop).map(n => n.id));

  const nodeMarkup = N.map(n => {
    const p = pos[n.id], risk = riskOf[n.id] || 0;
    const rad = 4 + risk / 34;
    const hot = motionOn && risk >= flowAt ? " hot" : "";
    const label = named.has(n.id)
      ? (() => {
          const cos = Math.cos(p.a), lr = 13 + rad;
          const anchor = cos > .3 ? "start" : cos < -.3 ? "end" : "middle";
          const text = labelOf[n.id];
          return `<text class="gLabel" x="${(p.x + Math.cos(p.a) * lr).toFixed(1)}" y="${(p.y + Math.sin(p.a) * lr + 3).toFixed(1)}"
            text-anchor="${anchor}">${H(text.length > 22 ? text.slice(0, 21) + "…" : text)}</text>`;
        })()
      : "";
    return `<g class="gnode${hot}"><title>${H(labelOf[n.id])}${risk ? ` · risk ${NUM(risk)}` : ""} · ${H(TITLE(String(n[colorBy] ?? "node")))}</title>
      <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${rad.toFixed(1)}" fill="${graphRiskTone(risk)}"/>
      ${label}</g>`;
  }).join("");

  const key = [["Critical", 70], ["High", 45], ["Elevated", 20], ["Low", 0]]
    .map(([k, v]) => `<i><span class="mark" style="background:${graphRiskTone(v)}"></span>${k}</i>`).join("");
  return c3dWrap("graph", {
    h: height, top: [...named],
    nodes: N.map(n => ({ id: n.id, label: labelOf[n.id], type: TITLE(String(n[colorBy] ?? "node")), risk: riskOf[n.id] || 0 })),
    edges: E.map(e => ({ s: e.source ?? e.from, t: e.target ?? e.to })),
  }, `<svg class="chart graphChart" viewBox="0 0 ${w} ${height}" style="height:${height}px" role="img" aria-label="Relationship graph">
    ${edgeMarkup}${nodeMarkup}
  </svg>`) + `
  <div class="legend sectorKey">${sectorKey}</div>
  <div class="legend">${key}</div>`;
}

/* ---------------------------------------------------------------- building blocks */
function emptyBox(msg, icon = I.inbox, title = "Nothing here yet") {
  return `<div class="empty">${icon}<b>${H(title)}</b><p>${H(msg)}</p></div>`;
}
/** True when an endpoint says it has not got enough of your data to answer. */
function unmeasured(d) { return !!d && d.available === false; }
/** The one way the console says "we have not measured this yet".
    It never shows a number, and it says what to do to get one. */
function notEnoughData(d, { title = "Not enough data yet", to = "scans", cta = "Start a TLS scan" } = {}) {
  const min = d?.minimum_data || {};
  const need = Object.entries(min)
    .filter(([k]) => k !== "how_to_get_it")
    .map(([k, v]) => `${NUM(v)} ${String(k).replace(/_/g, " ")}`)
    .join(", ");
  return `<div class="empty">${I.inbox}<b>${H(title)}</b>
    <p>${H(d?.reason || "This figure is measured from your own data, and there is none on record yet.")}</p>
    ${need ? `<p style="font-size:11.5px;color:var(--ink3)">Minimum needed: ${H(need)}. ${H(min.how_to_get_it || "")}</p>` : ""}
    <div class="row" style="justify-content:center;margin-top:10px">${actBtn(cta, "nav", { cls: "btn sm pri", data: { to } })}</div>
  </div>`;
}
function errBox(msg, path = "") {
  return `<div class="banner warn">${I.alert}<div><b>Endpoint unavailable</b>
    <span class="bx">${H(msg)}${path ? ` · <span class="mono">${H(path)}</span>` : ""}</span></div></div>`;
}
/** Render a safe() result: data ? fn(data), failure ? inline notice. */
function bind(r, fn, path = "") {
  if (!r) return errBox("No response", path);
  if (!r.ok) return errBox(r.err, path);
  try { return fn(r.data); }
  catch (e) { return errBox("Render error: " + e.message, path); }
}
function card(title, body, { sub = "", act = "", icon = "", flush = false, lift = true, tight = false } = {}) {
  return `<section class="card${lift ? " lift" : ""}">
    ${title ? `<div class="cardHead"><div class="grow"><h3>${icon}${H(title)}</h3>${sub ? `<p>${H(sub)}</p>` : ""}</div>${act ? `<div class="act">${act}</div>` : ""}</div>` : ""}
    <div class="cardBody${flush ? " flush" : ""}${tight ? " tight" : ""}">${body}</div>
  </section>`;
}
function kpi(label, value, { icon = I.activity, tone = "var(--brand)", sub = "", spark = null, unit = "" } = {}) {
  return `<div class="kpi lift" style="--tone:${tone}">
    <div class="kh">${icon}<small>${H(label)}</small></div>
    <b>${value}${unit ? `<span class="unit">${H(unit)}</span>` : ""}</b>
    ${sub ? `<div class="sub">${sub}</div>` : ""}
    ${spark ? `<div class="spark">${sparkline(spark, { color: tone })}</div>` : ""}
  </div>`;
}
function table(cols, list, { max = "", empty = "No records found", cls = "" } = {}) {
  if (!list || !list.length) return emptyBox(empty);
  /* A scroll container needs to be focusable, or keyboard-only users cannot scroll it
     (WCAG 2.1 "scrollable-region-focusable"). role/label keep it announced sensibly. */
  return `<div class="tw ${cls}" ${max ? `style="--tmax:${max}"` : ""}
    tabindex="0" role="region" aria-label="Scrollable table"><table>
    <thead><tr>${cols.map(c => `<th ${c.num ? 'class="num"' : ""} ${c.w ? `style="width:${c.w}"` : ""}>${H(c.h)}</th>`).join("")}</tr></thead>
    <tbody>${list.map((r, i) => `<tr>${cols.map(c => `<td ${c.num ? 'class="num"' : ""}>${c.f(r, i) ?? "—"}</td>`).join("")}</tr>`).join("")}</tbody>
  </table></div>`;
}
function kvList(pairs) {
  const list = pairs.filter(p => p && p[1] !== undefined && p[1] !== null && p[1] !== "");
  if (!list.length) return emptyBox("No attributes returned");
  return `<dl class="kv">${list.map(([k, v]) => `<dt>${H(k)}</dt><dd>${v}</dd>`).join("")}</dl>`;
}
/** Auto-render an unknown object as a readable key/value card. */
function autoKV(obj, { skip = [], limit = 40 } = {}) {
  if (!isObj(obj)) return `<pre class="out">${H(JSON.stringify(obj, null, 2))}</pre>`;
  const drop = new Set(["api_version", "generated_at", "org_id", "organization_id", ...skip]);
  const pairs = Object.entries(obj)
    .filter(([k, v]) => !drop.has(k) && v !== null && v !== "" && !(Array.isArray(v) && !v.length))
    .slice(0, limit)
    .map(([k, v]) => [TITLE(k), isObj(v) || Array.isArray(v)
      ? `<span class="mono" style="font-size:11px;color:var(--ink3)">${H(JSON.stringify(v).slice(0, 90))}</span>`
      : (typeof v === "number" ? `<span class="mono">${NUM(v, v % 1 ? 2 : 0)}</span>`
        : (TONE(v) ? rawPill(v) : `<span>${H(String(v).slice(0, 160))}</span>`))]);
  // Every field was null, blank or an empty list: say so once instead of drawing
  // a list of empty rows, which is what made several panels look broken.
  if (!pairs.length) return emptyBox("The endpoint answered, but every field was empty.", I.inbox, "Nothing reported");
  return kvList(pairs);
}
function skel(n = 3, h = 42) {
  return `<div class="stack" style="padding:14px">${Array.from({ length: n }, (_, i) =>
    `<div class="sk" style="height:${h}px;opacity:${1 - i * 0.14}"></div>`).join("")}</div>`;
}
function sec(title, body, act = "") {
  return `<section class="sec"><div class="secHead"><h2>${H(title)}</h2><i class="rule"></i>${act}</div>${body}</section>`;
}
function jsonCard(title, data, path) {
  return card(title, `<pre class="out">${H(JSON.stringify(data, null, 2))}</pre>`,
    { icon: I.terminal, sub: path, act: `<button class="btn xs" data-copy='${H(JSON.stringify(data))}'>Copy</button>` });
}
/** action button helper: data-act triggers registered handler */
const actBtn = (label, act, { cls = "btn sm", icon = "", data = {} } = {}) =>
  `<button class="${cls}" data-act="${act}" ${Object.entries(data).map(([k, v]) => `data-${k}="${H(v)}"`).join(" ")}>${icon}${H(label)}</button>`;

/* ---------------------------------------------------------------- nav registry */
const NAV = [
  { g: "Command", ch: "grade", items: [
    { id: "overview",   n: "Overview",         i: I.grid,      d: "Executive posture, Q-Day horizon and evidence signals" },
    { id: "scans",      n: "TLS Scanner",      i: I.radar,     d: "Run external TLS posture scans and diff against baseline" },
    { id: "assets",     n: "Asset Inventory",  i: I.server,    d: "Cryptographic asset registry, owners, tags and collections" },
    { id: "cbom",       n: "CBOM / SBOM",      i: I.layers,    d: "CycloneDX cryptographic bill of materials" },
  ]},
  /* Quantum Risk is folded into the "Why it matters" panel on Overview: not in the sidebar, each
     view still opens from that panel and at its own address (/ui/#hndl and so on). */
  { g: "Quantum Risk", ch: "league", fold: true, items: [
    { id: "hndl",       n: "HNDL Exposure",    i: I.hourglass, d: "Harvest-now-decrypt-later exposure and priority queue" },
    { id: "qday",       n: "Quantum threat board", i: I.clock, d: "How close Q-Day is, with every source: opens /threat" },
    { id: "graph",      n: "Blast Radius",     i: I.network,   d: "Security graph, certificate blast radius and CA contagion" },
    { id: "canaries",   n: "Canaries & QTISN", i: I.bird,      d: "Cryptographic canary tokens and threat-intel network" },
  ]},
  /* ent: an enterprise view. Hidden until the Enterprise switch in Settings is on (S.enterprise);
     nothing is removed, and each one still opens at its own address. */
  { g: "Act", ch: "conn", items: [
    { id: "data-control", n: "Data Control", i: I.lock, ent: true, d: "AI permissions, data boundary, support access and signed processing receipts" },
    { id: "airlock",    n: "Quantum Airlock",  i: I.lock,      ent: true, d: "Privacy wall, Trust Passports, proof packages and sovereign AI controls" },
    { id: "gateway",    n: "Website Gateway", i: I.shield,    ent: true, d: "Domain ownership, compatibility, filtering policies and verified gateway observations" },
    { id: "signing",    n: "Signing",          i: I.lock,      d: "Post-quantum signatures for your releases and pages: keys, signatures, revocations" },
    { id: "remediation",n: "Remediation",      i: I.wrench,    d: "Fix queue, autopilot, playbooks and code generation" },
    { id: "scanners",   n: "Deep Scanners",    i: I.bug,       ent: true, d: "SAST, secrets, dependencies, binary, mobile and IaC" },
    { id: "operations", n: "Operations",       i: I.activity,  ent: true, d: "Observatory, drift, SLA, schedules and telemetry" },
  ]},
  { g: "Assure", ch: "atlas", items: [
    { id: "governance", n: "Governance",       i: I.scale,     ent: true, d: "Policies, enforcement, compliance evidence and maturity" },
    { id: "board",      n: "Board & ROI",      i: I.briefcase, ent: true, d: "Board risk weather, ROI modelling and actuarial models" },
    { id: "vendors",    n: "Third Party",      i: I.truck,     ent: true, d: "Vendor assessments, scorecards and attestations" },
  ]},
  { g: "Settings", ch: "tools", items: [
    { id: "integrations",n: "Integrations",    i: I.plug,      d: "GitHub, Cloudflare, Slack, Jira, webhooks and CI/CD gates" },
    { id: "admin",      n: "Administration",   i: I.shield,    d: "Launch readiness, users, organizations, audit trail and platform control" },
    { id: "api",        n: "API Explorer",     i: I.terminal,  d: "Browse the endpoint catalog or call any backend route directly" },
  ]},
  { g: "Help", ch: "ref", items: [
    { id: "guide",      n: "Guide & Tutorial", i: I.book,      d: "What every screen does, how to use it, and a first-run walkthrough" },
    { id: "knowledge",  n: "Knowledge",        i: I.book,      d: "Post-quantum knowledge base, provider capabilities and search" },
    { id: "g-airlock", n: "Airlock Guide", i: I.lock, ent: true, body: `
      <p><b>What it is:</b> the minimum-access customer onboarding path. Airlock lets a customer run
      a reviewed collector inside their own boundary and send signed cryptographic evidence without
      default upload of source code, private keys, secrets, packet payloads or broad system data.</p>
      <p><b>Use it when</b> a buyer says they do not want a scanner deeply inside their systems. Start
      at <code>/ui/#airlock</code>, generate the agent package, let the customer review it, then require
      signed submissions before issuing production-grade evidence.</p>
      <p><b>Outputs:</b> onboarding status, flight-recorder proof, privacy CBOM fingerprint,
      remediation proof package, firmware provenance proof, compliance ledger credential and Trust
      Passport share.</p>` },
    { id: "g-trust-passport", n: "Passport Guide", i: I.file, ent: true, body: `
      <p><b>What it is:</b> the buyer-readable proof artifact. It summarizes what evidence was
      collected, whether signatures verified, which privacy boundary applied, what is ready, and
      what remains blocked.</p>
      <p><b>How to produce one:</b> use <b>Quantum Airlock</b> inside the console to generate a real
      passport and optional share token.</p>
      <p><b>Rule:</b> only share a Trust Passport publicly when the evidence is approved by the
      customer or clearly marked as demo data.</p>` },
    // operator: shown only once the server accepts this tab's platform key.
    { id: "g-admin-page", n: "Administrator Guide", i: I.shield, operator: true, ent: true, body: `
      <p>For vendor operators: the staff who run Morrow for customers. Customers never see this console or this guide.</p>
      <p>The operator console lives at <code>/vendor-admin/</code>. It is deliberately not linked from the public website. Your deployment team publishes its address behind your SSO or VPN gateway.</p>
      <p>What this guide does not claim: SSO was tested against a mocked identity provider and has not been run end to end against a real Okta, Entra ID or Google Workspace account. Section 21 lists what to configure and test before you rely on it.</p>
      <details class="faq"><summary>1. Signing in</summary>
      <p>The console shows a full-page sign-in until you are connected. What you see depends on how the server is configured.</p>
      <p><b>Sign in with SSO (production default)</b></p>
      <div class="stepList"><div class="stepItem"><div>Open <code>/vendor-admin/</code>. When SSO is configured, the screen shows <b>Sign in with SSO</b>. The key sign-in is folded underneath.</div></div><div class="stepItem"><div>Press <b>Sign in with SSO</b> and sign in at your company identity provider.</div></div><div class="stepItem"><div>Back in the console, access is granted only if your email is on the operator roster (<code>MORROW_ADMIN_OPERATOR_ROLES</code>) with a role, or, when no roster is set, in an allowed domain. Anyone else sees "Your account is not an authorized platform operator. Ask an owner to add you to the operator roster."</div></div><div class="stepItem"><div>If MFA is required (always in production and staging unless explicitly turned off), the console asks for an authenticator code. See below.</div></div></div>
      <p>Console sessions end after 30 minutes without activity (<code>MORROW_ADMIN_SESSION_IDLE_SECONDS</code>) and 8 hours after sign-in at the latest (<code>MORROW_ADMIN_SESSION_ABSOLUTE_SECONDS</code>). <b>Sign out</b> in the operator menu ends the session on the server too. SSO sessions live in a secure cookie that page scripts cannot read; nothing is stored in the tab. <b>Remember for this tab</b> only applies to key sign-in.</p>
      <p><b>MFA enrolment and recovery codes</b></p>
      <ul><li><b>First sign-in:</b> the screen <b>Set up your authenticator</b> shows a QR code and a text key (<b>Or type this key</b>). Scan it with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Okta Verify), enter the 6-digit code and press <b>Verify</b>.</li><li><b>Save your recovery codes:</b> 10 recovery codes appear once. Store them in a password manager, then press <b>I saved them — continue</b>. Each code works once.</li><li><b>Later sign-ins:</b> <b>Enter your authenticator code</b>. Lost your phone? Press <b>Use a recovery code</b>. Case and the dash don't matter.</li><li><b>New codes:</b> <b>Access › Operators &amp; roles › Multi-factor authentication › Regenerate recovery codes</b> (needs a current authenticator code). The old codes stop working.</li><li><b>Everything lost:</b> another <b>owner</b> opens <b>Reset another operator's MFA</b>, presses <b>Reset MFA…</b> and gives a reason. The person's console sessions end and they enrol again at next sign-in. Owners cannot reset their own MFA.</li><li><b>Wrong codes:</b> after 5 failed attempts in 5 minutes the identity must wait ("Too many MFA attempts. Wait five minutes and try again."). Attempts are recorded.</li></ul>
      <p>MFA secrets are encrypted with <code>MORROW_VAULT_MASTER_KEY</code>, so that key must be set for MFA to work.</p>
      <p><b>Step-up prompts</b></p>
      <p>Some actions ask for a fresh code when your last one is older than 15 minutes (<code>MORROW_ADMIN_STEP_UP_SECONDS</code>). This applies to SSO sessions and named operator keys with MFA enrolled; if MFA is required and you have not enrolled, the action is refused until you do. The shared key has no identity and is never asked. The dialog <b>Confirm with your authenticator</b> accepts a 6-digit code or a recovery code; after <b>Verify and continue</b> the action carries on. Actions that ask:</p>
      <ul><li>purge an organization</li><li>run a deleting retention pass</li><li>revoke every session in an organization</li><li>rotate an API key</li><li>change a customer's plan</li><li>migrate platform state</li><li>reset another operator's MFA</li></ul>
      <p><b>Named operator keys</b></p>
      <p>Scripts, Traffic Lens and people without SSO use named operator keys (<code>MORROW_PLATFORM_OPERATORS</code>, a JSON list of <code>name</code>, <code>role</code> and the key's <code>key_sha256</code>; create an entry with <code>cd backend &amp;&amp; python -m services.platform_operators --name alice --role operator</code>). The role is bound to the key and every audit event records the operator name.</p>
      <p>Open <b>Use an operator key</b> (it reads <b>Use a named operator key</b> when the shared key is disabled), paste the key into <b>Platform admin key</b> and press <b>Connect</b>. When MFA is required, or once the key has enrolled MFA, the key must be verified with a code before use; a verification lasts 8 hours (the absolute session length). The console handles enrolment and verification after you connect, through the MFA card on <b>Operators &amp; roles</b>.</p>
      <p><b>The shared key and break-glass, per environment</b></p>
      <ul><li><code>local</code> (the default) and any value other than those below: <b>Shared <code>MORROW_PLATFORM_ADMIN_KEY</code></b> Accepted, as <b>Shared platform key</b>, up to the ceiling <code>MORROW_PLATFORM_ADMIN_KEY_ROLE</code>. A request that does not ask for a role runs as auditor.. <b>MFA default</b> Off unless <code>MORROW_ADMIN_REQUIRE_MFA=1</code></li><li><code>production</code>, <code>prod</code>, <code>staging</code>, <code>stage</code>: <b>Shared <code>MORROW_PLATFORM_ADMIN_KEY</code></b> Refused ("The shared platform key is disabled in production. Sign in with SSO…") unless <code>MORROW_ALLOW_BREAK_GLASS_KEY=1</code>. <b>MFA default</b> On unless <code>MORROW_ADMIN_REQUIRE_MFA=0</code></li></ul>
      <p>Break-glass rules:</p>
      <ul><li>Use it only when SSO is down and nobody can sign in otherwise.</li><li>Turn it on with <code>MORROW_ALLOW_BREAK_GLASS_KEY=1</code> and a restart, then sign in with the shared key.</li><li>Every change, and the first read of each page per minute, is recorded as <code>platform.break_glass_used</code> with severity high. The bell shows a critical <b>Break-glass platform key used</b> notification for 24 hours, and the operator menu warns "Break-glass access: every request is audited with severity high."</li><li>The go-live gate fails <b>Shared key is break-glass only</b> while the flag is on.</li><li>Afterwards: remove the flag, restart, and rotate the shared key.</li></ul>
      <p><b>The operator menu and sessions</b></p>
      <p>The operator menu (top right) shows who you are, your role, <b>Signed in with</b> (SSO, Named operator key, Shared platform key or Break-glass shared key), your MFA status and, for SSO, when the session expires. <b>Access › Sessions › Operator console sessions</b> lists everyone signed in with SSO (role, method, MFA, last active, expiry); <b>Revoke…</b> with a reason signs that person out on their next request.</p>
      </details>
      <details class="faq"><summary>2. Navigation map</summary>
      <p>The top bar has dropdown menus, a search box (<b>Ctrl K</b> or <b>Cmd K</b>), the notifications bell and the operator menu. On narrow screens the menus move into a drawer behind the menu button.</p>
      <ul><li><b>Dashboard</b>: KPIs, trends and what needs attention.</li><li><b>Customers</b><ul><li><b>Organizations</b>: every tenant with status, plan, risk and activity; <b>New customer</b>; <b>Export visible rows</b>.</li><li><b>Customer 360</b>: one organization in depth.</li><li><b>Users</b>: tenant directory, role changes, deactivation, <b>Add organization member</b>.</li><li><b>Invitations</b>: single-use, expiring invitations.</li><li><b>Support sessions</b>: read-only view-as-customer sessions and revocation.</li><li><b>Onboarding</b>: activation risk and per-tenant checklists.</li><li><b>Customer feedback</b>: bugs, ideas and questions to triage.</li></ul></li><li><b>Product</b><ul><li><b>Usage &amp; adoption</b>: which features organizations use.</li><li><b>Feature flags</b>: catalogue and per-organization overrides.</li><li><b>Announcements</b>: banners in the customer console.</li></ul></li><li><b>Access</b><ul><li><b>API keys</b>: issue, rotate and revoke organization keys.</li><li><b>Sessions</b>: customer sign-in sessions, <b>Revoke access</b>, operator console sessions.</li><li><b>Operators &amp; roles</b>: operator roster, your session, MFA, MFA resets.</li><li><b>Rate limits</b>: per-organization overrides and 429 pressure.</li></ul></li><li><b>Operations</b><ul><li><b>Service health</b>: dependencies, telemetry, request observability, Traffic Lens summary, log storage.</li><li><b>Traffic Lens</b>: request metadata by source IP and route (its own page, <code>/vendor-admin/traffic.html</code>, same top bar).</li><li><b>Incidents &amp; abuse</b>: errors, slow requests and rate-limit pressure.</li><li><b>Background jobs</b>: scheduled work with last and next runs and failures.</li><li><b>Alert routing</b>: Slack, email, PagerDuty and webhook alerts, with a delivery log.</li><li><b>Maintenance mode</b>: pause customer writes with a message.</li><li><b>Autopatch</b>: governed fix intake and draft PRs.</li><li><b>Notifications</b> (also <b>View all notifications</b> in the bell).</li></ul></li><li><b>Security</b><ul><li><b>Launch readiness</b>: go-live gate and production readiness checks.</li><li><b>Security truth</b>: external findings and write-path guardrails.</li><li><b>Tenant isolation &amp; RLS</b>: cross-tenant probe and row-level security plan.</li><li><b>Audit log</b>: tenant audit logs, admin audit, authentication events.</li><li><b>Data &amp; retention</b>: retention runs, state coverage, customer data exports.</li></ul></li><li><b>Help</b>: <b>Administrator guide</b> (opens <code>/enterprise-admin</code>), <b>Support</b>, <b>Public website</b>.</li></ul>
      <p>The search palette finds pages, quick actions (<b>Create customer</b>, <b>New announcement</b>, <b>Turn maintenance on or off</b>, <b>Check launch gate</b>, <b>Verify tenant isolation</b>, <b>Create API key</b>, <b>Revoke access</b>, <b>Search admin audit</b>, <b>Refresh data</b>, <b>Sign out</b>) and, after two characters, records such as organizations and users.</p>
      <p>Roles: <b>Owner</b> can do everything, including purge, the operator roster and state migration. <b>Operator</b> can change customers, keys, sessions, flags, maintenance and announcements. <b>Support</b> and <b>Auditor</b> are read-only in the console (write controls are disabled); support can additionally start support sessions.</p>
      <p>Traffic Lens uses your console sign-in: if you signed in with SSO in this browser, it detects the session and loads without a key (writes such as <b>Clear Buffer</b> carry the session's CSRF token, and <b>Sign out</b> ends the session). If the session still waits for an MFA code, it sends you back to <code>/vendor-admin/</code> to finish signing in. Without a session, type a named operator key or, locally, the platform key.</p>
      </details>
      <details class="faq"><summary>3. Dashboard</summary>
      <p>Pick a range with <b>24h</b>, <b>7d</b>, <b>30d</b> or <b>90d</b>. Quick actions: <b>Create customer</b>, <b>New announcement</b>, <b>Maintenance</b>, <b>Check launch gate</b>.</p>
      <p><b>KPI tiles</b></p>
      <p>Each tile shows the value for the range, a change against the previous period of the same length, the previous value and a sparkline. Hover a tile to see its source.</p>
      <ul><li>Organizations: All organizations now; previous = organizations created before the range start</li><li>Active organizations: Organizations with a successful sign-in or a signed-in request in the range</li><li>New organizations: Organizations created in the range</li><li>Users: Sign-in accounts now; previous = accounts created before the range start</li><li>Active users: Distinct users with a successful sign-in (password or SAML) or a signed-in request</li><li>New users: Accounts created in the range</li><li>Successful logins / Failed logins: Authentication journal: login.success and saml.success / login.failure and saml.failure</li><li>API requests: Requests in the request journal</li><li>Server error rate (5xx) %: 5xx responses ÷ all requests</li><li>p95 latency (ms): 95th percentile response time (nearest rank). Across summarised days it is an estimate from a latency histogram</li><li>Rate-limited requests (429): Responses with status 429</li><li>Scans: Scans created in the range</li><li>Assets: Current inventory; no previous value (assets have no creation date)</li><li>Open remediations: Remediations not rejected or verified-closed; no history, so no previous value</li><li>Open feedback: Feedback with status new or triaged</li><li>Autopatches awaiting approval: Autopatch items in needs_review</li><li>Active API keys: Keys not revoked and not expired; previous = as of range start</li><li>Active sessions: Built-in sign-in sessions not yet expired; no previous value</li><li>Admin actions: Platform administration events in the range</li></ul>
      <p>Tile footers mean:</p>
      <ul><li><b>no prior data</b>: the previous period has no usable value to compare with.</li><li><b>new this period</b>: the previous value was zero.</li><li><b>no prior period</b>: the previous period is older than the raw journals and not covered by daily summaries. Hover for the reason.</li><li><b>Not tracked</b>: this server does not produce the metric.</li><li><b>No data in range</b>: the metric exists but has no value, for example an error rate with no requests.</li></ul>
      <p><b>Charts and lists</b></p>
      <ul><li><b>Signups</b>, <b>Active users</b>, <b>API requests</b> (stacked: successful, client errors 4xx, rate limited 429, server errors 5xx), <b>Latency</b> (p50 and p95), <b>Sign-ins</b>, <b>Scans</b>.</li><li><b>Top organizations by activity</b>: requests, sign-ins and scans per organization; open one for its Customer 360.</li><li><b>Routes by errors</b>: route templates with the most 5xx responses.</li><li><b>Needs attention</b>: open notifications, most severe first.</li><li><b>Plans</b>: organizations by plan.</li><li><b>Platform status</b>: go-live verdict, health, alerts, at-risk customers, traffic events and capture policy.</li><li><b>Maintenance &amp; announcements</b>: what customers see right now.</li></ul>
      <p><b>Coverage, "unavailable" and how history extends</b></p>
      <ul><li>Raw request records are kept for 7 days (<code>MORROW_TRAFFIC_RETENTION_DAYS</code>, maximum 30) and sign-in records for 90 days (<code>MORROW_AUTH_LOG_RETENTION_DAYS</code>, maximum 365).</li><li>Before raw records expire, the <b>Daily usage rollups</b> job saves a summary of each finished UTC day per organization: requests, client errors, server errors, rate-limited requests, signed-in requests, a latency profile, successful and failed sign-ins, and scans. Active users are stored as salted hashes, never user ids. It runs at start-up (catching up every complete day still in the raw log) and then every hour (<code>MORROW_USAGE_ROLLUP_INTERVAL_SECONDS</code>). Summaries are kept 400 days (<code>MORROW_USAGE_ROLLUP_RETENTION_DAYS</code>).</li><li>The dashboard reads a finished day from its summary as soon as that day is summarised, and the raw log only for today and for any day not summarised yet. A summary is built from exactly the raw rows of that day, so the numbers are the same either way; it is simply much faster than re-reading millions of raw rows on every load. Summaries also hold per-route request and error counts, which is where <b>Routes by errors</b> gets its finished days. After an upgrade that changes what a summary holds, the job rebuilds every day still in the raw log before the dashboard uses them again. If you later raise <code>MORROW_TRAFFIC_RETENTION_DAYS</code>, the days whose raw rows were already deleted under the old setting keep answering from their summary instead of showing a gap.</li><li>A period not covered by raw data or summaries is <b>blank</b>, never zero. Charts say "Request data is retained from …; earlier buckets are unknown and left blank." until the summaries cover the range.</li><li>History starts at the last 7 days of raw data on the day the feature is deployed. A fresh deployment reaches full 30-day charts after about 30 days and full 90-day comparisons after about 180 days. Days are UTC; today always comes from the raw log, and so does yesterday until the hourly job has summarised it.</li><li>If the API is down for more than 7 days, those days stay unknown.</li><li>Request attribution to organizations started with this release; older requests stay unattributed. Anonymous requests, rejected tokens and operator traffic to <code>/platform</code> and <code>/vendor-admin</code> are logged without an organization. Request bodies, query strings, tokens and key secrets are never stored.</li><li><b>Unavailable metrics</b> (bottom of the page) lists every metric this server cannot produce and why.</li></ul>
      </details>
      <details class="faq"><summary>4. Customer 360</summary>
      <p>Open it from <b>Customers › Organizations</b>, a dashboard row, or search.</p>
      <ul><li><b>Header</b>: status, plan, created date, last activity. Actions: <b>View as customer (read-only)</b>, <b>Manage…</b> (plan, status, lifecycle stage, renewal, account owner, notes, rename, suspend, resume, archive, purge, feature flags), <b>Suspend</b>, <b>Resume</b>, <b>Archive…</b>, <b>Export</b> (<b>GDPR export (JSON)</b>, <b>Audit package (ZIP)</b>, <b>Tenant audit log (CSV)</b>).</li><li><b>KPIs</b>: Risk score (activation risk), Scans, Assets, Users, Open remediations, Recent sign-ins. The risk score is an onboarding signal built only from observed facts about this customer — no sign-in on record, no scan, no active user in 7 days, and subscription status — weighted by the platform. It is not a security score and says nothing about their cryptography.</li><li><b>Charts</b>: Sign-ins, API requests (here 429s are counted inside client errors), Scans. These reflect the organization's own signed-in traffic.</li><li><b>Cards</b>: Members, Feature adoption, Recent activity, Onboarding checklist, API keys, Sessions, Feature flags, Account &amp; notes, <b>Active support sessions</b>.</li><li>The rate-limit state for the organization is in <b>Manage…</b> under <b>Users &amp; access</b>: the saved values and whether they are enforced.</li></ul>
      </details>
      <details class="faq"><summary>5. Usage &amp; adoption</summary>
      <ul><li><b>Adoption</b>: the share of organizations using each feature in the range.</li><li><b>Features</b> table: organizations using the feature (out of all organizations), event volume, change against the previous period, a trend sparkline and when it was last used.</li><li>A feature counts as used by an organization when that organization has at least one event for it in the range, counted from the product's own records (scans, assets, remediations, webhooks and so on), not from page views.</li></ul>
      </details>
      <details class="faq"><summary>6. Rate limits</summary>
      <p><b>Access › Rate limits</b> stores two numbers per organization: <b>API calls per minute</b> (every signed-in request from that organization) and <b>Scans per hour</b> (requests that start a scan: TLS, SSH, SAST, dependency, binary, mobile/IoT, supply-chain, secrets and CI-gate scans, running a scan schedule or collection, crypto discovery). Choose the organization, set both, give a <b>Reason</b> and press <b>Save overrides</b>.</p>
      <p><b>Which limit applies</b></p>
      <p>For each organization, in this order:</p>
      <div class="stepList"><div class="stepItem"><div><b>Override</b> saved on this page (both values come from it).</div></div><div class="stepItem"><div><b>Platform default</b>: <code>MORROW_ORG_DEFAULT_API_CALLS_PER_MIN</code> and <code>MORROW_ORG_DEFAULT_SCANS_PER_HOUR</code> (0 = none).</div></div></div>
      <p>The page note and <b>Customer 360 › Rate limits</b> say which one is in force: <b>operator override</b>, <b>platform default</b>, or <b>not limited</b>. The API returns it as <code>limit_source</code> (<code>override</code>, <code>plan</code>, <code>default</code>, <code>none</code>) with <code>limit_source_label</code>.</p>
      <p>With none of these, the organization is not limited per organization; per-IP limits still apply. The page then shows the suggested values (100 per minute, 60 per hour) and says "The values shown are the suggested defaults. Save them to enforce them." There is no button to delete an override once saved; lower or raise it instead.</p>
      <p><code>MORROW_ORG_RATE_LIMITS_ENABLED=0</code> switches enforcement off; values are then stored only.</p>
      <p><b>Behaviour</b></p>
      <ul><li>Windows slide: the last 60 seconds for API calls, the last hour for scans. A scan request counts toward both limits, even if the scan is then rejected for bad input.</li><li>Over the limit: HTTP 429 with <code>Retry-After</code>, <code>X-RateLimit-Limit</code>, <code>X-RateLimit-Remaining: 0</code> and a message naming the limit. Allowed responses to a limited organization carry <code>X-RateLimit-Limit</code> and <code>X-RateLimit-Remaining</code>.</li><li>One organization hitting its limit never affects another.</li><li><b>Exempt</b>: <code>/platform</code> and <code>/vendor-admin</code>, health and status checks, the web UI and static files, API docs, public pages, all <code>/auth</code> routes (they have their own limit, <code>MORROW_RATE_LIMIT_AUTH</code>, default 10/minute) and anonymous requests.</li><li>A saved change applies at once on the server that saved it and within 15 seconds elsewhere (<code>MORROW_ORG_RATE_LIMIT_CACHE_SECONDS</code>).</li></ul>
      <p><b>Redis</b></p>
      <p>With <code>REDIS_URL</code> or <code>CELERY_BROKER_URL</code> set, all API servers share one count. Without Redis each server counts on its own, so N servers allow up to N times the limit. If Redis fails, servers fall back to local counting and requests are not blocked.</p>
      <p><b>Seeing 429s</b></p>
      <p><b>Rate-limit pressure</b> on this page and <b>Operations › Incidents &amp; abuse</b> list recent blocks by organization and route (sources <code>org_api_calls_per_min</code> and <code>org_scans_per_hour</code>). That list is in each server's memory and resets on restart. The request journal is the durable record and feeds the "Rate-limited requests (429)" KPI.</p>
      </details>
      <details class="faq"><summary>7. Alert routing</summary>
      <p><b>Operations › Alert routing</b> sends the same items as the notifications bell to your on-call tools. Owners and operators change channels, and every change needs a reason; support and auditors can view channels and the delivery log.</p>
      <p><b>What can be alerted</b></p>
      <ul><li><code>sla_breach</code>: <b>When</b> A remediation passed its SLA and is still open. <b>Severity</b> critical for high/critical findings, otherwise warn</li><li><code>failed_login_spike</code>: <b>When</b> At least 10 failed sign-ins in the last hour and at least 3× the hourly average of the previous 24 hours. <b>Severity</b> critical</li><li><code>maintenance_overdue</code> / <code>maintenance</code>: <b>When</b> Maintenance still on after its end time / maintenance on. <b>Severity</b> critical / warn</li><li><code>go_live_blockers</code>: <b>When</b> The go-live gate has failing required checks or warnings. <b>Severity</b> warn</li><li><code>incident</code>: <b>When</b> API errors or slow requests in the live window. <b>Severity</b> critical if any are high severity, otherwise warn</li><li><code>abuse</code>: <b>When</b> Rate-limit or abuse signals in the live window. <b>Severity</b> warn</li><li><code>security_finding</code>: <b>When</b> An open critical or high external security finding. <b>Severity</b> critical / warn</li><li><code>api_key_expiring</code>: <b>When</b> An organization API key expires within 7 days. <b>Severity</b> warn</li><li><code>org_suspended</code>: <b>When</b> An organization is suspended. <b>Severity</b> warn</li><li><code>feedback</code>: <b>When</b> New customer feedback. <b>Severity</b> warn for a rating of 2 or lower, otherwise info</li><li><code>autopatch_pending</code>: <b>When</b> An autopatch awaits approval. <b>Severity</b> warn</li><li><code>break_glass</code>: <b>When</b> The shared platform key was used as break-glass in production or staging (shown for 24 hours). <b>Severity</b> critical</li><li><code>support_session</code>: <b>When</b> Vendor support is viewing a customer's console. <b>Severity</b> info, warn for break-glass</li></ul>
      <p>Every kind can be chosen in <b>Only these kinds</b>, and PagerDuty resolves each of them when the item clears. The list in the channel editor comes from the server (<code>notification_kinds</code> in <code>GET /platform/alert-channels</code>), which reads the same catalogue the notifications use.</p>
      <p><b>Add a channel</b></p>
      <p>Press <b>Add channel</b>, choose a <b>Type</b>, a <b>Name</b>, the target, <b>Minimum severity</b> (<b>Critical only</b>, <b>Warn and critical</b>, <b>Everything (info, warn, critical)</b>), optionally <b>Only these kinds</b>, <b>Enabled</b>, and optional quiet hours (<b>From</b>, <b>Until</b>, <b>Time zone (IANA)</b>, <b>Still send critical</b>). Give a reason and press <b>Save channel</b>. Then press <b>Send test</b> on the row; the message is marked <b>[TEST]</b> and the result appears above the list and in the delivery log.</p>
      <ul><li><b>Slack incoming webhook</b>: in Slack, enable Incoming Webhooks for an app, add a webhook for the channel, paste the <code>https://hooks.slack.com/services/...</code> URL.</li><li><b>Email</b>: needs platform email (<code>MORROW_SMTP_HOST</code> and <code>MORROW_SMTP_FROM</code>, or <code>MORROW_PLATFORM_SMTP_ORG_ID</code>). Up to 20 comma-separated addresses. Plain-text messages with subjects like <code>[Morrow] [CRITICAL] …</code>.</li><li><b>PagerDuty Events API v2</b>: in PagerDuty add the Events API v2 integration to a service and paste its integration (routing) key. The dedup key is the notification id; when the item clears, the incident is resolved. The test opens and immediately resolves a test incident.</li><li><b>Generic webhook (JSON)</b>: an <code>https://</code> URL; each alert is a JSON POST with <code>source</code>, <code>event</code>, <code>severity</code>, <code>subject</code>, <code>text</code>, <code>link</code>, <code>sent_at</code> and a <code>notifications</code> list.</li></ul>
      <p>Slack, PagerDuty and webhook targets are encrypted with <code>MORROW_VAULT_MASTER_KEY</code>; without it those types cannot be saved. After saving, only a hint is shown; leave the target empty when editing to keep it. Webhook URLs must be <code>https</code>, contain no username or password and point at a public address; private, loopback, link-local, carrier-grade NAT and reserved addresses are refused on save and on every send, and redirects are not followed.</p>
      <p><b>Dedupe, renotify, rate cap</b></p>
      <ul><li>The dispatcher runs inside the API every 60 seconds (<code>MORROW_ALERT_DISPATCH_INTERVAL_SECONDS</code>). With several API servers only one dispatches at a time.</li><li><b>Dedupe</b>: each channel remembers what it sent; an open item is not re-sent every run.</li><li><b>Renotify</b>: an item still open 24 hours after it was last sent (<code>MORROW_ALERT_RENOTIFY_HOURS</code>) is sent again, prefixed "Still open:".</li><li><b>Resolve</b>: when an item disappears PagerDuty gets a resolve event; Slack, email and webhooks get nothing. Nothing is resolved from a run in which that source failed to load.</li><li><b>Deleting or disabling a PagerDuty channel</b> resolves every incident that channel still has open first, one resolve per incident (dedup key = notification id), before its routing key is discarded. The response and the delivery log say which incidents were resolved and which were not. A resolve PagerDuty did not accept is kept — with the key, still encrypted — and retried by the dispatcher, up to 10 attempts with a growing wait (<code>MORROW_ALERT_RESOLVE_MAX_ATTEMPTS</code>); after that the delivery log says to close the incident in PagerDuty. Alerts that went out inside a digest message share one incident whose dedup key is not stored, so those are reported rather than resolved. Re-enabling a channel before a queued resolve goes out drops it: the incident is open again.</li><li><b>Rate cap</b>: at most 20 messages per channel in 10 minutes (<code>MORROW_ALERT_RATE_CAP</code>, <code>MORROW_ALERT_RATE_WINDOW_MINUTES</code>). If more are due, the most severe go individually and the last slot becomes one digest. A channel already at its cap waits, and the log shows one "rate limited" entry.</li><li><b>Failures</b> are logged and retried on the next run.</li><li><code>MORROW_ALERT_DISPATCH_ENABLED=0</code> stops automatic sending; <b>Send test</b> still works.</li></ul>
      <p>The <b>Delivery log</b> lists every attempt (time, channel, event, status, notification, HTTP status, latency, error), filterable by channel, status and event, kept 30 days (<code>MORROW_ALERT_DELIVERY_RETENTION_DAYS</code>). Error text never contains the URL or key. Deleting a channel keeps its past log entries, including the resolve it sent for each incident it had open.</p>
      </details>
      <details class="faq"><summary>8. Support sessions</summary>
      <p>Lets support open a customer's console <b>read-only</b>, for a limited time, with a reason the customer sees.</p>
      <p><b>Starting one</b></p>
      <div class="stepList"><div class="stepItem"><div><b>Customers › Customer 360</b> for the organization, then <b>View as customer (read-only)</b>. Requires the owner, operator or support role; auditors can only list sessions and read journals.</div></div><div class="stepItem"><div>Fill in <b>Reason</b> (at least 10 characters; the customer sees it), <b>Duration</b> (5, 15, 30, 45 or 60 minutes; default 30) and <b>Ticket reference (optional)</b>.</div></div><div class="stepItem"><div>Press <b>Start read-only session</b>. The customer console opens in a new tab. The launch link works once, within 60 seconds; if the browser blocked the tab, Customer 360 shows the link for that minute.</div></div></div>
      <p>The tab shows a dark orange <b>Support view · read-only</b> bar with your name, the reason, a countdown and <b>End session</b>.</p>
      <p><b>Limits and what is blocked</b></p>
      <ul><li>The session behaves like a <b>viewer</b> in that organization. Change buttons are greyed out ("Read-only support view: changes are disabled"), and the server refuses every write except ending the session.</li><li>Anything not on the allow-list of read-only pages is refused, and always: stored credentials and secrets (vault, API key material, webhook, Slack, Jira, ServiceNow, email and Cloudflare settings), user, password and token management, bulk exports and downloads (audit CSV, GDPR export, CBOM and scan exports, evidence bundles, readiness and blast-radius exports, installers, generated CI scripts), every <code>/platform</code>, <code>/admin</code> and vendor admin route, and any other organization.</li><li>Suspended or archived organization: only an owner can start a session, and most customer pages still refuse requests.</li><li>Requires <code>MORROW_AUTH_JWT_SECRET</code>; without it, starting a session answers 503.</li></ul>
      <p><b>Ending</b></p>
      <p><b>End session</b> in the bar; the time limit; <b>Revoke…</b> from <b>Active support sessions</b> in Customer 360 or <b>Customers › Support sessions</b> (reason required; the pass stops working within 5 seconds, at once on the server that handled it, and the open tab notices within about 20 seconds); or the customer turning access off (ends immediately).</p>
      <p><b>Customer opt-in and revocation</b></p>
      <p>Customer organization admins control <b>Administration › Support access › Allow vendor support access</b> in their console. It is off unless an organization admin explicitly approves access. Platform owners cannot override a customer denial. Turning access off blocks further support requests and revokes active sessions.</p>
      <p><b>Audit</b></p>
      <p><b>Customers › Support sessions</b> lists every session, filterable by organization, status and operator or ticket, with a <b>Request journal</b> of every request made. The customer's audit log records start, launch, revoke and expiry, plus role-checked data loaded under the actor <code>support:&lt;session id&gt;</code>. The customer also sees every request the session made (path and time, from the same journal) in <b>Administration › Support access › Pages viewed</b>; <code>GET /org/support-access/history</code> returns only the caller's own organization's sessions and requests. Expiry is recorded the next time someone lists sessions, opens notifications, loads the customer's history or uses the expired pass.</p>
      </details>
      <details class="faq"><summary>9. Invitations</summary>
      <p><b>Customers › Invitations</b>: choose the <b>Organization</b>, the <b>Role</b> (viewer, analyst (operator), org admin (admin)), the <b>Email</b>, <b>Expires after (hours)</b> (1 to 720, default 72) and a <b>Reason</b>, then <b>Create invitation</b>. The <b>Invitation created</b> dialog shows the invite link once; use <b>Copy invite link</b> and send it over a trusted channel. If platform email is configured, each pending invitation has <b>Email the invite</b>, which sends the link to the invited address only.</p>
      <p>The link looks like <code>https://&lt;public URL&gt;/invite#token=…</code> (base from <code>MORROW_PUBLIC_BASE_URL</code>, otherwise the request origin). The code after <code>#</code> is not sent to servers, so it stays out of logs and Referer headers. The invite page shows organization, role, the masked address, expiry and status, and handles "not signed in", "different email", expired, used, revoked and not-found cases. The server enforces: signed in with the matching email, one use, not expired or revoked; lookups are rate limited with the sign-in limit (<code>MORROW_RATE_LIMIT_AUTH</code>).</p>
      <p>Customer organization admins can also invite from their console (<b>Administration › Invitations › Invite</b>) and get the same link.</p>
      </details>
      <details class="faq"><summary>10. Announcements and maintenance</summary>
      <ul><li><b>Product › Announcements</b>: <b>Title</b>, <b>Message</b>, <b>Severity</b> (info, warn, critical), <b>Audience</b> (<b>All customers</b> or <b>Selected organizations</b> by id), optional <b>Starts</b> and <b>Ends</b> (local time), then <b>Publish announcement</b>. The list shows active, scheduled and expired notices. In the customer console info and warn notices can be dismissed per browser (they reappear if edited); critical notices cannot.</li><li><b>Operations › Maintenance mode</b>: <b>Customer message</b>, <b>Expected end (local time)</b>, <b>Reason</b>, then <b>Turn maintenance on…</b> or <b>Turn maintenance off</b>. While on, customer requests other than GET, HEAD and OPTIONS answer 503 with your message; sign-in, reads, health, status and platform administration keep working. The expected end is informational: writes stay paused until an operator turns maintenance off, and an overdue window raises a critical notification. Customers see a <b>Maintenance in progress</b> banner that cannot be dismissed. Pair it with an announcement.</li></ul>
      </details>
      <details class="faq"><summary>11. Background jobs</summary>
      <p><b>Operations › Background jobs</b> lists each job with kind, status, last run, next run, runs in 24 hours and the last error: Scheduled scans, Remediation validation, Digest snapshots, Drift sentinel snapshots, Data retention, Webhook deliveries, <b>Daily usage rollups</b> (days summarised and range), Request journal writer, Maintenance state cache, Async worker (Celery), <b>Alert routing dispatcher</b> (last run, last error, attempts and failures in 24 hours, whether the loop is running, and any PagerDuty resolves from a deleted or disabled channel still waiting to be retried).</p>
      </details>
      <details class="faq"><summary>12. Notifications</summary>
      <p>The bell groups items by <b>Critical</b>, <b>Warning</b> and <b>Info</b>, refreshes every 60 seconds while the tab is visible, and links each item to the page that deals with it. <b>Mark all read</b> is remembered for this tab only. <b>Operations › Notifications</b> shows the full list.</p>
      </details>
      <details class="faq"><summary>13. Audit and exports</summary>
      <ul><li><b>Security › Audit log</b>:<ul><li><b>Tenant audit log</b>: one organization's tamper-evident log, filter by actor, action and decision, <b>Export CSV</b>.</li><li><b>Admin Audit</b>: every platform administration change with operator, role, organization, reason and time; search, filter by organization, action prefix, operator and dates; <b>Export CSV</b>.</li><li><b>Authentication events</b>: real outcomes (password and SAML sign-ins, refreshes, revocations, rejected tokens, rate limiting). Identity-provider failures need the provider's own logs.</li></ul></li><li><b>Customer 360 › Export</b> and <b>Security › Data &amp; retention › Customer data export</b>: GDPR export (JSON; owner or operator) and audit package (ZIP). Every export is recorded.</li><li><b>Data &amp; retention</b>: preview (<b>Preview (dry run)</b>) then <b>Delete matching rows…</b> for aged operational records; audit logs are never deleted.</li><li><b>Traffic Lens</b>: filter by IP and route and export up to 5,000 matching requests as NDJSON or OTEL JSON.</li></ul>
      </details>
      <details class="faq"><summary>14. Launch readiness (go-live gate)</summary>
      <p><b>Security › Launch readiness › Go-Live Gate</b> returns <b>go</b> only when every required check passes and no blocking warning stands; advisories are reported but do not block. The required checks include environment, auth mode and auth required, default role, JWT config and issuer, CORS, allowed hosts, platform admin key checks, production demo lockout, security headers, traffic monitor and persistence, security journal, state backend scaling, observability, Airlock signing and agent signatures, retention policy, Postgres, RLS, database role, secrets and queue, plus three operator sign-in checks:</p>
      <ul><li><b>Operator SSO</b>: issuer, client id and a roster or allowed domains are configured.</li><li><b>Operator MFA required</b>: set <code>MORROW_ENVIRONMENT=production</code> and do not set <code>MORROW_ADMIN_REQUIRE_MFA=0</code>.</li><li><b>Shared key is break-glass only</b>: fails while <code>MORROW_ALLOW_BREAK_GLASS_KEY=1</code>.</li></ul>
      <p>The gate also lists manual exit criteria (real GitHub App pilot, tenant isolation via POST <code>/platform/tenant-isolation/verify</code>, backup and restore drill, audit package review, dashboards checked during pilot traffic, CI security workflow, threat model sign-off). <code>scripts/check-go-live-gate.ps1</code> runs the same gate from a shell.</p>
      <p>The gate reads settings. It cannot tell you whether the accounts behind them work, because it never calls them. <code>scripts/check-integrations.py</code> does, and it is the check to run before you hand the URL to a customer:</p>
      <ul><li><code>.\scripts\check-integrations.ps1</code> checks SSO, alert channels, Redis, Postgres, the vault key and the AI provider.</li><li><code>.\scripts\check-integrations.ps1 -Offline</code> checks configuration only, with no network call at all.</li><li><code>.\scripts\check-integrations.ps1 -SendTest</code> also sends ONE labelled test message to each enabled alert channel.</li></ul>
      <p>Each area comes back <b>CONFIGURED</b>, <b>MISSING</b> or <b>ERROR</b> with a one-line fix, and it exits <code>0</code> when nothing is broken, <code>1</code> when something configured is failing, <code>2</code> when a required production setting is missing. It never prints a secret value, and nothing is sent to a customer: the alert test message is the only outbound write, it needs <code>-SendTest</code>, and it is labelled as a test. Section 1a of [PRODUCTION_DEPLOYMENT_RUNBOOK.md](PRODUCTION_DEPLOYMENT_RUNBOOK.md) lists what each area checks.</p>
      </details>
      <details class="faq"><summary>15. Runbook: onboard a new customer</summary>
      <div class="stepList"><div class="stepItem"><div><b>Create the organization.</b> <b>Customers › Organizations › New customer</b>: <b>Organization id</b> (for example <code>acme-bank</code>), <b>Display name</b>, <b>Plan</b>, <b>Initial status</b> (normally active), <b>Reason</b> (for example the order form reference), <b>Create customer</b>.</div></div><div class="stepItem"><div><b>Invite the customer admin.</b> <b>Customers › Invitations</b>: organization, role <b>org admin (admin)</b>, their email, expiry, reason, <b>Create invitation</b>. Copy the link and send it over a trusted channel, or use <b>Email the invite</b>. The person must be able to sign in with that email (through the customer's configured SSO or JWT identity, or a built-in account): there is no self sign-up.</div></div><div class="stepItem"><div><b>Set limits.</b> If this organization needs limits other than the platform default, <b>Access Rate limits</b>: choose the organization, <b>API calls per minute</b>, <b>Scans per hour</b>, reason, <b>Save overrides</b>. Leave it alone to use the plan or platform default.</div></div><div class="stepItem"><div><b>Verify in Customer 360.</b> Refresh the organization: <b>Members</b> shows the admin once they accept; <b>Manage… › Users &amp; access</b> shows the rate-limit enforcement state; <b>Onboarding checklist</b> shows the next activation steps; <b>Recent activity</b> shows your admin changes.</div></div><div class="stepItem"><div><b>Tell the customer</b> that support access requires their explicit approval and where to control it (<b>Administration › Support access</b>).</div></div></div>
      </details>
      <details class="faq"><summary>16. Runbook: an alert arrives</summary>
      <div class="stepList"><div class="stepItem"><div><b>Acknowledge</b> in your on-call tool so nobody else starts the same work. A message beginning "Still open:" is a 24-hour reminder, not a new problem.</div></div><div class="stepItem"><div><b>Open the console</b> and the bell or <b>Operations › Notifications</b>. Each item links to the page that deals with it.</div></div><div class="stepItem"><div><b>Triage by kind:</b><ul><li><code>incident</code>: <b>Operations › Incidents &amp; abuse</b> and <b>Service health</b> (request observability shows recent errors and slow requests); check <b>Background jobs</b> for failing jobs.</li><li><code>abuse</code> or 429s: <b>Incidents &amp; abuse</b> and <b>Access › Rate limits › Rate-limit pressure</b>; decide whether a limit is too low or a client misbehaves. Use <b>Traffic Lens</b> for source IPs and routes.</li><li><code>failed_login_spike</code>: <b>Security › Audit log › Authentication events</b>; consider <b>Access › Sessions › Revoke access</b> for affected users or organizations.</li><li><code>maintenance_overdue</code>: finish the work or <b>Turn maintenance off</b>.</li><li><code>go_live_blockers</code>: <b>Security › Launch readiness</b>.</li><li><code>security_finding</code>: <b>Security › Security truth</b>.</li><li><code>api_key_expiring</code>: <b>Access › API keys</b>; rotate with a grace period.</li><li><code>org_suspended</code>, <code>sla_breach</code>, <code>feedback</code>, <code>autopatch_pending</code>: open the linked customer, remediation, feedback or autopatch.</li><li><b>Break-glass platform key used</b> (bell): confirm the emergency is real; when over, remove <code>MORROW_ALLOW_BREAK_GLASS_KEY</code>, restart and rotate the shared key.</li></ul></div></div><div class="stepItem"><div><b>Communicate</b> if customers are affected: publish an announcement, and use maintenance mode if writes must stop.</div></div><div class="stepItem"><div><b>Resolve</b> the cause. The item clears from notifications on its own; PagerDuty incidents resolve automatically for the kinds in section 7. Resolve other incidents in PagerDuty yourself.</div></div><div class="stepItem"><div><b>Check delivery</b> if an expected alert never came: <b>Alert routing › Delivery log</b> (failed, suppressed during quiet hours, or rate limited) and the <b>Alert routing dispatcher</b> job.</div></div><div class="stepItem"><div><b>Record</b> what happened; admin changes are already in <b>Admin Audit</b>.</div></div></div>
      </details>
      <details class="faq"><summary>17. Rotating the vault master key</summary>
      <p><code>MORROW_VAULT_MASTER_KEY</code> encrypts stored integration credentials, gateway site keys, operators' MFA secrets, GitHub sign-in tokens and alert channel targets. <code>scripts/rotate-vault-master-key.py</code> re-encrypts all five.</p>
      <div class="stepList"><div class="stepItem"><div>Schedule a maintenance window and back up the databases.</div></div><div class="stepItem"><div>Put the current key in <code>MORROW_VAULT_MASTER_KEY</code> and the new one in <code>MORROW_VAULT_MASTER_KEY_NEW</code> in the shell only, or pass <code>--generate-new-key-file &lt;path&gt;</code> to create one (written only to that owner-only file, never shown).</div></div><div class="stepItem"><div>Rehearse (default, changes nothing): <code>backend/.venv/Scripts/python.exe scripts/rotate-vault-master-key.py</code>. If any value cannot be decrypted with the current key, it stops and changes nothing.</div></div><div class="stepItem"><div>Apply: add <code>--apply</code>. Values are verified with the new key before commit.</div></div><div class="stepItem"><div>Store the new key as <code>MORROW_VAULT_MASTER_KEY</code> in the secret manager, restart every server and worker, and check integrations, gateways and MFA sign-in.</div></div><div class="stepItem"><div>Press <b>Send test</b> on one Slack, PagerDuty or webhook alert channel to confirm its target decrypts with the new key.</div></div><div class="stepItem"><div>Destroy the old key and the key file.</div></div></div>
      <p>Also: SAML users sign in again; evidence signed with the vault key (when no <code>MORROW_EVIDENCE_SIGNING_KEY</code> is set) no longer verifies, so set a dedicated evidence key first; and, if <code>MORROW_USAGE_ACTOR_SALT</code> is unset, distinct-user counting restarts.</p>
      </details>
      <details class="faq"><summary>18. Environment variable reference</summary>
      <p>Names and defaults as read by the code; <code>.env.prod.example</code> carries a commented section for each group.</p>
      <p><b>Operator sign-in</b></p>
      <ul><li><code>MORROW_ENVIRONMENT</code>: <b>Default</b> <code>local</code>. <b>Meaning</b> <code>production</code>, <code>prod</code>, <code>staging</code> and <code>stage</code> are strict: shared key refused, MFA on</li><li><code>MORROW_ADMIN_OIDC_ISSUER</code>: <b>Default</b> none. <b>Meaning</b> Identity provider issuer URL</li><li><code>MORROW_ADMIN_OIDC_CLIENT_ID</code>: <b>Default</b> none. <b>Meaning</b> OIDC client id</li><li><code>MORROW_ADMIN_OIDC_CLIENT_SECRET</code>: <b>Default</b> empty. <b>Meaning</b> Leave empty for a public PKCE client</li><li><code>MORROW_ADMIN_OIDC_REDIRECT_URI</code>: <b>Default</b> <code>{MORROW_PUBLIC_BASE_URL}/vendor-admin/sso/callback</code>. <b>Meaning</b> Must match the IdP registration</li><li><code>MORROW_ADMIN_OPERATOR_ROLES</code>: <b>Default</b> none. <b>Meaning</b> Roster: <code>email=role</code> pairs (owner, operator, support, auditor)</li><li><code>MORROW_ADMIN_OIDC_ALLOWED_DOMAINS</code>: <b>Default</b> none. <b>Meaning</b> Allowed email domains</li><li><code>MORROW_ADMIN_OIDC_DOMAIN_ROLE</code>: <b>Default</b> <code>auditor</code>. <b>Meaning</b> Role for domain members when no roster is set</li><li><code>MORROW_ADMIN_OIDC_SCOPES</code>: <b>Default</b> <code>openid email profile</code>. <b>Meaning</b> Requested scopes</li><li><code>MORROW_ADMIN_OIDC_EMAIL_CLAIM</code>: <b>Default</b> <code>email</code>. <b>Meaning</b> Claim holding the email</li><li><code>MORROW_ADMIN_OIDC_REQUIRE_EMAIL_VERIFIED</code>: <b>Default</b> <code>1</code>. <b>Meaning</b> Require <code>email_verified=true</code></li><li><code>MORROW_ADMIN_SESSION_ABSOLUTE_SECONDS</code>: <b>Default</b> <code>28800</code>. <b>Meaning</b> Longest console session; also how long a named key's MFA verification lasts</li><li><code>MORROW_ADMIN_SESSION_IDLE_SECONDS</code>: <b>Default</b> <code>1800</code>. <b>Meaning</b> Inactivity timeout</li><li><code>MORROW_ADMIN_REQUIRE_MFA</code>: <b>Default</b> on in production/staging. <b>Meaning</b> Require TOTP</li><li><code>MORROW_ADMIN_STEP_UP_SECONDS</code>: <b>Default</b> <code>900</code>. <b>Meaning</b> How recent a code must be for risky actions</li><li><code>MORROW_ALLOW_BREAK_GLASS_KEY</code>: <b>Default</b> off. <b>Meaning</b> Accept the shared key in production/staging</li><li><code>MORROW_PLATFORM_ADMIN_KEY</code>: <b>Default</b> none. <b>Meaning</b> Shared key (break-glass in production)</li><li><code>MORROW_PLATFORM_ADMIN_KEY_ROLE</code>: <b>Default</b> <code>owner</code>. <b>Meaning</b> Ceiling for the shared key</li><li><code>MORROW_PLATFORM_OPERATORS</code>: <b>Default</b> none. <b>Meaning</b> Named operator keys (JSON list with <code>key_sha256</code>)</li><li><code>MORROW_VAULT_MASTER_KEY</code>: <b>Default</b> none. <b>Meaning</b> Required for MFA secrets and encrypted alert targets</li><li><code>MORROW_VAULT_MASTER_KEY_NEW</code>: <b>Default</b> none. <b>Meaning</b> Only for a rotation run</li></ul>
      <p><b>Usage rollups and rate limits</b></p>
      <ul><li><code>MORROW_USAGE_ROLLUPS_ENABLED</code>: <b>Default</b> <code>1</code>. <b>Meaning</b> Daily summaries on or off</li><li><code>MORROW_USAGE_ROLLUP_INTERVAL_SECONDS</code>: <b>Default</b> <code>3600</code>. <b>Meaning</b> Check interval (minimum 60)</li><li><code>MORROW_USAGE_ROLLUP_RETENTION_DAYS</code>: <b>Default</b> <code>400</code>. <b>Meaning</b> Summary retention (35 to 3650)</li><li><code>MORROW_USAGE_ACTOR_SALT</code>: <b>Default</b> derived from <code>MORROW_VAULT_MASTER_KEY</code> or <code>MORROW_AUTH_JWT_SECRET</code>. <b>Meaning</b> Salt for active-user hashes; set a long random value and keep it stable</li><li><code>MORROW_TRAFFIC_RETENTION_DAYS</code>: <b>Default</b> <code>7</code> (max 30). <b>Meaning</b> Raw request records</li><li><code>MORROW_AUTH_LOG_RETENTION_DAYS</code>: <b>Default</b> <code>90</code> (max 365). <b>Meaning</b> Raw sign-in records</li><li><code>MORROW_ORG_RATE_LIMITS_ENABLED</code>: <b>Default</b> <code>1</code>. <b>Meaning</b> Per-organization enforcement</li><li><code>MORROW_ORG_RATE_LIMIT_CACHE_SECONDS</code>: <b>Default</b> <code>15</code>. <b>Meaning</b> Override cache per server</li><li><code>MORROW_ORG_DEFAULT_API_CALLS_PER_MIN</code>: <b>Default</b> <code>0</code>. <b>Meaning</b> Default per-minute limit (0 = none)</li><li><code>MORROW_ORG_DEFAULT_SCANS_PER_HOUR</code>: <b>Default</b> <code>0</code>. <b>Meaning</b> Default hourly scan limit (0 = none)</li><li><code>REDIS_URL</code> / <code>CELERY_BROKER_URL</code>: <b>Default</b> none. <b>Meaning</b> Shared rate-limit counters across servers</li><li><code>MORROW_RATE_LIMIT_AUTH</code>: <b>Default</b> <code>10/minute</code>. <b>Meaning</b> Sign-in and invite lookups</li></ul>
      <p><b>Support sessions</b></p>
      <ul><li><code>MORROW_AUTH_JWT_SECRET</code>: <b>Default</b> none. <b>Meaning</b> Required; without it sessions answer 503</li><li><code>MORROW_SUPPORT_SESSION_CACHE_SECONDS</code>: <b>Default</b> <code>5</code> (capped at 5). <b>Meaning</b> How long a server trusts a cached session status</li></ul>
      <p><b>Alert routing and platform email</b></p>
      <ul><li><code>MORROW_ALERT_DISPATCH_ENABLED</code>: <b>Default</b> <code>1</code>. <b>Meaning</b> Automatic sending (tests always work)</li><li><code>MORROW_ALERT_DISPATCH_INTERVAL_SECONDS</code>: <b>Default</b> <code>60</code>. <b>Meaning</b> Dispatcher interval (10 to 3600)</li><li><code>MORROW_ALERT_RENOTIFY_HOURS</code>: <b>Default</b> <code>24</code>. <b>Meaning</b> Re-send items still open</li><li><code>MORROW_ALERT_RATE_CAP</code>: <b>Default</b> <code>20</code>. <b>Meaning</b> Messages per channel per window</li><li><code>MORROW_ALERT_RATE_WINDOW_MINUTES</code>: <b>Default</b> <code>10</code>. <b>Meaning</b> Rate-cap window</li><li><code>MORROW_ALERT_DELIVERY_RETENTION_DAYS</code>: <b>Default</b> <code>30</code>. <b>Meaning</b> Delivery log retention</li><li><code>MORROW_SMTP_HOST</code>, <code>MORROW_SMTP_PORT</code>, <code>MORROW_SMTP_USER</code>, <code>MORROW_SMTP_PASSWORD</code>, <code>MORROW_SMTP_FROM</code>, <code>MORROW_SMTP_STARTTLS</code>: <b>Default</b> unset; port <code>587</code>, STARTTLS <code>1</code>. <b>Meaning</b> Platform email for alert emails and <b>Email the invite</b></li><li><code>MORROW_PLATFORM_SMTP_ORG_ID</code>: <b>Default</b> unset. <b>Meaning</b> Reuse one organization's saved SMTP settings instead</li><li><code>MORROW_PUBLIC_BASE_URL</code>: <b>Default</b> request origin. <b>Meaning</b> Base for invite links and links in alerts; set it in production</li></ul>
      <p><b>Customer console assistant</b></p>
      <ul><li><code>MORROW_LLM_PROVIDER</code>: <b>Default</b> unset. <b>Meaning</b> Which adapter answers: anthropic, openai, azure-openai, gemini, openai-compatible, ollama, builtin or custom. Unset keeps the original behaviour below</li><li><code>MORROW_LLM_MODEL</code> / <code>MORROW_LLM_BASE_URL</code> / <code>MORROW_LLM_API_KEY</code>: <b>Default</b> unset. <b>Meaning</b> Model name, endpoint and credential for the chosen provider</li><li><code>MORROW_LLM_HEADERS</code>: <b>Default</b> unset. <b>Meaning</b> Extra headers for a gateway, as JSON or k=v,k=v</li><li><code>MORROW_LLM_CUSTOM_MODULE</code>: <b>Default</b> unset. <b>Meaning</b> With <code>MORROW_LLM_PROVIDER=custom</code>, the dotted import path of your own adapter (see examples/custom_llm_provider.py)</li><li><code>MORROW_LLM_DISABLED</code>: <b>Default</b> unset. <b>Meaning</b> 1 forces the built-in answerer; no model call leaves the deployment, and no organization setting can override it</li><li><code>ANTHROPIC_API_KEY</code>: <b>Default</b> unset. <b>Meaning</b> CipherLens uses Claude when set and no MORROW_LLM_PROVIDER is given</li><li><code>OPENAI_API_KEY</code>: <b>Default</b> unset. <b>Meaning</b> Used when no Anthropic key is set. With neither key, CipherLens answers with built-in guidance and notes that no AI provider is configured</li></ul>
      <p>Full provider reference, including the capability table and how to add an adapter: <code>docs/AI_PROVIDERS.md</code>.</p>
      </details>
      <details class="faq"><summary>19. Identity provider setup (summary)</summary>
      <p>Create an OIDC web application with redirect URI <code>https://&lt;console host&gt;/vendor-admin/sso/callback</code>, authorization code grant (PKCE is automatic) and scopes <code>openid email profile</code>. Then:</p>
      <ul><li><b>Okta</b>: issuer <code>https://your-org.okta.com</code> (or <code>/oauth2/default</code>); assign the app to your operators group.</li><li><b>Microsoft Entra ID</b>: issuer <code>https://login.microsoftonline.com/&lt;tenant id&gt;/v2.0</code>, never <code>common</code>. Entra does not send <code>email_verified</code>: add the optional <code>email</code> claim, or set <code>MORROW_ADMIN_OIDC_EMAIL_CLAIM=preferred_username</code> and <code>MORROW_ADMIN_OIDC_REQUIRE_EMAIL_VERIFIED=0</code> with the tenant-specific issuer only.</li><li><b>Google Workspace</b>: issuer <code>https://accounts.google.com</code>, consent screen <b>Internal</b>, and <code>MORROW_ADMIN_OIDC_ALLOWED_DOMAINS=yourcompany.com</code>.</li></ul>
      <p>Prefer an explicit roster (<code>MORROW_ADMIN_OPERATOR_ROLES</code>). Removing an email takes effect on that person's next click. Full detail: "Operator SSO, MFA and break-glass" in <code>docs/COMPLETE_DOCUMENTATION.md</code>.</p>
      </details>
      <details class="faq"><summary>20. What the platform will not invent</summary>
      <p>A customer's console shows a figure only when it is measured from that customer's own data, or when it is labelled as a model or reference with its assumptions and sources attached. Two rules follow, and support will be asked about both.</p>
      <ul><li><b>No peer, sector or industry comparison exists.</b> The platform receives no other organization's</li></ul>
      <p>posture, so it publishes no percentile, quartile, sector average or "top quartile" figure anywhere. The Board &amp; ROI screen's <b>Peer benchmark</b> tile reads "—" for every customer, on purpose. If a customer asks how they compare to their industry, the honest answer is that the platform has no such data and does not estimate it.</p>
      <ul><li><b>An empty workspace returns "not enough data yet", never a score.</b> Until a customer has at least</li></ul>
      <p>one scanned asset on record, <code>/crypto-agility</code>, <code>/board-risk</code> (and its regulatory and leaderboard views), <code>/migration-velocity</code>, <code>/compliance-mapping</code>, <code>/actuarial/individual</code>, <code>/trust-passport</code> and the FIPS migration timeline all answer with <code>available: false</code>, a <code>reason</code>, a <code>minimum_data</code> block naming what is needed, and null in every score field. A new customer is unmeasured, not low-scoring, and must not be shown as "Crypto-Rigid", a board score of 65, or a migration that is already complete.</p>
      <p>Minimum data per metric, as the API reports it in <code>minimum_data</code>:</p>
      <ul><li>Crypto-agility (CryptoFlex score): 1 scanned asset; each dimension also needs its own evidence (a cadence needs 2 scans, velocity needs 1 resolved remediation)</li><li>Board risk index, regulatory alignment: 1 asset on record</li><li>Team agility leaderboard: 1 team with an asset or remediation</li><li>Migration velocity and projection: 1 scanned asset</li><li>Compliance framework mapping and grades: 1 scanned asset</li><li>FIPS migration timeline: 1 scanned asset</li><li>Actuarial exposure and premium model: 1 asset on record</li><li>Trust Passport score: 1 evidence record (scan, asset, CI/CD run, firmware scan or canary)</li><li>Compliance readiness score: 1 finding or 1 remediation</li><li>Executive risk signal: 1 asset on record</li></ul>
      <p>Figures that are kept because they are modelled or published, not measured, always carry a <code>model_basis</code> block stating the kind (<code>model</code>, <code>reference</code> or <code>seed</code>), a one-line summary, the assumptions and any sources: Q-Day and HNDL forecasts, the ROI and actuarial models, the FIPS effort estimate, the playbook time estimates, and the numeric thresholds in the zero-knowledge compliance profiles (the framework names are real; the pass/fail numbers are the platform's own policy).</p>
      </details>
      <details class="faq"><summary>21. Not verified end to end, and known gaps</summary>
      <p><code>scripts/check-integrations.py</code> (section 14) answers the configuration half of each one in a single run; the rest needs a real transaction. Configure and test these in staging before relying on them:</p>
      <ul><li><b>SSO</b> against your real identity provider: sign-in, roster denial, email-claim handling (especially Entra ID), MFA enrolment, step-up and session revoke.</li><li><b>Alert channels</b>: a real Slack webhook, SMTP relay and PagerDuty service, including PagerDuty auto-resolve.</li><li><b>Redis-shared rate limits</b> across more than one API server.</li></ul>
      <p>Known gaps found while writing this guide:</p>
      <ul><li>Fixed since the first edition: vault key rotation now covers alert channel targets; break-glass and support-session notifications are selectable kinds and auto-resolve in PagerDuty; Traffic Lens accepts SSO sessions; the console shows the vendor portal link to operators only; CipherLens answers without an AI key; customers see every page a support session requested; deleting or disabling a PagerDuty channel resolves the incidents it left open.</li></ul>
      </details>` },
  ]},
];
const VIEWS = {};                                  // id ? async render(host)
const FLAT = NAV.flatMap(g => g.items.map(x => ({ ...x, g: g.g, ch: g.ch })));
const META = Object.fromEntries(FLAT.map(v => [v.id, v]));
for (const item of FLAT.filter(x => x.body)) {
  VIEWS[item.id] = async (host) => {
    host.innerHTML = `<div class="g g-2-1">
      ${card(item.n, `<div class="doc">${item.body}</div>`, { icon: item.i, sub: item.g })}
      ${card("Operational links", `<div class="stack">
        <a class="btn sm block" href="/launch">Launch page</a>
        <a class="btn sm block" href="/enterprise-admin">Enterprise Admin overview</a>
        ${S.operator ? `<a class="btn sm block" href="/vendor-admin/">Vendor Admin portal</a>` : ""}
      </div>`, { icon: I.link, sub: "Public and operator surfaces" })}
    </div>`;
  };
}

/* Operator-only entries appear once the server has accepted this tab's
 * platform key. Merely holding a key is not enough: a rejected or stale key
 * keeps them hidden, and clearing the key hides them again. */
async function verifyOperator() {
  const was = Boolean(S.operator);
  S.operator = S.platKey ? (await safe("/platform/readiness")).ok : false;
  if (S.operator !== was) {
    paintNav();
    $$(".nav[data-go]").forEach(b => b.classList.toggle("on", b.dataset.go === S.route));
  }
  if (!S.operator && META[S.route]?.operator) go("overview");
  return S.operator;
}
/** Whether a view is listed in the sidebar and the command palette. Hidden views still open at
 *  their own address: operator views need a verified key there too, the others do not. */
const navShown = x => Boolean(x) && !x.fold && (!x.operator || S.operator) && (!x.ent || S.enterprise);
function paintNav() {
  $("#nav").innerHTML = NAV.map(g => {
    if (g.fold) return "";
    const items = g.items.filter(navShown);
    // The Enterprise switch lives in Settings, after the views it sits beside.
    const sw = g.g === "Settings" ? `<button class="nav navSwitch" type="button" role="switch" aria-checked="${S.enterprise}"
      data-act="toggleEnterprise" title="Airlock, Data Control, Gateway, Deep Scanners, Operations, Governance">${I.layers}<span>Enterprise views</span><i class="sw" aria-hidden="true"></i></button>` : "";
    return items.length || sw ? `<div class="navGroup" data-ch="${H(g.ch || "tools")}"><div class="navLabel">${H(g.g)}</div>
    ${items.map(x => `<button class="nav" type="button" data-go="${x.id}" title="${H(x.n)}">${x.i}<span>${H(x.n)}</span>
      <i class="cnt" id="cnt-${x.id}" hidden></i></button>`).join("")}${sw}</div>` : "";
  }).join("");
  const strip = $("#dataControlStrip");
  if (strip) strip.hidden = !S.enterprise;
  wire($("#nav"));
  $$(".nav[data-go]").forEach(b => b.classList.toggle("on", b.dataset.go === S.route));
}
/* One switch for the enterprise views (Airlock, Data Control, Website Gateway, Deep Scanners,
   Operations, Governance, Board & ROI, Third Party and their guides). Off by default; remembered
   in this browser. It changes what is listed, never what is reachable. */
function setEnterprise(on) {
  S.enterprise = Boolean(on);
  LS.set("morrow_enterprise", S.enterprise ? "1" : "");
  paintNav();
  if (S.enterprise && S.route !== "data-control") window.refreshDataControlStrip?.();
  $(".navSwitch")?.focus();
  ok(S.enterprise ? "Enterprise views shown" : "Enterprise views hidden");
}
function navBadge(id, text) {
  const el = $("#cnt-" + id);
  if (!el) return;
  if (text == null || text === "" || text === 0 || text === "0") { el.hidden = true; return; }
  el.textContent = text; el.hidden = false;
}

/* ---------------------------------------------------------------- router */
/* An address that matches no page gets the Oops page rather than a silent
 * redirect. An operator-only page opened without a verified key renders
 * exactly the same, so the page's existence is not given away. */
function showOops(requested, { push = true } = {}) {
  if (S.poll) { clearInterval(S.poll); S.poll = null; }
  if (S.livePoll) { clearInterval(S.livePoll); S.livePoll = null; }
  S.route = requested;
  $("#vTitle").textContent = "Page not found";
  $("#vSub").textContent = "This address does not match a page in the console";
  document.title = "Page not found - Morrow";
  $$(".nav[data-go]").forEach(b => b.classList.remove("on"));
  setConsoleNav(false);
  if (push && location.hash.slice(1) !== requested) history.pushState({}, "", "#" + requested);
  const host = $("#view");
  host.dataset.route = "oops";
  host.scrollTop = 0; window.scrollTo({ top: 0 });
  const visible = FLAT.filter(v => !v.operator || S.operator);
  if (!window.airlockOops) {
    host.innerHTML = emptyCard("Page not found", "This address does not match a page in the console.", I.alert);
    return;
  }
  window.airlockOops.mount(host, {
    path: `/ui/#${requested}`,
    routes: visible.length,
    suggestions: window.airlockOops.closest(requested, visible.map(v => ({ key: `${v.id} ${v.n}`, label: v.n, hint: v.g, href: "#" + v.id })), 3),
    actions: [{ label: "Go to Overview", href: "#overview", primary: true }, { label: "Search the workspace", id: "search" }],
  });
  $$('.oops a[href^="#"]', host).forEach(a => { a.onclick = ev => { ev.preventDefault(); go(a.getAttribute("href").slice(1)); }; });
  host.querySelector('[data-oops-action="search"]')?.addEventListener("click", openCmd);
}

async function go(id, { push = true } = {}) {
  if (!id) id = "overview";
  // A direct link to an operator-only page waits for the key check first.
  if (META[id]?.operator && !S.operator && S.platKey) await verifyOperator();
  if (!VIEWS[id] || (META[id]?.operator && !S.operator)) return showOops(id, { push });
  if (S.poll) { clearInterval(S.poll); S.poll = null; }
  // Mission control's live refresh runs on its own handle so it does not fight
  // the q-day countdown for S.poll. Without clearing it here every navigation
  // would leave another poller behind, each re-fetching ten endpoints forever.
  if (S.livePoll) { clearInterval(S.livePoll); S.livePoll = null; }
  S.route = id;
  if (id !== "data-control" && S.enterprise) window.refreshDataControlStrip?.();
  const m = META[id];
  $("#vTitle").textContent = m.n;
  $("#vSub").textContent = m.d;
  document.title = `${m.n} - Morrow`;
  $$(".nav[data-go]").forEach(b => b.classList.toggle("on", b.dataset.go === id));
  setConsoleNav(false);
  $("#view").dataset.route = id;
  $("#view").dataset.ch = m.ch || "tools";
  if (push && location.hash.slice(1) !== id) history.pushState({}, "", "#" + id);
  const host = $("#view");
  host.innerHTML = skel(4, 66);
  host.scrollTop = 0; window.scrollTo({ top: 0 });
  /* Navigating away while a view is still loading leaves that view's continuation running against
     elements this host no longer holds. Its failure then painted the error card over whatever the
     user had just opened, blaming the wrong view. A stale render stops here instead. */
  const token = ++S.navToken;
  try { await VIEWS[id](host); }
  catch (e) {
    if (token !== S.navToken) return;
    host.innerHTML = card("View failed to render", `<div class="banner bad">${I.alert}<div><b>${H(e.message)}</b>
      <span class="bx">The backend may be unreachable or this feature is disabled on the server.</span></div></div>
      <div class="row" style="margin-top:12px">${actBtn("Retry", "retry", { cls: "btn sm pri" })}${actBtn("Connection settings", "cfg", { cls: "btn sm" })}</div>`,
      { icon: I.alert });
  }
  if (token !== S.navToken) return;
  wire(host);
  balanceRows(host);
}
/* Before the first view is drawn (signing in at the gate on a link to a view) there is no route yet:
 * the address says where the person was going. */
const retry = () => go(S.route || location.hash.slice(1), { push: false });

/* Two-column rows hold a hole open whenever one card is much shorter than its
 * partner. CSS cannot measure that, so do it once after a view renders.
 *
 * Two remedies, because stacking is not always the better one: a card whose
 * content is narrow (a timeline, a list) turns a vertical gap into a wider
 * horizontal one when it goes full width. So the first move is to give the
 * taller card the wider column, which lets its content reflow shorter, and the
 * row only stacks when the mismatch is too big for that to close.
 *
 * Classes are cleared before measuring so a row is always judged on its natural
 * proportions and can never oscillate. */
const ROW_PAIRS = ".g-2-1, .g-1-2, .g-3-2, .g-2-3, .warRoom";
function balanceRows(root = $("#view")) {
  if (!root) return;
  const rows = $$(ROW_PAIRS, root).filter(g => g.children.length === 2);
  rows.forEach(g => g.classList.remove("rowStacked", "rowSwapped"));
  for (const grid of rows) {
    const [first, second] = [...grid.children].map(el => el.getBoundingClientRect());
    const tall = Math.max(first.height, second.height);
    const short = Math.min(first.height, second.height);
    if (!tall) continue;
    const gap = (tall - short) / tall;
    if (gap > 0.5) { grid.classList.add("rowStacked"); continue; }
    // The taller card is in the narrower column: widen it instead of stacking.
    const tallerIsNarrower = first.height > second.height
      ? first.width < second.width - 1
      : second.width < first.width - 1;
    if (gap > 0.16 && tallerIsNarrower) grid.classList.add("rowSwapped");
  }
}
let balanceTimer = 0;
window.addEventListener("resize", () => {
  clearTimeout(balanceTimer);
  balanceTimer = setTimeout(() => balanceRows(), 180);
}, { passive: true });

/* ---------------------------------------------------------------- delegated actions */
const ACTIONS = {};   // name ? async (el, host) => void
function wire(root) {
  $$("[data-go]", root).forEach(b => { if (!b.__w) { b.__w = 1; b.onclick = () => go(b.dataset.go); } });
  $$("[data-act]", root).forEach(b => {
    if (b.__w) return; b.__w = 1;
    b.onclick = async (ev) => {
      ev.preventDefault();
      const fn = ACTIONS[b.dataset.act];
      if (!fn) return;
      const wasBtn = b.classList.contains("btn");
      if (wasBtn) b.classList.add("load");
      try { await fn(b, root); }
      catch (e) { err(e.message || String(e)); }
      finally { if (wasBtn) b.classList.remove("load"); }
    };
  });
  $$("[data-copy]", root).forEach(b => {
    if (b.__w) return; b.__w = 1;
    b.onclick = async () => {
      try { await navigator.clipboard.writeText(b.dataset.copy); ok("Copied to clipboard"); }
      catch { err("Clipboard blocked by browser"); }
    };
  });
  /* A field that shows a link to hand over selects its text when it takes focus. */
  $$("[data-select]", root).forEach(i => { if (!i.__w) { i.__w = 1; i.onfocus = () => i.select(); } });
  $$("[data-download-b64]", root).forEach(b => {
    if (b.__w) return; b.__w = 1;
    b.onclick = () => {
      try {
        const raw = atob(b.dataset.downloadB64 || "");
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        const url = URL.createObjectURL(new Blob([bytes], { type: b.dataset.mime || "application/octet-stream" }));
        const a = document.createElement("a");
        a.href = url;
        a.download = b.dataset.filename || "download.bin";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        ok("Download started");
      } catch {
        err("Download failed");
      }
    };
  });
  /* Tab groups: full ARIA tablist semantics + arrow/Home/End keyboard navigation. */
  $$("[data-tabs]", root).forEach(box => {
    if (box.__w) return; box.__w = 1;
    const scope = box.dataset.tabs;
    const tabs = $$(".tab", box);
    box.setAttribute("role", "tablist");
    tabs.forEach((t, i) => {
      const key = t.dataset.key;
      t.setAttribute("role", "tab");
      t.id ||= `tab-${scope}-${key}`;
      t.setAttribute("aria-controls", `panel-${scope}-${key}`);
      t.type = "button";
      const on = t.classList.contains("on");
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
    });
    $$(`[data-pane="${scope}"]`, root).forEach(p => {
      p.setAttribute("role", "tabpanel");
      p.id ||= `panel-${scope}-${p.dataset.key}`;
      p.setAttribute("aria-labelledby", `tab-${scope}-${p.dataset.key}`);
      p.tabIndex = 0;
    });
    const select = (t, focus = false) => {
      tabs.forEach(x => {
        const on = x === t;
        x.classList.toggle("on", on);
        x.setAttribute("aria-selected", on ? "true" : "false");
        x.tabIndex = on ? 0 : -1;
      });
      $$(`[data-pane="${scope}"]`, root).forEach(p => p.hidden = p.dataset.key !== t.dataset.key);
      if (focus) t.focus();
    };
    /* Sync pane visibility to the selected tab up front. Relying on hand-written `hidden`
       attributes in the markup means adding a tab without one silently shows two panes at once. */
    const initial = tabs.find(t => t.classList.contains("on")) || tabs[0];
    if (initial) select(initial);

    box.onclick = (e) => { const t = e.target.closest(".tab"); if (t) select(t); };
    box.onkeydown = (e) => {
      const i = tabs.indexOf(document.activeElement);
      if (i < 0) return;
      const map = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 };
      if (!(e.key in map)) return;
      e.preventDefault();
      select(tabs[(map[e.key] + tabs.length) % tabs.length], true);
    };
  });
}
ACTIONS.retry = retry;
ACTIONS.cfg   = () => openConfig();
ACTIONS.nav   = (b) => go(b.dataset.to);
ACTIONS.toggleEnterprise = () => setEnterprise(!S.enterprise);

/* ---------------------------------------------------------------- overlay host (drawer / modal) */
const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])';
function overlay(html, { onClose } = {}) {
  const host = $("#overlay");
  const returnTo = document.activeElement;          // restore focus where the user left it
  host.innerHTML = html;
  const close = () => {
    host.innerHTML = "";
    document.removeEventListener("keydown", onKey);
    if (returnTo && document.contains(returnTo)) { try { returnTo.focus(); } catch {} }
    onClose?.();
  };
  const onKey = (e) => {
    if (e.key === "Escape") { e.stopPropagation(); close(); return; }
    if (e.key !== "Tab") return;
    /* Trap Tab inside the dialog so focus can't wander into the page behind it. */
    const items = $$(FOCUSABLE, host).filter(el => el.offsetParent !== null || el.tagName === "SUMMARY");
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || !host.contains(document.activeElement))) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault(); first.focus();
    }
  };
  document.addEventListener("keydown", onKey);
  $$("[data-close]", host).forEach(b => b.onclick = close);
  const scrim = $(".scrim", host);
  if (scrim) scrim.onclick = (e) => { if (e.target === scrim) close(); };
  wire(host);
  /* Move focus into the dialog: an explicit [data-autofocus], else the first field, else the first
     focusable. Focus synchronously — deferring to rAF is unreliable — with one rAF retry as a
     backstop for content that mounts late. Skipped if the dialog already took focus itself
     (the command palette focuses its own input). */
  const takeFocus = () => {
    if (host.contains(document.activeElement)) return true;
    const pick = $("[data-autofocus]", host)
      || $$("input:not([type=hidden]),select,textarea", host).find(el => !el.disabled)
      || $$(FOCUSABLE, host)[0];
    if (!pick) return false;
    try { pick.focus({ preventScroll: true }); } catch { try { pick.focus(); } catch {} }
    return host.contains(document.activeElement);
  };
  if (!takeFocus()) requestAnimationFrame(takeFocus);
  return close;
}
function drawer(title, sub, body) {
  return overlay(`<div class="scrim" style="padding:0;display:block">
    <aside class="drawer" role="dialog" aria-modal="true" aria-label="${H(title)}">
      <div class="drawerHead"><div class="grow"><h3>${H(title)}</h3>${sub ? `<p>${H(sub)}</p>` : ""}</div>
        <button class="iconBtn" data-close type="button" aria-label="Close">${I.x}</button></div>
      <div class="drawerBody">${body}</div>
    </aside></div>`);
}
function modal(title, body, foot = "", sticky = false) {
  /* sticky: the dialog can't be dismissed (Escape, scrim, close button); used for passkey enrollment. */
  return overlay(`<div class="scrim"><div class="cmd" role="dialog" aria-modal="true" aria-label="${H(title)}" style="width:min(560px,100%)">
    <div class="cmdIn" style="justify-content:space-between"><b style="font-size:14.5px">${H(title)}</b>
      <button class="iconBtn" data-close type="button" aria-label="Close">${I.x}</button></div>
    <div style="padding:18px;max-height:66vh;overflow:auto">${body}</div>
    ${foot ? `<div class="cmdFoot" style="justify-content:flex-end;flex-wrap:wrap;gap:8px;padding:12px 16px">${foot}</div>` : ""}
  </div></div>`, sticky ? { onClose: () => { if (S.pkEnroll) setTimeout(() => passkeyEnrollModal(S.pkEnroll), 0); } } : {});
}

/* ---------------------------------------------------------------- authentication
   Everything here is driven by GET /auth/config, which advertises what the server
   actually supports: { mode, required, provider_name, login_url, logout_url,
   token_help, bearer_token_supported, password_login_enabled, manual_actor_supported,
   saml_enabled, saml_login_url }.
   We never show an affordance the server hasn't advertised. */
const authCfg = () => S.authCfg || {};
const signedIn = () => !!(S.token || S.key || S.ctx?.authenticated);

/* ---- full-screen gate: shown when the server refuses unauthenticated reads.
        Better than a modal over an app full of red error panels. ---- */
/** Public demo: one button instead of sign-in. Each visitor gets a private, throwaway workspace. */
function demoGateHtml() {
  const mins = Math.round((S.demo.ttl_seconds || 3600) / 60);
  const src = H(S.demo.source || "https://github.com/soqlab/morrow");
  const n = (k) => DEMO_ESTATE.filter((e) => e[2] === k).length;
  return `<main class="gate demo" id="gate">
    <div class="dg">
      <header class="dgTop">
        <div class="gateBrand">
          <div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M12 2 3 6.5v5.8c0 5 3.8 9.1 9 9.7 5.2-.6 9-4.7 9-9.7V6.5L12 2Z"/>
            <path d="M12 8.2v7.6M8.5 10.2l7 3.6M15.5 10.2l-7 3.6" opacity=".85"/></svg></div>
          <div><b>Morrow</b><small>by SOQLAB</small></div>
        </div>
        <nav aria-label="Project links">
          <a href="${src}" target="_blank" rel="noopener">Source code ↗</a>
          <a href="https://soqlab.com" rel="noopener">soqlab.com ↗</a>
        </nav>
      </header>

      <section aria-labelledby="dgTitle">
        <div class="dgEyebrow">Post-quantum readiness · open source</div>
        <h1 class="dgTitle" id="dgTitle">Find the keys a <em>quantum computer</em> will break.</h1>
        <p class="dgLede">Morrow maps the RSA and elliptic-curve cryptography across your endpoints,
          certificates and code, ranks it by what it protects and for how long, and tracks every
          fix through to post-quantum algorithms.</p>
        <div class="dgRadar dgEstate">
          <div class="dgLegend">
            <div><i style="background:var(--bad)"></i><span>Below policy</span><b>${n("w")}</b><small>RSA-2048 or TLS 1.2 on data that must stay secret for years</small></div>
            <div><i style="background:var(--warn)"></i><span>Quantum-vulnerable</span><b>${n("v")}</b><small>Compliant today, broken by a large quantum computer</small></div>
            <div><i style="background:var(--ok)"></i><span>Hybrid post-quantum</span><b>${n("p")}</b><small>Already negotiating a hybrid key exchange</small></div>
          </div>
          <div class="dgList" tabindex="0" role="region" aria-label="The sample bank's ${DEMO_ESTATE.length} endpoints">
            <table><thead><tr><th>Endpoint</th><th>Env</th><th>Key</th><th>Status</th></tr></thead>
            <tbody>${DEMO_ESTATE.map(([host, env, st, key]) => `<tr><td>${H(host)}</td><td>${H({ p: "prod", s: "staging", d: "dev" }[env] || env)}</td><td>${H(key)}</td>
              <td><span class="dgSt dgSt-${H(st)}">${H({ w: "below policy", v: "quantum-vulnerable", p: "hybrid PQ" }[st] || st)}</span></td></tr>`).join("")}</tbody></table>
          </div>
        </div>
      </section>

      <div class="gateCard" aria-labelledby="gateTitle">
        <h2 id="gateTitle">Explore a bank's estate</h2>
        <p class="gsub">Your own private copy of <b>Example Financial Group</b>, a fictional bank, ready in a few seconds.</p>
        <div class="dgStats">
          <div><b>${DEMO_ESTATE.length}</b><span>Endpoints</span></div>
          <div><b>8</b><span>Scans</span></div>
          <div><b>${mins}m</b><span>Workspace</span></div>
        </div>
        <ul class="dgFacts">
          <li>${I.lock}<span>No sign-up or email. Nobody else can see your workspace.</span></li>
          <li>${I.clock}<span>Deleted after ${mins} minutes, with everything you changed.</span></li>
          <li>${I.zap}<span>Scanning and integrations are off; run it yourself for real scans.</span></li>
        </ul>
        <div id="gateErr" role="alert" aria-live="assertive"></div>
        <button class="btn pri block" data-act="demoStart" type="button" style="height:44px" data-autofocus>${I.shield}Start demo workspace</button>
        <div class="gateFoot">
          <span>Open source, AGPL-3.0 licensed. <a href="${src}" target="_blank" rel="noopener">Self-host it ↗</a></span>
        </div>
      </div>
    </div></main>`;
}
/* The demo bank's endpoints as they stand after the last seeded scan (services/demo_estate.py):
   [host, environment p/s/d, status w=below policy · v=quantum-vulnerable · p=hybrid PQ, key]. */
const DEMO_ESTATE = [["www.example.com","p","v","EC-256"],["secure.example.com","p","v","EC-384"],["payments.example.com","p","v","RSA-3072"],["api.example.com","p","v","EC-256"],["openbanking.example.com","p","v","EC-384"],["mobile-gw.example.com","p","p","EC-256"],["auth.example.com","p","v","RSA-3072"],["statements.example.com","p","w","RSA-2048"],["treasury.example.com","p","v","RSA-3072"],["cards.example.com","p","v","EC-256"],["fx.example.com","p","w","RSA-2048"],["docs.example.com","p","v","EC-256"],["partner.example.com","p","w","RSA-2048"],["payments-hub.internal.example","p","v","RSA-3072"],["ledger.internal.example","p","v","RSA-3072"],["kyc.internal.example","p","v","EC-256"],["reporting.internal.example","p","v","RSA-3072"],["ldap.internal.example","p","w","RSA-2048"],["mq.internal.example","p","w","RSA-2048"],["vault.internal.example","p","v","EC-256"],["staging-www.example.com","s","v","EC-256"],["staging-api.example.com","s","v","EC-256"],["staging-payments.example.com","s","w","RSA-2048"],["staging-auth.example.com","s","w","RSA-2048"],["staging-mobile-gw.example.com","s","v","EC-256"],["staging-cards.example.com","s","v","EC-256"],["staging-partner.example.com","s","w","RSA-2048"],["staging-ledger.internal.example","s","w","RSA-2048"],["staging-kyc.internal.example","s","v","EC-256"],["staging-reporting.internal.example","s","w","RSA-2048"],["dev-api.example.com","d","v","EC-256"],["dev-payments.example.com","d","w","RSA-2048"],["dev-auth.example.com","d","w","RSA-2048"],["dev-mobile-gw.example.com","d","v","EC-256"],["dev-portal.example.com","d","w","RSA-2048"],["sandbox-api.example.com","d","v","EC-256"],["sandbox-partner.example.com","d","w","RSA-2048"],["lab-ledger.internal.example","d","w","RSA-2048"]];
let demoRadarStop = null;
/* The demo gate used to draw the sample estate as a sweeping radar. It is a table now (demoGateHtml);
   the gate still calls these, so they stay as no-ops. */
function startDemoRadar() {}
ACTIONS.demoStart = async (b) => {
  b.disabled = true;
  const label = b.innerHTML;
  b.textContent = "Preparing your workspace…";
  const r = await safe("/demo/start", { method: "POST" });
  if (!r.ok || !r.data?.access_token) {
    b.disabled = false; b.innerHTML = label;
    // The server explains a refusal (for example the per-network hourly limit); show its reason.
    let reason = (r.err || "").replace(/^\d{3} · /, "").trim();
    // A proxy error page (the demo restarting or waking up) is HTML, not a reason to show.
    if (/^</.test(reason) || reason.length > 200) reason = "The demo is starting up. Try again in a minute.";
    return showLoginError("Demo unavailable", reason || "Could not create a workspace. Try again in a moment.");
  }
  S.token = r.data.access_token; S.refresh = ""; S.pasted = false; S.key = ""; S.org = r.data.org_id;
  if (cookieSession()) await MorrowSession.adopt(r.data);   // the workspace's cookie is set: a reload keeps it
  saveAuth();
  await afterGateAuth();
  await loadNotices();
};
/** Seconds left before this demo workspace is deleted, or null outside the demo. */
function demoSecondsLeft() {
  if (!S.demo) return null;
  const m = /^demo-(\d{10})-/.exec(S.ctx?.organization_id || S.org || "");
  return m ? Number(m[1]) + (S.demo.ttl_seconds || 3600) - Date.now() / 1000 : null;
}

function authGateHtml() {
  if (S.demo) return demoGateHtml();
  const c = authCfg();
  const pw    = c.password_login_enabled !== false && c.bearer_token_supported !== false && c.mode === "jwt";
  const saml  = !!c.saml_enabled;
  const ext   = !!c.login_url;
  const provider = c.provider_name || "this deployment";
  /* A hosted deployment for customers (MORROW_SIGNIN_SIMPLE=1): email and password only. The token
     paste, the server switcher and "retry without signing in" are for operators and developers, and
     on a hosted site they only lead customers to "missing bearer token". */
  const simple = !!c.simple_sign_in && pw;
  /* Passkeys (MORROW_PUBLIC_BASE_URL set): one "Sign in with a passkey" button and no username: the
     browser offers this site's passkeys itself (an empty allowCredentials), including one on a phone
     by QR code. "Lost your passkey?" opens the recovery-code box (and links to emailed recovery when
     the server can send mail). Password sign-in stays behind a link for accounts that haven't added
     a passkey yet; its email field also carries the browser's passkey autofill
     (autocomplete="username webauthn"). Signing in with a password leads straight to adding a
     passkey, which deletes the password. */
  const pk = !!c.passkeys_enabled && pw;
  const pkOk = pk && !!window.MorrowPasskey && MorrowPasskey.supported();
  const codes = pk && !!c.recovery_codes_enabled;
  /* Sign in with SOQLAB (services/soqlab_id.py, only when the server turns it on): one passkey for
     Morrow and Q-Lab, kept at id.soqlab.com. It comes first; this site's own passkeys still work. */
  const sq = pk && !!c.soqlab_id_enabled && !!window.MorrowSoqlab;
  return `<div class="gate" id="gate">
    <div class="gateCard" role="dialog" aria-modal="true" aria-labelledby="gateTitle">
      <div class="gateBrand">
        <div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path d="M12 2 3 6.5v5.8c0 5 3.8 9.1 9 9.7 5.2-.6 9-4.7 9-9.7V6.5L12 2Z"/>
          <path d="M12 8.2v7.6M8.5 10.2l7 3.6M15.5 10.2l-7 3.6" opacity=".85"/></svg></div>
        <div><b>Morrow</b><small>Quantum Mesh</small></div>
      </div>
      <h2 id="gateTitle">Sign in</h2>
      ${pk ? `<p class="gsub">Use the passkey on this device, on your phone, or on a security key. No email or password needed.</p>`
        : simple ? `<p class="gsub">Sign in with the email address your invitation was sent to.</p>`
        : `<p class="gsub">This server requires authentication. Signing in with
        <b>${H(provider)}</b> (${H(TITLE(c.mode || "unknown"))} mode).</p>`}
      <div id="gateErr" role="alert" aria-live="assertive"></div>

      ${pk ? `<div class="col">
        ${sq ? `<button class="btn pri block" data-act="gateSoqlab" type="button" style="height:42px">${I.lock}Sign in with SOQLAB</button>
        <span class="gsub" style="margin:0">One passkey for Morrow and Q-Lab, kept at id.soqlab.com.</span>` : ""}
        <button class="btn ${sq ? "" : "pri "}block" data-act="gatePasskey" type="button" style="height:${sq ? 38 : 42}px" ${pkOk ? "" : "disabled"}>${I.lock}${sq ? "Use my older Morrow passkey" : "Sign in with a passkey"}</button>
        ${pkOk ? "" : `<span class="gsub" style="margin:0">This browser can't use passkeys. Open this page in a current browser, or on your phone.</span>`}
        ${c.signup_enabled ? `<a class="btn block" href="/signup" style="height:42px">${I.plus}Create an account</a>` : ""}
        <span style="display:flex;justify-content:space-between;gap:10px;font-size:12px;flex-wrap:wrap">
          ${codes ? `<a href="#" data-act="gateShowRecovery" style="color:var(--ink2)">Lost your passkey?</a>` : "<span></span>"}
          <a href="#" data-act="gateShowPassword" style="color:var(--ink2)">${c.passkeys_only ? "Still have a password? Sign in once to add a passkey" : "Sign in with a password"}</a></span>
        ${codes ? `<div class="col" id="gCodeBox" hidden>
          <div class="field"><label for="gCode">Recovery code</label>
            <input class="inp mono" id="gCode" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="40" placeholder="XXXX-XXXX-XXXX-XXXX"></div>
          <label style="display:flex;gap:8px;align-items:center;font-size:12px;color:var(--ink2)">
            <input id="gCodeRevoke" type="checkbox"> Also remove my other passkeys (a lost or stolen device)</label>
          ${sq ? `<button class="btn pri block" data-act="gateRecoverySoqlab" type="button" style="white-space:normal;height:auto;min-height:38px">Use code and create a SOQLAB passkey</button>` : ""}
          <button class="btn block" data-act="gateRecoveryCode" type="button" style="white-space:normal;height:auto;min-height:38px" ${pkOk ? "" : "disabled"}>${sq ? "Use code and create a Morrow passkey" : "Use recovery code"}</button>
          <span class="gsub" style="margin:0">Each code works once. You'll create a new passkey on this device, and you'll be signed out everywhere else. No code left? Ask an admin of your organization for a recovery link.</span>
        </div>` : ""}
        <div class="col" id="gPwBox" hidden>
          <div class="field"><label for="gEmail">Email</label>
            <input class="inp" id="gEmail" type="email" autocomplete="username webauthn" placeholder="you@example.com"></div>
          <div class="field"><label for="gPass">Password</label>
            <input class="inp" id="gPass" type="password" autocomplete="current-password" placeholder="••••••••••"></div>
          <button class="btn block" data-act="gateLogin" type="button">Sign in with password</button>
        </div>
      </div>` : pw ? `<div class="col">
        <div class="field"><label for="gEmail">Email</label>
          <input class="inp" id="gEmail" type="email" data-autofocus autocomplete="username" placeholder="you@example.com"></div>
        <div class="field"><label for="gPass">Password</label>
          <input class="inp" id="gPass" type="password" autocomplete="current-password" placeholder="••••••••••"></div>
        <button class="btn pri block" data-act="gateLogin" type="button" style="height:38px">${I.lock}Sign in</button>
      </div>` : `<div class="banner info">${I.info}<div><span class="bx">This server does not offer
        password sign-in. Use single sign-on or a token issued by your identity provider.</span></div></div>`}

      ${saml || ext ? `<div class="orDiv"><i></i><span>or</span><i></i></div>` : ""}
      ${saml ? `<button class="btn block" data-act="loginSaml" type="button">${I.shield}Continue with single sign-on</button>` : ""}
      ${ext ? `<a class="btn block" href="${H(c.login_url)}">${I.link}Sign in with ${H(provider)}</a>` : ""}

      ${simple ? `<div class="gateFoot"><span>${c.signup_enabled ? `No account yet? <a href="/signup">Create one</a>, free.` : "No account yet? Ask an admin of your organization for an invite link."}${c.team_join_enabled ? ` · <a href="/join">Join your team</a>` : ""}</span></div>` : `<div class="orDiv"><i></i><span>or use a token</span><i></i></div>
      <div class="col">
        <div class="field"><label for="gTok">Bearer token</label>
          <input class="inp mono" id="gTok" placeholder="paste an access token" spellcheck="false"></div>
        <div class="field"><label for="gKey">API key</label>
          <input class="inp mono" id="gKey" placeholder="sent as x-api-key" spellcheck="false"></div>
        <button class="btn block" data-act="gateToken" type="button">Use token</button>
      </div>
      ${c.token_help ? `<p class="gsub" style="margin:14px 0 0">${H(c.token_help)}</p>` : ""}

      <div class="gateFoot">
        <span>Signing in to <span class="mono">${H(S.base)}</span></span>
        <span><a href="#" data-act="gateConn">Change server</a> · <a href="#" data-act="gateRetry">Retry without signing in</a></span>
      </div>`}
    </div></div>`;
}
let gateOpen = false;
async function showAuthGate() {
  if (gateOpen) return;
  gateOpen = true;
  $("#app").style.display = "none";
  /* The gate is built from /auth/config, so it must be loaded first. onAuthLost() can fire from the
     very first view request — before the auth bootstrap finishes — and rendering with an empty
     config would hide the sign-in methods the server actually offers. */
  if (!S.authCfg) await loadAuth();
  $("#overlay").innerHTML = authGateHtml();
  wire($("#overlay"));
  if (S.demo) startDemoRadar();
  const pk = !!authCfg().passkeys_enabled && !!$("[data-act=gatePasskey]");
  const submit = (e) => { if (e.key === "Enter") { e.preventDefault(); ACTIONS.gateLogin(e.target); } };
  $("#gEmail")?.addEventListener("keydown", submit);
  $("#gPass")?.addEventListener("keydown", submit);
  $("#gCode")?.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); ACTIONS.gateRecoveryCode(); } });
  if (pk) { ($("[data-act=gateSoqlab]") || $("[data-act=gatePasskey]"))?.focus(); startPasskeyAutofill(); }
  if (S.soqlabNotice) { showLoginError("SOQLAB sign-in", S.soqlabNotice); S.soqlabNotice = ""; }
  else ($("#gEmail") || $("#gTok"))?.focus();
}
/* ---- passkeys ---- */
let passkeyAutofill = null;
function stopPasskeyAutofill() { try { passkeyAutofill?.abort(); } catch { /* already done */ } passkeyAutofill = null; }
/** Conditional UI: the browser lists this site's passkeys in the (password sign-in) email field's autofill. */
async function startPasskeyAutofill() {
  if (!window.MorrowPasskey || !(await MorrowPasskey.conditionalAvailable())) return;
  stopPasskeyAutofill();
  const ctl = new AbortController();
  passkeyAutofill = ctl;
  const begin = await safe("/auth/passkey/login/begin", { method: "POST", body: {} });
  if (!begin.ok || ctl.signal.aborted) return;
  let credential;
  try { credential = await MorrowPasskey.get(begin.data.options, { conditional: true, signal: ctl.signal }); }
  catch { return; }   // aborted (the button was pressed) or dismissed
  await finishPasskeyLogin(begin.data.challenge_id, credential);
}
async function finishPasskeyLogin(challengeId, credential) {
  const r = await safe("/auth/passkey/login/finish", { method: "POST", body: { challenge_id: challengeId, credential } });
  if (!r.ok) {
    if (r.status === 401) return showLoginError("Passkey not accepted", (r.err || "").replace(/^\d{3} · /, "") || "This passkey isn't registered here.");
    return reportLoginFailure(r);
  }
  stopPasskeyAutofill();
  await applyLoginResult(r.data, "");
  if (authCfg().soqlab_id_enabled) { try { sessionStorage.setItem("morrow_soqlab_offer", "1"); } catch { /* storage blocked */ } }
  if (gateOpen) await afterGateAuth();
  else { $("#overlay").innerHTML = ""; await afterAuthChange(); }
}
/* Usernameless: no email is sent, so the browser offers whichever passkeys it has for this site,
   or "use a phone or tablet" (a QR code) when this device has none. */
ACTIONS.gatePasskey = async () => {
  stopPasskeyAutofill();
  if (!window.MorrowPasskey || !MorrowPasskey.supported()) return showLoginError("Passkeys unavailable", "This browser can't use passkeys.");
  const begin = await safe("/auth/passkey/login/begin", { method: "POST", body: {} });
  if (!begin.ok) return showLoginError("Passkey sign-in unavailable", begin.err || "The server refused to start a passkey sign-in.");
  let credential;
  try { credential = await MorrowPasskey.get(begin.data.options); }
  catch (e) {
    const m = MorrowPasskey.message(e);
    showLoginError("No passkey used", m || "No passkey was chosen. Try again. If your passkey is on your phone, pick the option to use another device and scan the QR code.");
    startPasskeyAutofill();
    return;
  }
  await finishPasskeyLogin(begin.data.challenge_id, credential);
};
ACTIONS.gateShowPassword = () => {
  const box = $("#gPwBox"); if (!box) return;
  box.hidden = false;
  if ($("#gCodeBox")) $("#gCodeBox").hidden = true;
  $("#gEmail")?.focus();
};
ACTIONS.gateShowRecovery = () => {
  const box = $("#gCodeBox"); if (!box) return;
  box.hidden = false;
  if ($("#gPwBox")) $("#gPwBox").hidden = true;
  $("#gCode")?.focus();
};
/** A recovery code buys a ticket (not a session) that can only register a new passkey; registering it
    signs in. Same ceremony as an emailed recovery link (kind "recover"). */
ACTIONS.gateRecoveryCode = async () => {
  stopPasskeyAutofill();
  const code = $("#gCode")?.value.trim() || "";
  if (!code) return showLoginError("Missing code", "Enter one of your recovery codes.");
  if (!window.MorrowPasskey || !MorrowPasskey.supported()) return showLoginError("Passkeys unavailable", "This browser can't create a passkey.");
  const redeemed = await safe("/auth/recovery-codes/redeem", { method: "POST", body: { code } });
  if (!redeemed.ok) {
    if (redeemed.status === 429) return showLoginError("Too many attempts", "Wait a minute, then try again.");
    return showLoginError("Code not accepted", (redeemed.err || "").replace(/^\d{3} · /, "") || "That recovery code didn't work.");
  }
  const token = redeemed.data.recovery_token;
  const begin = await safe("/auth/passkey/register/begin", { method: "POST", body: { kind: "recover", token } });
  if (!begin.ok) return showLoginError("Recovery didn't start", (begin.err || "").replace(/^\d{3} · /, "") || "Try again.");
  let credential;
  try { credential = await MorrowPasskey.create(begin.data.options); }
  catch (e) {
    return showLoginError("No passkey created", (MorrowPasskey.message(e) || "No passkey was created.") +
      ` Your code is used up, but you can press the button again with the same code for the next ${Math.round((redeemed.data.expires_in || 600) / 60)} minutes.`);
  }
  const r = await safe("/auth/passkey/register/finish", { method: "POST",
    body: { challenge_id: begin.data.challenge_id, credential, token, revoke_other_passkeys: !!$("#gCodeRevoke")?.checked } });
  if (!r.ok) return showLoginError("Passkey not saved", (r.err || "").replace(/^\d{3} · /, "") || "The passkey wasn't saved.");
  await applyLoginResult(r.data, redeemed.data.account || "");
  const left = redeemed.data.recovery_codes_remaining;
  ok(`New passkey saved. You have ${left} recovery code${left === 1 ? "" : "s"} left${left < 4 ? ": make new ones under Sign-in & recovery" : ""}.`, "You're back in");
  if (gateOpen) await afterGateAuth(); else { $("#overlay").innerHTML = ""; await afterAuthChange(); }
};
/* ---- Sign in with SOQLAB (/ui/soqlab-id.js; services/soqlab_id.py) ---- */
const soqlabText = (r, fallback) => String(r?.detail || r?.err || "").replace(/^\d{3} · /, "") || fallback;
ACTIONS.gateSoqlab = async () => {
  stopPasskeyAutofill();
  const r = await MorrowSoqlab.start("login", { return_to: "console" }, { keep: { hash: location.hash } });
  if (!r.ok) showLoginError("SOQLAB sign-in unavailable", soqlabText(r, "Try again in a minute, or use your Morrow passkey."));
};
/** A recovery code buys a recovery ticket; here it links a new SOQLAB passkey instead of a Morrow one. */
ACTIONS.gateRecoverySoqlab = async () => {
  stopPasskeyAutofill();
  const code = $("#gCode")?.value.trim() || "";
  if (!code) return showLoginError("Missing code", "Enter one of your recovery codes.");
  const redeemed = await safe("/auth/recovery-codes/redeem", { method: "POST", body: { code } });
  if (!redeemed.ok) {
    if (redeemed.status === 429) return showLoginError("Too many attempts", "Wait a minute, then try again.");
    return showLoginError("Code not accepted", soqlabText(redeemed, "That recovery code didn't work."));
  }
  const token = redeemed.data.recovery_token;
  const r = await MorrowSoqlab.start("recover", { token, revoke_other_passkeys: !!$("#gCodeRevoke")?.checked, return_to: "console" }, { token });
  if (!r.ok) showLoginError("Recovery didn't start", soqlabText(r, "Try again."));
};
ACTIONS.soqlabLink = async () => {
  const box = $("#pkErr");
  const r = await MorrowSoqlab.start("link", { return_to: "console" }, { bearer: S.token, keep: { hash: location.hash || "#overview", settings: true } });
  if (r.ok) return;
  const m = r.status === 401 ? "For your security, sign out and sign in again, then link SOQLAB within 10 minutes." : soqlabText(r, "Linking didn't start. Try again.");
  if (box) box.innerHTML = `<div class="banner bad">${I.alert}<div><span class="bx">${H(m)}</span></div></div>`;
  else err(m, "SOQLAB");
};
ACTIONS.soqlabUnlink = async () => {
  if (!confirm("Unlink SOQLAB? Its passkey won't sign in to Morrow any more. Your Morrow passkeys keep working.")) return;
  const r = await safe("/auth/soqlab/link", { method: "DELETE" });
  if (!r.ok) return err(soqlabText(r, "SOQLAB wasn't unlinked."), "SOQLAB");
  ok(r.data.forgotten_by_soqlab ? "Unlinked. SOQLAB has forgotten this link too." : "Unlinked from Morrow. To remove it at SOQLAB too, open id.soqlab.com.", "SOQLAB");
  await ACTIONS.passkeys();
};
ACTIONS.soqlabCardDismiss = () => { $("#overlay").innerHTML = ""; };
/** Coming back from id.soqlab.com: finish the round trip this tab started. Never throws. */
async function handleSoqlabReturn() {
  if (!window.MorrowSoqlab) return;
  const answer = MorrowSoqlab.pending();
  if (!answer) return;
  if (answer.error) { S.soqlabNotice = MorrowSoqlab.message(answer); return; }
  const r = await MorrowSoqlab.finish(answer, { bearer: S.token });
  if (r.keep?.hash && /^#[A-Za-z0-9_=&.\/-]{1,200}$/.test(r.keep.hash)) history.replaceState(null, "", location.pathname + location.search + r.keep.hash);
  if (!r.ok || !r.data) { S.soqlabNotice = soqlabText(r, "SOQLAB couldn't finish the sign-in. Try again."); if (S.token) toast(S.soqlabNotice, "bad", "SOQLAB"); return; }
  if (r.data.access_token) {
    await applyLoginResult(r.data, "");
    await loadAuth();
    paintIdentity();
    if (r.data.purpose === "recover") ok("You're back in, with a SOQLAB passkey.", "Account recovered");
  } else if (r.data.linked) {
    ok("Linked. Sign in with SOQLAB from now on; your Morrow passkeys keep working.", "SOQLAB");
    if (r.keep?.settings) S.soqlabOpenSettings = true;
  }
}
/** After a sign-in with this site's own passkey: offer SOQLAB once (per browser), never again after. */
async function maybeOfferSoqlab() {
  if (S.soqlabOpenSettings) { S.soqlabOpenSettings = false; return ACTIONS.passkeys(); }
  let offer = false, seen = false;
  try {
    offer = sessionStorage.getItem("morrow_soqlab_offer") === "1";
    sessionStorage.removeItem("morrow_soqlab_offer");
    seen = localStorage.getItem("morrow_soqlab_card_seen") === "1";
  } catch { return; }
  if (!offer || seen || !authCfg().soqlab_id_enabled || !S.token || !window.MorrowSoqlab) return;
  const st = await safe("/auth/soqlab/link");
  if (!st.ok || st.data.linked) return;
  try { localStorage.setItem("morrow_soqlab_card_seen", "1"); } catch { /* shown once anyway this session */ }
  modal("One passkey for Morrow and Q-Lab", `<div class="col">
    <p style="margin:0;line-height:1.6">You can sign in to Morrow with a SOQLAB passkey, and use the same one for Q-Lab if you choose to.
      It's kept at id.soqlab.com. Each product gets a different ID for you, and neither sees the other's data.</p>
    <p style="margin:0;line-height:1.6;color:var(--ink2)">Your Morrow passkeys keep working. You can unlink any time under Sign-in &amp; recovery.</p>
    <div id="pkErr" role="alert"></div>
  </div>`, `<button class="btn" data-act="soqlabCardDismiss" type="button">Not now</button>
    <button class="btn pri" data-act="soqlabLink" type="button">${I.lock}Create a SOQLAB passkey</button>`);
}
/** After a password sign-in: the account must add a passkey. With MORROW_PASSKEYS_ONLY=1 there is no
    session yet, only an enrollment ticket; otherwise the session is already there. Either way the
    first passkey deletes the password. */
function passkeyEnrollModal(data) {
  stopPasskeyAutofill();
  const forced = !!data.enrollment_token;
  const supported = !!window.MorrowPasskey && MorrowPasskey.supported();
  S.pkEnroll = data;
  /* Not dismissable: closing it (Escape, the scrim) would leave a password-only session behind, so it
     comes straight back. "Sign out" (or "Back", before there is a session) is the way out. */
  const html = modal("Add a passkey to continue", `<div class="col">
    <p style="margin:0;line-height:1.6">Morrow signs in with passkeys now. Create one for <b>${H(data.user?.email || "your account")}</b>
      on this device; you'll use your fingerprint, face or device PIN instead of a password.</p>
    <p style="margin:0;line-height:1.6;color:var(--ink2)">Your password is deleted as soon as the passkey is saved.${forced ? "" : " You can't skip this step."}</p>
    ${supported ? "" : `<div class="banner bad">${I.alert}<div><span class="bx">This browser can't create passkeys. Open the console in a current browser, or on your phone.</span></div></div>`}
    <div id="pkEnrollErr" role="alert"></div></div>`,
    `<button class="btn ${forced ? "" : "danger"}" data-act="pkEnrollLeave" type="button">${forced ? "Back" : "Sign out"}</button><span style="flex:1"></span>
     <button class="btn pri" data-act="pkEnrollGo" type="button" ${supported ? "" : "disabled"}>${I.lock}Create passkey</button>`, true);
  return html;
}
ACTIONS.pkEnrollLeave = async () => {
  const forced = !!S.pkEnroll?.enrollment_token;
  S.pkEnroll = null;
  $("#overlay").innerHTML = "";
  if (forced) { gateOpen = false; await showAuthGate(); return; }
  await ACTIONS.logout();
};
ACTIONS.pkEnrollGo = async () => {
  const data = S.pkEnroll || {};
  const forced = !!data.enrollment_token;
  const box = $("#pkEnrollErr");
  const fail = (m) => { if (box) box.innerHTML = `<div class="banner bad">${I.alert}<div><span class="bx">${H(m)}</span></div></div>`; };
  const begin = await safe("/auth/passkey/register/begin", { method: "POST",
    body: forced ? { kind: "enroll", token: data.enrollment_token } : { kind: "account" } });
  if (!begin.ok) return fail((begin.err || "").replace(/^\d{3} · /, "") || "The server refused to start.");
  let credential;
  try { credential = await MorrowPasskey.create(begin.data.options); }
  catch (e) { return fail(MorrowPasskey.message(e) || "No passkey was created. Press Create passkey to try again."); }
  const r = await safe("/auth/passkey/register/finish", { method: "POST",
    body: { challenge_id: begin.data.challenge_id, credential, token: forced ? data.enrollment_token : "" } });
  if (!r.ok) return fail((r.err || "").replace(/^\d{3} · /, "") || "The passkey wasn't saved.");
  S.pkEnroll = null;
  $("#overlay").innerHTML = "";
  ok("Passkey saved. Your password was deleted; sign in with the passkey from now on.", "Passkey added");
  if (forced) {
    await applyLoginResult(r.data, data.user?.email || "");
    if (gateOpen) await afterGateAuth(); else await afterAuthChange();
  }
};
function hideAuthGate() {
  if (!gateOpen) return;
  gateOpen = false;
  stopPasskeyAutofill();
  demoRadarStop?.();
  $("#overlay").innerHTML = "";
  $("#app").style.display = "";
}
ACTIONS.gateLogin = async () => {
  const email = $("#gEmail")?.value.trim(), password = $("#gPass")?.value || "";
  if (!email || !password) return showLoginError("Missing details", "Enter both an email and a password.");
  const r = await safe("/auth/login", { method: "POST", body: { email, password } });
  if (!r.ok) return reportLoginFailure(r);
  if (r.data.passkey_enrollment_required && !r.data.access_token) return passkeyEnrollModal(r.data);
  await applyLoginResult(r.data, email);
  await afterGateAuth();
  if (r.data.passkey_enrollment_required) passkeyEnrollModal(r.data);
};
ACTIONS.gateToken = async () => {
  const tok = $("#gTok")?.value.trim(), key = $("#gKey")?.value.trim();
  if (!tok && !key) return showLoginError("Missing credential", "Paste a bearer token or an API key.");
  S.token = tok || ""; S.pasted = !!tok; S.key = key || ""; saveAuth();
  await afterGateAuth();
};
ACTIONS.gateConn  = () => openConn();
ACTIONS.gateRetry = async () => { hideAuthGate(); await afterAuthChange(); };
/** The /invite landing page sends people here to sign in; send them back (same tab, within 30 min). */
function inviteReturnPath(consume = false) {
  try {
    const saved = JSON.parse(sessionStorage.getItem("pq_invite_return") || "null");
    if (consume) sessionStorage.removeItem("pq_invite_return");
    const path = String(saved?.path || "");
    return /^\/invite#token=[A-Za-z0-9_-]{16,256}$/.test(path) && Date.now() - Number(saved.at || 0) < 1800000 ? path : "";
  } catch { return ""; }
}
async function afterGateAuth() {
  await loadAuth();
  const probe = await safe("/assets");
  if (probe.status === 401) {
    showLoginError("Not authenticated", "The server still rejects these credentials.");
    return;
  }
  const invitePath = inviteReturnPath(true);
  if (invitePath) { location.replace(invitePath); return; }
  hideAuthGate();
  /* Home is the instrument. A pasted token lives in this page only and would be lost on the way. */
  if (!location.hash.slice(1) && !S.pasted) { location.replace("/"); return; }
  paintIdentity();          // reflect the new session immediately, before the slower reloads
  ok("Signed in");
  await afterAuthChange();
  await maybeOfferSoqlab();
}
async function applyLoginResult(d, email) {
  S.token = d.access_token || ""; S.refresh = d.refresh_token || ""; S.pasted = false;
  /* The server has put the refresh token in the cookie; /ui/session.js takes the access token over
     so that every other page of this server, and this one after a reload, is signed in too. */
  if (cookieSession()) await MorrowSession.adopt(d);
  if (d.user?.id) S.actor = d.user.id;
  S.role = "";   // a real token carries the role; stop sending a spoofed header
  saveAuth();
  ok(`Signed in as ${d.user?.email || d.user?.full_name || email || "your account"}`, "Welcome");
}
/** Show a sign-in error where the user is looking: inline in the gate, and as a toast elsewhere. */
function showLoginError(title, detail) {
  const box = $("#gateErr");
  if (box) {
    box.innerHTML = `<div class="banner bad" style="margin-bottom:14px">${I.alert}
      <div><b>${H(title)}</b><span class="bx">${H(detail)}</span></div></div>`;
    box.scrollIntoView({ block: "nearest" });
  }
  toast(detail, "bad", title);
}
/** Turn a failed /auth/login into an explanation of *why*, not just "invalid credentials". */
function reportLoginFailure(r) {
  if (r.status === 401 && /missing bearer|bearer token required/i.test(r.err || "")) {
    const c = authCfg();
    return showLoginError("Password sign-in unavailable",
      "This server enforces authentication but does not exempt /auth/login, so password sign-in cannot complete. " +
      (c.saml_enabled ? "Use single sign-on instead, or paste a token from your identity provider."
                      : "Paste a token from your identity provider, or add /auth/login to the server's public-path allowlist."));
  }
  if (r.status === 503 || (r.status === 500 && /secret/i.test(r.err || ""))) {
    return showLoginError("Server not configured for tokens",
      "The server cannot sign tokens — MORROW_AUTH_JWT_SECRET is not set. Set it and restart the API.");
  }
  if (r.status === 401) {
    return showLoginError("Incorrect email or password", "The server rejected those credentials.");
  }
  return showLoginError("Sign-in failed", r.err || "Unknown error");
}

function openLogin() {
  const c = authCfg();
  const pw    = c.bearer_token_supported !== false && c.mode === "jwt";
  const saml  = !!c.saml_enabled;
  const ext   = !!c.login_url;
  const manual = c.manual_actor_supported !== false;
  const provider = c.provider_name || "this deployment";

  modal("Sign in", `
    <div class="col">
      <div class="banner ${c.required ? "info" : "warn"}">${I.lock}<div>
        <b>${H(provider)} · ${H(TITLE(c.mode || "unknown"))} mode${c.required ? " · required" : " · optional"}</b>
        <span class="bx">${c.required
          ? "This server requires authenticated requests."
          : "This server accepts unauthenticated requests. Anything you set here is optional."}</span></div></div>

      ${pw && c.passkeys_enabled ? `<button class="btn pri block" data-act="gatePasskey" type="button">${I.lock}Sign in with a passkey</button>` : ""}
      ${pw && !c.passkeys_only ? `<div class="field"><label for="lgEmail">Email</label>
          <input class="inp" id="lgEmail" type="email" data-autofocus autocomplete="username" placeholder="you@example.com"></div>
        <div class="field"><label for="lgPass">Password</label>
          <input class="inp" id="lgPass" type="password" autocomplete="current-password"></div>
        <button class="btn pri block" data-act="loginPw" type="button">${I.lock}Sign in</button>` : ""}

      ${saml ? `<button class="btn block" data-act="loginSaml" type="button">${I.shield}Continue with SAML single sign-on</button>` : ""}
      ${ext ? `<a class="btn block" href="${H(c.login_url)}">${I.link}Sign in with ${H(provider)}</a>` : ""}

      ${pw || saml || ext ? `<div class="row" style="gap:10px;margin:2px 0">
        <i style="flex:1;height:1px;background:var(--line)"></i>
        <span style="font-size:10px;text-transform:uppercase;letter-spacing:.12em;color:var(--ink3);font-weight:700">or use a token</span>
        <i style="flex:1;height:1px;background:var(--line)"></i></div>` : ""}

      <div class="field"><label for="lgTok">Bearer token (JWT)</label>
        <input class="inp mono" id="lgTok" value="${H(S.token)}" placeholder="paste an access token" spellcheck="false"></div>
      <div class="field"><label for="lgKey">API key</label>
        <input class="inp mono" id="lgKey" value="${H(S.key)}" placeholder="sent as x-api-key" spellcheck="false"></div>
      <div class="field"><label for="lgPlat">Platform operator key</label>
        <input class="inp mono" id="lgPlat" type="password" autocomplete="off" value="${H(S.platKey)}" placeholder="Operator key for this tab" spellcheck="false"></div>
      ${c.token_help ? `<p style="font-size:11.5px;color:var(--ink3);margin:0;line-height:1.5">${H(c.token_help)}</p>` : ""}

      ${manual ? `<details ${signedIn() ? "" : "open"}>
        <summary style="font-size:11.5px;color:var(--accent);cursor:pointer;font-weight:600">Manual actor identity</summary>
        <div class="col" style="margin-top:11px">
          <div class="banner ${c.mode === "headers" ? "warn" : "info"}" style="font-size:11.5px;padding:9px 11px">${I.alert}
            <div><span class="bx">${c.mode === "headers"
              ? "This server trusts identity headers, so any caller can choose their own role. Fine for local work — never for production."
              : "The server advertises manual actor support. Headers are ignored when a valid token supplies identity."}</span></div></div>
          <div class="field"><label for="lgActor">User ID <span class="mono">(x-user-id)</span></label>
            <input class="inp mono" id="lgActor" value="${H(S.actor)}" placeholder="Your user ID" spellcheck="false"></div>
          <div class="field"><label for="lgRole">Role <span class="mono">(x-user-role)</span></label>
            <select class="inp" id="lgRole">
              <option value="">— not sent (server default) —</option>
              ${ROLES.map(r => `<option value="${r}" ${r === S.role ? "selected" : ""}>${TITLE(r)}</option>`).join("")}
            </select></div>
        </div></details>` : ""}
    </div>`,
    `<button class="btn ghost" data-act="openConn" type="button">Connection…</button>
     <span style="flex:1"></span>
     <button class="btn" data-close type="button">Cancel</button>
     <button class="btn pri" data-act="loginSave" type="button">Apply</button>`);
}
ACTIONS.openLogin = openLogin;
ACTIONS.loginPw = async () => {
  const email = $("#lgEmail")?.value.trim(), password = $("#lgPass")?.value || "";
  if (!email || !password) return err("Enter both an email and a password");
  const r = await safe("/auth/login", { method: "POST", body: { email, password } });
  if (!r.ok) return reportLoginFailure(r);
  if (r.data.passkey_enrollment_required && !r.data.access_token) return passkeyEnrollModal(r.data);
  await applyLoginResult(r.data, email);
  $("#overlay").innerHTML = "";
  await afterAuthChange();
  if (r.data.passkey_enrollment_required) passkeyEnrollModal(r.data);
};
ACTIONS.loginSaml = async () => {
  const url = authCfg().saml_login_url || `${S.base}/auth/saml/login`;
  location.href = url;
};
ACTIONS.loginSave = async () => {
  const typed = $("#lgTok")?.value.trim();
  if (typed !== undefined && typed !== S.token) { S.token = typed; S.pasted = !!typed; }   // pasted: this tab only
  S.key   = $("#lgKey")?.value.trim() ?? S.key;
  if ($("#lgPlat")) S.platKey = $("#lgPlat").value.trim();
  if ($("#lgActor")) S.actor = $("#lgActor").value.trim();
  if ($("#lgRole"))  S.role  = $("#lgRole").value;
  saveAuth();
  await verifyOperator();
  $("#overlay").innerHTML = "";
  ok("Credentials applied");
  await afterAuthChange();
};
ACTIONS.logout = async () => {
  window.clearDataControlStrip?.();
  if (cookieSession() && ((S.token && !S.pasted) || MorrowSession.claims())) {
    /* Ends the session on the server and removes the cookie; every other open tab hears of it. */
    if (!(await MorrowSession.signOut())) return err("The server could not be reached, so this browser is still signed in. Try again.", "Not signed out");
  } else if (S.refresh) await safe("/auth/logout", { method: "POST", body: { refresh_token: S.refresh } });
  S.token = ""; S.refresh = ""; S.pasted = false; S.role = ""; saveAuth();
  ok("Signed out");
  await afterAuthChange();
};
/** Sign-in & recovery for the signed-in account: its passkeys (add, rename, remove, never the last),
    its one-time recovery codes, and whether a recovery link may be emailed to it. */
ACTIONS.passkeys = async () => {
  const r = await safe("/auth/passkeys");
  if (!r.ok) return err(r.err, "Passkeys");
  const rc = authCfg().recovery_codes_enabled ? await safe("/auth/recovery-codes") : { ok: false };
  const rec = rc.ok ? rc.data : null;
  const sqr = authCfg().soqlab_id_enabled ? await safe("/auth/soqlab/link") : { ok: false };
  const sq = sqr.ok ? sqr.data : null;
  const list = r.data.passkeys || [];
  const when = (t) => t ? new Date(t * 1000).toLocaleString() : "never";
  modal("Sign-in & recovery", `<div class="col">
    <p style="margin:0;color:var(--ink2);line-height:1.6">You sign in with these. Keep at least two, on different devices, so losing one doesn't lock you out.
      ${r.data.has_password ? " Adding the first one deletes your password." : ""}</p>
    ${list.map(p => `<div class="row" style="gap:10px;align-items:center;border:1px solid var(--line);border-radius:10px;padding:10px 12px">
      <div class="grow"><b>${H(p.name || "Passkey")}</b>${p.clone_suspected ? ` <span class="pill bad">blocked: may have been copied</span>` : ""}
        <div style="font-size:11.5px;color:var(--ink3)">${p.backed_up ? "Synced" : "This device or key"} · added ${H(when(p.created_at))} · last used ${H(when(p.last_used_at))}</div></div>
      <button class="btn ghost" data-act="passkeyRename" data-id="${H(p.id)}" data-name="${H(p.name || "")}" type="button">Rename</button>
      <button class="btn ghost" data-act="passkeyRemove" data-id="${H(p.id)}" type="button" ${list.length < 2 ? "disabled title=\"Your last passkey can't be removed\"" : ""}>Remove</button>
    </div>`).join("") || `<p style="margin:0">No passkeys yet.</p>`}
    ${sq ? `<div class="col" style="gap:6px;border:1px solid var(--line);border-radius:10px;padding:10px 12px">
      <b>SOQLAB passkey</b>
      <span style="font-size:12.5px;line-height:1.6">${sq.linked
        ? `Linked${sq.linked_at ? ` on ${H(new Date(sq.linked_at * 1000).toLocaleDateString())}` : ""}. You can sign in with SOQLAB, the same passkey you may use for Q-Lab. Morrow knows only a SOQLAB ID made for Morrow, nothing else.`
        : "Not linked. Link one to sign in to Morrow and Q-Lab with the same passkey. It's kept at id.soqlab.com, and each product gets a different ID for you."}</span>
      <div class="row" style="gap:8px;flex-wrap:wrap">${sq.linked
        ? `<button class="btn" data-act="soqlabUnlink" type="button" ${sq.can_unlink ? "" : "disabled"}>Unlink</button>
           ${sq.can_unlink ? "" : `<span style="font-size:11.5px;color:var(--ink3)">SOQLAB is your only way in: add a Morrow passkey before you unlink.</span>`}`
        : `<button class="btn" data-act="soqlabLink" type="button">${I.lock}Create or use a SOQLAB passkey</button>`}</div>
    </div>` : ""}
    <div id="pkErr" role="alert"></div>
    <p style="margin:0;font-size:12px;color:var(--ink2);line-height:1.6">To add a passkey on your phone or another computer: press <b>Add a passkey</b> and choose your phone when the browser offers it (it shows a QR code), or sign in on that device and add one there.</p>
    ${rec ? `<hr style="border:0;border-top:1px solid var(--line);margin:4px 0">
    <div class="col" style="gap:6px">
      <b>Recovery codes</b>
      <span style="font-size:12.5px;line-height:1.6">${rec.recovery_codes.total
        ? `${NUM(rec.recovery_codes.remaining)} of ${NUM(rec.recovery_codes.total)} unused. Each one lets you create a new passkey once if you lose yours.`
        : "You have none yet. Make a set and keep it somewhere safe: it's how you get back in without email if you lose your passkeys."}</span>
      <div class="row" style="gap:8px;flex-wrap:wrap"><button class="btn" data-act="recoveryCodesNew" data-had="${rec.recovery_codes.total ? "1" : ""}" type="button">${rec.recovery_codes.total ? "Make new codes" : "Make recovery codes"}</button>
      ${rec.recovery_codes.total ? `<span style="font-size:11.5px;color:var(--ink3)">Making new codes cancels the old ones.</span>` : ""}</div>
    </div>
    ${rec.has_email && rec.email_recovery_available ? `<div class="col" style="gap:6px">
      <b>Recovery by email</b>
      <span style="font-size:12.5px;line-height:1.6">${rec.email_recovery ? "On: if you lose your passkeys, you can ask for a recovery link at this account's email address."
        : "Off: no recovery link is ever emailed for this account. You get back in with a recovery code."}</span>
      <div class="row" style="gap:8px;flex-wrap:wrap"><button class="btn" data-act="emailRecoveryToggle" data-enable="${rec.email_recovery ? "0" : "1"}" type="button" ${!rec.email_recovery || rec.recovery_codes.remaining ? "" : "disabled"}>${rec.email_recovery ? "Turn off" : "Turn on"}</button>
      ${!rec.recovery_codes.remaining && rec.email_recovery ? `<span style="font-size:11.5px;color:var(--ink3)">Make recovery codes before you turn this off.</span>` : ""}</div>
    </div>` : ""}` : ""}
    </div>`,
    `<button class="btn" data-close type="button">Close</button>
     <button class="btn pri" data-act="passkeyAdd" type="button">${I.lock}Add a passkey</button>`);
};
/** A new set of recovery codes, shown this once (the server keeps only keyed hashes of them). */
ACTIONS.recoveryCodesNew = async (btn) => {
  const replaced = btn?.dataset?.had === "1";
  const box = $("#pkErr");
  const fail = (m) => { if (box) box.innerHTML = `<div class="banner bad">${I.alert}<div><span class="bx">${H(m)}</span></div></div>`; };
  const r = await safe("/auth/recovery-codes", { method: "POST", body: {} });
  if (!r.ok) return fail((r.err || "").replace(/^\d{3} · /, "") || "No codes were made.");
  const codes = r.data.codes || [];
  const text = `Morrow recovery codes\nEach code works once. Keep them somewhere safe and private.\n\n${codes.join("\n")}\n`;
  modal("Your recovery codes", `<div class="col">
    <div class="banner warn">${I.alert}<div><span class="bx">This is the only time these codes are shown. Save them now: print them, or keep them in a password manager.${replaced ? " Your old codes no longer work." : ""}</span></div></div>
    <div class="mono" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:6px 14px;font-size:14px;padding:12px;border:1px solid var(--line);border-radius:10px;user-select:all">
      ${codes.map(c => `<span>${H(c)}</span>`).join("")}</div>
    <p style="margin:0;font-size:12.5px;color:var(--ink2);line-height:1.6">If you lose your passkeys, choose <b>Lost your passkey?</b> on the sign-in screen and enter one code. It lets you create a new passkey; each code works once.</p>
  </div>`, `<button class="btn" data-copy="${H(text)}" type="button">Copy</button>
    <button class="btn" data-act="recoveryCodesSave" data-text="${H(text)}" type="button">Download</button>
    <span style="flex:1"></span>
    <button class="btn pri" data-act="passkeys" type="button">I've saved them</button>`);
};
ACTIONS.recoveryCodesSave = (b) => {
  const blob = new Blob([b?.dataset?.text || ""], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "morrow-recovery-codes.txt";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
ACTIONS.emailRecoveryToggle = async (el) => {
  const enabled = el?.dataset?.enable === "1";
  const r = await safe("/auth/email-recovery", { method: "PUT", body: { enabled } });
  if (!r.ok) return err((r.err || "").replace(/^\d{3} · /, ""), "Recovery by email");
  ok(enabled ? "A recovery link can be emailed to you." : "Recovery links won't be emailed. Use your recovery codes if you lose your passkeys.", "Recovery by email");
  await ACTIONS.passkeys();
};
ACTIONS.passkeyAdd = async () => {
  const box = $("#pkErr");
  const fail = (m) => { if (box) box.innerHTML = `<div class="banner bad">${I.alert}<div><span class="bx">${H(m)}</span></div></div>`; };
  if (!window.MorrowPasskey || !MorrowPasskey.supported()) return fail("This browser can't create passkeys.");
  const begin = await safe("/auth/passkey/register/begin", { method: "POST", body: { kind: "account" } });
  if (!begin.ok) return fail((begin.err || "").replace(/^\d{3} · /, "") || "The server refused to start.");
  let credential;
  try { credential = await MorrowPasskey.create(begin.data.options); }
  catch (e) { return fail(MorrowPasskey.message(e) || "No passkey was created."); }
  const name = (prompt("Name this passkey (for example: Work laptop, Phone, YubiKey)", "") || "").trim();
  const r = await safe("/auth/passkey/register/finish", { method: "POST", body: { challenge_id: begin.data.challenge_id, credential, name } });
  if (!r.ok) return fail((r.err || "").replace(/^\d{3} · /, "") || "The passkey wasn't saved.");
  ok(r.data.password_removed ? "Passkey added. Your password was deleted." : "Passkey added.", "Passkeys");
  await ACTIONS.passkeys();
};
ACTIONS.passkeyRename = async (el) => {
  const name = (prompt("New name for this passkey", el?.dataset?.name || "") || "").trim();
  if (!name) return;
  const r = await safe(`/auth/passkeys/${encodeURIComponent(el.dataset.id)}`, { method: "PATCH", body: { name } });
  if (!r.ok) return err(r.err, "Passkeys");
  await ACTIONS.passkeys();
};
ACTIONS.passkeyRemove = async (el) => {
  if (!confirm("Remove this passkey? It won't be able to sign in to Morrow any more.")) return;
  const r = await safe(`/auth/passkeys/${encodeURIComponent(el.dataset.id)}`, { method: "DELETE" });
  if (!r.ok) return err(r.err, "Passkeys");
  ok("Passkey removed.", "Passkeys");
  await ACTIONS.passkeys();
};
ACTIONS.changePw = () => modal("Change password", `<div class="col">
  <div class="field"><label for="cpOld">Current password</label><input class="inp" id="cpOld" type="password" autocomplete="current-password"></div>
  <div class="field"><label for="cpNew">New password</label><input class="inp" id="cpNew" type="password" autocomplete="new-password"></div>
  <div class="field"><label for="cpNew2">Confirm new password</label><input class="inp" id="cpNew2" type="password" autocomplete="new-password"></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button>
  <button class="btn pri" data-act="changePwGo" type="button">Change password</button>`);
ACTIONS.changePwGo = async () => {
  const oldp = $("#cpOld").value, newp = $("#cpNew").value;
  if (newp !== $("#cpNew2").value) return err("New passwords do not match");
  if (!newp) return err("Enter a new password");
  const r = await safe("/auth/change-password", { method: "POST", body: { old_password: oldp, new_password: newp } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = ""; ok("Password changed");
};
async function afterAuthChange() {
  await loadAuth(); await health(); await loadOrgs(); paintIdentity(); retry();
}

/* ---------------------------------------------------------------- feedback
   Everything else in this console is inferred from telemetry, which records what
   people did and never why. This is the one surface where a user can say it
   directly. It posts to POST /feedback, which scopes the row to the caller's
   organization; operators triage it from the platform admin panel.

   Deliberately forgiving: an unknown category is stored as "other" rather than
   rejected, and the rating is optional, because losing the message would be a
   worse outcome than losing its label. */
const FEEDBACK_KINDS = [
  ["bug",      "Something is broken"],
  ["idea",     "Idea or request"],
  ["question", "Question"],
  ["praise",   "This worked well"],
  ["other",    "Other"],
];
ACTIONS.openFeedback = () => modal("Send feedback", `<div class="col">
  <p class="fbHint">Goes to the Morrow team with the view you are on. Do not include secrets,
    keys, or customer data &mdash; the message is stored as written.</p>
  <div class="field"><label for="fbKind">Kind</label>
    <select class="inp" id="fbKind">${FEEDBACK_KINDS.map(([v, t]) => `<option value="${v}">${H(t)}</option>`).join("")}</select></div>
  <div class="field"><label for="fbMsg">What happened, or what would help?</label>
    <textarea class="inp" id="fbMsg" rows="6" placeholder="Be specific — what you expected, what you saw, and where."></textarea></div>
  <div class="field"><label>How is it working for you? (optional)</label>
    <div class="fbRate">${[1, 2, 3, 4, 5].map(n => `<input type="radio" name="fbRate" id="fbR${n}" value="${n}"><label for="fbR${n}" title="${n} of 5">${n}</label>`).join("")}</div></div>
</div>`, `<button class="btn" data-close type="button">Cancel</button>
  <button class="btn pri" data-act="sendFeedback" type="button">Send feedback</button>`);

ACTIONS.sendFeedback = async () => {
  const message = $("#fbMsg").value.trim();
  if (!message) return err("Write a message first", "Nothing to send");
  const rating = Number($$('input[name="fbRate"]').find(r => r.checked)?.value) || null;
  const r = await safe("/feedback", { method: "POST", body: {
    message,
    category: $("#fbKind").value,
    ...(rating ? { rating } : {}),
    page: location.hash || "#overview",
  } });
  if (!r.ok) return err(r.err);
  $("#overlay").innerHTML = "";
  ok("Thank you — the team can see this now.", "Feedback sent");
};

/* ---------------------------------------------------------------- connection settings */
function openConn() {
  modal("Connection", `
    <div class="col">
      <div class="field"><label for="cfgBase">API base URL</label>
        <input class="inp" id="cfgBase" data-autofocus value="${H(S.base)}" placeholder="${H(location.origin)}" spellcheck="false"></div>
      <div id="cfgWarn"></div>
      <div class="banner info">${I.info}<div><b>Same-origin is the safe default</b>
        <span class="bx">This page is served with a Content-Security-Policy that restricts
        <span class="mono">connect-src</span>, so the browser will <b>block</b> requests to other origins —
        you'll see a CSP violation, not a server error. To target a remote API, serve this page from that
        origin or widen <span class="mono">MORROW_CSP_VALUE</span> on the server.
        <span id="cspLive"></span></span></div></div>
      <div class="row"><button class="btn ghost" data-act="openLogin" type="button">${I.lock}Sign-in &amp; identity…</button></div>
    </div>`,
    `<button class="btn" data-close type="button">Cancel</button>
     <button class="btn pri" data-act="connSave" type="button">Save &amp; reload</button>`);
  const inp = $("#cfgBase");
  const check = () => {
    let same = true;
    try { same = new URL(inp.value || location.origin, location.href).origin === location.origin; } catch { same = false; }
    $("#cfgWarn").innerHTML = same ? "" : `<div class="banner warn">${I.alert}<div>
      <b>Cross-origin — the browser will block these requests</b>
      <span class="bx">Requests to this origin will fail with a CSP <span class="mono">connect-src</span> violation,
      not a server error.</span></div></div>`;
  };
  inp.oninput = check; check();
  /* Show the policy this server is actually sending, rather than asserting one. */
  (async () => {
    try {
      const res = await fetch(S.base + "/health", { method: "GET", headers: headers() });
      const csp = res.headers.get("content-security-policy") || "";
      const m = csp.match(/connect-src[^;]*/i);
      const el = $("#cspLive");
      if (el && m) el.innerHTML = `<br><br>This server currently sends: <span class="mono">${H(m[0])}</span>`;
    } catch {}
  })();
}
ACTIONS.openConn = openConn;
ACTIONS.connSave = async () => {
  S.base = ($("#cfgBase").value || location.origin).trim().replace(/\/+$/, "");
  LS.set("pq_api_base", S.base);
  $("#overlay").innerHTML = "";
  if (crossOrigin()) toast("API base is cross-origin — requests will be blocked by CSP.", "bad", "Heads up");
  else ok("Connection saved");
  await afterAuthChange();
};
/** Back-compat: the sidebar button and command palette both point here. */
const openConfig = openConn;

/* ---------------------------------------------------------------- command palette */
const CMDS = () => [
  ...FLAT.filter(navShown).map(v => ({ label: v.n, hint: v.g, icon: v.i, run: () => go(v.id) })),
  { label: S.enterprise ? "Hide enterprise views" : "Show enterprise views", hint: "Settings", icon: I.layers, run: () => setEnterprise(!S.enterprise) },
  { label: "Toggle theme", hint: "Appearance", icon: I.sun, run: toggleTheme },
  { label: signedIn() ? "Identity & session" : "Sign in", hint: "Auth", icon: I.lock, run: openIdentityMenu },
  ...(signedIn() ? [{ label: "Sign out", hint: "Auth", icon: I.x, run: () => ACTIONS.logout({ classList: { add() {}, remove() {}, contains: () => false } }) }] : []),
  { label: "Connection settings", hint: "System", icon: I.plug, run: openConn },
  { label: "Send feedback", hint: "Tell us what is wrong or missing", icon: I.bug, run: () => ACTIONS.openFeedback() },
  { label: "Open CipherLens", hint: "AI guidance", icon: I.zap, run: () => ACTIONS.openCopilot() },
  { label: "Executive story mode", hint: "Board narrative", icon: I.briefcase, run: () => ACTIONS.execStory() },
  { label: "Find go-live blockers", hint: "AI guidance", icon: I.alert, run: () => ACTIONS.openCopilot(null, "List the concrete blockers that stop this platform from going live today. Prioritize security, reliability, and deployment readiness.") },
  { label: "Quantum Airlock", hint: "Moat", to: "airlock", icon: I.lock, run: () => go("airlock") },
  { label: "Trust Passport", hint: "Moat", to: "airlock", icon: I.shield, run: () => go("airlock") },
  { label: "Privacy-preserving CBOM", hint: "Moat", to: "airlock", icon: I.layers, run: () => go("airlock") },
  { label: "HNDL honeypot network", hint: "Strategic capability", to: "canaries", icon: I.bird, run: () => go("canaries") },
  { label: "CAM/API transparent proxy", hint: "Strategic capability", icon: I.zap, run: () => go("integrations") },
  { label: "CI/CD quantum buzzer", hint: "Strategic capability", icon: I.bell, run: () => go("integrations") },
  { label: "ZK firmware provenance", hint: "Strategic capability", to: "scanners", icon: I.lock, run: () => go("scanners") },
  { label: "Compliance ledger", hint: "Strategic capability", to: "governance", icon: I.scale, run: () => go("governance") },
  { label: "Refresh current view", hint: "System", icon: I.activity, run: retry },
  { label: "Check API health", hint: "System", icon: I.shield, run: async () => { await health(); ok("Health re-checked"); } },
  { label: "Start a new TLS scan", hint: "Action", icon: I.play, run: () => go("scans") },
  { label: "Export CBOM (CycloneDX)", hint: "Action", icon: I.dl, run: () => { location.href = S.base + "/cbom"; } },
  { label: "Download audit log CSV", hint: "Action", icon: I.dl, run: () => { location.href = S.base + "/audit/logs/export.csv"; } },
].filter(c => !c.to || navShown(META[c.to]));
/* What a typed query means, before it is matched against view names: a domain opens its public
   grade, an algorithm its reference page, a CVE the NVD record, a hex string the commit check. */
const CMD_ALGOS = { "ml-kem": "ml-kem", kyber: "ml-kem", "ml-dsa": "ml-dsa", dilithium: "ml-dsa", "slh-dsa": "slh-dsa",
  sphincs: "slh-dsa", falcon: "fn-dsa", "fn-dsa": "fn-dsa", hqc: "hqc", x25519mlkem768: "x25519mlkem768", x25519: "x25519",
  rsa: "rsa-2048", "rsa-2048": "rsa-2048", "rsa-3072": "rsa-3072", "rsa-4096": "rsa-4096", ecdsa: "ecdsa-p256", "p-256": "ecdsa-p256",
  secp256r1: "ecdsa-p256", "p-384": "ecdsa-p384", ed25519: "ed25519", ecdh: "ecdh-p256", ecdhe: "ecdh-p256", aes: "aes-128",
  "aes-128": "aes-128", "aes-256": "aes-256", "sha-256": "sha-256", sha256: "sha-256", lms: "lms", xmss: "xmss" };
function recognizeCmd(raw) {
  const q = String(raw || "").trim().toLowerCase();
  if (!q) return [];
  const out = [];
  const algo = CMD_ALGOS[q.replace(/\s+/g, "-")];
  if (algo) out.push({ label: `${raw.trim()}: algorithm reference`, hint: "Reference", icon: I.book || I.search, run: () => { location.href = "/algorithms/" + algo; } });
  if (/^cve-\d{4}-\d{4,}$/.test(q)) out.push({ label: `${q.toUpperCase()} in the NVD`, hint: "Opens nvd.nist.gov", icon: I.link || I.search, run: () => window.open("https://nvd.nist.gov/vuln/detail/" + q.toUpperCase(), "_blank", "noopener") });
  const command = /^(scan|rescan)\s+/.test(q);
  const host = q.replace(/^(scan|rescan)\s+/, "").replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/\.$/, "");
  if (!algo && /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(host)) {
    const grade = { label: `Grade ${host}`, hint: "Public grade, decrypt year and fix", icon: I.shield, run: () => { location.href = "/" + host; } };
    const scan = { label: `Scan ${host} in this workspace`, hint: "Starts now; the result opens when it lands", icon: I.play, run: async () => {
      const r = await safe("/scans", { method: "POST", body: { targets: [host] } });
      if (r.ok && r.data?.id) location.href = "/estate/scan/" + encodeURIComponent(r.data.id);
      else err(r.err || "The scan did not start");
    } };
    if (command) out.push(scan, grade); else out.push(grade, scan);
  }
  if (/^[0-9a-f]{7,40}$/.test(q) && /\d/.test(q)) out.push({ label: `Is commit ${q.slice(0, 12)} running here?`, hint: "Trust", icon: I.lock, run: () => { location.href = "/trust?commit=" + q; } });
  return out;
}
function openCmd() {
  const items = CMDS();
  let sel = 0, view = items;
  const close = overlay(`<div class="scrim"><div class="cmd" role="dialog" aria-modal="true" aria-label="Command palette">
    <div class="cmdIn">${I.search}<input id="cmdQ" placeholder="A view, an action, a domain, an algorithm, a CVE…" autocomplete="off" spellcheck="false" aria-label="Command search"></div>
    <div class="cmdList" id="cmdL" role="listbox"></div>
    <div class="cmdFoot"><span><kbd>&uarr;</kbd><kbd>&darr;</kbd> navigate</span><span><kbd>&crarr;</kbd> open</span><span><kbd>esc</kbd> close</span></div>
  </div></div>`);
  const paint = () => {
    $("#cmdL").innerHTML = view.length
      ? view.map((c, i) => `<div class="cmdItem ${i === sel ? "on" : ""}" data-i="${i}" role="option" aria-selected="${i === sel}">
          ${c.icon}<span>${H(c.label)}</span><span class="cg">${H(c.hint)}</span></div>`).join("")
      : `<div class="empty" style="padding:26px">${I.search}<b>No matches</b></div>`;
    $$("#cmdL .cmdItem").forEach(el => {
      el.onmouseenter = () => { sel = +el.dataset.i; paint(); };
      el.onclick = () => { close(); view[+el.dataset.i].run(); };
    });
    $("#cmdL .cmdItem.on")?.scrollIntoView({ block: "nearest" });
  };
  const q = $("#cmdQ");
  q.oninput = () => {
    const s = q.value.trim().toLowerCase();
    view = s ? recognizeCmd(q.value).concat(items.filter(c => (c.label + " " + c.hint).toLowerCase().includes(s))) : items;
    sel = 0; paint();
  };
  q.onkeydown = (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = (sel + 1) % Math.max(1, view.length); paint(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = (sel - 1 + view.length) % Math.max(1, view.length); paint(); }
    else if (e.key === "Enter" && view[sel]) { e.preventDefault(); close(); view[sel].run(); }
  };
  paint(); q.focus();
}

/* ---------------------------------------------------------------- theme + health + orgs */
function applyTheme() {
  document.documentElement.dataset.theme = S.theme;
  $("#themeBtn").innerHTML = S.theme === "dark" ? I.sun : I.moon;
}
// Charts use CSS color tokens; changing appearance must not refetch data or reset forms.
function toggleTheme() { S.theme = S.theme === "dark" ? "light" : "dark"; LS.set("morrow_theme", S.theme); applyTheme(); }

async function health() {
  const dot = $("#hDot"), txt = $("#hTxt");
  const r = await safe("/health");
  if (!r.ok) { dot.className = "dot bad"; txt.textContent = "offline"; return; }
  const warns = r.data?.checks?.security_warnings || [];
  dot.className = "dot ok";
  txt.textContent = warns.length ? `API OK - ${warns.length} ${warns.length === 1 ? "advisory" : "advisories"}` : "API OK";
  $("#healthPill").title = warns.length ? warns.join("\n\n") : "All checks OK";
  S.warns = warns;
}
/** Operator announcements and maintenance mode, published from the vendor admin portal.
    Info and warning notices can be dismissed until they are edited; critical ones and maintenance stay. */
async function loadNotices() {
  const box = $("#notices"); if (!box) return;
  const out = [];
  const left = demoSecondsLeft();
  if (left !== null) {
    if (left <= 0) {
      S.token = ""; S.org = ""; saveAuth();
      return showAuthGate();
    }
    const at = new Date(Date.now() + left * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    out.push(`<div class="banner info" role="status">${I.info}<div><b>Demo workspace</b>
      <span class="bx">Example Financial Group is fictional sample data. This workspace and everything you change in it
      is deleted at ${H(at)} (in ${Math.max(1, Math.round(left / 60))} min). Scanning and integrations are off.
      <a href="${H(S.demo.source)}" target="_blank" rel="noopener">Self-host Morrow ↗</a></span></div></div>`);
  }
  const r = await safe("/announcements/active");
  if (!r.ok || !r.data) { box.innerHTML = out.join(""); box.hidden = !out.length; return; }
  const hidden = new Set(LS.get("pq_dismissed_notices", "").split("|").filter(Boolean));
  const m = r.data.maintenance || {};
  if (m.enabled) {
    const until = m.ends_at ? ` Expected back ${H(fmtNoticeTime(m.ends_at))}.` : "";
    out.push(`<div class="banner warn" role="status">${I.alert}<div><b>Maintenance in progress</b>
      <span class="bx">${H(m.message || "Changes are paused for a short time; reading data still works.")}${until}</span></div></div>`);
  }
  for (const a of r.data.items || []) {
    const key = `${a.id}@${a.updated_at || ""}`;
    if (a.severity !== "critical" && hidden.has(key)) continue;
    const tone = a.severity === "critical" ? "bad" : a.severity === "warn" ? "warn" : "info";
    out.push(`<div class="banner ${tone}" role="${tone === "bad" ? "alert" : "status"}">${I.alert}<div><b>${H(a.title)}</b>
      ${a.body ? `<span class="bx">${H(a.body)}</span>` : ""}</div>
      ${a.severity !== "critical" ? `<button class="noticeX" type="button" data-act="dismissNotice" data-key="${H(key)}" aria-label="Dismiss notice" title="Dismiss">&times;</button>` : ""}</div>`);
  }
  box.innerHTML = out.join("");
  box.hidden = !out.length;
  wire(box);
}
function fmtNoticeTime(v) {
  const d = new Date(v);
  return isNaN(d) ? String(v) : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
ACTIONS.dismissNotice = async (b) => {
  const keys = LS.get("pq_dismissed_notices", "").split("|").filter(Boolean);
  keys.push(b.dataset.key);
  LS.set("pq_dismissed_notices", keys.slice(-50).join("|"));
  // Hide it now; the next refresh already skips dismissed keys, so no refetch is needed.
  b.closest(".banner")?.remove();
  const box = $("#notices");
  if (box && !box.children.length) box.hidden = true;
};
/** Fetch the server's auth capability descriptor + current context. */
async function loadAuth() {
  const [cfg, ctx, demo] = await all(["/auth/config", "/auth/context", "/demo/status"]);
  S.demo = demo.ok && demo.data && demo.data.demo === true ? demo.data : null;
  if (cfg.ok) S.authCfg = cfg.data;
  if (ctx.ok) {
    S.ctx = ctx.data;
    if (!S.org && ctx.data.organization_id) S.org = ctx.data.organization_id;
  }
}
/** Topbar identity chip: who the server thinks you are, plus sign in / out. */
function paintIdentity() {
  const el = $("#identity"); if (!el) return;
  const c = S.ctx || {}, cfg = authCfg();
  const authed = !!c.authenticated;
  const tokenOnly = !authed && (S.token || S.key);
  const label = c.actor_id ? `${c.actor_id}${c.actor_role ? ` (${c.actor_role})` : ""}` : "not signed in";
  const tone = authed ? "ok" : (cfg.required ? "bad" : "");
  el.className = "healthDot";
  el.innerHTML = `<i class="dot ${tone}"></i><span>${H(String(label).slice(0, 30))}</span>`;
  el.title = [
    `Authenticated: ${authed ? "yes" : "no"}`,
    `Auth mode: ${c.auth_mode || cfg.mode || "unknown"}${cfg.required ? " (required)" : " (optional)"}`,
    tokenOnly ? "A token/key is set but the server has not accepted it." : "",
    c.auth_error ? `Error: ${c.auth_error}` : "",
    (c.allowed_actions || []).length ? `Allowed: ${c.allowed_actions.join(", ")}` : "",
    "",
    "Click to manage sign-in.",
  ].filter(Boolean).join("\n");
  el.onclick = () => openIdentityMenu();
}
/** Where this tab's sign-in is kept, for the identity panels. The page cannot see the cookie itself. */
function sessionPill() {
  if (!S.token) return `<span class="pill">none</span>`;
  return S.pasted || !cookieSession() ? `<span class="pill">this tab only</span>` : `<span class="pill ok">HttpOnly cookie</span>`;
}
function openIdentityMenu() {
  const c = S.ctx || {}, cfg = authCfg();
  modal("Identity", `
    <div class="col">
      <div class="banner ${c.authenticated ? "ok" : cfg.required ? "bad" : "warn"}">
        ${c.authenticated ? I.check : I.alert}<div>
        <b>${c.authenticated ? "Authenticated" : cfg.required ? "Not authenticated — this server requires it" : "Not authenticated (optional on this server)"}</b>
        ${c.auth_error ? `<span class="bx">${H(c.auth_error)}</span>` : ""}</div></div>
      ${kvList([
        ["Actor", c.actor_id ? `<span class="mono">${H(c.actor_id)}</span>` : "—"],
        ["Role", c.actor_role ? pill(c.actor_role) : "—"],
        ["Auth mode", `<span class="mono">${H(c.auth_mode || cfg.mode || "unknown")}</span>${cfg.required ? ` <span class="pill warn">required</span>` : ` <span class="pill">optional</span>`}`],
        ["Provider", cfg.provider_name ? H(cfg.provider_name) : "—"],
        ["Organization", c.organization_id ? `<span class="mono" style="font-size:10.5px">${H(c.organization_id)}</span>` : "—"],
        ["Access token", S.token ? `<span class="pill ok">set</span>` : `<span class="pill">none</span>`],
        ["Session", sessionPill()],
        ["API key", S.key ? `<span class="pill ok">set</span>` : `<span class="pill">none</span>`],
        ["Allowed actions", (c.allowed_actions || []).map(a => `<span class="pill">${H(a)}</span>`).join(" ") || "—"],
      ])}
    </div>`,
    `${S.token || S.key ? `<button class="btn danger" data-act="logout" type="button">Sign out</button>` : ""}
     ${cfg.mode === "jwt" && cfg.passkeys_enabled && S.token ? `<button class="btn ghost" data-act="passkeys" type="button">Sign-in &amp; recovery…</button>` : ""}
     ${cfg.mode === "jwt" && !cfg.passkeys_only ? `<button class="btn ghost" data-act="changePw" type="button">Change password…</button>` : ""}
     <span style="flex:1"></span>
     <button class="btn" data-close type="button">Close</button>
     <button class="btn pri" data-act="openLogin" type="button">${S.token ? "Switch account" : "Sign in"}</button>`);
}
async function loadOrgs() {
  const orgs = await safe("/organizations");
  const list = orgs.ok ? rows(orgs.data) : [];
  const sel = $("#orgSel");
  const fallbackOrg = S.org ? `Org: ${String(S.org).slice(0, 8)}` : "No organizations";
  sel.innerHTML = list.length
    ? list.map(o => `<option value="${H(o.id)}" ${o.id === S.org ? "selected" : ""}>${H(o.name || o.id)}</option>`).join("")
    : `<option value="${H(S.org)}">${H(fallbackOrg)}</option>`;
  sel.onchange = async () => {
    S.org = sel.value; saveAuth();
    await loadAuth(); paintIdentity();
    /* The server ignores x-org-id when a JWT carries its own org claim — say so rather than lying. */
    if (S.ctx?.organization_id && S.ctx.organization_id !== S.org) {
      toast("The server resolved a different organization; your token's org claim takes precedence over the header.", "info", "Organization not switched");
    } else ok("Switched organization");
    retry();
  };
}

/* ---------------------------------------------------------------- boot */
function setConsoleNav(open, restoreFocus = true) {
  // The navigation is a drawer at every width now (no permanent sidebar), so it always behaves the
  // way it used to on a phone: open over the page, focus trapped, Escape closes.
  const app = $("#app"), mobile = true;
  const wasOpen = app.classList.contains("navOpen");
  app.classList.toggle("navOpen", Boolean(open && mobile));
  $("#navBackdrop").hidden = !(open && mobile);
  $(".main").inert = Boolean(open && mobile);
  $("#consoleSidebar").inert = Boolean(mobile && !open);
  $("#navToggle").setAttribute("aria-expanded", String(mobile ? open : !app.classList.contains("collapsed")));
  if (open && mobile) $("#navClose").focus();
  else if (wasOpen && restoreFocus) $("#navToggle").focus();
}
/* Cloudflare in front of the hosted service answers /cdn-cgi/trace on this origin with kex=, the key
   exchange this browser negotiated. Elsewhere the path does not exist and the pill stays hidden. */
function connectionPill() {
  fetch("/cdn-cgi/trace", { cache: "no-store", credentials: "omit" })
    .then(r => (r.ok && (r.headers.get("content-type") || "").startsWith("text/plain")) ? r.text() : Promise.reject())
    .then(t => {
      const kex = (t.match(/^kex=(.+)$/m) || [])[1];
      if (!kex) return;
      const pq = /mlkem|kyber/i.test(kex);
      $("#cDot").className = "dot " + (pq ? "ok" : "warn");
      $("#cTxt").textContent = (pq ? "PQ link " : "Classical link ") + kex.trim();
      $("#connPill").title = pq ? "Your connection to Morrow uses a post-quantum key exchange." : "Your connection to Morrow uses a classical key exchange: a recording of it could be read by a future quantum computer.";
      $("#connPill").hidden = false;
    }).catch(() => {});
}
/* How technical: plain hides the fine print, standard hides raw JSON, expert shows everything.
   Shared with the instrument at / (localStorage morrow_depth, ?depth= in the address). */
function depthDial() {
  const depths = ["plain", "standard", "expert"];
  const fromUrl = new URLSearchParams(location.search).get("depth");
  let depth = depths.includes(fromUrl) ? fromUrl : LS.get("morrow_depth", "standard");
  if (!depths.includes(depth)) depth = "standard";
  const box = $("#depthDial");
  const paint = () => {
    document.documentElement.dataset.depth = depth;
    box.innerHTML = depths.map(d => `<button type="button" data-d="${d}" aria-pressed="${d === depth}">${d}</button>`).join("");
  };
  box.onclick = (e) => {
    const b = e.target.closest("button[data-d]"); if (!b) return;
    depth = b.dataset.d; LS.set("morrow_depth", depth);
    const u = new URL(location.href);
    if (depth === "standard") u.searchParams.delete("depth"); else u.searchParams.set("depth", depth);
    history.replaceState(history.state, "", u.pathname + u.search + u.hash);
    paint();
  };
  paint();
}
function boot() {
  depthDial();
  connectionPill();
  applyTheme();
  paintNav();
  verifyOperator();
  $("#themeBtn").onclick = toggleTheme;
  $("#cmdOpen").onclick = openCmd;
  $("#cfgBtn").onclick = openConfig;
  $("#refreshBtn").onclick = retry;
  $("#navToggle").onclick = () => {
    const a = $("#app");
    setConsoleNav(!a.classList.contains("navOpen"));
  };
  $("#navClose").onclick = () => setConsoleNav(false);
  $("#navBackdrop").onclick = () => setConsoleNav(false);
  matchMedia("(max-width:1024px)").addEventListener("change", () => setConsoleNav(false));
  setConsoleNav(false, false);
  wire(document.body);
  document.addEventListener("keydown", (e) => {
    if ($("#app").classList.contains("navOpen")) {
      if (e.key === "Escape") { e.preventDefault(); setConsoleNav(false); return; }
      if (e.key === "Tab") {
        const focusable = $$("button:not(:disabled), select, a[href]", $("#consoleSidebar")).filter(el => el.getClientRects().length);
        const first = focusable[0], last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmd(); }
    else if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement?.tagName || "")) { e.preventDefault(); openCmd(); }
    else if (e.key.toLowerCase() === "r" && !e.ctrlKey && !e.metaKey && !/input|textarea|select/i.test(document.activeElement?.tagName || "")) retry();
  });
  window.addEventListener("popstate", () => go(location.hash.slice(1) || "overview", { push: false }));
  if (crossOrigin()) {
    toast(`API base ${S.base} is a different origin than this page — the browser's CSP will block those requests.`,
      "bad", "Cross-origin API base");
  }
  /* Establish identity BEFORE rendering a view. Rendering first fires a screen's worth of requests
     that all 401, and the resulting onAuthLost() would race the auth bootstrap — the gate would
     then be built from an empty /auth/config and hide sign-in methods the server does offer.
     Gate on a real 401 rather than on `auth_config.required`: that flag is true even in headers
     mode, where unauthenticated requests are served normally. The rejection is the ground truth. */
  (async () => {
    if (SUPPORT.active && !(await supportBoot())) return;   // vendor support view: exchange the launch code first
    if (cookieSession()) {
      /* The access token is not stored: the session cookie buys this page a new one ("" when nobody
         is signed in, and then no request is made). A session an earlier version left in
         localStorage is moved into the cookie on the way. */
      S.token = await MorrowSession.token();
      /* Another tab signed out, or signed in, perhaps as somebody else: start again from the
         session as it is now, with nothing of the earlier one left on the screen. */
      MorrowSession.onChange(() => { if (!S.pasted) location.reload(); });
    }
    await loadAuth();
    paintIdentity();
    await handleSoqlabReturn();   // back from id.soqlab.com (only when this tab started a round trip)
    try {   // a one-time message handed over by another page (e.g. /invite after accepting)
      const flash = JSON.parse(sessionStorage.getItem("pq_flash") || "null");
      sessionStorage.removeItem("pq_flash");
      if (flash?.message) toast(String(flash.message).slice(0, 200), flash.kind === "ok" ? "ok" : "info", String(flash.title || "").slice(0, 80));
    } catch {}
    if (/[?&]signin=invite(&|$)/.test(location.search) && inviteReturnPath()) {
      await showAuthGate();             // came from /invite: sign in, then afterGateAuth returns there
      return;
    }
    if (!S.ctx?.authenticated && !S.token && !S.key) {
      const probe = await safe("/assets");
      if (probe.status === 401) {
        await showAuthGate();
        await Promise.all([health(), loadOrgs()]);
        return;                       // nothing to render behind the gate
      }
    }
    /* Home is the instrument, except in a support view: its launch link names no view, and the
       front page is not part of the customer's console (it would show the operator's own session). */
    if (!location.hash.slice(1) && !SUPPORT.active) { location.replace("/" + location.search); return; }
    await Promise.all([health(), loadOrgs(), loadNotices()]);
    go(location.hash.slice(1), { push: false });
    await maybeOfferSoqlab();
  })();
  setInterval(() => { health(); loadNotices(); }, 60000);
}
