/* Code watching: what Morrow reads in a repository by itself, and the pull requests it opens.
   The console view "code-watch". It opens from Integrations and from Remediation, from the command
   palette, and at /ui/#code-watch. Every call goes through the console's own client (safe), so this
   file inherits its sign-in handling; every answer comes from this server (routers/code_watch.py),
   none from GitHub. Values from an answer are written with H, numbers with NUM, and an address
   becomes a link only through SAFEURL. */
(() => {
  "use strict";

  const VIEW = { id: "code-watch", n: "Code watching", i: I.eye, g: "Act", ch: "conn",
    d: "What Morrow reads in your repositories by itself, and the pull requests it opens" };
  if (!META[VIEW.id]) { META[VIEW.id] = VIEW; FLAT.push(VIEW); }

  const TABS = [["switches", "Switches"], ["sources", "Sources"], ["repos", "Repositories"], ["runs", "Changes read"], ["requests", "Change requests"]];
  const CLASS_NAMES = { config: "Configuration fixes", drift: "Fixes that were undone", rollout: "Staged rollouts", crypto_switch: "Kill-switch incidents" };
  const ORIGINS = { remediation: "Remediation", pq_rollout: "Staged rollout", crypto_switch: "Kill switch", autopilot: "Autopilot", manual: "Opened by hand" };
  const REQUEST_STATES = { open: ["Open", "info"], merged: ["Merged", "ok"], closed: ["Closed", ""], skipped: ["Not opened", "warn"], failed: ["Failed to open", "bad"] };
  const REPORTED = { check_run: "A check on the commit", status: "A status on the commit" };

  const clean = (e) => String(e || "").replace(/^\d{3} · /, "") || "No answer from the server.";
  const plural = (n, one, many = one + "s") => `${NUM(n)} ${Number(n) === 1 ? one : many}`;
  const ago = (t) => { const a = AGO(t); return /^\d+s ago$/.test(a) ? "just now" : a; };
  const sentence = (t) => { const v = String(t).trim(); return /[.!?]$/.test(v) ? v : v + "."; };
  const short = (sha) => String(sha || "").slice(0, 7);
  const tag = (text, tone = "") => `<span class="cw-tag ${tone}">${H(text)}</span>`;
  let wanted = "";          // the tab another view asked for
  let live = null;          // the view on screen, for the confirmations opened in a dialog

  function toggle(on, label, attrs, { small = false, disabled = false } = {}) {
    return `<button type="button" class="cw-switch${small ? " sm" : ""}" role="switch" aria-checked="${on ? "true" : "false"}"
      aria-label="${H(label)}" ${attrs} ${disabled ? "disabled" : ""}><span class="cw-track" aria-hidden="true"><i></i></span><span class="cw-word">${on ? "On" : "Off"}</span></button>`;
  }
  function setToggle(button, on) {
    button.setAttribute("aria-checked", on ? "true" : "false");
    button.querySelector(".cw-word").textContent = on ? "On" : "Off";
  }
  function runTag(r) {
    const n = Number(r.findings_total) || 0;
    if (r.status === "queued") return ["Queued", "info"];
    if (r.status === "running") return ["Reading", "info"];
    if (r.status === "failed") return ["Not read", "bad"];
    if (r.status === "skipped") return ["Skipped", ""];
    if (!n) return ["Clean", "ok"];
    return [plural(n, "finding"), r.conclusion === "failure" ? "bad" : "warn"];
  }
  const runTitle = (r) => r.kind === "pull_request" ? `Pull request #${NUM(r.pr_number)}` : `Push to ${H(r.head_ref || "the default branch")}`;
  const problem = (title, text, retry) => `<div class="cw-problem" role="alert"><b>${H(title)}</b><p>${H(text)}</p>
    <button type="button" class="btn sm" data-cw="${retry}">Try again</button></div>`;
  const blank = (kicker, title, text, actions = "") => `<div class="cw-blank"><span class="cw-kicker">${H(kicker)}</span>
    <h3>${H(title)}</h3><p>${H(text)}</p>${actions ? `<div class="cw-actions">${actions}</div>` : ""}</div>`;
  const jump = (tab, label, cls = "btn sm") => `<button type="button" class="${cls}" data-cw="tab" data-tab="${tab}">${H(label)}</button>`;

  VIEWS[VIEW.id] = async (host) => {
    host.innerHTML = `<div class="cw"><div data-part="hero">${skel(2, 70)}</div>
      <div class="row cw-tabs"><div class="tabs" data-tabs="cw">${TABS.map(([k, l]) =>
        `<button class="tab ${k === (TABS.some(t => t[0] === wanted) ? wanted : "switches") ? "on" : ""}" data-key="${k}">${l}</button>`).join("")}</div></div>
      ${TABS.map(([k]) => `<div class="cw-pane" data-pane="cw" data-key="${k}">${skel(3, 46)}</div>`).join("")}
      <p class="cw-live" role="status" aria-live="polite"></p></div>`;
    wanted = "";
    const root = host.firstElementChild;
    const part = (name) => root.querySelector(`[data-part="${name}"]`);
    const pane = (key) => root.querySelector(`[data-pane="cw"][data-key="${key}"]`);
    const say = (text) => { const node = root.querySelector(".cw-live"); if (node) node.textContent = text; };
    const admin = (S.ctx?.actor_role || S.role) === "admin" && !SUPPORT.active;
    const st = { cw: null, cwErr: "", runs: null, runsErr: "", reqs: null, reqsErr: "", creds: null, reveal: null, filter: "all" };
    const view = { root, st };
    live = view;

    /* ---- what is read from the server ---- */
    async function loadMain() {
      const r = await safe("/code-watch");
      st.cw = r.ok ? r.data : null;
      st.cwErr = r.ok ? "" : clean(r.err);
    }
    async function loadRuns() {
      const r = await safe("/code-watch/runs?limit=100");
      st.runs = r.ok ? rows(r.data, "runs") : null;
      st.runsErr = r.ok ? "" : clean(r.err);
    }
    async function loadRequests() {
      const r = await safe("/code-hosts/change-requests?limit=200");
      st.reqs = r.ok ? rows(r.data, "change_requests") : null;
      st.reqsErr = r.ok ? "" : clean(r.err);
    }
    /* The credentials a source can name: the organization's GitHub connections, and the GitHub
       credentials in its vault when this server has one. Asked for once, when Sources opens. */
    async function loadCredentials() {
      const [hosts, vault] = await Promise.all([safe("/code-hosts"), safe("/vault/credentials")]);
      const connections = hosts.ok ? rows(hosts.data, "connections") : [];
      st.creds = {
        list: [
          ...connections.filter(c => c.provider === "github").map(c => ({ value: `connection:${c.id}`, label: `${c.label || "GitHub"}${c.account ? ` (${c.account})` : ""}`, kind: "Code-host connection" })),
          ...(vault.ok ? rows(vault.data, "items", "credentials") : []).filter(c => ["github", "github_app"].includes(String(c.provider || "").toLowerCase()))
            .map(c => ({ value: `vault:${c.id}`, label: c.name || `credential ${c.id}`, kind: String(c.provider).toLowerCase() === "github_app" ? "GitHub App in the vault" : "GitHub token in the vault" })),
        ],
        others: connections.filter(c => c.provider !== "github").length,
        err: hosts.ok ? "" : clean(hosts.err),
      };
    }

    /* ---- the head of the page: the state, readable at a glance ---- */
    function hero() {
      const s = st.cw?.settings, repos = st.cw?.repos || [];
      const watched = repos.filter(r => r.watching).length;
      const kinds = (s?.auto_classes || []).length;
      const last = (st.runs || [])[0];
      const state = !st.cw ? `<div><dt>State</dt><dd class="dim">Could not be read</dd></div>` : `
        <div><dt>01 / Watching</dt><dd class="${s.watching ? "on" : "dim"}">${s.watching ? "On" : "Off"}</dd></div>
        <div><dt>02 / Changing</dt><dd class="${s.changing && kinds ? "on" : "dim"}">${s.changing ? (kinds ? `On, ${plural(kinds, "kind")}` : "On, no kind ticked") : "Off"}</dd></div>
        <div><dt>03 / Repositories</dt><dd class="${repos.length ? "" : "dim"}">${repos.length ? `${NUM(watched)} of ${NUM(repos.length)} watched` : "None registered"}</dd></div>
        <div><dt>04 / Last change read</dt><dd class="${last ? "" : "dim"}">${last ? H(ago(last.created_at)) : "Nothing yet"}</dd></div>`;
      part("hero").innerHTML = `<header class="cw-hero"><div><span class="cw-kicker">Your repositories / your merge</span>
        <h2>Morrow reads.<br>You merge.</h2>
        <p>Switch watching on and Morrow reads every pull request, and every push to the default branch, for cryptography a quantum computer breaks. Switch changing on and it opens the safe fixes as pull requests of its own.</p>
        <p class="cw-never">It never merges. It never rewrites application code.</p></div>
        <div class="cw-stateBox"><dl class="cw-state">${state}</dl>${s ? `<small data-t="changedBy">${changedBy(s)}</small>` : ""}</div></header>`;
    }

    /* ---- Switches ---- */
    const watchingLine = (s) => s.watching
      ? "On. Morrow reads each pull request, and each push to the default branch, in the repositories whose own switch is on."
      : "Off. Morrow reads nothing in your repositories.";
    const changingLine = (s) => !s.changing ? "Off. Every fix waits for a person to press the button."
      : (s.auto_classes || []).length ? "On. Morrow opens a pull request by itself for the kinds ticked below, in the repositories whose own switch is on."
      : "On, but no kind of change is ticked below, so nothing is opened yet.";
    const changedBy = (s) => s.updated_at ? `Last changed ${H(ago(s.updated_at))}${s.updated_by ? ` by ${H(s.updated_by)}` : ""}.` : "Never changed: both switches are as installed.";
    function steps() {
      const s = st.cw.settings, repos = st.cw.repos || [], sources = st.cw.sources || [];
      const list = [
        ["sources", "Add a source", sources.length > 0],
        ["sources", "Paste its webhook into GitHub", sources.some(x => x.last_delivery_at)],
        ["repos", "Register a repository", repos.length > 0],
        ["switches", "Switch watching on", s.watching && repos.some(r => r.watching)],
      ];
      if (!admin || list.every(x => x[2])) return "";   // the steps are an administrator's to take
      return `<ol class="cw-steps" aria-label="First steps">${list.map(([tab, label, done], i) =>
        `<li><button type="button" class="cw-step ${done ? "done" : ""}" data-cw="tab" data-tab="${tab}"><span>${done ? "Done" : `Step ${i + 1}`}</span><b>${H(label)}</b></button></li>`).join("")}</ol>`;
    }
    function switches() {
      if (!st.cw) return pane("switches").innerHTML = problem("The switches could not be read", st.cwErr, "reload");
      const s = st.cw.settings, lim = st.cw.limits || {};
      pane("switches").innerHTML = `<div data-part="steps">${steps()}</div>
        ${admin ? "" : `<p class="cw-readonly">Only an administrator of this organization can change these switches. You are seeing them as they are set.</p>`}
        <section class="cw-section"><header><span class="cw-kicker">01 / Watching</span><h3>Read every change.</h3><p>Off until an administrator switches it on.</p></header><div>
          <div class="cw-switchRow">${toggle(s.watching, "Watching, for the organization", 'data-cw="org" data-key="watching"', { disabled: !admin })}<span class="cw-saved" data-saved="watching">Saved</span></div>
          <p class="cw-line" data-t="watching">${H(watchingLine(s))}</p>
          <ul class="cw-list">
            <li>The changed lines are fetched with your organization's own stored credential and matched against the cryptography patterns.</li>
            <li>The answer goes back as <b>one check on the commit</b> and <b>one comment on the pull request</b>, edited in place on every push.</li>
            <li>Each finding says what it is and what to replace it with.</li>
            <li>The check is advisory. A repository can be set to fail it instead.</li>
          </ul></div></section>
        <section class="cw-section"><header><span class="cw-kicker">02 / Changing</span><h3>Open the safe fixes.</h3><p>A second, separate decision. Off until an administrator switches it on.</p></header><div>
          <div class="cw-switchRow">${toggle(s.changing, "Changing, for the organization", 'data-cw="org" data-key="changing"', { disabled: !admin })}<span class="cw-saved" data-saved="changing">Saved</span></div>
          <p class="cw-line" data-t="changing">${H(changingLine(s))}</p>
          <fieldset class="cw-classes" ${admin ? "" : "disabled"}><legend>What Morrow may open by itself <span class="cw-saved" data-saved="classes">Saved</span></legend>
            ${(st.cw.classes || []).map(c => `<label class="cw-class"><input type="checkbox" data-cw="class" value="${H(c.id)}" ${(s.auto_classes || []).includes(c.id) ? "checked" : ""}>
              <span><b>${H(CLASS_NAMES[c.id] || TITLE(c.id))}</b><small>${H(c.description)}</small></span></label>`).join("")}
          </fieldset>
          <p class="cw-note">Every pull request Morrow opens by itself is on a branch that starts <code>${H(st.cw.automatic_branch_prefix || "morrow-auto/")}</code>, is opened once for a finding, passes every check the button has, and is written in the audit log as <code>morrow:automatic</code>.</p>
        </div></section>
        <section class="cw-section"><header><span class="cw-kicker">03 / Limits</span><h3>What it never does.</h3><p>None of these can be switched on.</p></header><div>
          <ul class="cw-list">
            <li><b>It never merges.</b> Every pull request it opens waits for a person at your company.</li>
            <li><b>It never rewrites application code.</b> A finding in your code stays a finding, with what to replace it with.</li>
            <li><b>It never runs what is in a pull request.</b> The changed lines are read and matched, nothing is cloned or built, and that holds for a fork too.</li>
            <li><b>It never sends your code to a language model.</b></li>
            <li><b>It never tries again in a loop.</b> A change it could not read, or a request it could not open, is written down with the reason and left.</li>
          </ul>
          <p class="cw-note cw-ceilings">Ceilings on this server: ${plural(lim.runs_per_hour, "change")} read an hour for your organization, ${plural(lim.files, "file")} and ${NUM((Number(lim.diff_bytes) || 0) / 1000)} kB of changed text in one change, ${plural(lim.automatic_requests_per_hour, "pull request")} opened by itself an hour.</p>
        </div></section>`;
    }
    /* After a switch is saved: the sentences and the head of the page, not the switch itself,
       so the control a person just moved stays where it is and keeps the focus. */
    function repaintTexts() {
      const s = st.cw.settings;
      const put = (name, text, warn = false) => { const node = root.querySelector(`[data-t="${name}"]`); if (node) { node.textContent = text; node.classList.toggle("warn", warn); } };
      put("watching", watchingLine(s));
      put("changing", changingLine(s), s.changing && !(s.auto_classes || []).length);
      if (part("steps")) part("steps").innerHTML = steps();
      (st.cw.repos || []).forEach(r => { const node = root.querySelector(`[data-effect="${CSS.escape(r.id)}"]`); if (node) node.outerHTML = effect(r); });
      hero();
    }
    function saved(name) {
      const node = root.querySelector(`[data-saved="${name}"]`);
      if (!node) return;
      node.classList.add("show");
      clearTimeout(node.__t);
      node.__t = setTimeout(() => node.classList.remove("show"), 1800);
    }
    async function flip(button, send, done) {
      if (button.getAttribute("aria-busy") === "true") return;
      const was = button.getAttribute("aria-checked") === "true";
      setToggle(button, !was);
      button.setAttribute("aria-busy", "true");
      const r = await send(!was);
      button.removeAttribute("aria-busy");
      if (!r.ok) { setToggle(button, was); return err(clean(r.err), "Not changed"); }
      done(r.data, !was);
    }

    /* ---- Sources ---- */
    const hookUrl = (src) => src.webhook_url || ((/^https?:\/\//i.test(S.base || "") ? S.base.replace(/\/+$/, "") : location.origin) + src.webhook_path);
    const copyField = (id, label, value, secret = false) => `<div class="cw-copy"><div class="field"><label for="${H(id)}">${H(label)}</label>
      <input class="inp mono" id="${H(id)}" value="${H(value)}" readonly spellcheck="false" autocomplete="off" data-select ${secret ? 'data-secret="1"' : ""}></div>
      <button type="button" class="btn" data-cw="copy" data-for="${H(id)}">Copy</button></div>`;
    function revealed() {
      const v = st.reveal;
      if (!v) return "";
      return `<section class="cw-reveal" tabindex="-1" aria-labelledby="cwRevealTitle"><span class="cw-kicker">${v.rotated ? "New secret" : "Source added"} / copy it now</span>
        <h3 id="cwRevealTitle">Paste these two into GitHub.</h3>
        <p>In GitHub, open the repository's or the organization's settings, then Webhooks, then Add webhook.</p>
        ${copyField("cwNewUrl", "Payload URL", hookUrl(v.source))}
        ${copyField("cwNewSecret", "Secret", v.secret, true)}
        <p class="cw-once">The secret is shown this once. Morrow keeps it sealed and cannot show it again; a new one is one click away under Rotate secret.</p>
        <dl><dt>Content type</dt><dd>application/json</dd><dt>Events</dt><dd>Pull requests and Pushes, nothing else</dd></dl>
        ${v.source.webhook_url ? "" : `<p class="cw-note">This server has no public address set (<code>MORROW_PUBLIC_BASE_URL</code>), so the address above is the one this page was opened at. GitHub has to be able to reach it.</p>`}
        <div class="cw-actions"><button type="button" class="btn pri" data-cw="revealDone">I have stored the secret</button></div></section>`;
    }
    function sourceForm() {
      if (!admin) return "";
      const c = st.creds;
      if (!c) return skel(1, 38);
      if (!c.list.length) return `<p class="cw-line">${H(c.err || "Morrow holds no GitHub credential for your organization yet, so there is nothing to name as a source.")}${c.others ? " Watching reads GitHub only for now; your other code hosts are not listed." : ""}</p>
        <div class="cw-actions"><a class="btn sm pri" href="/ui/code-hosts.html">Connect GitHub</a></div>`;
      return `<form class="cw-form" data-cw-form="source" novalidate>
        <div class="field"><label for="cwSrcCred">Credential to read with</label><select class="inp" id="cwSrcCred">${c.list.map(x => `<option value="${H(x.value)}">${H(x.label)} · ${H(x.kind)}</option>`).join("")}</select></div>
        <div class="field"><label for="cwSrcLabel">Name it (optional)</label><input class="inp" id="cwSrcLabel" maxlength="80" placeholder="Platform team token" autocomplete="off"></div>
        <button class="btn pri" type="submit">Add source</button></form>
        <p class="cw-formError" role="alert" data-error="source"></p>`;
    }
    function sources() {
      if (!st.cw) return pane("sources").innerHTML = problem("The sources could not be read", st.cwErr, "reload");
      const list = st.cw.sources || [], repos = st.cw.repos || [];
      const items = list.map(src => {
        const n = repos.filter(r => r.source_id === src.id).length;
        return `<li class="cw-source"><div class="cw-sourceHead"><b>${H(src.label || "GitHub source")}</b>
          <span class="cw-meta">${src.kind === "vault" ? "Vault credential" : "Code-host connection"} · ${n ? plural(n, "repository", "repositories") : "no repository yet"} · added ${H(ago(src.created_at))}</span></div>
          ${copyField("cwUrl" + src.id, "Webhook address", hookUrl(src))}
          <p class="cw-meta">${src.last_delivery_at ? `GitHub last called it ${H(ago(src.last_delivery_at))}.` : "GitHub has not called it yet."} Its secret was set ${H(ago(src.secret_set_at || src.created_at))} and is not shown again.</p>
          ${admin ? `<div class="cw-actions"><button type="button" class="btn sm" data-cw="rotate" data-id="${H(src.id)}">Rotate secret</button>
            <button type="button" class="btn sm ghost" data-cw="sourceRemove" data-id="${H(src.id)}">Remove</button></div>` : ""}</li>`;
      }).join("");
      pane("sources").innerHTML = `${revealed()}
        <section class="cw-section"><header><span class="cw-kicker">Sources</span><h3>The credential, and the address GitHub calls.</h3>
          <p>A source is one stored credential with a webhook address and a secret of its own. Morrow never takes a token from a webhook or a request.</p></header>
          <div>${list.length ? `<ul class="cw-items">${items}</ul>` : blank("Nothing yet", "No source.", admin
            ? "Name the credential Morrow should read your repositories with. It gets its own webhook address and secret, which you paste into GitHub."
            : "An administrator of this organization names the credential Morrow reads your repositories with.")}</div></section>
        ${admin ? `<section class="cw-section"><header><span class="cw-kicker">Add</span><h3>${list.length ? "Another source." : "The first source."}</h3><p>Use a credential that can read the repositories and write checks and comments on them.</p></header><div data-part="sourceForm">${sourceForm()}</div></section>` : ""}`;
      wire(pane("sources"));
      if (admin && !st.creds) loadCredentials().then(() => { const box = part("sourceForm"); if (box) box.innerHTML = sourceForm(); });
    }
    function reveal(source, secret, rotated) {
      st.reveal = { source, secret, rotated };
      sources();
      const box = pane("sources").querySelector(".cw-reveal");
      box?.focus();
      box?.scrollIntoView({ block: "nearest" });
      say(rotated ? "New secret ready to copy." : "Source added. Its address and secret are ready to copy.");
    }

    /* ---- Repositories ---- */
    function effect(r) {
      const s = st.cw.settings, kinds = (s.auto_classes || []).length;
      const lines = [];
      if (r.watching) lines.push(s.watching ? ["on", `Read on every pull request and push to ${r.default_branch || "the default branch"}${r.block_on_findings ? ", and the check fails on a critical or high finding" : ""}.`]
        : ["warn", "Watching is on here and off for the organization: nothing is read."]);
      if (r.changing) lines.push(!s.changing ? ["warn", "Changing is on here and off for the organization: nothing is opened."]
        : kinds ? ["on", "Morrow may open pull requests here by itself."] : ["warn", "Changing is on, but no kind of change is ticked under Switches: nothing is opened."]);
      if (!lines.length) lines.push(["", "Registered, not watched."]);
      return `<span data-effect="${H(r.id)}">${lines.map(([tone, text]) => `<span class="cw-effect ${tone}">${H(text)}</span>`).join("")}</span>`;
    }
    function repos() {
      if (!st.cw) return pane("repos").innerHTML = problem("The repositories could not be read", st.cwErr, "reload");
      const list = st.cw.repos || [], srcs = st.cw.sources || [];
      const label = (id) => srcs.find(x => x.id === id)?.label || "a removed source";
      const cell = (r, key, name) => `<div class="cw-sw"><span>${name}</span>${toggle(r[key], `${name}, ${r.repository}`, `data-cw="repo" data-key="${key}" data-id="${H(r.id)}"`, { small: true, disabled: !admin })}</div>`;
      const items = list.map(r => `<li class="cw-repo"><div class="cw-repoName"><b>${H(r.repository)}</b>
        <small>Through ${H(label(r.source_id))}${r.github_app ? ", a GitHub App" : ""}</small>${effect(r)}</div>
        ${cell(r, "watching", "Watch")}${cell(r, "changing", "Change")}${cell(r, "block_on_findings", "Block")}
        ${admin ? `<button type="button" class="btn xs ghost" data-cw="repoRemove" data-id="${H(r.id)}" aria-label="Remove ${H(r.repository)}">Remove</button>` : "<span></span>"}</li>`).join("");
      const form = !admin ? "" : !srcs.length ? `<p class="cw-line">A repository is registered under a source. Add a source first.</p><div class="cw-actions">${jump("sources", "Go to sources", "btn sm pri")}</div>`
        : `<form class="cw-form" data-cw-form="repo" novalidate>
            <div class="field"><label for="cwRepoName">Repository (owner/name)</label><input class="inp mono" id="cwRepoName" maxlength="201" placeholder="acme/payments-api" autocomplete="off" spellcheck="false"></div>
            <div class="field"><label for="cwRepoSrc">Read through</label><select class="inp" id="cwRepoSrc">${srcs.map(x => `<option value="${H(x.id)}">${H(x.label || "GitHub source")}</option>`).join("")}</select></div>
            <button class="btn pri" type="submit">Register</button></form>
          <p class="cw-formError" role="alert" data-error="repo"></p>
          <p class="cw-note">Morrow asks GitHub, with that source's credential, whether the credential really reaches the repository. It is registered with all three switches off.</p>`;
      pane("repos").innerHTML = `
        <section class="cw-section"><header><span class="cw-kicker">Repositories</span><h3>Three switches each.</h3>
          <p><b>Watch</b> reads its changes. <b>Change</b> lets Morrow open pull requests in it. <b>Block</b> makes the check fail on a critical or high finding. A switch here counts only while the organization's own is on.</p></header>
          <div>${list.length ? `<ul class="cw-items">${items}</ul>` : blank("Nothing yet", "No repository.", admin
            ? "Register the repositories Morrow may read. Nothing outside this list is ever acted on."
            : "An administrator of this organization registers the repositories Morrow may read.")}</div></section>
        ${admin ? `<section class="cw-section"><header><span class="cw-kicker">Register</span><h3>${list.length ? "Another repository." : "The first repository."}</h3></header><div>${form}</div></section>` : ""}`;
    }

    /* ---- Changes read ---- */
    function runs() {
      const box = pane("runs");
      if (!st.runs) return box.innerHTML = st.runsErr ? problem("The changes Morrow read could not be listed", st.runsErr, "reloadRuns") : skel(3, 46);
      const s = st.cw?.settings, watched = (st.cw?.repos || []).some(r => r.watching);
      if (!st.runs.length) {
        return box.innerHTML = !s ? blank("Nothing yet", "Nothing has been read.", "No pull request or push has reached Morrow.")
          : !s.watching ? blank("Switched off", "Watching is off.", "Morrow reads nothing in your repositories, so there is nothing to list. Each pull request and push appears here once watching is on.", jump("switches", "Go to the switches", "btn sm pri"))
          : !watched ? blank("Nothing to read", "No repository is watched yet.", "Watching is on for the organization, and no repository has its own Watch switch on.", jump("repos", "Go to repositories", "btn sm pri"))
          : blank("Waiting", "Nothing has arrived yet.", "The next pull request, or push to the default branch, of a watched repository appears here. If one was made and nothing shows, look at the webhook's recent deliveries in GitHub.", `<button type="button" class="btn sm" data-cw="reloadRuns">Look again</button>`);
      }
      box.innerHTML = `<div class="cw-bar"><p>${plural(st.runs.length, "change")} read, newest first${s && !s.watching ? ". Watching is off now: nothing new is read" : ""}.</p>
          <button type="button" class="btn sm" data-cw="reloadRuns">Refresh</button></div>
        <ul class="cw-items">${st.runs.map(r => { const [text, tone] = runTag(r); return `<li><button type="button" class="cw-row" data-cw="run" data-id="${H(r.id)}">
          <span>${tag(text, tone)}</span>
          <span class="cw-rowMain"><b>${H(r.repository)} · ${runTitle(r)}</b>
            <small><span class="mono">${H(short(r.head_sha))}</span>${r.kind === "pull_request" && r.head_ref ? ` · ${H(r.head_ref)} into ${H(r.base_ref || "the default branch")}` : ""}${r.from_fork ? " · from a fork" : ""}${r.truncated ? " · large change, read in part" : ""}</small>
            ${r.status === "failed" || r.status === "skipped" ? `<small class="why">${H(r.detail || "No reason was recorded.")}</small>` : ""}</span>
          <span class="cw-when">${H(ago(r.created_at))}</span></button></li>`; }).join("")}</ul>`;
    }
    async function openRun(button) {
      button.setAttribute("aria-busy", "true");
      const r = await safe(`/code-watch/runs/${encodeURIComponent(button.dataset.id)}`);
      button.removeAttribute("aria-busy");
      if (!r.ok) return err(clean(r.err), "This result could not be opened");
      const run = r.data.run || r.data, found = run.findings || [], [text, tone] = runTag(run);
      const stopped = run.status === "failed" || run.status === "skipped";
      drawer(`${run.repository} · ${run.kind === "pull_request" ? "#" + NUM(run.pr_number) : "push"}`, `${run.kind === "pull_request" ? "Pull request" : "Push"} · commit ${short(run.head_sha)}`, `
        ${stopped ? `<div class="banner ${run.status === "failed" ? "bad" : "info"}">${I.alert}<div><b>${run.status === "failed" ? "This change was not read" : "This change was skipped"}</b>
          <span class="bx">${H(run.detail || "No reason was recorded.")} ${run.status === "failed" ? "It is not tried again; the next push is read." : ""}</span></div></div><div style="height:14px"></div>` : ""}
        ${kvList([
          ["Result", tag(text, tone)],
          ["Told to GitHub as", run.status === "completed" ? H(REPORTED[run.reported_as] || "Nothing was written back") : ""],
          ["Check", run.status === "completed" ? H({ success: "Passed", neutral: "Advisory: it reports and does not fail", failure: "Failed: this repository blocks on findings" }[run.conclusion] || "") : ""],
          ["Files read", run.status === "completed" ? `${NUM(run.files_scanned)}${run.truncated ? " (a large change: only part of it was read)" : ""}` : ""],
          ["Branch", run.head_ref ? `<span class="mono">${H(run.head_ref)}</span>${run.base_ref ? ` into <span class="mono">${H(run.base_ref)}</span>` : ""}` : ""],
          ["From a fork", run.from_fork ? "Yes. It was read and matched, never run." : ""],
          ["Arrived", H(DATE(run.created_at))],
          ["Finished", run.finished_at ? H(DATE(run.finished_at)) : ""],
          ["Note", run.status === "completed" && run.detail ? H(run.detail) : ""],
        ])}
        ${run.status === "completed" ? `<div style="height:18px"></div>${card(found.length ? plural(found.length, "finding") : "No finding", found.length ? `
          <p style="font-size:12.5px;line-height:1.6;color:var(--ink2);margin:0 0 6px">${H(found[0].why_not_automatic || "Morrow does not rewrite application code.")} The author changes the call, and the next push is read again.</p>
          ${found.map(f => `<div class="cw-finding"><div class="cw-where">${tag(f.severity, TONE(f.severity))}<span>${H(f.file)}:${NUM(f.line)}</span></div>
            <dl><dt>What it is</dt><dd>${H(f.description)}</dd><dt>Replace it with</dt><dd class="fix">${H(f.fix)}</dd></dl></div>`).join("")}`
          : `<p style="font-size:12.5px;line-height:1.6;color:var(--ink2);margin:0">No quantum-vulnerable cryptography in the lines this change adds.</p>`, { icon: I.eye, lift: false })}` : ""}`);
    }

    /* ---- Change requests ---- */
    function requests() {
      const box = pane("requests");
      if (!st.reqs) return box.innerHTML = st.reqsErr ? problem("The change requests could not be listed", st.reqsErr, "reloadRequests") : skel(3, 46);
      const s = st.cw?.settings;
      if (!st.reqs.length) {
        return box.innerHTML = blank(s && !s.changing ? "Switched off" : "Nothing yet", "Morrow has opened no pull request.", s && !s.changing
          ? "Changing is off, so Morrow opens nothing by itself. A request a person opens from Remediation is listed here too."
          : "A request Morrow opens, by itself or when a person presses the button, is listed here, and so is one it decided not to open, with the reason.",
          s && !s.changing ? jump("switches", "Go to the switches", "btn sm pri") : "");
      }
      const self = st.reqs.filter(x => x.automatic).length;
      const shown = st.reqs.filter(x => st.filter === "all" || (st.filter === "self") === Boolean(x.automatic));
      const seg = (key, label) => `<button type="button" data-cw="filter" data-filter="${key}" aria-pressed="${st.filter === key}">${H(label)}</button>`;
      box.innerHTML = `<div class="cw-bar"><p>${plural(st.reqs.length, "request")}, ${NUM(self)} by Morrow itself. A person at your company merges every one.</p>
          <div class="row"><div class="cw-seg" role="group" aria-label="Show">${seg("all", "All")}${seg("self", "By itself")}${seg("person", "By a person")}</div>
          <button type="button" class="btn sm" data-cw="reloadRequests">Refresh</button></div></div>
        ${shown.length ? `<ul class="cw-items">${shown.map(x => {
          const [text, tone] = REQUEST_STATES[x.state] || [TITLE(x.state || "unknown"), ""];
          const url = SAFEURL(x.url), unopened = x.state === "skipped" || x.state === "failed";
          const title = x.title || (unopened ? "A pull request that was not opened" : TITLE(x.request_name || "pull request"));
          return `<li><div class="cw-row"><span>${tag(text, tone)}</span>
            <span class="cw-rowMain"><b>${url ? `<a href="${H(SAFEURL(x.url))}" target="_blank" rel="noopener">${H(title)}${x.number ? ` #${H(x.number)}` : ""}</a>` : H(title)}</b>
              <small>${x.automatic ? tag("By itself", "self") : ""}${H(ORIGINS[x.source] || TITLE(x.source || "unknown"))}${x.source_id ? ` ${H(x.source_id)}` : ""}${x.repository ? ` · ${H(x.repository)}` : ""}${x.branch ? ` · <span class="mono">${H(x.branch)}</span>` : ""}</small>
              ${unopened ? `<small class="why">${x.state === "skipped" ? "Not opened: " : "Failed: "}${H(sentence(x.detail || "no reason was recorded"))}${x.state === "failed" ? ` Morrow does not try again.${x.source === "remediation" ? " The button in Remediation still works." : ""}` : ""}</small>` : ""}</span>
            <span class="cw-when">${H(ago(x.created_at))}</span></div></li>`; }).join("")}</ul>`
          : blank("Nothing here", st.filter === "self" ? "None by Morrow itself." : "None by a person.", "Choose All to see every request.")}`;
    }

    const PAINT = { switches, sources, repos, runs, requests };
    const paintAll = () => { hero(); Object.values(PAINT).forEach(fn => fn()); };
    function show(key, focus = false) {
      const tab = [...root.querySelectorAll('[data-tabs="cw"] .tab')].find(t => t.dataset.key === key);
      if (!tab) return;
      tab.click();
      if (focus) tab.focus();
      window.scrollTo({ top: 0 });
    }

    /* ---- what a person does ---- */
    async function copy(button) {
      const input = root.querySelector("#" + CSS.escape(button.dataset.for));
      if (!input) return;
      try {
        await navigator.clipboard.writeText(input.value);
        button.classList.add("done");
        button.textContent = "Copied";
        say(input.dataset.secret ? "Secret copied." : "Copied.");
        clearTimeout(button.__t);
        button.__t = setTimeout(() => { button.classList.remove("done"); button.textContent = "Copy"; }, 1800);
      } catch {
        input.focus(); input.select();
        say("The browser blocked the copy. The text is selected: copy it with the keyboard.");
        err("The text is selected: copy it with the keyboard.", "The browser blocked the copy");
      }
    }
    const confirmBox = (title, text, act, id, label, danger = false) => modal(title, `<p style="font-size:13px;line-height:1.6;margin:0">${H(text)}</p>`,
      `<button class="btn" data-close type="button">Cancel</button><button class="btn ${danger ? "danger" : "pri"}" data-act="${act}" data-id="${H(id)}" type="button">${H(label)}</button>`);

    root.addEventListener("click", async (ev) => {
      const el = ev.target.closest("[data-cw]");
      if (!el || !root.contains(el)) return;
      const act = el.dataset.cw;
      if (act === "tab") return show(el.dataset.tab, true);
      if (act === "reload") { el.classList.add("load"); await loadMain(); return paintAll(); }
      if (act === "reloadRuns") { el.classList.add("load"); await loadRuns(); hero(); return runs(); }
      if (act === "reloadRequests") { el.classList.add("load"); await loadRequests(); return requests(); }
      if (act === "filter") { st.filter = el.dataset.filter; requests(); return root.querySelector(`[data-cw="filter"][data-filter="${st.filter}"]`)?.focus(); }
      if (act === "copy") return copy(el);
      if (act === "run") return openRun(el);
      if (act === "revealDone") { st.reveal = null; sources(); say("The secret is no longer shown."); return pane("sources").querySelector(".cw-source input")?.focus(); }
      if (act === "org") return flip(el, on => safe("/code-watch/settings", { method: "PUT", body: { [el.dataset.key]: on } }), (data) => {
        st.cw.settings = data.settings; repaintTexts(); saved(el.dataset.key);
        say(`${el.dataset.key === "watching" ? "Watching" : "Changing"} is ${data.settings[el.dataset.key] ? "on" : "off"} for the organization.`);
      });
      if (act === "repo") return flip(el, on => safe(`/code-watch/repos/${encodeURIComponent(el.dataset.id)}`, { method: "PATCH", body: { [el.dataset.key]: on } }), (data) => {
        const i = st.cw.repos.findIndex(r => r.id === el.dataset.id);
        if (i >= 0) st.cw.repos[i] = { ...st.cw.repos[i], ...data.repo };
        repaintTexts();
        say(`${data.repo.repository}: ${el.dataset.key.replace(/_/g, " ")} ${data.repo[el.dataset.key] ? "on" : "off"}.`);
      });
      if (act === "rotate") return confirmBox("Rotate this source's secret?", "The old secret stops working at once. GitHub's deliveries are refused until you paste the new one into the webhook.", "cwRotateGo", el.dataset.id, "Rotate secret");
      if (act === "sourceRemove") {
        const n = (st.cw.repos || []).filter(r => r.source_id === el.dataset.id).length;
        return confirmBox("Remove this source?", `Its webhook address stops answering${n ? `, and ${plural(n, "repository", "repositories")} registered under it ${n === 1 ? "is" : "are"} removed with it` : ""}. The stored credential itself is not touched.`, "cwSourceRemoveGo", el.dataset.id, "Remove source", true);
      }
      if (act === "repoRemove") {
        const r = (st.cw.repos || []).find(x => x.id === el.dataset.id);
        return confirmBox("Remove this repository?", `Morrow stops reading ${r?.repository || "it"} and opens nothing in it. What it already read stays on the list.`, "cwRepoRemoveGo", el.dataset.id, "Remove repository", true);
      }
    });
    /* The kinds are saved as one list, so two boxes ticked quickly are two saves of the whole list.
       They go one after the other, each reading the boxes when its turn comes: an earlier answer
       that arrives late cannot put back a list the screen has moved on from. */
    let kindSave = Promise.resolve();
    root.addEventListener("change", (ev) => {
      const box = ev.target.closest('input[data-cw="class"]');
      if (!box) return;
      kindSave = kindSave.then(async () => {
        const chosen = [...root.querySelectorAll('input[data-cw="class"]:checked')].map(x => x.value);
        const r = await safe("/code-watch/settings", { method: "PUT", body: { auto_classes: chosen } });
        if (!r.ok) { box.checked = !box.checked; return err(clean(r.err), "Not changed"); }
        st.cw.settings = r.data.settings; repaintTexts(); saved("classes");
        say(`${CLASS_NAMES[box.value] || box.value} ${box.checked ? "allowed" : "no longer allowed"}.`);
      }).catch(() => {});
    });
    root.addEventListener("submit", async (ev) => {
      const form = ev.target.closest("[data-cw-form]");
      if (!form) return;
      ev.preventDefault();
      const kind = form.dataset.cwForm, button = form.querySelector("[type=submit]");
      const fail = (text) => { const node = root.querySelector(`[data-error="${kind}"]`); if (node) node.textContent = text; };
      fail("");
      let body;
      if (kind === "source") {
        const [k, ...ref] = String(form.querySelector("#cwSrcCred").value).split(":");
        body = { kind: k, ref: ref.join(":"), label: form.querySelector("#cwSrcLabel").value.trim() };
      } else {
        body = { source_id: form.querySelector("#cwRepoSrc").value, repository: form.querySelector("#cwRepoName").value.trim() };
        if (!/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/.test(body.repository)) { form.querySelector("#cwRepoName").focus(); return fail("Name the repository as owner/name, for example acme/payments-api."); }
      }
      button.classList.add("load");
      const r = await safe(kind === "source" ? "/code-watch/sources" : "/code-watch/repos", { method: "POST", body });
      button.classList.remove("load");
      if (!r.ok) return fail(clean(r.err));
      if (kind === "source") {
        const { secret, ...source } = r.data.source;
        st.cw.sources = [...(st.cw.sources || []), source];
        switches(); repos();
        return reveal(source, secret, false);
      }
      st.cw.repos = [...(st.cw.repos || []), r.data.repo];
      hero(); switches(); repos();
      say(`${r.data.repo.repository} registered, with its switches off.`);
      root.querySelector(`[data-cw="repo"][data-id="${CSS.escape(r.data.repo.id)}"]`)?.focus();
    });

    view.rotate = async (id) => {
      const r = await safe(`/code-watch/sources/${encodeURIComponent(id)}/rotate-secret`, { method: "POST", body: {} });
      if (!r.ok) return err(clean(r.err), "The secret was not rotated");
      const { secret, ...source } = r.data.source;
      st.cw.sources = (st.cw.sources || []).map(x => x.id === id ? source : x);
      $("#overlay").innerHTML = "";
      reveal(source, secret, true);
    };
    view.removeSource = async (id) => {
      const r = await safe(`/code-watch/sources/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (!r.ok) return err(clean(r.err), "The source was not removed");
      st.cw.sources = (st.cw.sources || []).filter(x => x.id !== id);
      st.cw.repos = (st.cw.repos || []).filter(x => x.source_id !== id);
      if (st.reveal?.source.id === id) st.reveal = null;
      $("#overlay").innerHTML = "";
      paintAll(); ok("Source removed");
    };
    view.removeRepo = async (id) => {
      const r = await safe(`/code-watch/repos/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (!r.ok) return err(clean(r.err), "The repository was not removed");
      st.cw.repos = (st.cw.repos || []).filter(x => x.id !== id);
      $("#overlay").innerHTML = "";
      hero(); switches(); repos(); ok("Repository removed");
    };

    await Promise.all([loadMain(), loadRuns(), loadRequests()]);
    if (!root.isConnected) return;
    paintAll();
  };

  /* Confirmations run in the console's dialog, outside the view: they find it through `live`. */
  const alive = () => live && live.root.isConnected ? live : null;
  ACTIONS.cwRotateGo = (b) => alive()?.rotate(b.dataset.id);
  ACTIONS.cwSourceRemoveGo = (b) => alive()?.removeSource(b.dataset.id);
  ACTIONS.cwRepoRemoveGo = (b) => alive()?.removeRepo(b.dataset.id);
  ACTIONS.cwOpen = (b) => { wanted = b.dataset.tab || ""; return go(VIEW.id); };

  /* The line Integrations and Remediation carry: what the two switches are set to, and the way in.
     where: "integrations" or "remediation". Mounted the way the fire drill is. */
  window.codeWatchEntry = async (host, where = "integrations") => {
    if (!host) return;
    const [main, opened] = await Promise.all([safe("/code-watch"), where === "remediation" ? safe("/code-hosts/change-requests?automatic=true&limit=200") : null]);
    if (!host.isConnected) return;
    const s = main.ok ? main.data.settings : null;
    const state = s ? `<b class="${s.watching ? "on" : ""}">Watching ${s.watching ? "on" : "off"}</b> · <b class="${s.changing ? "on" : ""}">Changing ${s.changing ? "on" : "off"}</b>` : "State not read";
    const list = opened?.ok ? rows(opened.data, "change_requests") : [];
    const held = list.filter(x => x.state === "skipped" || x.state === "failed").length;
    const text = where === "remediation"
      ? (list.length ? `Morrow opened ${plural(list.length - held, "pull request")} by itself${held ? ` and left ${NUM(held)} unopened, each with its reason` : ""}. A person at your company merges every one.`
        : s?.changing ? "Morrow opens the safe fixes by itself. None so far. A person at your company merges every one."
        : "Every fix waits for the button. Morrow can open the safe ones by itself once changing is switched on.")
      : "Morrow can read every pull request by itself and open the safe fixes. A person at your company merges every one.";
    host.innerHTML = `<div class="cw-entry"><span class="cw-kicker">Code watching</span><span class="cw-entryState">${state}</span>
      <span class="cw-entryText">${H(text)}</span>
      <button type="button" class="btn sm" data-act="cwOpen" data-tab="${where === "remediation" ? "requests" : "switches"}">${where === "remediation" ? "Change requests" : "Open code watching"}</button></div>`;
    wire(host);
  };
})();
