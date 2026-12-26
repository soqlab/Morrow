/* /start: the routing fabric beside the question (the question and its answer are simple.js, unchanged).
 *
 * What it reads. Two public lists, once each, the same ones the front page reads:
 * GET /api/public/checked-safe (well-known sites whose newest check graded A or B) and
 * GET /api/public/not-ready (the ones graded lower), each best-known first, a popularity order and
 * never a ranking by grade. Both answers are kept in sessionStorage for this tab, so a reload, a
 * filter or a sector asks the server nothing more. There is no polling and no other request.
 *
 * What it draws. A browser on the left, Morrow in the middle, and on the right a wheel of the
 * best-known sites, ready and not yet mixed in the lists' own proportion. A node with a filled centre
 * is ready, a hollow one is not yet; a solid route runs into a ready site, a dashed one into a site
 * that is not yet, and every name carries its state and grade in words. The two figures above are the
 * lists' own counts, and pressing one shows only that part. Every name, state, grade, key exchange,
 * sector, date and count comes from the two answers; when they are empty or cannot be read the card
 * says so in one line and names nobody.
 *
 * What is real and what is not. The dots that travel along the routes are an illustration of a
 * connection, and the page says so. They are not events: the only connection made from this page is
 * the check the visitor runs, and while it runs the hub says so and its arc keeps turning until the
 * real answer arrives; it shows no progress it does not have. Nothing counts up and nothing claims to
 * have just happened. Where a dot is depends on the running time alone; there is no randomness in
 * what is shown, and no timer.
 *
 * Every name is a link. The canvas is a picture; over it lies a real list, one link for every name on
 * the wheel, in the same best-known-first order. The link at the centre is the one the Tab key
 * reaches; the arrow keys, Page Up and Page Down turn the wheel and focus follows, so every name can
 * be reached and is read with its state, grade, sector and the date of its check. A click on a name
 * brings it to the centre; the centre name opens its record, and so does the strip under the wheel.
 *
 * What moves, and when it stops. One requestAnimationFrame loop: the wheel settles on a site and
 * turns by one when nobody is using it, the dots travel, the hub's ring breathes. The loop does not
 * run while the card is off the screen, while the tab is hidden or while "Hold still" is pressed, and
 * it is never started under prefers-reduced-motion: then each change is drawn once, as a still frame
 * with routes and nodes and no dots, and the wheel steps instead of gliding. Text is measured once and
 * kept; a frame only draws.
 *
 * Your own sites. When the question answers yes or not yet, that site is put on the wheel as one row
 * marked "yours", in the state the answer gave, and is kept in this browser's localStorage (up to
 * eight, never sent anywhere) so it can be brought back. "Can't tell" adds nothing. None of this is
 * counted in the figures. Sound and vibration are off until the visitor turns them on.
 *
 * Same origin only; text is set, never HTML. */
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  var board = $("board");
  if (!board) return;

  var LIMIT = 300, KEEP_MS = 1800000, STORE = "morrow_start_fabric_3", MINE = "morrow_start_sites", SOUND = "morrow_start_sound";
  var DAY_MS = 86400000, SPAN = 4, ARC = 0.33, STEP_S = 2.7, NARROW = 520, YEAR_END = 2042, MINE_MAX = 8, LENS = 170;
  /* Left off the wheel on this page only: they stay in the public lists, in the figures and in /league,
     and typing one still finds it. Empty the list to show them. */
  var OFF_WHEEL = ["xhamster.com", "stripchat.com", "erome.com"];
  var DASH = [3, 4], DASH_ON = [5, 4], DOTS = [1, 5], SOLID = [], TAU = Math.PI * 2;
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var quiet = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;

  var hero = $("st-hero"), say = $("st-say"), hemBox = $("st-hem"), card = $("st-card"), box = $("st-weave"), canvas = $("st-canvas"), cloth = $("st-cloth"), rec = $("st-rec"), now = $("st-now");
  var sectorBox = $("st-sector"), holdBtn = $("st-hold"), yearBox = $("st-yr"), sndBtn = $("st-snd");
  var main = $("main"), answerBox = $("sp-ans"), askBox = $("sp-d"), goBtn = $("sp-go"), note = $("sp-note");
  var PARTS = ["st-hem", "st-cloth", "st-rec", "st-spin", "st-foot", "st-method"];
  var ctx = canvas && canvas.getContext ? canvas.getContext("2d") : null, meter = ctx ? document.createElement("canvas").getContext("2d") : null;
  var CAN_MOVE = !!(ctx && window.IntersectionObserver && window.requestAnimationFrame);
  function reduced() { return !!(quiet && quiet.matches); }
  function moves() { return CAN_MOVE && !reduced(); }

  var lists = null, nReady = 0, nNot = 0, sectorNames = {}, est = null, off = {};
  var view = { show: "all", sector: "" }, you = null, guest = null, mineSites = [];
  /* The wheel: `names` in order, `pos` where it is and `target` where it is going, both counted in rows. */
  var names = [], where = {}, listed = 0, els = {}, centre = null, centreI = null, placed = null;
  var pos = 0, target = 0, rate = 9, idle = 0, driven = false, taught = 0, landing = false, arrive = false, stay = false;
  var query = "", found = null, phase = "", phaseAt = 0, restNote = null, myNote = null;
  var mouse = { x: -999, y: -999, on: false, down: false, drag: false, moved: 0, last: 0, lastT: 0, v: 0, touch: false, id: -1 }, hot = null, skipClick = false, byKey = false;
  var W = 0, H = 0, dpr = 1, geo = null, lat = null, layoutKey = "";
  var raf = 0, lastTs = 0, time = 0, flow = 0, beat = 0, entered = 1, seen = false, held = false, inFrame = false;
  var ripples = [], bursts = [], row = { x: 0, y: 0, sc: 1 }, spot = [0, 0];
  var yearMin = 0, open = 0, openShown = 0;
  var ink = {}, notInks = [], light = false, mono = "monospace", w100 = {}, w100b = {}, caps = {}, fonts = { r: {}, b: {} }, fSmall = "", fQuery = "", fTag = "";
  var sound = false, AC = null, user = false, lastTick = 0, fly = null;
  var probe = document.createElement("i");
  probe.className = "st-probe";
  probe.setAttribute("aria-hidden", "true");
  box.appendChild(probe);
  OFF_WHEEL.forEach(function (d) { off[d] = true; });

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function num(n) { return Number(n).toLocaleString("en-GB"); }
  function two(n) { return (n < 10 ? "0" : "") + n; }
  function mod(a, b) { return ((a % b) + b) % b; }
  function clamp(x) { return x < 0 ? 0 : x > 1 ? 1 : x; }
  function frac(x) { return x - Math.floor(x); }
  function day(iso) {
    var d = new Date(iso);
    return !iso || isNaN(d) ? "" : d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear();
  }
  function recent(iso) {
    var age = Date.now() - Date.parse(iso);
    return age < DAY_MS && age > -DAY_MS;
  }
  /* One decimal, and never rounded to all or none while a site is on the other list. */
  function pct(share) {
    var v = Math.round(share * 1000) / 10;
    if (v === 100 && share < 1) v = 99.9;
    if (v === 0 && share > 0) v = 0.1;
    return { v: v, dec: v % 1 ? 1 : 0 };
  }
  function size(list) { return Math.max(Number(list.count) || 0, list.entries.length); }
  function sites(n) { return num(n) + (n === 1 ? " site" : " sites"); }
  function live() { return !!lists && board.getAttribute("data-state") === "ready"; }
  /* The question turned the last entry down (no such site, no answer): simple.js marks the box. */
  function refused() { return askBox.getAttribute("aria-invalid") === "true"; }
  function yearOf(v) { v = Number(v); return v > 2000 && v < 2200 && v % 1 === 0 ? v : 0; }
  /* Small capitals for the canvas: upper case, a hair of space between the letters. Made once a text. */
  function up(text) { return caps[text] || (caps[text] = text.toUpperCase().split("").join("\u200a")); }

  /* ── the two lists: read once, kept for the tab ── */
  function read(url) {
    var stop = new AbortController(), timer = setTimeout(function () { stop.abort(); }, 30000);
    var done = function () { clearTimeout(timer); };
    return fetch(url, { signal: stop.signal, headers: { Accept: "application/json" } })
      .then(function (res) { if (!res.ok) throw new Error("HTTP " + res.status); return res.json(); })
      .then(function (body) {
        done();
        if (!body || !Array.isArray(body.entries)) throw new Error("not a list");
        return body;
      }, function (e) { done(); throw e; });
  }
  /* Only what the fabric shows is kept: the name, its sector, grade and key exchange, the date of its check,
     an owner's reply, and the years the list itself gives for a site that is not yet ready. */
  function keep(list) {
    var names = {}, lo = 0, hi = 0, src = "";
    (Array.isArray(list.sectors) ? list.sectors : []).forEach(function (s) { if (Array.isArray(s) && s.length > 1) names[String(s[0])] = String(s[1]); });
    var entries = list.entries.filter(function (e) { return e && typeof e.domain === "string" && e.domain; }).map(function (e) {
      var sector = String(e.sector || ""), a = yearOf(e.decrypt_year_low), b = yearOf(e.decrypt_year_high);
      if (sector && !names[sector] && e.sector_name) names[sector] = String(e.sector_name);
      if (a && b && b >= a) {
        lo = lo ? Math.min(lo, a) : a; hi = Math.max(hi, b);
        if (!src && /^https:\/\/[^\s\x22\x27<>]+$/.test(String(e.source_url || ""))) src = String(e.source_url);
      }
      return {
        domain: e.domain, sector: sector, grade: /^[A-F]$/.test(e.grade) ? e.grade : "", kx: e.key_exchange ? String(e.key_exchange).slice(0, 40) : "",
        checked_at: e.checked_at ? String(e.checked_at) : "", reply: e.reply && e.reply.text ? { text: String(e.reply.text), at: String(e.reply.at || "") } : null
      };
    });
    return { count: Math.max(0, Number(list.count) || 0), names: names, entries: entries, est: lo ? { lo: lo, hi: hi, src: src } : null };
  }
  function kept() {
    try {
      var v = JSON.parse(sessionStorage.getItem(STORE) || "null");
      if (v && v.limit === LIMIT && Date.now() - v.at < KEEP_MS && v.ready && v.not && Array.isArray(v.ready.entries) && Array.isArray(v.not.entries)) return v;
    } catch (e) { /* no storage, or not ours */ }
    return null;
  }
  function remember(ready, not) {
    try { sessionStorage.setItem(STORE, JSON.stringify({ at: Date.now(), limit: LIMIT, ready: ready, not: not })); } catch (e) { /* private mode: read again next time */ }
  }

  /* No names, or no answer: one plain line in the card, and nothing that looks like data. */
  function plain(state, text) {
    board.setAttribute("data-state", state);
    PARTS.forEach(function (id) { $(id).hidden = true; });
    $("st-year").hidden = $("st-mine").hidden = true;
    lists = null; names = []; where = {}; centre = null; centreI = null; found = null;
    cloth.textContent = ""; els = {};
    say.textContent = text;
    refresh();
    run();
  }

  /* ── the readout: the share that is ready and the number that is not yet; each is a filter ── */
  function hem(total) {
    var p = pct(nReady / total), rest = Math.round((100 - p.v) * 10) / 10;
    $("st-num").textContent = p.v.toFixed(p.dec) + "%";
    $("st-ready-n").textContent = num(nReady);
    $("st-not-n").textContent = num(nNot);
    $("st-not-u").textContent = nNot === 1 ? "site" : "sites";
    $("st-num-sr").textContent = "Ready: " + p.v.toFixed(p.dec) + " percent, " + num(nReady) + " of " + num(total) + " well-known sites.";
    $("st-num-not-sr").textContent = "Not yet: " + rest.toFixed(p.dec) + " percent, " + sites(nNot) + ".";
  }
  /* One real line: when the newest check among these names was made. */
  function newest() {
    var top = NaN, line = $("st-newest"), slot = $("st-new");
    lists.ready.entries.concat(lists.not.entries).forEach(function (e) {
      var t = Date.parse(e.checked_at);
      if (!isNaN(t) && !(t <= top)) top = t;
    });
    slot.textContent = "";
    line.hidden = isNaN(top);
    if (isNaN(top)) return;
    var d = new Date(top), today = new Date(), stamp = el("time");
    var same = d.getUTCFullYear() === today.getUTCFullYear() && d.getUTCMonth() === today.getUTCMonth() && d.getUTCDate() === today.getUTCDate();
    stamp.setAttribute("datetime", d.toISOString());
    stamp.textContent = same ? two(d.getUTCHours()) + ":" + two(d.getUTCMinutes()) + " UTC today" : day(d.toISOString());
    slot.appendChild(stamp);
  }
  /* The sectors the lists name, each with how many of the names read here are in it. */
  function sectors() {
    var counts = {}, ids;
    lists.ready.entries.concat(lists.not.entries).forEach(function (e) { if (e.sector && !off[e.domain]) counts[e.sector] = (counts[e.sector] || 0) + 1; });
    ids = Object.keys(counts).sort(function (a, b) { return (sectorNames[a] || a).localeCompare(sectorNames[b] || b); });
    while (sectorBox.options.length > 1) sectorBox.remove(1);
    ids.forEach(function (id) {
      var o = el("option", "", (sectorNames[id] || id) + " (" + num(counts[id]) + ")");
      o.value = id;
      sectorBox.appendChild(o);
    });
    if (!counts[view.sector]) view.sector = "";
    sectorBox.value = view.sector;
    $("st-pick").hidden = ids.length < 2;
  }

  /* ── the year a quantum computer arrives: the band is the lists' own estimate, never a date per site ── */
  function years() {
    var ok, ticks = $("st-yr-ticks"), band = $("st-yr-band"), y, t, span, a;
    yearMin = new Date().getUTCFullYear();
    ok = !!est && yearMin < YEAR_END && est.hi > yearMin;
    $("st-year").hidden = !ok;
    $("st-src").hidden = !(ok && est.src);
    if (!ok) { est = null; setYear(yearMin); return; }
    span = YEAR_END - yearMin;
    yearBox.min = String(yearMin); yearBox.max = String(YEAR_END); yearBox.value = String(yearMin);
    ticks.textContent = "";
    for (y = yearMin; y <= YEAR_END; y += 2) {
      t = el("i", "st-yr-tick");
      t.style.left = ((y - yearMin) / span * 100) + "%";
      if ((y - yearMin) % 4 === 0) t.appendChild(el("span", "", String(y)));
      ticks.appendChild(t);
    }
    band.style.left = (clamp((est.lo - yearMin) / span) * 100) + "%";
    band.style.width = ((clamp((est.hi - yearMin) / span) - clamp((est.lo - yearMin) / span)) * 100) + "%";
    if (est.src) {
      a = $("st-src-a");
      a.setAttribute("href", est.src);
      a.textContent = est.src.replace(/^https:\/\/(www\.)?/, "").split("/")[0];
    }
    setYear(yearMin);
  }
  function setYear(y) {
    var was = open > 0, is, text;
    open = est && y >= est.lo ? (est.hi > est.lo ? 0.3 + 0.7 * clamp((y - est.lo) / (est.hi - est.lo)) : 1) : 0;
    is = open > 0;
    text = y <= yearMin ? "Today" : "If it arrives in " + y;
    $("st-yr-if").textContent = y <= yearMin ? "" : "it arrives ";
    $("st-yr-a").textContent = y <= yearMin ? "Today" : "If ";
    $("st-yr-b").textContent = y <= yearMin ? "" : "in " + y;
    yearBox.setAttribute("aria-valuetext", text + (is ? ": what the not-yet sites send today could be read" : ""));
    hero.setAttribute("data-year", is ? "open" : "shut");
    if (is && notInks.length) hero.style.setProperty("--st-not", notInks[Math.round(open * 20)]); else hero.style.removeProperty("--st-not");
    if (is !== was) {
      $("st-not-k").textContent = is ? "Could be read" : "Not yet";
      names.forEach(function (n) { n.tag = ""; });
      if (centre) inspect(centre);
      if (live()) now.textContent = is ? "If a quantum computer arrives in " + y + ", what the not-yet sites send today could be read." : "Before the estimate, nothing changes.";
    }
    refresh();
  }

  /* ── which names, in which order ── */
  function pick() {
    var R = lists.ready.entries, N = lists.not.entries, r, n, out = [], i = 0, j = 0;
    var on = function (e) { return !off[e.domain] && (!view.sector || e.sector === view.sector); };
    R = R.filter(on); N = N.filter(on);
    if (view.show === "ready") { r = R.length; n = 0; }
    else if (view.show === "not") { r = 0; n = N.length; }
    else if (view.sector) { r = R.length; n = N.length; }
    else {
      /* The lists' own proportion, with as many names as both lists can supply at it. */
      var share = nReady / (nReady + nNot), t = R.length + N.length;
      if (share > 0) t = Math.min(t, R.length / share);
      if (share < 1) t = Math.min(t, N.length / (1 - share));
      r = Math.min(R.length, Math.round(t * share)); n = Math.min(N.length, Math.round(t * (1 - share)));
      if (!r && R.length) r = 1;
      if (!n && N.length) n = 1;
    }
    /* Mixed evenly, each list still best-known first. */
    while (i < r || j < n) {
      if (j >= n || (i < r && (i + 1) * n <= (j + 1) * r)) out.push({ e: R[i++], tone: "ready" });
      else out.push({ e: N[j++], tone: "not" });
    }
    return out;
  }
  /* The site a typed name means: the same name, then one that starts with it, then one that holds it; best-known first. */
  function match(q) {
    var best = null, rank = 3, at = 1e9;
    [["ready", lists.ready.entries], ["not", lists.not.entries]].forEach(function (pair) {
      pair[1].forEach(function (e, i) {
        var k = e.domain.indexOf(q), r = e.domain === q ? 0 : k === 0 ? 1 : k > 0 ? 2 : 3;
        if (r < rank || (r === rank && r < 3 && i < at)) { rank = r; at = i; best = { e: e, tone: pair[0] }; }
      });
    });
    return best;
  }
  function norm(text) { return String(text || "").trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/^www\./, "").split(/[\/?#\s]/)[0]; }

  /* ── the colours and the type: the page's own tokens, read now and again when the theme changes ── */
  function tokens() {
    var parts = {}, i, f;
    /* The names of the tokens, as keys: none of them is a word the page says about a site. */
    Object.keys({ bg: 1, text: 1, muted: 1, safe: 1, warn: 1, bad: 1 }).forEach(function (k) {
      probe.style.color = "var(--" + k + ")";
      ink[k] = getComputedStyle(probe).color;
      var m = /(\d+(?:\.\d+)?)\D+(\d+(?:\.\d+)?)\D+(\d+(?:\.\d+)?)/.exec(ink[k]);
      parts[k] = m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [128, 128, 128];
    });
    probe.style.fontFamily = "var(--mono)";
    mono = getComputedStyle(probe).fontFamily || "monospace";
    light = (0.2126 * parts.bg[0] + 0.7152 * parts.bg[1] + 0.0722 * parts.bg[2]) / 255 > 0.5;
    /* Not yet, on its way to "could be read": twenty steps from the warn colour to the bad one. */
    notInks = [];
    for (i = 0; i <= 20; i++) {
      f = i / 20;
      notInks.push("rgb(" + Math.round(parts.warn[0] + (parts.bad[0] - parts.warn[0]) * f) + "," + Math.round(parts.warn[1] + (parts.bad[1] - parts.warn[1]) * f) + "," + Math.round(parts.warn[2] + (parts.bad[2] - parts.warn[2]) * f) + ")");
    }
    if (open > 0) hero.style.setProperty("--st-not", notInks[Math.round(open * 20)]);
    w100 = {}; w100b = {}; fonts = { r: {}, b: {} }; layoutKey = "";
  }
  /* The width of a text at 100 px in the fabric's type, plain or bold: measured once, then scaled. It is
     measured on a canvas of its own, so that measuring in the middle of a frame changes nothing in the frame. */
  function wide(text, bold) {
    var t = bold ? w100b : w100, w = t[text];
    if (w == null) { meter.font = (bold ? "600 " : "") + "100px " + mono; w = t[text] = meter.measureText(text).width; }
    return w;
  }
  function fontOf(bold, px) {
    var q = Math.round(px * 4), t = bold ? fonts.b : fonts.r;
    return t[q] || (t[q] = (bold ? "600 " : "") + (q / 4) + "px " + mono);
  }
  /* The stage has a new size: where the browser, the hub and the wheel are, and the ground of dots. */
  function measure() {
    var w = box.clientWidth, h = box.clientHeight, narrow, g, x, y, c;
    if (!ctx || !w || !h) return;
    W = w; H = h; narrow = W < NARROW;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    g = geo = { narrow: narrow, cy: Math.round(H * 0.55) + 0.5, sx: W * 0.07, hx: W * (narrow ? 0.25 : 0.28), hr: narrow ? 11 : 13, wx: W * (narrow ? 0.47 : 0.51),
      R: H * (narrow ? 0.385 : 0.395) / Math.sin(SPAN * ARC), lean: W * 0.07, gs: narrow ? 22 : 26 };
    g.per = g.R * ARC;
    fSmall = (narrow ? 8.5 : 9.5) + "px " + mono; fQuery = "600 " + (narrow ? 10.5 : 12) + "px " + mono; fTag = "600 8.5px " + mono;
    layoutKey = W + "x" + H + (light ? "l" : "d");
    box.setAttribute("data-size", narrow ? "s" : "l");
    cloth.style.setProperty("--fb-x", Math.round(g.wx - g.lean - 22) + "px");
    /* The ground: drawn once, then copied into every frame. */
    lat = lat || document.createElement("canvas");
    lat.width = canvas.width; lat.height = canvas.height;
    c = lat.getContext("2d");
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    c.fillStyle = ink.text || "gray";
    c.globalAlpha = light ? 0.13 : 0.075;
    for (x = (W % g.gs) / 2; x < W; x += g.gs) for (y = (H % g.gs) / 2; y < H; y += g.gs) c.fillRect(x - 0.6, y - 0.6, 1.3, 1.3);
    placed = null;
  }
  /* Where a row of the wheel is, `d` rows from its centre: a drum seen from the side. */
  function rowAt(d) {
    var sc = Math.cos(d * ARC);
    row.sc = sc; row.x = geo.wx - (1 - sc) * geo.lean; row.y = geo.cy + geo.R * Math.sin(d * ARC);
  }

  /* ── one name: a real link to its record, kept on its row of the wheel ── */
  function word(n) { return n.tone === "ready" ? "Ready" : open > 0 ? "Could be read" : "Not yet"; }
  function stitch(n, i) {
    var e = n.e, li = el("span", "fb-li"), a = el("a", "fb-st"), state = n.tone === "ready" ? "Ready" : "Not yet";
    var when = day(e.checked_at), parts = [state + (e.grade ? ", grade " + e.grade : "")], label;
    li.setAttribute("role", "listitem");
    a.setAttribute("href", "/r/" + encodeURIComponent(e.domain));
    a.setAttribute("data-tone", n.tone);
    a.setAttribute("data-i", String(i));
    a.tabIndex = -1;
    a.appendChild(el("span", "fb-n", e.domain));
    if (n.yours) { parts.push("your check" + (when ? ", " + when : "")); li.classList.add("fb-you"); }
    else {
      if (sectorNames[e.sector]) parts.push(sectorNames[e.sector]);
      if (when) parts.push("checked " + when + (recent(e.checked_at) ? ", in the last 24 hours" : ""));
      if (n.k) parts.push(num(n.k) + " of " + num(listed));
    }
    label = parts.join(", ");
    if (e.reply) label += ". Owner\u2019s reply" + (day(e.reply.at) ? ", " + day(e.reply.at) : "") + ": \u201c" + e.reply.text + "\u201d";
    a.appendChild(el("span", "sr-only", ". " + label));
    li.appendChild(a);
    return { li: li, a: a, i: i };
  }
  function nameAt(e) { return e.target && e.target.closest ? e.target.closest(".fb-st") : null; }

  /* The strip under the wheel: the site at its centre, in words. */
  function inspect(n) {
    var e = n.e, when = day(e.checked_at), state = $("st-rec-s"), could = n.tone !== "ready" && open > 0, grade = e.grade ? " \u00b7 grade " + e.grade : "";
    rec.setAttribute("data-tone", n.tone);
    $("st-rec-d").textContent = e.domain;
    state.textContent = (n.yours ? "Yours \u00b7 " : "") + (could ? "" : word(n) + grade);
    /* The longer wording has its first words in a part a narrow card leaves out, so the line stays one line. */
    if (could) { state.appendChild(el("span", "st-wide", "Recorded today, ")); state.appendChild(document.createTextNode("could be read" + grade)); }
    $("st-rec-k").textContent = e.kx;
    $("st-rec-k").parentNode.hidden = !e.kx;
    $("st-rec-t").textContent = n.yours ? "your check" + (when ? ", " + when : "") : when || "\u2014";
    $("st-rec-a").setAttribute("href", "/r/" + encodeURIComponent(e.domain));
    $("st-rec-a").setAttribute("aria-label", "Open the dated record of " + e.domain);
    $("st-count").textContent = n.k ? num(n.k) + " / " + num(listed) + (view.sector ? "" : view.show === "all" ? " best known" : view.show === "ready" ? " ready" : " not yet") : n.yours ? "Yours" : "";
  }

  /* ── the wheel: its names, the links for the rows in sight, and which one is at the centre ── */
  function weave(keep) {
    var stay = keep || (centre ? centre.e.domain : ""), at = -1, here = -1, k = 0, r = 0, n = 0;
    names = pick(); listed = names.length;
    names.forEach(function (it, i) {
      it.k = ++k;
      if (it.tone === "ready") r++; else n++;
      if (guest && it.e.domain === guest.e.domain) at = i;
      if (centre && it.e.domain === centre.e.domain) here = i;
    });
    /* A site put on the wheel by hand (your own check, or one found by typing) takes the place of its
       listed row; one the wheel does not have goes in where the wheel is. Either way it is there once. */
    if (guest && (at >= 0 || guest.typed || view.show === "all" || view.show === guest.tone)) {
      names.splice(at >= 0 ? at : here >= 0 ? here : Math.min(4, names.length >> 1), at >= 0 ? 1 : 0, { e: guest.e, tone: guest.tone, yours: !!guest.yours, own: true, k: 0 });
    }
    where = {};
    names.forEach(function (it, i) { where[it.e.domain] = i; });
    cloth.textContent = ""; els = {}; centre = null; centreI = null; placed = null; hot = null;
    /* The wheel stays on the site it was on; a new set of names opens a few rows in, on the best-known. */
    pos = target = stay && where[stay] != null ? where[stay] : Math.min(4, names.length >> 1);
    say.textContent = names.length ? "" : "No name to show for this choice.";
    rec.hidden = $("st-spin").hidden = !names.length;
    holdBtn.hidden = !moves();
    caption(r, n);
    if (names.length) sync();
  }
  function sync() {
    var n = names.length, c = Math.round(pos), lo = c - Math.min(SPAN, (n - 1) >> 1), hi = c + Math.min(SPAN, n >> 1);
    var inside = cloth.contains(document.activeElement), k, i, e, next = null, old;
    for (k in els) if (Number(k) < lo || Number(k) > hi) { cloth.removeChild(els[k].li); delete els[k]; }
    for (i = hi; i >= lo; i--) {
      e = els[i];
      if (!e) { e = els[i] = stitch(names[mod(i, n)], i); cloth.insertBefore(e.li, next); }
      next = e.li;
    }
    if (centreI !== c) {
      old = els[centreI];
      if (old) { old.a.tabIndex = -1; old.li.classList.remove("fb-on"); }
      centreI = c; centre = names[mod(c, n)];
      els[c].a.tabIndex = 0; els[c].li.classList.add("fb-on");
      inspect(centre);
      /* Focus stays on the wheel while it turns: it follows the centre. */
      if (inside) els[c].a.focus({ preventScroll: true });
    }
    place();
  }
  /* The links follow the picture: one transform a row, and only when the wheel has moved. */
  function place() {
    var k, d;
    if (!geo || placed === pos) return;
    placed = pos;
    for (k in els) {
      d = Number(k) - pos;
      els[k].li.style.transform = "translate3d(0," + (geo.cy + geo.R * Math.sin(Math.max(-4.7, Math.min(4.7, d)) * ARC)).toFixed(1) + "px,0)";
    }
  }
  /* What the wheel is showing, in one sentence, from the same numbers: said to a screen reader when it changes. */
  function caption(r, n) {
    var read = lists.ready.entries.length + lists.not.entries.length, at = view.sector ? sectorNames[view.sector] || view.sector : "", text;
    var among = " among the " + num(read) + " best-known names read for this page.";
    if (!r && !n) text = "No name to show for this choice.";
    else if (view.show === "ready") text = at ? at + ", ready: " + num(r) + among : "Ready: the " + num(r) + " best-known of " + num(nReady) + ".";
    else if (view.show === "not") text = at ? at + ", not yet: " + num(n) + among : "Not yet: the " + num(n) + " best-known of " + num(nNot) + ".";
    else if (at) text = at + ": " + num(r) + " ready and " + num(n) + " not yet" + among;
    else text = "On the wheel: the " + num(r + n) + " best-known names, " + num(r) + " ready and " + num(n) + " not yet, in the lists\u2019 own proportion.";
    now.textContent = text;
  }
  function controls() {
    card.setAttribute("data-show", view.show);
    Array.prototype.forEach.call(hemBox.querySelectorAll(".st-fig"), function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-show") === view.show)); });
    sectorBox.value = view.sector;
  }
  /* Turn the wheel to a row, the short way round. */
  function goTo(i) {
    var n = names.length, d;
    if (!n) return;
    d = mod(i - Math.round(target), n);
    if (d > n / 2) d -= n;
    target = Math.round(target) + d;
  }
  function turn(by, slow) {
    if (!names.length) return;
    driven = true; taught = taught || 0.01; idle = 0; stay = false;
    rate = slow ? 2.6 : 9;
    target = Math.round(target) + by;
    refresh();
  }

  /* ── drawing: one frame, from the layout, the clock and where the wheel is ── */
  function curve(ax, ay, bx, by) { var mx = (ax + bx) / 2; ctx.beginPath(); ctx.moveTo(ax, ay); ctx.bezierCurveTo(mx, ay, mx, by, bx, by); }
  function onCurve(ax, ay, bx, by, t) {
    var mx = (ax + bx) / 2, u = 1 - t, a = u * u * u, b = 3 * u * u * t, c = 3 * u * t * t, d = t * t * t;
    spot[0] = a * ax + (b + c) * mx + d * bx; spot[1] = (a + b) * ay + (c + d) * by;
  }
  function disc(x, y, r) { ctx.beginPath(); ctx.arc(x, y, r, 0, TAU); }
  function dots(ax, ay, bx, by, cyc, col, alpha) {
    var k, ph, a;
    ctx.fillStyle = col;
    for (k = 0; k < 3; k++) {
      ph = frac(flow / cyc + k / 3);
      onCurve(ax, ay, bx, by, ph);
      a = (0.25 + 0.75 * Math.sin(ph * Math.PI)) * alpha;
      ctx.globalAlpha = a; disc(spot[0], spot[1], 2.8); ctx.fill();
      ctx.globalAlpha = a * 0.22; disc(spot[0], spot[1], 6.5); ctx.fill();
    }
  }
  /* A name that does not fit before its state is cut with an ellipsis; it is never pushed off the card.
     It is fitted at its largest, at the centre, where it is bold. */
  function fit(n, tagW) {
    var g = geo, max = g.narrow ? 13 : 18, room = W - (g.wx + 20) - (g.narrow ? 14 : 22 + tagW + 18), text = n.e.domain, full = wide(text, true) * max / 100, k, t;
    n.key = layoutKey; n.label = text;
    if (full <= room) return;
    k = Math.max(1, Math.min(text.length - 1, Math.floor(text.length * room / full)));
    do { t = text.slice(0, k) + "\u2026"; k--; } while (k > 0 && wide(t, true) * max / 100 > room);
    n.label = t;
  }
  function draw() {
    if (!ctx || !geo) return;
    var g = geo, anim = wanted(), n = names.length, c = Math.round(pos), state = main.getAttribute("data-state");
    var notCol = notInks[Math.round(openShown * 20)] || ink.warn, act = n ? names[mod(c, n)] : null, col = act && phase !== "busy" ? (act.tone === "ready" ? ink.safe : notCol) : ink.safe;
    var show = clamp(entered * 1.2), halt = phase === "busy" || phase === "cant" || phase === "lost" || (!!query && !found), cross = openShown > 0.15;
    var lo = n ? c - Math.min(SPAN, (n - 1) >> 1) : 0, hi = n ? c + Math.min(SPAN, n >> 1) : -1, wrap = n > 2 * SPAN + 1;
    var i, d, ad, it, tone, near, a, x, y, sc, px, tag, tw, tx, nx, nw, on, isHot, text, k, q, e, age, b, rad, hereX = g.wx, hereY = g.cy, gx, gy, dist, wave;
    if (wrap) { lo = Math.floor(pos) - SPAN; hi = Math.floor(pos) + SPAN + 1; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    ctx.globalAlpha = 1; ctx.setLineDash(SOLID);
    /* Ground: a lattice of dots, lit near the pointer and by the ring of a verdict. */
    if (lat) ctx.drawImage(lat, 0, 0, W, H);
    if (anim && (mouse.on || ripples.length)) {
      ctx.fillStyle = ink.text;
      for (gx = (W % g.gs) / 2; gx < W; gx += g.gs) {
        if (!ripples.length && Math.abs(gx - mouse.x) > LENS) continue;
        for (gy = (H % g.gs) / 2; gy < H; gy += g.gs) {
          a = 0;
          if (mouse.on) { dist = Math.sqrt((gx - mouse.x) * (gx - mouse.x) + (gy - mouse.y) * (gy - mouse.y)); if (dist < LENS) a = 0.34 * (1 - dist / LENS) * (1 - dist / LENS); }
          for (k = 0; k < ripples.length; k++) {
            e = ripples[k]; age = time - e.t0;
            dist = (Math.sqrt((gx - e.x) * (gx - e.x) + (gy - e.y) * (gy - e.y)) - age * 430) / 34;
            wave = Math.exp(-dist * dist) * clamp(1.5 - age);
            if (wave > 0.02) { a += wave * 0.75; ctx.fillStyle = e.col; }
          }
          if (a > 0.012) { ctx.globalAlpha = Math.min(1, a); ctx.fillRect(gx - 0.7, gy - 0.7, 1.5, 1.5); ctx.fillStyle = ink.text; }
        }
      }
    }
    /* Faint routes to everything on the wheel: solid into a ready site, dashed into one that is not yet. */
    ctx.lineWidth = 1;
    for (i = lo; i <= hi; i++) {
      d = i - pos; ad = Math.abs(d);
      if (i === c || ad > SPAN + 0.45) continue;
      it = names[mod(i, n)]; rowAt(d);
      curve(g.hx, g.cy, row.x, row.y);
      ctx.setLineDash(it.tone === "ready" ? SOLID : DASH);
      ctx.strokeStyle = it.tone === "ready" ? ink.safe : notCol;
      ctx.globalAlpha = ((light ? 0.12 : 0.05) + (light ? 0.3 : 0.15) * row.sc * row.sc) * show * clamp((SPAN + 0.45 - ad) * 2.2);
      ctx.stroke();
    }
    /* The route in use: the browser to Morrow, and Morrow to the site at the centre. */
    ctx.setLineDash(SOLID);
    ctx.beginPath(); ctx.moveTo(g.sx, g.cy); ctx.lineTo(g.hx, g.cy);
    ctx.strokeStyle = col; ctx.lineWidth = 1.7; ctx.globalAlpha = (light ? 0.8 : 0.62) * show; ctx.stroke();
    if (act && !halt) {
      rowAt(c - pos); hereX = row.x; hereY = row.y;
      curve(g.hx, g.cy, hereX, hereY);
      ctx.setLineDash(act.tone === "ready" ? SOLID : DASH_ON);
      ctx.lineWidth = 1.8; ctx.globalAlpha = (light ? 0.85 : 0.66) * show; ctx.stroke();
      ctx.setLineDash(SOLID);
    }
    if (anim) {
      /* Dots: an illustration of a connection. Where one is depends on the clock, nothing else. */
      if (act || phase === "busy") dots(g.sx, g.cy, g.hx, g.cy, 2.3, col, show);
      if (act && !halt) dots(g.hx, g.cy, hereX, hereY, 2.5, col, show);
      b = Math.abs(Math.sin(beat));
      ctx.globalAlpha = 0.45 - 0.45 * b; disc(g.hx, g.cy, g.hr + 7 + 5 * b);
      ctx.strokeStyle = col; ctx.lineWidth = 1.2; ctx.stroke();
    }
    /* The wheel: a node, the name, and its state at the right edge, joined by a dotted leader. */
    ctx.textBaseline = "middle";
    for (i = lo; i <= hi; i++) {
      d = i - pos; ad = Math.abs(d);
      if (ad > SPAN + 0.45) continue;
      it = names[mod(i, n)]; rowAt(d);
      x = row.x; y = row.y; sc = row.sc; on = i === c; isHot = i === hot && !mouse.drag;
      tone = it.tone === "ready" ? ink.safe : notCol; near = clamp(1 - ad);
      a = Math.max(0.1, Math.pow(sc, 1.5)) * show * clamp((SPAN + 0.45 - ad) * 2.2);
      if (!it.tag) { it.tag = up((it.yours ? "Yours \u00b7 " : "") + word(it) + (it.e.grade ? " \u00b7 " + it.e.grade : "")); it.key = ""; }
      if (it.key !== layoutKey) fit(it, wide(it.tag, true) * 0.106);
      if (near > 0.2) {
        ctx.fillStyle = tone;
        ctx.globalAlpha = a * 0.07 * near; disc(x, y, 26); ctx.fill();
        ctx.globalAlpha = a * 0.09 * near; disc(x, y, 18); ctx.fill();
        ctx.globalAlpha = a * 0.12 * near; disc(x, y, 12); ctx.fill();
      }
      rad = 3.2 + 2.8 * sc + 1.6 * near;
      ctx.globalAlpha = a; ctx.fillStyle = ink.bg; disc(x, y, rad); ctx.fill();
      if (near > 0.5) { ctx.globalAlpha = a * 0.18; ctx.fillStyle = tone; ctx.fill(); }
      ctx.globalAlpha = a * ((light ? 0.75 : 0.55) + (light ? 0.25 : 0.45) * near); ctx.strokeStyle = tone; ctx.lineWidth = 1.3 + 0.6 * near; ctx.stroke();
      if (it.tone === "ready") { ctx.fillStyle = tone; ctx.globalAlpha = a * (0.7 + 0.3 * near); disc(x, y, rad * 0.36); ctx.fill(); }
      else if (cross) {
        q = rad * 0.45; ctx.globalAlpha = a; ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.moveTo(x - q, y - q); ctx.lineTo(x + q, y + q); ctx.moveTo(x + q, y - q); ctx.lineTo(x - q, y + q); ctx.stroke();
      }
      if (it.yours) { ctx.globalAlpha = a * 0.9; ctx.strokeStyle = ink.text; ctx.lineWidth = 1; disc(x, y, rad + 4.5); ctx.stroke(); }
      px = (g.narrow ? 10.5 : 13) * (0.66 + 0.34 * sc) + (g.narrow ? 2.5 : 5) * near;
      ctx.font = fontOf(near > 0.5, px); ctx.textAlign = "left";
      ctx.globalAlpha = a * (near > 0.5 || isHot ? 1 : it.tone === "ready" ? 0.95 : 0.9);
      ctx.fillStyle = near > 0.5 || isHot ? ink.text : it.tone === "ready" ? ink.muted : tone;
      nx = x + 16 + 4 * near;
      ctx.fillText(it.label, nx, y + 0.5 - (g.narrow ? 6 * near : 0));
      if (g.narrow) {
        /* On a narrow card only the centre row has room for its state, under the name. */
        if (ad < 0.3) { ctx.font = fTag; ctx.fillStyle = tone; ctx.globalAlpha = a * clamp(1 - ad * 3.3); ctx.fillText(it.tag, x + 20, y + 10); }
      } else {
        nw = wide(it.label, near > 0.5) * px / 100;
        px = 8.5 + 1.5 * near + 0.6 * sc;
        ctx.font = fontOf(near > 0.5, px); ctx.textAlign = "right"; ctx.fillStyle = tone;
        ctx.globalAlpha = a * (near > 0.5 || isHot || light ? 1 : 0.8);
        tx = W - 22 - (1 - sc) * W * 0.05; tw = wide(it.tag, near > 0.5) * px / 100;
        ctx.fillText(it.tag, tx, y + 0.5);
        if (tx - tw - 12 > nx + nw + 12) {
          ctx.beginPath(); ctx.moveTo(nx + nw + 12, y + 0.5); ctx.lineTo(tx - tw - 12, y + 0.5);
          ctx.setLineDash(DOTS); ctx.strokeStyle = near > 0.5 ? tone : ink.text; ctx.lineWidth = 1;
          ctx.globalAlpha = a * ((light ? 0.3 : 0.16) + 0.3 * near); ctx.stroke(); ctx.setLineDash(SOLID);
        }
      }
    }
    /* A verdict: rings and sparks where the answer landed. */
    for (k = 0; k < bursts.length; k++) {
      age = time - bursts[k].t0; ctx.strokeStyle = ctx.fillStyle = bursts[k].col; ctx.lineWidth = 1.6;
      for (i = 0; i < 3; i++) { a = age - i * 0.13; if (a < 0 || a > 0.9) continue; ctx.globalAlpha = (1 - a / 0.9) * 0.8; disc(hereX, hereY, 9 + a * 150); ctx.stroke(); }
      for (i = 0; i < 16 && age < 0.7; i++) {
        q = i / 16 * TAU + 0.3; d = 12 + (1 - Math.pow(1 - age / 0.7, 3)) * (46 + (i % 4) * 12);
        ctx.globalAlpha = 1 - age / 0.7; disc(hereX + Math.cos(q) * d, hereY + Math.sin(q) * d, 1.8); ctx.fill();
      }
    }
    /* Morrow and the browser. While a check runs the arc turns; it closes only when the answer is here. */
    ctx.globalAlpha = 1; ctx.fillStyle = ink.bg; disc(g.hx, g.cy, g.hr); ctx.fill();
    ctx.globalAlpha = 0.14; ctx.fillStyle = col; ctx.fill();
    ctx.globalAlpha = 1; ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.stroke();
    ctx.fillRect(g.hx - 3.5, g.cy - 3.5, 7, 7);
    if (phase === "busy" || phase === "read") {
      ctx.beginPath();
      if (phase === "busy") ctx.arc(g.hx, g.cy, g.hr + 5, flow * 1.9, flow * 1.9 + (anim ? 1.7 : TAU * 0.25)); else ctx.arc(g.hx, g.cy, g.hr + 5, 0, TAU);
      ctx.strokeStyle = ink.safe; ctx.lineWidth = 2.2; ctx.globalAlpha = phase === "read" && anim ? clamp(1.4 - (time - phaseAt)) : 1; ctx.stroke();
    }
    ctx.globalAlpha = 1; ctx.fillStyle = ink.bg; disc(g.sx, g.cy, 5.5); ctx.fill();
    ctx.globalAlpha = 0.1; ctx.fillStyle = col; ctx.fill();
    ctx.globalAlpha = 1; ctx.strokeStyle = col; ctx.lineWidth = 1.6; ctx.stroke();
    ctx.font = fSmall; ctx.textAlign = "center"; ctx.fillStyle = ink.muted; ctx.globalAlpha = 0.85;
    ctx.fillText(up("Morrow"), g.hx, g.cy - g.hr - 16);
    text = phase === "busy" ? (anim && time - phaseAt < 0.5 ? "Connecting" : "TLS handshake") : phase === "read" ? "Key exchange read" : phase === "cant" ? "Can\u2019t tell" : phase === "lost" ? "No answer" : query && !found && state === "ask" && n ? "Press Check" : "";
    if (text) { ctx.fillStyle = phase === "cant" || phase === "lost" ? ink.text : ink.safe; ctx.globalAlpha = 0.95; ctx.fillText(up(text), Math.max(g.hx, wide(up(text)) * (g.narrow ? 0.0425 : 0.0475) + 8), g.cy + g.hr + 38); }
    ctx.textAlign = "left";
    text = state === "ask" ? query : state === "busy" || phase === "cant" || (act && act.yours && you && act.e.domain === you.domain) ? norm(askBox.value) : "";
    if (text) {
      /* What was typed stands at the browser, cut to the room before the wheel, and clear of the hub's line. */
      q = g.wx - g.lean - (g.narrow ? 18 : 34) - g.sx; px = g.narrow ? 10.5 : 12;
      if (wide(text, true) * px / 100 > q) text = text.slice(0, Math.max(1, Math.floor(text.length * q / (wide(text, true) * px / 100)) - 1)) + "\u2026";
      ctx.font = fQuery; ctx.fillStyle = ink.text; ctx.globalAlpha = 1; ctx.fillText(text, g.sx - 5, g.cy + 22);
    } else { ctx.fillStyle = ink.muted; ctx.globalAlpha = 0.85; ctx.fillText(up("A browser"), g.sx - 5, g.narrow ? g.cy + 21 : g.cy - 17); }
    if (taught < 1 && n && state === "ask") {
      ctx.font = fSmall; ctx.fillStyle = ink.muted; ctx.globalAlpha = 0.7 * (1 - taught) * show;
      ctx.fillText(up(g.narrow ? "Swipe sideways \u00b7 tap a name" : "Drag the wheel \u00b7 click a name \u00b7 \u2191 \u2193"), g.narrow ? 14 : 20, H - 16);
    }
    ctx.globalAlpha = 1;
  }

  /* ── the one loop ── */
  function wanted() { return moves() && seen && !document.hidden && !held; }
  function run() {
    if (wanted()) { if (!raf) raf = requestAnimationFrame(frame); }
    else if (raf || lastTs) { if (raf) cancelAnimationFrame(raf); raf = 0; lastTs = 0; settle(); draw(); }
  }
  function frame(ts) {
    raf = 0; inFrame = true;
    var dt = lastTs ? Math.min(0.05, (ts - lastTs) / 1000) : 0;
    lastTs = ts;
    step(dt);
    draw();
    inFrame = false;
    run();
  }
  function step(dt) {
    var busy = phase === "busy", using;
    time += dt; flow += dt * (busy ? 3.3 : 1); beat += dt * (busy ? 5 : 1.8);
    if (entered < 1) entered = Math.min(1, entered + dt / 1.2);
    if (openShown !== open) { openShown += (open - openShown) * Math.min(1, dt * 7); if (Math.abs(open - openShown) < 0.004) openShown = open; }
    if (taught > 0 && taught < 1) taught = Math.min(1, taught + dt * 2);
    if (phase === "read" && time - phaseAt > 1.4) phase = "";
    while (ripples.length && time - ripples[0].t0 > 1.6) ripples.shift();
    while (bursts.length && time - bursts[0].t0 > 1.3) bursts.shift();
    if (!names.length) return;
    /* Arriving: the fabric fades in and the wheel turns the last rows to its first site. */
    if (arrive) { arrive = false; if (names.length > 3) { entered = 0; pos = target - 2.5; placed = null; } }
    /* The wheel follows a drag, settles on a site, and turns by one when nobody is using it. */
    using = mouse.on || mouse.down || driven || stay || !!phase || !!query || (byKey && card.contains(document.activeElement));
    if (using) idle = 0; else { idle += dt; if (idle > STEP_S) { idle = 0; target = Math.round(target) + 1; } }
    if (!mouse.drag && pos !== target) { pos += (target - pos) * (1 - Math.exp(-dt * rate)); if (Math.abs(target - pos) < 0.002) pos = target; }
    if (Math.round(pos) !== centreI) { sync(); if (driven || mouse.drag) tick(); } else place();
    if (Math.abs(target - pos) < 0.01) { driven = false; rate = 9; }
    if (landing && Math.abs(target - pos) < 0.05) { landing = false; land(); }
  }
  /* The loop is not running (reduced motion, held still, off screen): what was on its way is simply there. */
  function settle() {
    entered = 1; openShown = open; ripples.length = 0; bursts.length = 0; landing = false; driven = false; rate = 9;
    if (phase === "read") phase = "";
    if (taught > 0) taught = 1;
    if (!mouse.drag) pos = target;
    if (names.length) { if (Math.round(pos) !== centreI) sync(); else place(); }
  }
  /* Something changed: the loop will draw it, or it is drawn once now. */
  function refresh() { if (!raf && !inFrame) { settle(); draw(); } }
  /* The answer has landed on its row: rings, sparks, a ring across the ground, and the chime. */
  function land() {
    var col = centre && centre.tone === "ready" ? ink.safe : notInks[Math.round(openShown * 20)] || ink.warn;
    rowAt(Math.round(pos) - pos);
    bursts.push({ t0: time, col: col });
    ripples.push({ x: row.x, y: row.y, t0: time, col: col });
    chime(!!centre && centre.tone === "ready");
  }

  /* ── sound and touch: small, off until the visitor turns them on, and only after they have done something ── */
  function ac() {
    if (!AC) { try { AC = new (window.AudioContext || window.webkitAudioContext)(); } catch (e) { return null; } }
    if (AC.state === "suspended") AC.resume();
    return AC;
  }
  function tone(f, t0, dur, gain, type) {
    var a, o, g, n;
    if (!sound || !user || !(a = ac())) return;
    o = a.createOscillator(); g = a.createGain(); n = a.currentTime + t0;
    o.type = type || "sine"; o.frequency.value = f;
    g.gain.setValueAtTime(0.0001, n); g.gain.linearRampToValueAtTime(gain, n + 0.008); g.gain.exponentialRampToValueAtTime(0.0001, n + dur);
    o.connect(g); g.connect(a.destination); o.start(n); o.stop(n + dur + 0.03);
  }
  function buzz(p) { if (sound && user && navigator.vibrate) { try { navigator.vibrate(p); } catch (e) { /* not allowed here */ } } }
  /* One tick a row, and only when the visitor is turning the wheel: never when it turns by itself. */
  function tick() {
    var n = performance.now();
    if (n - lastTick < 38) return;
    lastTick = n;
    tone(1700, 0, 0.035, 0.02, "triangle");
    if (mouse.touch) buzz(4);
  }
  function chime(ok) {
    if (ok) { tone(659.3, 0, 0.5, 0.07); tone(987.8, 0.1, 0.8, 0.06); tone(1318.5, 0.2, 0.9, 0.035); buzz([14, 40, 22]); }
    else { tone(329.6, 0, 0.6, 0.075); tone(277.2, 0.13, 0.9, 0.055); buzz(30); }
  }
  function paintSound() { sndBtn.textContent = sound ? "Sound on" : "Sound off"; sndBtn.setAttribute("aria-pressed", String(sound)); }
  try { sound = localStorage.getItem(SOUND) === "on"; } catch (e) { sound = false; }
  if (window.AudioContext || window.webkitAudioContext || navigator.vibrate) {
    sndBtn.hidden = false;
    paintSound();
    sndBtn.addEventListener("click", function () {
      sound = !sound; user = true;
      try { localStorage.setItem(SOUND, sound ? "on" : "off"); } catch (e) { /* this visit only */ }
      paintSound();
      if (sound) tone(880, 0, 0.2, 0.05);
    });
  }
  document.addEventListener("pointerdown", function () { user = true; byKey = false; }, true);
  document.addEventListener("keydown", function () { user = true; byKey = true; }, true);

  /* ── your sites: what this browser has checked, kept only here ── */
  function loadMine() {
    var v;
    try { v = JSON.parse(localStorage.getItem(MINE) || "[]"); } catch (e) { v = []; }
    mineSites = (Array.isArray(v) ? v : []).filter(function (m) {
      return m && typeof m.d === "string" && /^[a-z0-9.-]{4,253}$/.test(m.d) && (m.tone === "ready" || m.tone === "not") && typeof m.at === "string";
    }).slice(0, MINE_MAX);
  }
  function saveMine() { try { localStorage.setItem(MINE, JSON.stringify(mineSites)); } catch (e) { /* this visit only */ } }
  function paintMine(fresh) {
    var chips = $("st-chips"), r = 0;
    /* Shown with the wheel they are put on; with no wheel there is nowhere to show them. */
    $("st-mine").hidden = !mineSites.length || !live();
    chips.textContent = "";
    mineSites.forEach(function (m) {
      var chip = el("span", "st-chip" + (m.d === fresh ? " st-new-chip" : "")), go = el("button", "st-chip-go"), x = el("button", "st-chip-x", "\u00d7"), dot = el("i");
      if (m.tone === "ready") r++;
      chip.setAttribute("role", "listitem"); chip.setAttribute("data-tone", m.tone); chip.setAttribute("data-d", m.d);
      go.type = x.type = "button";
      dot.setAttribute("aria-hidden", "true");
      go.appendChild(dot); go.appendChild(el("span", "", m.d));
      go.appendChild(el("span", "sr-only", ", " + (m.tone === "ready" ? "ready" : "not yet") + ", your check" + (day(m.at) ? " of " + day(m.at) : "") + ". Show it on the wheel."));
      x.setAttribute("aria-label", "Remove " + m.d + " from your sites");
      chip.appendChild(go); chip.appendChild(x);
      chips.appendChild(chip);
    });
    $("st-mine-n").textContent = num(r) + " ready \u00b7 " + num(mineSites.length - r) + " not yet \u00b7 kept in this browser only";
  }
  /* Put one of your sites on the wheel, at its centre, marked as yours. */
  function hold(m, fresh) {
    guest = { e: { domain: m.d, sector: "", grade: "", kx: "", checked_at: m.at, reply: null }, tone: m.tone, yours: true, fresh: !!fresh };
    found = null; stay = true;
    if (!live()) return;
    if (view.show !== "all" && view.show !== m.tone) { view.show = "all"; controls(); }
    weave(m.d);
    /* It arrives from three rows away, so the wheel is seen to turn to it. */
    if (wanted()) { pos = target - 3; placed = null; sync(); driven = true; }
    refresh();
  }
  $("st-chips").addEventListener("click", function (e) {
    var chip = e.target && e.target.closest ? e.target.closest(".st-chip") : null, d = chip && chip.getAttribute("data-d"), m;
    if (!d) return;
    m = mineSites.filter(function (s) { return s.d === d; })[0];
    if (!m) return;
    if (e.target.closest(".st-chip-x")) {
      mineSites = mineSites.filter(function (s) { return s.d !== d; });
      saveMine(); paintMine();
      if (guest && guest.yours && guest.e.domain === d) { guest = null; if (live()) { weave(); refresh(); } }
      now.textContent = d + " removed from your sites.";
      return;
    }
    hold(m, false);
    if (card.scrollIntoView) card.scrollIntoView({ block: "nearest", behavior: reduced() ? "auto" : "smooth" });
  });

  /* ── the question drives the fabric: typing turns the wheel, and a check is shown as it really goes ── */
  function seek() {
    var state = main.getAttribute("data-state"), q = state === "ask" ? norm(askBox.value) : "", hit = null, i, text;
    query = q.length >= 2 ? q : "";
    if (query && live()) hit = match(query);
    if (guest && guest.typed && (!hit || hit.e.domain !== guest.e.domain)) { guest = null; if (live()) weave(); }
    if (hit) {
      i = where[hit.e.domain];
      /* In the lists but not on the wheel now (another filter or sector, or left off it): it takes a row while it is typed. */
      if (i == null) { guest = { e: hit.e, tone: hit.tone, typed: true }; weave(hit.e.domain); i = where[hit.e.domain]; }
      found = names[i]; goTo(i);
    } else found = null;
    if (state === "ask" && !refused()) {
      if (myNote == null || note.textContent !== myNote) restNote = note.textContent;
      text = !query || !live() ? restNote : found
        ? found.e.domain + " is on the fabric: " + (found.tone === "ready" ? "ready" : "not yet") + " at Morrow\u2019s newest check" + (day(found.e.checked_at) ? ", " + day(found.e.checked_at) : "") + ". Press Check for a new reading."
        : "Not among the best-known sites here. Press Check and Morrow connects to it now.";
      if (note.textContent !== text) note.textContent = text;
      myNote = text === restNote ? null : text;
    }
  }
  /* Pressed: a ripple in the button and a dot from it to the browser on the fabric. */
  function launch() {
    var rip, from, to, x0, y0, x1, y1;
    if (!moves() || !user || !goBtn.getBoundingClientRect) return;
    rip = el("span", "st-rip");
    rip.setAttribute("aria-hidden", "true");
    rip.addEventListener("animationend", function () { if (rip.parentNode) rip.parentNode.removeChild(rip); });
    goBtn.appendChild(rip);
    if (!geo || !seen) return;
    if (!fly) { fly = el("i", "st-fly"); fly.setAttribute("aria-hidden", "true"); document.body.appendChild(fly); }
    if (!fly.animate) return;
    from = goBtn.getBoundingClientRect(); to = box.getBoundingClientRect();
    x0 = from.left + from.width / 2; y0 = from.top + from.height / 2; x1 = to.left + geo.sx; y1 = to.top + geo.cy;
    fly.animate([{ transform: "translate(" + x0 + "px," + y0 + "px) scale(1.4)", opacity: 1 }, { transform: "translate(" + x1 + "px," + y1 + "px) scale(1)", opacity: 1, offset: 0.85 }, { transform: "translate(" + x1 + "px," + y1 + "px) scale(1)", opacity: 0 }],
      { duration: 520, easing: "cubic-bezier(.5,0,.2,1)" });
    tone(440, 0, 0.09, 0.05, "triangle");
  }
  /* The answer's word rises letter by letter. Its text and what a screen reader hears stay the same. */
  function rise() {
    var w = $("sp-word"), text = w.textContent, i, s;
    if (w.firstElementChild) return;
    if (!moves() || !text) { w.removeAttribute("aria-label"); w.classList.remove("st-rise"); return; }
    w.setAttribute("aria-label", text);
    w.textContent = "";
    w.classList.add("st-rise");
    for (i = 0; i < text.length; i++) {
      s = el("span", "", text.charAt(i));
      s.setAttribute("aria-hidden", "true");
      s.style.setProperty("--st-i", String(i));
      w.appendChild(s);
    }
  }
  /* What the question above is doing: asking, checking, or answered. This is the only source of a check's state. */
  function mine() {
    var s = main.getAttribute("data-state"), a = s === "answer" ? answerBox.getAttribute("data-a") : "", d = askBox.value, was = phase;
    var next = (a === "yes" || a === "no") && d ? { domain: d, tone: a === "yes" ? "ready" : "not" } : null;
    if (s === "busy") { if (was !== "busy") { phase = "busy"; phaseAt = time; idle = 0; launch(); } }
    else if (s === "answer") {
      rise();
      if (next) {
        if (!you || you.domain !== next.domain || you.tone !== next.tone) {
          you = next;
          phase = "read"; phaseAt = time;
          mineSites = [{ d: next.domain, tone: next.tone, at: new Date().toISOString() }].concat(mineSites.filter(function (m) { return m.d !== next.domain; })).slice(0, MINE_MAX);
          saveMine(); paintMine(next.domain);
          hold(mineSites[0], true);
          if (wanted() && live()) landing = true; else chime(next.tone === "ready");
        }
      } else {
        you = null;
        if (was !== "cant") { phase = "cant"; now.textContent = d + ": Morrow couldn\u2019t tell, so it is not put on the wheel."; }
      }
    } else {
      $("sp-word").removeAttribute("aria-label");
      if (you) { you = null; stay = false; if (guest && guest.fresh) { guest = null; if (live()) weave(); } }
      phase = was === "busy" ? (refused() ? "lost" : "") : was === "lost" && refused() ? "lost" : "";
    }
    seek();
    refresh();
  }

  /* ── the pointer: drag the wheel (up and down with a mouse, sideways with a finger), click a name to bring it in ── */
  function along(e) { return mouse.touch ? -e.clientX * 0.8 : e.clientY; }
  box.addEventListener("pointerdown", function (e) {
    if (e.button || !names.length) return;
    mouse.touch = e.pointerType === "touch"; mouse.down = true; mouse.drag = false; mouse.moved = 0; mouse.id = e.pointerId;
    mouse.last = along(e); mouse.lastT = performance.now(); mouse.v = 0;
  });
  box.addEventListener("pointermove", function (e) {
    var r = box.getBoundingClientRect(), a = nameAt(e), p, d, t, was = hot;
    mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top; mouse.on = e.pointerType !== "touch";
    hot = a && mouse.on ? Number(a.getAttribute("data-i")) : null;
    if (mouse.down && e.pointerId === mouse.id) {
      p = along(e); d = p - mouse.last; t = performance.now();
      mouse.moved += Math.abs(d);
      if (!mouse.drag && mouse.moved >= 6) {
        mouse.drag = true; taught = taught || 0.01; target = pos; stay = false;
        box.classList.add("fb-drag");
        try { box.setPointerCapture(e.pointerId); } catch (x) { /* the pointer is already gone */ }
      }
      if (mouse.drag) {
        pos -= d / geo.per; target = pos;
        mouse.v = mouse.v * 0.5 + (-d / geo.per) / Math.max(0.008, (t - mouse.lastT) / 1000) * 0.5;
        if (!raf) { if (Math.round(pos) !== centreI) { sync(); tick(); } else place(); draw(); }
      }
      mouse.last = p; mouse.lastT = t;
    } else if (!raf && hot !== was) draw();
  });
  box.addEventListener("pointerleave", function () { if (!mouse.down) { mouse.on = false; hot = null; if (!raf) draw(); } });
  function release(e) {
    if (!mouse.down || (e.pointerId !== mouse.id)) return;
    mouse.down = false;
    if (!mouse.drag) return;
    mouse.drag = false; driven = true;
    box.classList.remove("fb-drag");
    /* Let go while it is moving and it runs on a little, then settles on a site. */
    target = Math.round(pos + Math.max(-30, Math.min(30, mouse.v)) * (e.type === "pointerup" ? 0.22 : 0));
    skipClick = true;
    setTimeout(function () { skipClick = false; }, 80);
    var r = box.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) mouse.on = false;
    if (!mouse.on) hot = null;
    refresh();
  }
  window.addEventListener("pointerup", release);
  window.addEventListener("pointercancel", release);
  cloth.addEventListener("click", function (e) {
    var a = nameAt(e), i;
    if (skipClick) { skipClick = false; e.preventDefault(); e.stopPropagation(); return; }
    if (!a || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    i = Number(a.getAttribute("data-i"));
    /* A name that is not at the centre comes to it; the one at the centre is a link like any other. */
    if (i !== Math.round(target) || i !== centreI) { e.preventDefault(); turn(i - Math.round(target)); }
  }, true);
  cloth.addEventListener("dragstart", function (e) { e.preventDefault(); });
  /* Keys, wherever the focus is on the card: the arrows turn the wheel by one, Page Up and Page Down by five. */
  card.addEventListener("keydown", function (e) {
    var by = e.key === "ArrowDown" || e.key === "ArrowRight" ? 1 : e.key === "ArrowUp" || e.key === "ArrowLeft" ? -1 : e.key === "PageDown" ? 5 : e.key === "PageUp" ? -5 : 0;
    if (!by || e.ctrlKey || e.metaKey || e.altKey || !names.length) return;
    e.preventDefault();
    turn(by);
  });
  $("st-prev").addEventListener("click", function () { turn(-1); });
  $("st-next").addEventListener("click", function () { turn(1); });
  /* Spin: a long turn to somewhere else on the wheel. How far depends on the moment it is pressed, and on nothing shown. */
  $("st-lucky").addEventListener("click", function () { turn(14 + Math.floor(performance.now()) % 30, true); });
  document.addEventListener("visibilitychange", run);
  if (window.IntersectionObserver) new IntersectionObserver(function (entries) { seen = entries[entries.length - 1].isIntersecting; run(); }).observe(card);

  /* The two figures are the filter: one pressed shows only that part, pressed again shows all. */
  hemBox.addEventListener("click", function (e) {
    var b = e.target && e.target.closest ? e.target.closest(".st-fig") : null, show = b && b.getAttribute("data-show");
    if (!show || !live()) return;
    view.show = view.show === show ? "all" : show;
    controls();
    weave();
    if (wanted()) entered = 0.55;
    tone(view.show === "all" ? 520 : 700, 0, 0.12, 0.04, "triangle");
    refresh();
  });
  sectorBox.addEventListener("change", function () {
    if (!live() || sectorBox.value === view.sector) return;
    view.sector = sectorBox.value;
    weave();
    if (wanted()) entered = 0.55;
    refresh();
  });
  holdBtn.addEventListener("click", function () {
    held = !held;
    holdBtn.setAttribute("aria-pressed", String(held));
    run();
  });
  yearBox.addEventListener("input", function () {
    var y = Number(yearBox.value);
    setYear(y);
    if (est) tone(y >= est.lo ? 300 + (y - est.lo) * 14 : 900, 0, 0.04, 0.025, "triangle");
  });
  askBox.addEventListener("input", function () { if (phase === "lost") phase = ""; seek(); refresh(); });
  /* The Check button leans toward a pointer that comes near it. */
  document.addEventListener("pointermove", function (e) {
    var r, dx, dy, t = "";
    if (e.pointerType !== "mouse" || !moves() || goBtn.disabled || main.getAttribute("data-state") !== "ask") { if (goBtn.style.transform) goBtn.style.transform = ""; return; }
    r = goBtn.getBoundingClientRect(); dx = e.clientX - (r.left + r.width / 2); dy = e.clientY - (r.top + r.height / 2);
    if (dx * dx + dy * dy < 14400) t = "translate(" + (dx * 0.12).toFixed(1) + "px," + (dy * 0.16).toFixed(1) + "px)";
    if (goBtn.style.transform !== t) goBtn.style.transform = t;
  });
  /* A new size, a new theme, or motion turned on or off: measured or read again, and drawn. */
  function resized() { if (!box.clientWidth || (box.clientWidth === W && box.clientHeight === H)) return; measure(); if (names.length) place(); refresh(); }
  if (window.ResizeObserver) new ResizeObserver(resized).observe(box); else window.addEventListener("resize", resized);
  function recolour() { tokens(); measure(); names.forEach(function (n) { n.key = ""; }); refresh(); }
  if (window.MutationObserver) new MutationObserver(recolour).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  if (window.matchMedia) {
    var scheme = window.matchMedia("(prefers-color-scheme: light)");
    if (scheme.addEventListener) scheme.addEventListener("change", recolour); else if (scheme.addListener) scheme.addListener(recolour);
  }
  if (quiet) {
    var changed = function () { holdBtn.hidden = !moves() || !live(); run(); refresh(); };
    if (quiet.addEventListener) quiet.addEventListener("change", changed); else if (quiet.addListener) quiet.addListener(changed);
  }

  function paint(ready, not) {
    lists = { ready: ready, not: not };
    nReady = size(ready); nNot = size(not);
    sectorNames = {};
    [not.names || {}, ready.names || {}].forEach(function (m) { Object.keys(m).forEach(function (k) { sectorNames[k] = m[k]; }); });
    est = not.est && yearOf(not.est.lo) && yearOf(not.est.hi) ? not.est : null;
    var total = nReady + nNot;
    if (!total) { plain("none", "No well-known site has been checked on this server yet, so there is nobody to name here."); return; }
    say.textContent = "";
    PARTS.forEach(function (id) { $(id).hidden = false; });
    board.setAttribute("data-state", "ready");
    paintMine();
    $("st-off").hidden = !lists.ready.entries.concat(lists.not.entries).some(function (e) { return off[e.domain]; });
    sectors();
    controls();
    newest();
    hem(total);
    years();
    weave("");
    arrive = true;
    mine();
    run();
  }

  tokens();
  measure();
  loadMine();
  paintMine();
  if (window.MutationObserver) new MutationObserver(mine).observe(main, { attributes: true, attributeFilter: ["data-state"] });
  mine();

  var saved = kept();
  if (saved) { paint(saved.ready, saved.not); return; }
  if (!window.fetch || !window.AbortController) { plain("error", "The board can\u2019t be read in this browser. The check above still works."); return; }
  say.textContent = "Reading the lists.";
  refresh();
  Promise.all([read("/api/public/checked-safe?order=popular&hide_infra=1&limit=" + LIMIT), read("/api/public/not-ready?order=popular&hide_infra=1&limit=" + LIMIT)])
    .then(function (got) { return [keep(got[0]), keep(got[1])]; }, function () { return null; })
    .then(function (got) {
      if (!got) { plain("error", "The board can\u2019t be read right now. The check above still works."); return; }
      remember(got[0], got[1]);
      paint(got[0], got[1]);
    });
})();
