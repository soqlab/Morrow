/* /start: the fabric under the question (the question and its answer are simple.js, unchanged).
 *
 * What it reads. Two public lists, once each, the same ones the front page reads:
 * GET /api/public/checked-safe (well-known sites whose newest check graded A or B) and
 * GET /api/public/not-ready (the ones graded lower), each best-known first, a popularity order and
 * never a ranking by grade. Both answers are kept in sessionStorage for this tab, so a reload, a
 * filter or a sector asks the server nothing more. There is no polling and no other request.
 *
 * What it draws. The two parts of the hem are the lists' own counts: the share that is ready and the
 * share that is not yet; pressing a part shows only that part. Under it the names are woven into
 * rows, ready and not yet mixed in that same proportion, the best-known first; every name is a link
 * to its dated record. A filled stitch is ready, an outlined one is not yet, a dot means the check is
 * from the last 24 hours. A name's grade, sector and date are in its label, shown while the pointer,
 * the keyboard or a finger is on it. Every name, number, date and sector comes from those two
 * answers; when they are empty or cannot be read the page says so in one line and draws nothing.
 *
 * What moves, and why. On arrival the hem rises, the share counts up and the rows are woven in one
 * after the other, once. Then the rows drift, alternate rows in opposite directions; that is the only
 * thing that keeps moving, it is not data, and it stops when the pointer, a finger or the keyboard is
 * on the fabric, when "Hold still" is pressed, when a row is off the screen and when the tab is
 * hidden. Nothing flickers, and nothing pretends a check has just happened. Under
 * prefers-reduced-motion nothing moves: the same names are laid out as one still cloth, all visible.
 *
 * Your own site. When the question above answers yes or not yet, that site is woven in as one marked
 * stitch ("you are here") in the state the answer gave, its row is held so it stays where it can be
 * found, and a button offers to go to it. "Can't tell" adds nothing. It is never counted in the numbers.
 *
 * Same origin only; text is set, never HTML. */
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  var board = $("board");
  if (!board) return;

  var LIMIT = 300, KEEP_MS = 1800000, STORE = "morrow_start_fabric_2";
  var COUNT_MS = 1100, RAMP_MS = 320, SWAP_MS = 170, DAY_MS = 86400000, TOUCH_MS = 4000;
  /* Arriving: a row every ROW_STEP, a stitch every STEP along it (the first STEP_MOST; the rest come with the last). */
  var ROW_STEP = 70, ROW_MS = 700, STEP = 14, STEP_MOST = 26, STITCH_MS = 500, EASE = "cubic-bezier(.2, .8, .2, 1)";
  /* Rows and names are capped so a mid-range phone keeps its frame rate. */
  var ROWS_WIDE = 14, ROWS_NARROW = 12, NARROW = 720;
  var SPEEDS = [15, 21, 13, 18, 24, 14, 20, 16];
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var quiet = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  var CAN_MOVE = !!(window.IntersectionObserver && window.requestAnimationFrame && document.createElement("div").animate);
  function reduced() { return !!(quiet && quiet.matches); }
  function moves() { return CAN_MOVE && !reduced(); }

  var say = $("st-say"), hemBox = $("st-hem"), cloth = $("st-cloth"), weaveBox = $("st-weave"), tip = $("st-tip"), now = $("st-now");
  var sectorBox = $("st-sector"), holdBtn = $("st-hold");
  var main = $("main"), answerBox = $("sp-ans"), askBox = $("sp-d");
  var PARTS = ["st-hem", "st-weave", "st-foot", "st-method"];

  var lists = null, nReady = 0, nNot = 0, sectorNames = {};
  var view = { show: "all", sector: "" }, you = null;
  var rows = [], watch = null, goal = 1, rate = 1, rampId = 0, holds = {}, drag = null, first = true;
  var skipClick = false, pressed = false, pointer = "", tipFor = null, caught = null;
  var touchTimer = 0, swapTimer = 0, sizeTimer = 0, lastWidth = 0;

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function num(n) { return Number(n).toLocaleString("en-GB"); }
  function two(n) { return (n < 10 ? "0" : "") + n; }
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
  /* Only what the fabric shows is kept: the name, its sector and grade, the date of its check, an owner's reply. */
  function keep(list) {
    var names = {};
    (Array.isArray(list.sectors) ? list.sectors : []).forEach(function (s) { if (Array.isArray(s) && s.length > 1) names[String(s[0])] = String(s[1]); });
    var entries = list.entries.filter(function (e) { return e && typeof e.domain === "string" && e.domain; }).map(function (e) {
      var sector = String(e.sector || "");
      if (sector && !names[sector] && e.sector_name) names[sector] = String(e.sector_name);
      return {
        domain: e.domain, sector: sector, grade: /^[A-F]$/.test(e.grade) ? e.grade : "", checked_at: e.checked_at ? String(e.checked_at) : "",
        reply: e.reply && e.reply.text ? { text: String(e.reply.text), at: String(e.reply.at || "") } : null
      };
    });
    return { count: Math.max(0, Number(list.count) || 0), names: names, entries: entries };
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

  /* No names, or no answer: one plain line, and nothing that looks like data. */
  function plain(state, text) {
    board.setAttribute("data-state", state);
    PARTS.forEach(function (id) { $(id).hidden = true; });
    unweave();
    cloth.textContent = "";
    say.textContent = text;
    offer();
  }

  /* ── the hem: the share, counted up once as it arrives ── */
  function hem(total) {
    var p = pct(nReady / total), rest = Math.round((100 - p.v) * 10) / 10, box = $("st-num"), digits = document.createTextNode("");
    var show = function (k) { digits.nodeValue = (k < 1 ? p.v * k : p.v).toFixed(p.dec); };
    box.textContent = "";
    box.appendChild(digits);
    box.appendChild(el("small", "", "%"));
    $("st-part-ready").style.flexGrow = String(nReady);
    $("st-part-not").style.flexGrow = String(nNot);
    $("st-ready-n").textContent = sites(nReady);
    $("st-not-n").textContent = sites(nNot);
    $("st-num-sr").textContent = "Ready: " + p.v.toFixed(p.dec) + " percent, " + num(nReady) + " of " + num(total) + " well-known sites.";
    $("st-num-not-sr").textContent = "Not yet: " + rest.toFixed(p.dec) + " percent, " + num(nNot) + ".";
    if (!moves()) { show(1); return; }
    show(0);
    hemBox.classList.add("fb-in");
    var io = new IntersectionObserver(function (entries) {
      if (!entries.some(function (en) { return en.isIntersecting; })) return;
      io.disconnect();
      var t0 = null;
      requestAnimationFrame(function step(t) {
        if (t0 == null) t0 = t;
        var k = Math.min(1, (t - t0) / COUNT_MS);
        show(k < 1 ? 1 - Math.pow(1 - k, 3) : 1);
        if (k < 1) requestAnimationFrame(step);
      });
    }, { threshold: 0.5 });
    io.observe(hemBox);
  }
  /* One real line: when the newest check among these names was made. */
  function newest() {
    var top = NaN, box = $("st-new");
    lists.ready.entries.concat(lists.not.entries).forEach(function (e) {
      var t = Date.parse(e.checked_at);
      if (!isNaN(t) && !(t <= top)) top = t;
    });
    box.textContent = "";
    if (isNaN(top)) return;
    var d = new Date(top), today = new Date(), time = el("time");
    var same = d.getUTCFullYear() === today.getUTCFullYear() && d.getUTCMonth() === today.getUTCMonth() && d.getUTCDate() === today.getUTCDate();
    time.setAttribute("datetime", d.toISOString());
    time.textContent = same ? two(d.getUTCHours()) + ":" + two(d.getUTCMinutes()) + " UTC today" : day(d.toISOString());
    box.appendChild(document.createTextNode("\u00b7 newest check "));
    box.appendChild(time);
  }
  /* The sectors the lists name, each with how many of the names read here are in it. */
  function sectors() {
    var counts = {}, ids;
    lists.ready.entries.concat(lists.not.entries).forEach(function (e) { if (e.sector) counts[e.sector] = (counts[e.sector] || 0) + 1; });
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

  /* ── which names, in which order ── */
  function pick(cap) {
    var R = lists.ready.entries, N = lists.not.entries, r, n, out = [], i = 0, j = 0;
    var other = function (e) { return !you || e.domain !== you.domain; };
    var here = function (e) { return e.sector === view.sector; };
    /* The answer just given replaces an older stitch for the same site. */
    R = R.filter(other); N = N.filter(other);
    if (view.sector) { R = R.filter(here); N = N.filter(here); }
    if (view.show === "ready") { r = Math.min(R.length, cap); n = 0; }
    else if (view.show === "not") { r = 0; n = Math.min(N.length, cap); }
    else if (view.sector) {
      var k = Math.min(1, cap / Math.max(1, R.length + N.length));
      r = Math.round(R.length * k); n = Math.round(N.length * k);
    } else {
      /* The lists' own proportion, with as many names as both lists can supply at it. */
      var share = nReady / (nReady + nNot), t = cap;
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

  /* One name: a link to its record. Its state is its shape; the rest is in its label. */
  function stitch(e, tone, own) {
    var li = el("span", "fb-li"), a = el("a", "fb-st"), state = tone === "ready" ? "Ready" : "Not yet";
    var when = day(e.checked_at), fresh = !own && recent(e.checked_at), parts = [state + (e.grade ? ", grade " + e.grade : "")], label;
    li.setAttribute("role", "listitem");
    a.setAttribute("href", "/r/" + encodeURIComponent(e.domain));
    a.setAttribute("data-tone", tone);
    a.appendChild(el("span", "fb-n", e.domain));
    if (own) parts = [state, "your check, just now"];
    else {
      if (sectorNames[e.sector]) parts.push(sectorNames[e.sector]);
      if (when) parts.push("checked " + when + (fresh ? ", in the last 24 hours" : ""));
    }
    label = parts.join(" \u00b7 ");
    if (e.reply) label += ". Owner\u2019s reply" + (day(e.reply.at) ? ", " + day(e.reply.at) : "") + ": \u201c" + e.reply.text + "\u201d";
    a.setAttribute("data-tip", label);
    if (fresh) a.appendChild(el("i", "fb-new")).setAttribute("aria-hidden", "true");
    if (own) { a.classList.add("fb-you"); a.appendChild(el("span", "fb-here", "you are here")); }
    a.appendChild(el("span", "sr-only", ". " + label.replace(/ \u00b7 /g, ", ")));
    li.appendChild(a);
    return li;
  }
  /* The second copy that makes a row endless: seen, clickable, but said once and tabbed to once. */
  function twinOf(set) {
    var twin = el("div", "fb-set");
    twin.setAttribute("aria-hidden", "true");
    Array.prototype.forEach.call(set.children, function (li) {
      var c = li.cloneNode(true), said = c.querySelector(".sr-only");
      c.removeAttribute("role");
      c.firstChild.setAttribute("tabindex", "-1");
      if (said) said.parentNode.removeChild(said);
      twin.appendChild(c);
    });
    return twin;
  }
  function bare(n) { n.setAttribute("role", "presentation"); return n; }

  /* ── moving a row ── */
  function speed(r) {
    if (r.anim.updatePlaybackRate) r.anim.updatePlaybackRate(rate); else r.anim.playbackRate = rate;
  }
  function apply(r) {
    if (!r.anim) return;
    if (r.vis && !r.pin && goal && !document.hidden) { speed(r); r.anim.play(); } else r.anim.pause();
  }
  /* Put a row's first copy x pixels from the left edge (x from -W to 0). */
  function place(r, x) {
    var p = Math.max(0, Math.min(1, -x / r.W));
    r.anim.currentTime = Math.max(0, Math.min(r.dur - 0.01, (r.dir > 0 ? 1 - p : p) * r.dur));
  }
  function shift(r, dx) {
    var t = Number(r.anim.currentTime) || 0;
    t += (r.dir > 0 ? dx : -dx) / r.W * r.dur;
    r.anim.currentTime = ((t % r.dur) + r.dur) % r.dur;
  }
  function rowOf(node) {
    var rowEl = node && node.closest ? node.closest(".fb-row") : null, i;
    for (i = 0; rowEl && i < rows.length; i++) if (rows[i].el === rowEl) return rows[i];
    return null;
  }
  /* Bring a name into view inside its row: where it lies, or the middle of the screen. */
  function reveal(a) {
    var r = rowOf(a), s = a.getBoundingClientRect(), w = cloth.clientWidth;
    if (!r || !r.anim || (s.left >= 12 && s.right <= w - 12)) return;
    place(r, Math.min((w - s.width) / 2, a.offsetLeft) - a.offsetLeft);
  }
  /* Drift or hold: the speed eases to a stop and back, it never jumps. */
  function sync(atOnce) {
    var want = holds.hover || holds.focus || holds.touch || holds.user || holds.drag || document.hidden ? 0 : 1;
    if (want === goal && !atOnce) return;
    goal = want;
    var id = ++rampId, from = rate, t0 = null;
    if (atOnce || document.hidden || !rows.length) { rate = goal; rows.forEach(apply); return; }
    if (goal) rows.forEach(apply);
    requestAnimationFrame(function step(t) {
      if (id !== rampId) return;
      if (t0 == null) t0 = t;
      var k = Math.min(1, (t - t0) / RAMP_MS);
      rate = from + (goal - from) * k * (2 - k);
      rows.forEach(function (r) { if (r.anim && r.vis && !r.pin) speed(r); });
      if (k < 1) requestAnimationFrame(step); else rows.forEach(apply);
    });
  }
  /* The names of a row that are on the screen as it arrives, in the order the row travels. The rest of
     the row is off to the sides: it comes in with the row and has nothing of its own to show. */
  function inSight(r) {
    var w = cloth.clientWidth || window.innerWidth, seen = [];
    r.sets.forEach(function (set) {
      Array.prototype.forEach.call(set.children, function (li) {
        var b = li.getBoundingClientRect();
        if (b.right > 0 && b.left < w) seen.push({ li: li, x: b.left });
      });
    });
    seen.sort(function (a, b) { return r.dir > 0 ? b.x - a.x : a.x - b.x; });
    return seen.map(function (s) { return s.li; });
  }
  /* One arrival: `node` waits where it comes from until `at`, is in place `len` later, and the animation
     runs for `total` whatever its own moment. Everything that arrives together so starts in one frame and
     ends in one frame: the browser prepares the cloth twice, not once a stitch. */
  function arrive(node, from, at, len, total) {
    var a = Math.min(1, at / total), b = Math.min(1, (at + len) / total);
    node.animate([{ opacity: 0, transform: from, offset: 0 }, { opacity: 0, transform: from, offset: a, easing: EASE },
      { opacity: 1, transform: "none", offset: b }, { opacity: 1, transform: "none", offset: 1 }], { duration: total, fill: "backwards" });
  }
  /* Rows are woven in once, when they are first seen: each slides in from the side it drifts from, one
     after the other, and the stitches on the screen settle along it. */
  function settle(arriving, seen, wait) {
    var most = 0, total;
    seen.forEach(function (list) { most = Math.max(most, Math.min(list.length - 1, STEP_MOST)); });
    total = wait + (arriving.length - 1) * ROW_STEP + Math.max(ROW_MS, 40 + most * STEP + STITCH_MS);
    arriving.forEach(function (r, k) {
      var start = wait + k * ROW_STEP;
      if (r.strip) arrive(r.el, "translateX(" + (r.dir > 0 ? -64 : 64) + "px)", start, ROW_MS, total);
      seen[k].forEach(function (li, i) { arrive(li, "translateY(10px) scale(.86)", start + 40 + Math.min(i, STEP_MOST) * STEP, STITCH_MS, total); });
      r.el.classList.remove("fb-wait");
    });
  }
  function unweave() {
    if (watch) { watch.disconnect(); watch = null; }
    rows.forEach(function (r) { if (r.anim) r.anim.cancel(); });
    rows = [];
    drag = null; holds.drag = false;
    hideTip();
  }

  /* ── the fabric ── */
  function weave(opts) {
    opts = opts || {};
    var old = opts.keep ? rows.map(function (r) { return { W: r.W, t: Number(r.anim.currentTime) || 0 }; }) : [];
    unweave();
    var w = cloth.clientWidth || window.innerWidth, maxRows = w < NARROW ? ROWS_NARROW : ROWS_WIDE, target = Math.max(w * 1.6, 960);
    var own = you && (view.show === "all" || view.show === you.tone) ? stitch({ domain: you.domain, checked_at: "" }, you.tone, true) : null;
    var picked = pick(maxRows * Math.ceil(target / 96)), nodes = picked.map(function (it) { return stitch(it.e, it.tone); });
    var bench = bare(el("div", "fb-set")), widths, total = 0, fit = 0, drift, r = 0, n = 0, wait = first && opts.settle ? 160 : 0;
    lastWidth = w;
    cloth.textContent = "";
    cloth.classList.remove("fb-still");
    nodes.forEach(function (li) { bench.appendChild(li); });
    cloth.appendChild(bench);
    var gap = parseFloat(getComputedStyle(bench).columnGap) || 0;
    widths = nodes.map(function (li) { return li.getBoundingClientRect().width + gap; });
    /* As many names as the rows can carry; the ones left out are the least known. */
    while (fit < widths.length && total + widths[fit] <= maxRows * target) total += widths[fit++];
    nodes.splice(fit).forEach(function (li) { bench.removeChild(li); });
    picked.slice(0, fit).forEach(function (it) { if (it.tone === "ready") r++; else n++; });
    drift = moves() && total >= w * 1.2;
    if (drift) {
      var count = Math.max(1, Math.min(maxRows, Math.round(total / target))), lines = [], acc = 0, at = 0;
      if (total / count < w * 1.2) count = Math.max(1, Math.floor(total / (w * 1.2)));
      nodes.forEach(function (li, i) {
        if (at < count - 1 && lines[at] && acc + widths[i] / 2 > total / count * (at + 1)) at++;
        (lines[at] = lines[at] || []).push(li);
        acc += widths[i];
      });
      cloth.removeChild(bench);
      rows = lines.map(function (items, i) {
        var row = bare(el("div", "fb-row")), strip = bare(el("div", "fb-strip")), set = bare(el("div", "fb-set")), pin = false;
        /* Your own stitch goes in the second row, where the middle of the screen will find it. */
        if (own && i === Math.min(1, lines.length - 1)) { items.splice(Math.ceil(items.length / 2), 0, own); pin = true; }
        items.forEach(function (li) { set.appendChild(li); });
        strip.appendChild(set);
        row.appendChild(strip);
        row.setAttribute("data-dir", i % 2 ? "r" : "l");
        if (opts.settle) row.classList.add("fb-wait");
        if (pin) row.classList.add("fb-mine");
        cloth.appendChild(row);
        return { el: row, strip: strip, sets: [set], dir: i % 2 ? 1 : -1, px: SPEEDS[i % SPEEDS.length], pin: pin, vis: false, wait: !!opts.settle, anim: null };
      });
      rows.forEach(function (row) { row.W = row.sets[0].getBoundingClientRect().width; });
      rows.forEach(function (row, i) {
        var twin = twinOf(row.sets[0]);
        row.strip.appendChild(twin);
        row.sets.push(twin);
        row.dur = row.W / row.px * 1000;
        row.anim = row.strip.animate([{ transform: "translate3d(0,0,0)" }, { transform: "translate3d(" + (-row.W) + "px,0,0)" }],
          { duration: row.dur, iterations: Infinity, easing: "linear", direction: row.dir > 0 ? "reverse" : "normal" });
        row.anim.pause();
        if (old[i] && Math.abs(old[i].W - row.W) < 1) row.anim.currentTime = Math.min(old[i].t, row.dur - 0.01);
        else place(row, 0);
      });
      /* The row that carries your stitch is held, with the stitch in the middle. */
      rows.forEach(function (row) {
        var a = row.pin ? row.sets[0].querySelector(".fb-you") : null;
        if (a) place(row, Math.min((w - a.offsetWidth) / 2, a.offsetLeft) - a.offsetLeft);
      });
      watch = new IntersectionObserver(function (entries) {
        var arriving = [];
        entries.forEach(function (en) {
          var row = rowOf(en.target);
          if (!row) return;
          row.vis = en.isIntersecting;
          if (row.vis && row.wait) { row.wait = false; arriving.push(row); }
        });
        /* Every measurement first, then every change: one layout for all the rows that arrive together. */
        if (arriving.length) settle(arriving, arriving.map(inSight), wait);
        entries.forEach(function (en) { var row = rowOf(en.target); if (row) apply(row); });
        wait = 0;
      }, { rootMargin: "48px 0px" });
      rows.forEach(function (row) { watch.observe(row.el); });
    } else {
      /* Still: every name on the screen at once, wrapped into as many rows as it takes. */
      cloth.classList.add("fb-still");
      if (own) bench.insertBefore(own, bench.children[Math.min(2, bench.children.length)] || null);
      if (!bench.children.length) { cloth.textContent = ""; cloth.appendChild(el("p", "fb-none", "No name to show for this choice.")); }
      else if (opts.settle && moves()) {
        bench.classList.add("fb-wait");
        watch = new IntersectionObserver(function (entries) {
          if (!entries.some(function (en) { return en.isIntersecting; })) return;
          watch.disconnect();
          settle([{ el: bench }], [Array.prototype.slice.call(bench.children)], wait);
        });
        watch.observe(bench);
      }
    }
    if (opts.settle) first = false;
    /* Your stitch lands once, as it is woven in. */
    if (own && opts.land && moves()) own.firstChild.classList.add("fb-land");
    holdBtn.hidden = !drift;
    caption(r, n, !!own);
  }
  /* What the fabric is showing, in one sentence, from the same numbers: said to a screen reader when it changes. */
  function caption(r, n, own) {
    var read = lists.ready.entries.length + lists.not.entries.length, where = view.sector ? sectorNames[view.sector] || view.sector : "", text;
    var among = " among the " + num(read) + " best-known names read for this page.";
    if (!r && !n) text = "No name to show for this choice.";
    else if (view.show === "ready") text = where ? where + ", ready: " + num(r) + among : "Ready: the " + num(r) + " best-known of " + num(nReady) + ".";
    else if (view.show === "not") text = where ? where + ", not yet: " + num(n) + among : "Not yet: the " + num(n) + " best-known of " + num(nNot) + ".";
    else if (where) text = where + ": " + num(r) + " ready and " + num(n) + " not yet" + among;
    else text = "Woven here: the " + num(r + n) + " best-known names, " + num(r) + " ready and " + num(n) + " not yet, in the lists\u2019 own proportion.";
    if (own) text += " " + you.domain + " is woven in: you are here.";
    now.textContent = text;
  }
  /* A filter was pressed: the rows leave the way they drift, then the cloth is woven again from what is already here. */
  function reweave() {
    clearTimeout(swapTimer);
    if (!moves()) { weave({}); return; }
    cloth.classList.add("fb-out");
    swapTimer = setTimeout(function () {
      weave({ settle: true });
      cloth.classList.remove("fb-out");
    }, SWAP_MS);
  }
  function controls() {
    hemBox.setAttribute("data-show", view.show);
    Array.prototype.forEach.call(hemBox.querySelectorAll(".st-part"), function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-show") === view.show)); });
    sectorBox.value = view.sector;
  }

  function paint(ready, not) {
    lists = { ready: ready, not: not };
    nReady = size(ready); nNot = size(not);
    sectorNames = {};
    [not.names || {}, ready.names || {}].forEach(function (m) { Object.keys(m).forEach(function (k) { sectorNames[k] = m[k]; }); });
    var total = nReady + nNot;
    if (!total) { plain("none", "No well-known site has been checked on this server yet, so there is nobody to name here."); return; }
    say.textContent = "";
    PARTS.forEach(function (id) { $(id).hidden = false; });
    board.setAttribute("data-state", "ready");
    sectors();
    controls();
    newest();
    hem(total);
    weave({ settle: true });
    offer();
  }

  /* ── your own site, from the answer above ── */
  function offer() {
    var ok = !!you && live();
    if (ok) {
      $("st-find").setAttribute("data-tone", you.tone);
      $("st-find-t").textContent = "See " + you.domain + " in the fabric";
    }
    $("st-you").hidden = !ok;
  }
  function mine() {
    var a = main.getAttribute("data-state") === "answer" ? answerBox.getAttribute("data-a") : "", d = askBox.value;
    var next = (a === "yes" || a === "no") && d ? { domain: d, tone: a === "yes" ? "ready" : "not" } : null;
    if ((next && you && next.domain === you.domain && next.tone === you.tone) || (!next && !you)) return;
    you = next;
    offer();
    if (live()) weave({ keep: true, land: true });
  }
  function find() {
    if (!you || !live()) return;
    if (view.sector || (view.show !== "all" && view.show !== you.tone)) { view = { show: "all", sector: "" }; controls(); weave({}); }
    var a = cloth.querySelector(".fb-you");
    if (!a) return;
    var s = a.getBoundingClientRect();
    window.scrollTo({ top: window.pageYOffset + s.top - (window.innerHeight - s.height) / 2, behavior: reduced() ? "auto" : "smooth" });
    a.focus({ preventScroll: true });
    a.classList.remove("fb-land"); void a.offsetWidth; a.classList.add("fb-land");
  }

  /* ── the label of a name: its state, grade, sector and the date of its check, in words ── */
  function hideTip() {
    tip.hidden = true;
    tipFor = null;
    if (caught) { caught.classList.remove("fb-held"); caught = null; }
  }
  function showTip(a, more) {
    var text = a.getAttribute("data-tip");
    if (!text) { hideTip(); return; }
    tipFor = a;
    tip.textContent = text + (more || "");
    tip.hidden = false;
    var box = weaveBox.getBoundingClientRect(), s = a.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
    var x = Math.max(8, Math.min(box.width - w - 8, s.left - box.left + s.width / 2 - w / 2));
    var y = (s.top - h - 10 < 4 ? s.bottom + 10 : s.top - h - 10) - box.top;
    tip.style.transform = "translate3d(" + Math.round(x) + "px," + Math.round(y) + "px,0)";
  }
  function nameAt(e) { return e.target && e.target.closest ? e.target.closest(".fb-st") : null; }

  weaveBox.addEventListener("pointerenter", function (e) { if (e.pointerType === "mouse") { holds.hover = true; sync(); } });
  weaveBox.addEventListener("pointerleave", function (e) { if (e.pointerType === "mouse") { holds.hover = false; hideTip(); sync(); } });
  cloth.addEventListener("pointerout", function (e) { var a = nameAt(e); if (a && e.pointerType === "mouse" && !a.contains(e.relatedTarget)) hideTip(); });
  cloth.addEventListener("focusin", function (e) {
    var a = nameAt(e);
    holds.focus = true; sync();
    /* A name reached by keyboard comes to the reader; one that was pressed stays under the pointer. */
    if (a && !pressed) { reveal(a); showTip(a); }
  });
  cloth.addEventListener("focusout", function (e) { if (!cloth.contains(e.relatedTarget)) { holds.focus = false; if (pointer !== "touch") hideTip(); sync(); } });
  cloth.addEventListener("keydown", function () { pointer = "key"; });
  document.addEventListener("keydown", function () { pressed = false; }, true);
  /* A row can be pulled along by hand: the thread follows the pointer or the finger. */
  cloth.addEventListener("pointerdown", function (e) {
    var r = rowOf(e.target);
    pressed = true;
    pointer = e.pointerType;
    if (e.pointerType !== "mouse") { clearTimeout(touchTimer); holds.touch = true; sync(); }
    if (e.button || !r || !r.anim) return;
    drag = { r: r, x: e.clientX, id: e.pointerId, moved: false };
  });
  cloth.addEventListener("pointermove", function (e) {
    var a;
    if (drag && e.pointerId === drag.id) {
      var dx = e.clientX - drag.x;
      if (!drag.moved) {
        if (Math.abs(dx) < 6) return;
        drag.moved = true; holds.drag = true; sync(true);
        cloth.classList.add("fb-drag");
        hideTip();
        try { cloth.setPointerCapture(e.pointerId); } catch (x) { /* the pointer is already gone */ }
      }
      shift(drag.r, dx);
      drag.x = e.clientX;
      return;
    }
    /* The label follows a pointer that moves, not a page that scrolls under a resting one. */
    if (e.pointerType !== "mouse") return;
    a = nameAt(e);
    if (a && a !== tipFor) showTip(a);
  });
  function drop(e) {
    /* A mouse gives focus as it goes down; a finger, a moment after it lifts. */
    if (e.pointerType === "mouse") pressed = false; else setTimeout(function () { pressed = false; }, 350);
    if (e.pointerType !== "mouse") { clearTimeout(touchTimer); touchTimer = setTimeout(function () { holds.touch = false; hideTip(); sync(); }, TOUCH_MS); }
    if (!drag || e.pointerId !== drag.id) return;
    if (drag.moved) {
      skipClick = true;
      setTimeout(function () { skipClick = false; }, 80);
      cloth.classList.remove("fb-drag");
      holds.drag = false;
      sync();
    }
    drag = null;
  }
  window.addEventListener("pointerup", drop);
  window.addEventListener("pointercancel", drop);
  cloth.addEventListener("click", function (e) {
    var a = nameAt(e);
    if (skipClick) { skipClick = false; e.preventDefault(); e.stopPropagation(); return; }
    /* A finger first catches a moving name, which shows its label; the second tap opens its record. */
    if (a && pointer === "touch" && caught !== a) {
      e.preventDefault();
      hideTip();
      caught = a;
      a.classList.add("fb-held");
      showTip(a, ". Tap again to open.");
    }
  }, true);
  cloth.addEventListener("dragstart", function (e) { e.preventDefault(); });
  /* Focus must not scroll the cloth sideways inside its own box. */
  cloth.addEventListener("scroll", function () { if (cloth.scrollLeft) cloth.scrollLeft = 0; });
  document.addEventListener("pointerdown", function (e) { if (holds.touch && !cloth.contains(e.target)) { clearTimeout(touchTimer); holds.touch = false; hideTip(); sync(); } });
  document.addEventListener("visibilitychange", function () { sync(true); });

  /* The hem is the filter: a part pressed shows only that part, pressed again shows all. */
  hemBox.addEventListener("click", function (e) {
    var b = e.target && e.target.closest ? e.target.closest(".st-part") : null, show = b && b.getAttribute("data-show");
    if (!show || !live()) return;
    view.show = view.show === show ? "all" : show;
    controls();
    reweave();
  });
  sectorBox.addEventListener("change", function () {
    if (!live() || sectorBox.value === view.sector) return;
    view.sector = sectorBox.value;
    reweave();
  });
  holdBtn.addEventListener("click", function () {
    holds.user = !holds.user;
    holdBtn.setAttribute("aria-pressed", String(!!holds.user));
    sync();
  });
  $("st-find").addEventListener("click", find);
  $("st-up").addEventListener("click", function (e) {
    e.preventDefault();
    window.scrollTo({ top: 0, behavior: reduced() ? "auto" : "smooth" });
    var f = $("sp-ask").hidden ? $("sp-again") : askBox;
    if (f) f.focus({ preventScroll: true });
  });
  window.addEventListener("resize", function () {
    clearTimeout(sizeTimer);
    sizeTimer = setTimeout(function () { if (live() && Math.abs((cloth.clientWidth || 0) - lastWidth) > 1) weave({}); }, 160);
  });
  if (quiet) {
    var changed = function () { if (live()) weave({}); };
    if (quiet.addEventListener) quiet.addEventListener("change", changed); else if (quiet.addListener) quiet.addListener(changed);
  }
  if (window.MutationObserver) new MutationObserver(mine).observe(main, { attributes: true, attributeFilter: ["data-state"] });
  mine();

  var saved = kept();
  if (saved) { paint(saved.ready, saved.not); return; }
  if (!window.fetch || !window.AbortController) { plain("error", "The board can\u2019t be read in this browser. The check above still works."); return; }
  say.textContent = "Reading the lists.";
  Promise.all([read("/api/public/checked-safe?order=popular&hide_infra=1&limit=" + LIMIT), read("/api/public/not-ready?order=popular&hide_infra=1&limit=" + LIMIT)])
    .then(function (got) { return [keep(got[0]), keep(got[1])]; }, function () { return null; })
    .then(function (got) {
      if (!got) { plain("error", "The board can\u2019t be read right now. The check above still works."); return; }
      remember(got[0], got[1]);
      paint(got[0], got[1]);
    });
})();
