/* /start: the board under the question (the question and its answer are simple.js, unchanged).
 * Reads two public lists, the same ones the front page reads: GET /api/public/checked-safe (well-known
 * sites whose newest check graded A or B) and GET /api/public/not-ready (the ones graded lower), each
 * best-known first, a popularity order and never a ranking by grade. The large number is the share of
 * those two lists that is ready, from their own counts, so it describes exactly the names under it.
 * Every name and number comes from those answers; when they are empty or cannot be read the board
 * says so in one line and shows nothing else. The number counts up once, when it is scrolled to, and
 * is simply there under prefers-reduced-motion. Same origin only; text is set, never HTML. */
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  var board = $("board");
  if (!board) return;
  var SHOW = 8, COUNT_MS = 900;
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var REDUCED = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var MOVES = !REDUCED && !!window.IntersectionObserver && !!window.requestAnimationFrame;
  var say = $("st-say");

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function num(n) { return Number(n).toLocaleString("en-GB"); }
  function day(iso) {
    var d = new Date(iso);
    return !iso || isNaN(d) ? "" : d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear();
  }
  /* One decimal, and never rounded to all or none while a site is on the other list. */
  function pct(share) {
    var v = Math.round(share * 1000) / 10;
    if (v === 100 && share < 1) v = 99.9;
    if (v === 0 && share > 0) v = 0.1;
    return { v: v, dec: v % 1 ? 1 : 0 };
  }
  function size(list) { return Math.max(Number(list.count) || 0, list.entries.length); }

  function read(url) {
    var stop = new AbortController(), timer = setTimeout(function () { stop.abort(); }, 20000);
    var done = function () { clearTimeout(timer); };
    return fetch(url, { signal: stop.signal, headers: { Accept: "application/json" } })
      .then(function (res) { if (!res.ok) throw new Error("HTTP " + res.status); return res.json(); })
      .then(function (body) {
        done();
        if (!body || !Array.isArray(body.entries)) throw new Error("not a list");
        return body;
      }, function (e) { done(); throw e; });
  }

  /* No names, or no answer: one plain line, and nothing that looks like data. */
  function plain(state, text) {
    board.setAttribute("data-state", state);
    ["st-share", "st-bar", "st-cols", "st-method"].forEach(function (id) { $(id).hidden = true; });
    say.textContent = text;
  }

  function row(e) {
    var li = el("li", "st-row"), a = el("a"), when = day(e.checked_at);
    a.setAttribute("href", "/r/" + encodeURIComponent(e.domain));
    a.appendChild(el("span", "st-name", e.domain));
    if (when) {
      var t = el("time", "st-when");
      t.setAttribute("datetime", String(e.checked_at));
      t.appendChild(el("span", "sr-only", "checked "));
      t.appendChild(document.createTextNode(when));
      a.appendChild(t);
    }
    li.appendChild(a);
    if (e.reply && e.reply.text) {
      li.appendChild(el("p", "st-reply", "Owner\u2019s reply" + (day(e.reply.at) ? ", " + day(e.reply.at) : "") + ": \u201c" + e.reply.text + "\u201d"));
    }
    return li;
  }
  function column(id, list) {
    var ol = $(id), n = size(list), shown = list.entries.filter(function (e) { return e && e.domain; }).slice(0, SHOW);
    ol.textContent = "";
    $(id + "-n").textContent = num(n);
    shown.forEach(function (e) { ol.appendChild(row(e)); });
    if (!shown.length) ol.appendChild(el("li", "st-none", n ? "No names to show here." : "None yet."));
  }

  /* The share, counted up once from zero; the bar's first part takes its width with it. */
  function showShare(share) {
    var p = pct(share), box = $("st-num"), digits = document.createTextNode(""), bar = $("st-bar-yes");
    var width = function () { bar.style.width = (Math.max(0, Math.min(1, share)) * 100).toFixed(2) + "%"; };
    box.textContent = "";
    box.appendChild(digits);
    box.appendChild(el("small", "", "%"));
    $("st-num-sr").textContent = p.v.toFixed(p.dec) + " percent";
    if (!MOVES) { digits.nodeValue = p.v.toFixed(p.dec); width(); return; }
    digits.nodeValue = (0).toFixed(p.dec);
    var io = new IntersectionObserver(function (entries) {
      if (!entries.some(function (en) { return en.isIntersecting; })) return;
      io.disconnect();
      width();
      var t0 = null;
      requestAnimationFrame(function step(t) {
        if (t0 == null) t0 = t;
        var k = Math.min(1, (t - t0) / COUNT_MS), e = 1 - Math.pow(1 - k, 3);
        digits.nodeValue = (k < 1 ? p.v * e : p.v).toFixed(p.dec);
        if (k < 1) requestAnimationFrame(step);
      });
    }, { threshold: 0.5 });
    io.observe($("st-share"));
  }
  /* Each list's names arrive once, when that list is scrolled to. */
  function reveal() {
    if (!MOVES) return;
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        io.unobserve(en.target);
        en.target.classList.remove("st-wait");
        en.target.classList.add("st-in");
      });
    }, { threshold: 0.12 });
    Array.prototype.forEach.call(board.querySelectorAll(".st-col"), function (col) { col.classList.add("st-wait"); io.observe(col); });
  }

  function paint(ready, not) {
    var nReady = size(ready), nNot = size(not), total = nReady + nNot;
    if (!total) { plain("none", "No well-known site has been checked on this server yet, so there is nobody to name here."); return; }
    var share = nReady / total, p = pct(share), rest = Math.round((100 - p.v) * 10) / 10;
    column("st-ready", ready);
    column("st-not", not);
    say.textContent = "are ready for quantum computers: " + num(nReady) + " of " + num(total) + ".";
    $("st-bar").setAttribute("aria-label", p.v.toFixed(p.dec) + "% ready, " + rest.toFixed(p.dec) + "% not yet");
    ["st-share", "st-bar", "st-cols", "st-method"].forEach(function (id) { $(id).hidden = false; });
    board.setAttribute("data-state", "ready");
    $("st-down").hidden = false;
    showShare(share);
    reveal();
  }

  function go(target, focus) {
    return function (e) {
      e.preventDefault();
      var behavior = REDUCED ? "auto" : "smooth";
      if (target) target.scrollIntoView({ behavior: behavior, block: "start" });
      else window.scrollTo({ top: 0, behavior: behavior });
      var f = focus();
      if (f) f.focus({ preventScroll: true });
    };
  }
  $("st-down").addEventListener("click", go(board, function () { return $("st-h"); }));
  $("st-up").addEventListener("click", go(null, function () { return $("sp-ask").hidden ? $("sp-again") : $("sp-d"); }));

  if (!window.fetch || !window.AbortController) { plain("error", "The board can\u2019t be read in this browser. The check above still works."); return; }
  say.textContent = "Reading the board.";
  Promise.all([read("/api/public/checked-safe?order=popular&hide_infra=1&limit=" + SHOW), read("/api/public/not-ready?order=popular&hide_infra=1&limit=" + SHOW)])
    .then(function (lists) { paint(lists[0], lists[1]); })
    .catch(function () { plain("error", "The board can\u2019t be read right now. The check above still works."); });
})();
