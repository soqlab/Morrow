/*
 * Web, mail and DNS (services/domain_check.py, GET /api/public/domain/<domain>).
 *
 *   MorrowDomain.html(domain)           the frame, before anything is asked
 *   MorrowDomain.mount(box, domain, o)  wire it; o.auto runs the check straight away (the /<domain>
 *                                       page, like the grade above it)
 *   <div class="dc" data-morrow-domain="example.com">   mounted on its own (the /r pages): shows the
 *                                       server-rendered stored answer, and the button runs the check
 *
 * Three rows, each with a plain verdict, one thing to do and what Morrow saw. The markup is the
 * server's (services/domain_check_page.py), so the page reads the same with or without this script.
 * Same origin only; no inline script or style; no storage. A row that changes is lit once, and not
 * under prefers-reduced-motion.
 */
(function () {
  "use strict";

  var memo = {};   /* the last answer per domain in this page view, so a repaint of the page does not ask again */
  var ROWS = [["web", "Web"], ["mail", "Mail"], ["dns", "DNS"]];
  var LEDE = "The whole domain, not only its website: the website's connection, what other mail servers get when they deliver to it, and how its DNS is signed.";

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function enc(v) { return encodeURIComponent(String(v || "")); }
  function reduced() {
    try { return window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; }
  }
  function stamp(r) {
    if (!r) return "Not checked yet. Running it reads the domain's DNS and grades its website and mail servers.";
    return "Checked " + String(r.checked_at || "").slice(0, 16).replace("T", " ") + " UTC" + (r.cached ? ", the stored answer" : "") + ".";
  }

  function getJSON(url, fresh) {
    var ctl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = ctl ? setTimeout(function () { ctl.abort(); }, 90000) : null;
    return fetch(url, { credentials: "omit", cache: fresh ? "no-store" : "default", headers: { Accept: "application/json" }, signal: ctl ? ctl.signal : undefined })
      .then(function (r) {
        return r.text().then(function (t) {
          var b = null; try { b = t ? JSON.parse(t) : null; } catch (e) { b = null; }
          if (!r.ok) {
            var err = new Error((b && b.detail) || ("The server answered " + r.status + "."));
            err.retryAfter = +(r.headers.get("Retry-After") || 0);
            throw err;
          }
          return b;
        });
      })
      .catch(function (e) {
        if (e && e.name === "AbortError") throw new Error("The check took longer than a minute and a half. Try again.");
        throw e;
      })
      .finally(function () { if (timer) clearTimeout(timer); });
  }

  function row(key, label, x) {
    if (!x) return '<li class="dc-row" data-row="' + key + '" data-tone="none"><div class="dc-head"><span class="dc-k">' + label + '</span><span class="dc-label">Not checked yet</span></div></li>';
    var link = x.href ? ' <a href="' + esc(x.href) + '">' + esc(x.link || "Show me how") + "</a>" : "";
    var facts = (x.facts || []).map(function (f) { return "<dt>" + esc(f[0]) + "</dt><dd>" + esc(f[1]) + "</dd>"; }).join("");
    return '<li class="dc-row" data-row="' + key + '" data-tone="' + esc(x.tone || "unknown") + '">' +
      '<div class="dc-head"><span class="dc-k">' + label + '</span><span class="dc-label">' + esc(x.label || "") + "</span></div>" +
      '<p class="dc-say">' + esc(x.headline || "") + "</p>" +
      '<p class="dc-do"><span class="dc-do-k">What to do:</span> ' + esc(x.todo || "") + link + "</p>" +
      (facts ? '<details class="dc-more"><summary>What Morrow saw</summary><dl class="dc-facts">' + facts + "</dl></details>" : "") + "</li>";
  }
  function rowsHtml(r) {
    var rows = (r && r.rows) || {};
    return '<ul class="dc-rows">' + ROWS.map(function (p) { return row(p[0], p[1], rows[p[0]]); }).join("") + "</ul>";
  }

  function html(domain) {
    return '<div class="dc" data-dc-js="1"><p class="dc-lede">' + esc(LEDE) + '</p><div class="dc-body">' + rowsHtml(null) + "</div>" +
      '<div class="dc-act"><button type="button" class="i-btn dc-go" hidden>Check web, mail and DNS</button>' +
      '<span class="dc-fine dc-say" role="status" aria-live="polite">' + esc(stamp(null)) + "</span></div></div>";
  }

  function mount(box, domain, opts) {
    if (!box || box.getAttribute("data-dc-mounted")) return;
    var dc = box.classList.contains("dc") ? box : box.querySelector(".dc");
    if (!dc) return;
    box.setAttribute("data-dc-mounted", "1");
    var body = dc.querySelector(".dc-body"), btn = dc.querySelector(".dc-go"), say = dc.querySelector(".dc-say");
    var last = null, busy = false;
    var had = dc.getAttribute("data-dc-stored") === "1";
    function paint(r, fresh) {
      var before = {};
      Array.prototype.forEach.call(body.querySelectorAll(".dc-row"), function (li) { before[li.getAttribute("data-row")] = li.getAttribute("data-tone") + "|" + (li.querySelector(".dc-label") || {}).textContent; });
      var open = {};
      Array.prototype.forEach.call(body.querySelectorAll(".dc-row"), function (li) { var d = li.querySelector("details"); if (d && d.open) open[li.getAttribute("data-row")] = true; });
      body.innerHTML = rowsHtml(r);
      Array.prototype.forEach.call(body.querySelectorAll(".dc-row"), function (li) {
        var k = li.getAttribute("data-row");
        if (open[k]) { var d = li.querySelector("details"); if (d) d.open = true; }
        var now = li.getAttribute("data-tone") + "|" + (li.querySelector(".dc-label") || {}).textContent;
        if (fresh && before[k] && before[k] !== now && !reduced()) { li.classList.remove("dc-lit"); void li.offsetWidth; li.classList.add("dc-lit"); }
      });
      say.textContent = stamp(r);
      btn.textContent = "Re-check";
    }
    function run(fresh) {
      if (busy) return;
      busy = true;
      btn.setAttribute("aria-busy", "true"); btn.disabled = true;
      say.textContent = "Checking " + domain + ": its DNS, its website and its mail servers. Up to half a minute.";
      getJSON("/api/public/domain/" + enc(domain) + (fresh ? "?fresh=1" : ""), fresh)
        .then(function (r) { last = r; memo[domain] = r; paint(r, true); })
        .catch(function (e) { say.textContent = e.message + (e.retryAfter ? " Try again in " + e.retryAfter + " s." : ""); })
        .finally(function () { busy = false; btn.removeAttribute("aria-busy"); btn.disabled = false; });
    }
    btn.hidden = false;
    btn.addEventListener("click", function () { run(had || !!last); });
    if (memo[domain]) { last = memo[domain]; paint(last, false); }
    else if (opts && opts.auto) run(false);
  }

  function auto() {
    Array.prototype.forEach.call(document.querySelectorAll(".dc[data-morrow-domain]"), function (el) {
      mount(el, el.getAttribute("data-morrow-domain"), { auto: false });
    });
  }

  window.MorrowDomain = { html: html, mount: mount };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", auto);
  else auto();
})();
