/* The March 2027 certificate deadline, drawn from a grade's ca_p256 block (services/ca_p256.py via
 * GET /api/public/grade/<domain>). window.MorrowChain.html(result, {compact, domain}) returns the
 * banner markup (chain-deadline.css), or "" when the grade carries no chain check (an older stored
 * grade: re-checking adds it). The words and dates come from the server; nothing is computed here.
 * The full banner ends with a link to /march-2027, the deadline in plain words; {guide: false}
 * leaves it out (that page itself).
 */
(function () {
  "use strict";
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function day(iso) {
    var m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(iso || ""));
    return m ? (+m[3]) + " " + MONTHS[+m[2] - 1] + " " + m[1] : "";
  }
  function html(r, opts) {
    var c = (r && r.ca_p256) || null;
    opts = opts || {};
    if (!c || !c.headline) return "";
    var state = String(c.state || "unknown");
    var attrs = ' data-state="' + esc(state) + '" data-sev="' + esc(c.severity || "info") + '"' + (c.broken ? ' data-broken="1"' : "");
    var d = opts.domain ? encodeURIComponent(opts.domain) : "";
    if (opts.compact) {
      return '<div class="cd cd-compact"' + attrs + '><p class="cd-h">' + esc(c.headline) + "</p>" +
        (c.affected && d ? '<p class="cd-fine"><a href="/' + d + '#march-2027">What it means and what to ask your provider</a></p>' : "") + "</div>";
    }
    var dates = (c.deadlines || []).map(function (x) {
      return '<li><span class="cd-date">' + esc(day(x.date)) + "</span><span>" + esc(x.text) + ' <a href="' + esc(x.source_url) + '" rel="noopener">source</a></span></li>';
    }).join("");
    var chain = ((c.chain || {}).cas || []).map(function (x) {
      return '<li data-p256="' + (x.p256 ? "1" : "0") + '">' + esc(x.role) + ": " + esc(x.subject) + " &middot; " + esc(x.key) + "</li>";
    }).join("");
    var sources = (c.sources || []).map(function (s) { return '<a href="' + esc(s.url) + '" rel="noopener">' + esc(s.who) + "</a>"; }).join(", ");
    return '<section class="cd" id="march-2027"' + attrs + ' aria-labelledby="cd-h">' +
      '<p class="cd-k">Certificate chain &middot; the March 2027 deadline</p>' +
      '<p class="cd-h" id="cd-h">' + esc(c.headline) + "</p>" +
      (dates ? '<ul class="cd-dates">' + dates + "</ul>" : "") +
      (c.detail ? '<p class="cd-t">' + esc(c.detail) + "</p>" : "") +
      (c.fix ? '<p class="cd-t"><b>What to do:</b> ' + esc(c.fix) + "</p>" : "") +
      (chain ? '<details><summary>The chain Morrow read</summary><ul class="cd-chain">' + chain + "</ul></details>" : "") +
      '<p class="cd-fine">' + esc(c.leaf_note || "") + (sources ? " Sources, checked " + esc(day(c.checked)) + ": " + sources + "." : "") +
      (c.board_url ? ' <a href="' + esc(c.board_url) + '">Every dated change on the threat board</a>.' : "") +
      (opts.guide === false ? "" : ' <a href="/march-2027">The deadline in plain words</a>.') + "</p>" +
      "</section>";
  }
  window.MorrowChain = { html: html };
})();
