/* /march-2027: the countdown to 00:00 UTC on 15 March 2027, and one box that checks a site against
 * that deadline. The answer is the ca_p256 block of GET /api/public/grade/<domain>, the same check as
 * the rest of Morrow (services/ca_p256.py), drawn with the same banner (chain-deadline.js). Nothing
 * is decided here: affected, not affected or couldn't tell is what the server said. When the server
 * has checks switched off (503 "disabled") the page says so, and shows a stored answer only if there
 * is one, with its date. The address keeps the domain (?d=), so an answer can be shared and Back
 * works. Same origin only.
 */
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  var DEADLINE = Date.UTC(2027, 2, 15, 0, 0, 0), DAY = "00:00 UTC on 15 March 2027";
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var TITLE = document.title;
  var main = $("main"), ask = $("mr-ask"), input = $("mr-d"), go = $("mr-go"), note = $("mr-note"), ans = $("mr-ans");
  var count = $("mr-count"), fresh = $("mr-fresh");
  var QUIET = note.textContent, run = 0, shown = "", timer = 0;

  /* ── The countdown: whole days, hours and minutes, recomputed from the clock once a minute. ── */
  function unit(n, one, many) {
    var s = document.createElement("span"), b = document.createElement("b");
    s.className = "mr-u";
    b.textContent = String(n);
    s.appendChild(b);
    s.appendChild(document.createTextNode(" " + (n === 1 ? one : many)));
    return s;
  }
  function tick() {
    var gap = DEADLINE - Date.now(), past = gap <= 0, minutes = Math.floor(Math.abs(gap) / 60000);
    var until = document.createElement("span");
    until.className = "mr-until";
    until.textContent = (past ? "since " : "until ") + DAY;
    count.textContent = "";
    count.appendChild(unit(Math.floor(minutes / 1440), "day", "days"));
    count.appendChild(unit(Math.floor(minutes % 1440 / 60), "hour", "hours"));
    count.appendChild(unit(minutes % 60, "minute", "minutes"));
    count.appendChild(until);
    count.setAttribute("data-past", past ? "1" : "0");
    clearTimeout(timer);
    timer = setTimeout(tick, 60000 - Date.now() % 60000 + 250);
  }

  /* ── The check ── */
  /* "https://www.Example.com/shop?x" -> "www.example.com"; "" when it is not a website name. */
  function domainOf(text) {
    var t = String(text || "").trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[\/?#\s]/)[0];
    t = t.slice(t.lastIndexOf("@") + 1).replace(/:\d+$/, "").replace(/\.+$/, "");
    try { t = new URL("https://" + t).hostname; } catch (e) { return ""; }
    return /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(t) ? t : "";
  }
  function when(iso) {
    var t = new Date(String(iso || ""));
    if (isNaN(t.getTime())) return String(iso || "an earlier day");
    function two(n) { return (n < 10 ? "0" : "") + n; }
    return t.getUTCDate() + " " + MONTHS[t.getUTCMonth()] + " " + t.getUTCFullYear() + ", " + two(t.getUTCHours()) + ":" + two(t.getUTCMinutes()) + " UTC";
  }
  /* tone: "" quiet, "bad" a problem with what was typed or the check, "off" checks are switched off. */
  function state(s, message, tone) {
    main.setAttribute("data-state", s);
    if (tone === "bad") main.setAttribute("data-bad", "1"); else main.removeAttribute("data-bad");
    if (tone === "off") main.setAttribute("data-off", "1"); else main.removeAttribute("data-off");
    input.setAttribute("aria-invalid", tone === "bad" ? "true" : "false");
    input.readOnly = go.disabled = fresh.disabled = s === "busy";
    go.textContent = s === "busy" ? "Checking" : "Check";
    note.textContent = message || QUIET;
  }
  function hideAnswer() { ans.hidden = true; shown = ""; document.title = TITLE; }
  function answer(d, r, stored) {
    var ca = (r && r.ca_p256) || null, a, word, act, why = [], href = "/" + encodeURIComponent(d), at = when(r.scanned_at);
    // A stored answer is named as one before anything else is said about the site.
    if (stored) why.push("Live checks are switched off on this server. This is the answer Morrow stored on " + at + ", not a new check.");
    if (ca && ca.affected === true) {
      a = "affected"; word = "Affected."; act = "See the fix for your host"; href += "#make-safe";
    } else if (ca && ca.affected === false) {
      a = "clear"; word = "Not affected."; act = "See the full check";
    } else {
      a = "unsure"; word = "Couldn't tell."; act = "Open the full check"; href += "#march-2027";
      if (!ca || !ca.headline) why.push(stored ? "It has no reading of the site's certificate chain." : "This check did not read the site's certificate chain, so Morrow can't say either way.");
    }
    var banner = window.MorrowChain ? window.MorrowChain.html(r, { domain: d, guide: false }) : "";
    if (!banner && ca && ca.headline) why.push(String(ca.headline));
    ans.setAttribute("data-a", a);
    if (ca && ca.broken) ans.setAttribute("data-broken", "1"); else ans.removeAttribute("data-broken");
    $("mr-site").textContent = d + " and the 15 March 2027 deadline";
    $("mr-word").textContent = word;
    $("mr-why").textContent = why.join(" "); $("mr-why").hidden = !why.length;
    $("mr-chain").innerHTML = banner; // chain-deadline.js escapes every value it places
    $("mr-when").hidden = !!stored;
    $("mr-when").textContent = stored ? ""
      : (ca && ca.chain && ca.chain.checked ? "Read from the certificates this site sent on " : "Morrow checked this site on ") + at + "." + (r.cached ? " This answer is from an earlier check; Re-check now reads the chain again." : "");
    $("mr-act").textContent = act; $("mr-act").setAttribute("href", href);
    fresh.hidden = !!stored;
    document.title = d + ": " + word.replace(".", "") + " | Chrome's 15 March 2027 deadline | Morrow";
    shown = d;
    state("answer");
    ans.hidden = false;
    ans.classList.remove("mr-in"); void ans.offsetWidth; ans.classList.add("mr-in");
    // The answer goes to the top of the window, under the header; focus follows so a screen reader hears it.
    ans.scrollIntoView({ block: "start" });
    $("mr-word").focus({ preventScroll: true });
  }
  function problem(status, body, d) {
    if (status === 429) return (body && typeof body.detail === "string" && body.detail) || "Too many checks from here just now. Wait a minute, then try again.";
    if (body && body.error === "unresolvable") return "There's no website at " + d + ". Check the spelling.";
    return (body && typeof body.detail === "string" && body.detail) || "Morrow couldn't reach " + d + ". Try again in a moment.";
  }
  function get(d, query) {
    var stop = new AbortController(), wait = setTimeout(function () { stop.abort(); }, 60000), status = 0;
    return fetch("/api/public/grade/" + encodeURIComponent(d) + query, { signal: stop.signal, headers: { Accept: "application/json" } })
      .then(function (res) { status = res.status; return res.json().catch(function () { return null; }); })
      .then(function (body) { clearTimeout(wait); return { status: status, body: body }; }, function (e) { clearTimeout(wait); throw e; });
  }
  function check(text, push, again) {
    var d = domainOf(text), mine = ++run;
    if (!d) { hideAnswer(); state("ask", "Type a website address, like example.com.", "bad"); input.focus(); return; }
    input.value = d;
    if (shown !== d) hideAnswer();
    if (push) history.pushState(null, "", "/march-2027?d=" + encodeURIComponent(d));
    state("busy", "Checking " + d + ". This usually takes a few seconds.");
    function fail(message, tone) {
      if (mine !== run) return;
      // A re-check that was refused leaves the answer already on screen: it is still that site's answer.
      state(shown === d ? "answer" : "ask", message, tone || "bad");
      if (shown !== d) input.focus();
    }
    get(d, again ? "?fresh=1" : "").then(function (res) {
      if (mine !== run) return null;
      if (res.status === 200 && res.body && res.body.domain) return answer(d, res.body, false);
      if (res.status !== 503 || !res.body || res.body.error !== "disabled") return fail(problem(res.status, res.body, d));
      // Checks are switched off here. A stored answer, if there is one, is shown as exactly that.
      return get(d, "?stored=1").then(function (old) {
        if (mine !== run) return;
        if (old.status === 200 && old.body && old.body.domain) answer(d, old.body, true);
        else { hideAnswer(); fail("Live checks are switched off on this server, so " + d + " was not checked, and Morrow has no stored answer for it. What changes, who is affected and what to do are below.", "off"); }
      });
    }).catch(function () { fail(problem(0, null, d)); });
  }
  function fromAddress() {
    var d = new URLSearchParams(location.search).get("d");
    if (d) { check(d, false, false); return; }
    run++; input.value = ""; hideAnswer(); state("ask");
  }
  ask.addEventListener("submit", function (e) { e.preventDefault(); if (!go.disabled) check(input.value, true, false); });
  fresh.addEventListener("click", function () { if (shown) check(shown, false, true); });
  $("mr-again").addEventListener("click", function () { history.pushState(null, "", "/march-2027"); fromAddress(); input.focus(); });
  window.addEventListener("popstate", fromAddress);
  tick();
  fromAddress();
})();
