/* /simple: one box, one answer, one button. Reads GET /api/public/grade/<domain>, the same check as
 * the rest of Morrow, and turns it into yes, not yet, or can't tell. The address keeps the domain
 * (?d=), so an answer can be shared and Back works. Same origin only; text is set, never HTML.
 * /start (start.html) has the same elements and loads this file too, so the address it keeps is
 * the page it is on. */
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  var main = $("main"), ask = $("sp-ask"), input = $("sp-d"), go = $("sp-go"), note = $("sp-note"), ans = $("sp-ans");
  var QUIET = note.textContent, run = 0, HERE = location.pathname;

  /* "https://www.Example.com/shop?x" -> "www.example.com"; "" when it is not a website name. */
  function domainOf(text) {
    var t = String(text || "").trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[\/?#\s]/)[0];
    t = t.slice(t.lastIndexOf("@") + 1).replace(/:\d+$/, "").replace(/\.+$/, "");
    try { t = new URL("https://" + t).hostname; } catch (e) { return ""; }
    return /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(t) ? t : "";
  }
  function state(s, message, bad) {
    main.setAttribute("data-state", s);
    if (bad) main.setAttribute("data-bad", "1"); else main.removeAttribute("data-bad");
    input.setAttribute("aria-invalid", bad ? "true" : "false");
    input.readOnly = go.disabled = s === "busy";
    go.textContent = s === "busy" ? "Checking" : "Check";
    note.textContent = message || QUIET;
    ask.hidden = s === "answer";
    ans.hidden = s !== "answer";
  }
  function answer(d, r) {
    var kx = r.key_exchange || {}, ex = r.exposure || {}, ca = r.ca_p256 || {}, a, word, why, act, href = "/" + encodeURIComponent(d), also = "";
    if (kx.post_quantum) {
      a = "yes"; word = "Yes.";
      why = "Up-to-date browsers reach it with post-quantum encryption. Someone recording that traffic today shouldn't be able to read it with a future quantum computer.";
      if (r.grade && r.grade.charAt(0) !== "A") also = "Morrow found something else to improve. It's in the details.";
      act = "See the details";
    } else if (ex.recorded_traffic_at_risk) {
      a = "no"; word = "Not yet.";
      why = "Someone can record its traffic today and read it once a large quantum computer exists" +
        (ex.decrypt_year_low && ex.decrypt_year_high ? ", which experts expect around " + ex.decrypt_year_low + " to " + ex.decrypt_year_high : "") + ".";
      act = "See how to fix it"; href += "#make-safe";
    } else {
      a = "unsure"; word = "Can't tell.";
      why = "Morrow reached the site but couldn't see which encryption it uses.";
      act = "See what Morrow found";
    }
    if (ca.affected && ca.headline) also = ca.headline;
    ans.setAttribute("data-a", a);
    $("sp-site").textContent = "Is " + d + " safe from quantum computers?";
    $("sp-word").textContent = word;
    $("sp-why").textContent = why;
    $("sp-also").textContent = also; $("sp-also").hidden = !also;
    $("sp-act").textContent = act; $("sp-act").setAttribute("href", href);
    document.title = d + ": " + word.replace(".", "") + " | Morrow";
    state("answer");
    ans.classList.remove("sp-in"); void ans.offsetWidth; ans.classList.add("sp-in");
    $("sp-word").focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
  function problem(status, body, d) {
    if (status === 429) return "Too many checks from here just now. Wait a minute, then try again.";
    if (body && body.error === "unresolvable") return "There's no website at " + d + ". Check the spelling.";
    return (body && typeof body.detail === "string" && body.detail) || "Morrow couldn't reach " + d + ". Try again in a moment.";
  }
  function check(text, push) {
    var d = domainOf(text), mine = ++run;
    if (!d) { state("ask", "Type a website address, like example.com.", true); input.focus(); return; }
    input.value = d;
    if (push) history.pushState(null, "", HERE + "?d=" + encodeURIComponent(d));
    state("busy", "Checking " + d + ". This usually takes a few seconds.");
    var stop = new AbortController(), timer = setTimeout(function () { stop.abort(); }, 60000), status = 0;
    fetch("/api/public/grade/" + encodeURIComponent(d), { signal: stop.signal, headers: { Accept: "application/json" } })
      .then(function (res) { status = res.status; return res.json().catch(function () { return null; }); })
      .then(function (body) {
        if (mine !== run) return;
        if (status === 200 && body && body.key_exchange) answer(d, body);
        else { state("ask", problem(status, body, d), true); input.focus(); }
      })
      .catch(function () { if (mine === run) { state("ask", problem(0, null, d), true); input.focus(); } })
      .then(function () { clearTimeout(timer); });
  }
  function fromAddress() {
    var d = new URLSearchParams(location.search).get("d");
    if (d) { check(d, false); return; }
    run++; input.value = ""; document.title = "Is your website safe from quantum computers? | Morrow"; state("ask");
  }
  ask.addEventListener("submit", function (e) { e.preventDefault(); if (!go.disabled) check(input.value, true); });
  $("sp-again").addEventListener("click", function () { history.pushState(null, "", HERE); fromAddress(); input.focus(); });
  window.addEventListener("popstate", fromAddress);
  fromAddress();
})();
