// /start in a real browser: the first screen holds the question, which answers as /simple does, and
// the fabric under it, down to a small phone; the fabric is woven from the two lists and from nothing
// else, each name once, as text, linked to its record; the two parts of the hem and the sectors weave
// it again from what was already read, with no further request; the rows drift only while they are on
// the screen and nobody is reading them, and not at all under reduced motion; a checked site is woven
// in as one marked stitch, and "can't tell" adds none; empty and unreadable lists say so in one line.
// A desktop and a phone, no script errors, nothing requested from another origin. Every answer is stubbed.
const { chromium } = require("../.tools/video/node_modules/playwright");
const assert = require("node:assert/strict");
const base = (process.env.MORROW_E2E_BASE_URL || "http://127.0.0.1:8001").replace(/\/$/, "");
const shots = process.env.MORROW_SHOTS || "";
const exposure = { recorded_traffic_at_risk: true, decrypt_year_low: 2035, decrypt_year_high: 2040 };
const ANSWERS = {
  "risk.example": { grade: "C", key_exchange: { post_quantum: false }, exposure },
  "safe.example": { grade: "A", key_exchange: { post_quantum: true }, exposure: { recorded_traffic_at_risk: false } },
  "unseen.example": { grade: "F", key_exchange: { post_quantum: false, observed: false }, exposure: {} },
};
const WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett", "kilo", "lima", "mike",
  "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu"];
const SECTORS = [["bank", "Banks & payments"], ["news", "News & media"], ["other", "Other popular sites"]];
const OLD = "2026-12-10T09:30:00Z", FRESH = new Date(Date.now() - 90 * 1000).toISOString();
const site = (domain, i, more) => {
  const s = SECTORS[i % 5 === 0 ? 0 : i % 5 === 1 ? 1 : 2];
  return { domain, sector: s[0], sector_name: s[1], grade: "B", checked_at: i % 4 === 0 ? FRESH : OLD, key_exchange: "X25519MLKEM768", ...more };
};
const name = (i) => WORDS[i % 26] + (i < 26 ? "" : "-" + Math.floor(i / 26));
const READY = Array.from({ length: 60 }, (_, i) => site(`${name(i)}.example`, i, { post_quantum: true }));
const NOT_YET = Array.from({ length: 36 }, (_, i) => site(`not-${name(i)}.example`, i, { grade: "C", key_exchange: "x25519", reply: null }));
NOT_YET[1].domain = "a-rather-long-name-of-an-organisation.example";
NOT_YET[2].reply = { text: "<b>We switch in March.</b>", at: "2026-12-23T08:00:00Z" };
NOT_YET[3].domain = "<b>bold</b>.example";
// 400 of 640 ready: the lists' own counts, not the number of rows sent.
const LISTS = {
  full: { ready: { entries: READY, count: 400, sectors: SECTORS }, not: { entries: NOT_YET, count: 240, sectors: SECTORS } },
  empty: { ready: { entries: [], count: 0 }, not: { entries: [], count: 0 } },
};
// The order the fabric must keep: both lists best-known first, mixed in the lists' own proportion.
const MIXED = (() => {
  const out = [], r = READY.length, n = NOT_YET.length;
  for (let i = 0, j = 0; i < r || j < n;) out.push(j >= n || (i < r && (i + 1) * n <= (j + 1) * r) ? READY[i++].domain : NOT_YET[j++].domain);
  return out;
})();
(async () => {
  const browser = await chromium.launch();
  try {
    for (const [view, width, height, colorScheme] of [["desktop-dark", 1280, 800, "dark"], ["phone-light", 360, 740, "light"]]) {
      const reduced = view === "phone-light";
      const context = await browser.newContext({ viewport: { width, height }, colorScheme, reducedMotion: reduced ? "reduce" : "no-preference", hasTouch: reduced });
      const errors = [], foreign = [];
      let asked = 0;
      const open = async (mode, path) => {
        const page = await context.newPage();
        page.on("pageerror", (e) => errors.push(String(e)));
        page.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("data:")) foreign.push(r.url()); });
        await page.route("**/api/public/grade/*", (r) => {
          const body = ANSWERS[decodeURIComponent(r.request().url().split("/").pop())];
          return r.fulfill(body ? { json: body } : { status: 504, json: { error: "unresolvable", detail: "x" } });
        });
        const list = (kind) => (r) => {
          const u = new URL(r.request().url());
          asked++;
          assert.equal(u.searchParams.get("order"), "popular", "the fabric must ask for best-known first");
          assert.equal(u.searchParams.get("limit"), "300");
          assert.equal(u.searchParams.get("hide_infra"), "1");
          assert.equal(u.searchParams.get("sector"), null, "a sector was sent to the server");
          return mode === "down" ? r.fulfill({ status: 404, json: { detail: "Not Found" } }) : r.fulfill({ json: LISTS[mode][kind] });
        };
        await page.route(/\/api\/public\/checked-safe\?/, list("ready"));
        await page.route(/\/api\/public\/not-ready\?/, list("not"));
        await page.goto(`${base}${path || "/start"}`, { waitUntil: "networkidle" });
        return page;
      };
      const fits = async (page, what) => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${view}: ${what} scrolls sideways`);
      const shot = async (page, what, fullPage) => { if (shots) { await page.waitForTimeout(950); await page.screenshot({ path: `${shots}/${view}-${what}.png`, fullPage: !!fullPage }); } };
      const REAL = "#st-cloth .fb-set:not([aria-hidden]) .fb-st";
      const names = (page) => page.locator(`${REAL} .fb-n`).allTextContents();
      const tones = (page) => page.locator(REAL).evaluateAll((els) => Array.from(new Set(els.map((a) => a.getAttribute("data-tone")))).sort().join());
      const drifting = (page) => page.evaluate(() => document.getAnimations().filter((a) => a.playState === "running").length);
      const caption = (page) => page.locator("#st-now").textContent();
      const settled = (page, text) => page.waitForFunction((t) => document.getElementById("st-now").textContent === t && !document.querySelector("#st-cloth.fb-out, #st-cloth .fb-wait"), text);
      // What a visitor sees without scrolling: the box, the button, the share, and whole rows of names.
      const firstScreen = (page) => page.evaluate(() => {
        const inside = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.top >= 0 && r.bottom <= innerHeight && r.left < innerWidth && r.right > 0; };
        const lines = new Set(Array.from(document.querySelectorAll("#st-cloth .fb-st")).filter(inside).map((a) => Math.round(a.getBoundingClientRect().top)));
        return { box: inside(document.getElementById("sp-d")), button: inside(document.getElementById("sp-go")), share: inside(document.getElementById("st-num")), rows: lines.size,
          apart: document.getElementById("sp-go").getBoundingClientRect().bottom < document.getElementById("st-hem").getBoundingClientRect().top, y: scrollY };
      });

      // The first screen: the question, one box, one button, and the fabric: the share and rows of names.
      let page = await open("full");
      assert.equal((await page.request.get(`${base}/start`)).headers()["x-robots-tag"], "noindex");
      assert.equal(await page.locator("input:visible").count(), 1);
      assert.equal(await page.locator(".sp-go:visible").count(), 1, "more than one main button");
      for (const [w, h] of reduced ? [[360, 640], [390, 780], [360, 740]] : [[1366, 768], [1440, 900], [1280, 800]]) {
        await page.setViewportSize({ width: w, height: h });
        await page.waitForTimeout(400);
        const seen = await firstScreen(page);
        assert.ok(seen.box && seen.button && seen.share && seen.apart && seen.y === 0, `${w}x${h}: the question and the share are not both on the first screen: ${JSON.stringify(seen)}`);
        assert.ok(seen.rows >= 3, `${w}x${h}: only ${seen.rows} whole rows of names on the first screen`);
        await fits(page, `${w}x${h}`);
      }
      await page.waitForFunction(() => document.getElementById("st-num").innerText === "62.5%");
      assert.equal(await page.locator("#st-num-sr").textContent(), "Ready: 62.5 percent, 400 of 640 well-known sites.");
      assert.equal(await page.locator("#st-num-not-sr").textContent(), "Not yet: 37.5 percent, 240.");
      assert.equal((await page.locator("#st-ready-n").innerText()) + "/" + (await page.locator("#st-not-n").innerText()), "400 sites/240 sites");
      // The two parts of the hem are as wide as the two counts.
      assert.ok(await page.evaluate(() => { const a = document.getElementById("st-part-ready").offsetWidth, b = document.getElementById("st-part-not").offsetWidth; return Math.abs(a / (a + b) - 0.625) < 0.02; }), `${view}: the hem is not in proportion`);
      assert.match(await page.locator("#st-new").innerText(), FRESH.slice(0, 10) === new Date().toISOString().slice(0, 10) ? /^\u00b7 newest check \d\d:\d\d UTC today$/ : /^\u00b7 newest check \d+ [A-Z][a-z]{2} \d{4}$/);
      assert.equal(await page.locator("#st-new time").getAttribute("datetime"), FRESH);
      await shot(page, "first-screen");

      // The fabric: only the lists' names, each once, in their order, as text, each a link to its record.
      const shown = await names(page);
      assert.ok(shown.length >= 40, `${view}: only ${shown.length} names woven`);
      assert.deepEqual(shown, MIXED.slice(0, shown.length), "the names are not best-known first");
      assert.equal(new Set(shown).size, shown.length, "a name is said twice");
      assert.deepEqual(await page.locator(REAL).evaluateAll((els) => els.map((a) => a.getAttribute("href"))), shown.map((d) => "/r/" + encodeURIComponent(d)));
      assert.ok(shown.includes("<b>bold</b>.example"), "a name was read as markup");
      assert.equal(await page.locator("#st-cloth b, #st-tip b").count(), 0, "markup from a list reached the page");
      assert.equal(await page.locator("#st-cloth [role=listitem]").count(), shown.length);
      const ready = await page.locator(`${REAL}[data-tone="ready"]`).count();
      assert.ok(Math.abs(ready / shown.length - 0.625) < 0.03, `${view}: ${ready} of ${shown.length} woven as ready`);
      const ALL = `Woven here: the ${shown.length} best-known names, ${ready} ready and ${shown.length - ready} not yet, in the lists\u2019 own proportion.`;
      assert.equal(await caption(page), ALL);
      // State, grade, sector and date are in every name's own label, not printed on the cloth; the dot is only on a check from the last day.
      const today = FRESH.slice(8, 10).replace(/^0/, "") + " " + ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][Number(FRESH.slice(5, 7)) - 1] + " " + FRESH.slice(0, 4);
      assert.equal(await page.locator(REAL).nth(0).locator(".sr-only").textContent(), `. Ready, grade B, Banks & payments, checked ${today}, in the last 24 hours`);
      assert.equal(await page.locator(REAL).nth(0).locator(".fb-new").count(), 1);
      assert.equal(await page.locator(REAL).nth(2).locator(".sr-only").textContent(), ". Ready, grade B, News & media, checked 10 Dec 2026");
      assert.equal(await page.locator(REAL).nth(2).locator(".fb-new").count(), 0);
      const printed = (n) => page.locator(REAL).nth(n).evaluate((a) => Array.from(a.children).filter((c) => c.offsetWidth > 1 || c.offsetHeight > 1).map((c) => c.className + ":" + c.textContent));
      assert.deepEqual(await printed(0), ["fb-n:alpha.example", "fb-new:"], "more than the name is printed on a stitch");
      assert.deepEqual(await printed(2), ["fb-n:" + MIXED[2]], "more than the name is printed on a stitch");
      assert.equal(await page.locator(`${REAL}[data-tone="not"]`).nth(2).getAttribute("data-tip"), "Not yet, grade C \u00b7 Other popular sites \u00b7 checked 10 Dec 2026. Owner\u2019s reply, 23 Dec 2026: \u201c<b>We switch in March.</b>\u201d");
      // Every stitch arrives (a timeout here means one stayed invisible).
      await page.waitForFunction(() => !document.querySelector("#st-cloth .fb-wait"));
      await page.waitForTimeout(1600);
      assert.ok(await page.locator(REAL).evaluateAll((els) => els.every((a) => getComputedStyle(a.parentNode).opacity === "1" && getComputedStyle(a.closest(".fb-row, .fb-set")).opacity === "1")), "a name stayed invisible");

      if (reduced) {
        // Reduced motion: nothing moves, there is no second copy, and every name is on the screen.
        assert.equal(await page.locator("#st-cloth.fb-still").count(), 1);
        assert.equal(await page.locator("#st-cloth .fb-set[aria-hidden=true], #st-cloth [tabindex]").count(), 0);
        assert.equal(await page.evaluate(() => document.getAnimations().length), 0, "something moves under reduced motion");
        assert.ok(await page.locator(REAL).evaluateAll((els) => els.every((a) => { const r = a.getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth && r.width > 0; })), "a name is off the screen");
        assert.equal(await page.locator("#st-hold:visible").count(), 0);
        // A finger first catches a name, which shows its label; the second tap opens its record.
        const third = page.locator(REAL).nth(2);
        await third.tap();
        assert.equal(await page.locator("#st-tip").innerText(), "Ready, grade B \u00b7 News & media \u00b7 checked 10 Dec 2026. Tap again to open.");
        assert.equal(new URL(page.url()).pathname, "/start", "the first tap opened the record");
        await third.tap();
        await page.waitForURL(`${base}/r/bravo.example`);
        await page.goBack();
        await page.locator("#st-cloth .fb-st").first().waitFor();
      } else {
        // The rows drift, alternate rows in opposite directions; the copy that makes a row endless is not said or tabbed to.
        const rows = await page.locator("#st-cloth .fb-row").count();
        assert.ok(rows >= 3, `only ${rows} rows`);
        assert.equal(await page.locator("#st-cloth .fb-set[aria-hidden=true] a").count(), shown.length);
        assert.equal(await page.locator("#st-cloth .fb-set[aria-hidden=true] a:not([tabindex='-1']), #st-cloth .fb-set[aria-hidden=true] [role]").count(), 0);
        await page.mouse.move(2, 2);
        await page.waitForTimeout(500);
        assert.equal(await drifting(page), rows, "a row on the screen is not drifting");
        const x0 = await page.locator("#st-cloth .fb-strip").evaluateAll((els) => els.slice(0, 2).map((s) => s.getBoundingClientRect().left));
        await page.waitForTimeout(600);
        const x1 = await page.locator("#st-cloth .fb-strip").evaluateAll((els) => els.slice(0, 2).map((s) => s.getBoundingClientRect().left));
        assert.ok(x1[0] < x0[0] && x1[1] > x0[1], "the first two rows do not drift in opposite directions");
        // Under the pointer it comes to rest, and the name says its state and date.
        const first = page.locator(REAL).nth(0);
        // (A drifting name is never "stable" for a hover action, and the first one may have drifted off the edge:
        // the pointer is moved onto where a name of the first row is, well inside the screen.)
        const inside = async () => page.locator(REAL).nth(await page.locator(REAL).evaluateAll((els) => els.findIndex((a) => a.getBoundingClientRect().left > 200)));
        const under = await inside();
        const spot = await under.boundingBox();
        await page.mouse.move(spot.x + spot.width / 2, spot.y + spot.height / 2, { steps: 3 });
        assert.equal(await page.locator("#st-tip").innerText(), await under.getAttribute("data-tip"));
        await page.waitForTimeout(600);
        assert.equal(await drifting(page), 0, "the fabric drifts under the pointer");
        await page.mouse.move(2, 2);
        await page.waitForTimeout(600);
        assert.equal(await page.locator("#st-tip:visible").count(), 0);
        assert.equal(await drifting(page), rows);
        // Hold still: pressed, it stays at rest with the pointer away; pressed again, it drifts.
        await page.locator("#st-hold").click();
        assert.equal(await page.locator("#st-hold").getAttribute("aria-pressed"), "true");
        await page.mouse.move(2, 2);
        await page.waitForTimeout(600);
        assert.equal(await drifting(page), 0, "Hold still did not hold");
        await page.locator("#st-hold").click();
        await page.mouse.move(2, 2);
        await page.waitForTimeout(600);
        assert.equal(await drifting(page), rows);
        // A hidden tab stops it at once; rows off the screen are not run.
        await page.evaluate(() => { Object.defineProperty(document, "hidden", { value: true, configurable: true }); document.dispatchEvent(new Event("visibilitychange")); });
        assert.equal(await drifting(page), 0, "the fabric drifts in a hidden tab");
        await page.evaluate(() => { delete document.hidden; document.dispatchEvent(new Event("visibilitychange")); });
        await page.setViewportSize({ width, height: 240 });
        await page.evaluate(() => scrollTo(0, document.documentElement.scrollHeight));
        await page.waitForTimeout(600);
        assert.ok(await page.evaluate(() => document.getElementById("st-cloth").getBoundingClientRect().bottom < -60), "the foot of the page is too short to test this");
        assert.equal(await drifting(page), 0, "rows run while the fabric is off the screen");
        await page.setViewportSize({ width, height });
        await page.evaluate(() => scrollTo(0, 0));
        await page.waitForTimeout(400);
        assert.equal(await drifting(page), rows);
        // A row can be pulled by hand, and letting go is not a click.
        const thread = await inside();
        await page.mouse.move(300, (await thread.boundingBox()).y + 10);
        await page.waitForTimeout(500);
        const box = await thread.boundingBox();
        await page.mouse.move(300, box.y + box.height / 2);
        await page.mouse.down();
        await page.mouse.move(360, box.y + box.height / 2, { steps: 4 });
        await page.mouse.move(420, box.y + box.height / 2, { steps: 4 });
        const pulled = await thread.boundingBox();
        await page.mouse.up();
        // (Pulled past its end a row comes round again, so the name may be one whole row-length away.)
        const round = await page.locator("#st-cloth .fb-row").nth(0).locator(".fb-set").nth(0).evaluate((set) => set.getBoundingClientRect().width);
        const off = (((pulled.x - box.x - 120) % round) + round) % round;
        assert.ok(Math.min(off, round - off) < 14, `the row moved ${pulled.x - box.x}px for a 120px pull (a row is ${round}px round)`);
        assert.equal(new URL(page.url()).pathname, "/start", "a pull was taken for a click");
        await page.mouse.move(2, 2);
        // The keyboard: the first name after the hem, a ring that can be seen, the fabric at rest; a name that
        // has drifted off the screen comes to the reader.
        await page.locator("#st-part-not").focus();
        await page.keyboard.press("Tab");
        assert.equal(await page.evaluate(() => document.activeElement.getAttribute("href")), "/r/alpha.example");
        assert.notEqual(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "none", "no focus ring on a name");
        await page.waitForTimeout(600);
        assert.equal(await drifting(page), 0, "the fabric drifts under the keyboard");
        const inView = () => page.evaluate(() => { const r = document.activeElement.getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth; });
        assert.ok(await inView(), "the focused name is off the screen");
        assert.equal(await page.locator("#st-tip").innerText(), await first.getAttribute("data-tip"));
        await page.locator("#st-cloth .fb-row").nth(0).locator(".fb-set:not([aria-hidden]) .fb-st").last().focus();
        assert.ok(await inView(), "a name focused off the screen stayed there");
        await page.evaluate(() => document.activeElement.blur());
      }
      await fits(page, "the fabric"); await shot(page, "fabric", true);

      // The hem is the filter: a part pressed shows only that part, pressed again shows all; by mouse and by keyboard.
      await page.locator("#st-part-not").click();
      await settled(page, "Not yet: the 36 best-known of 240.");
      assert.equal(await tones(page), "not");
      assert.deepEqual(await names(page), NOT_YET.map((e) => e.domain));
      assert.equal(await page.locator('.st-part[aria-pressed="true"]').getAttribute("id"), "st-part-not");
      await fits(page, "not yet"); await shot(page, "only-not-yet");
      await page.locator("#st-part-ready").focus();
      await page.keyboard.press("Enter");
      await settled(page, "Ready: the 60 best-known of 400.");
      assert.equal(await tones(page), "ready");
      assert.deepEqual(await names(page), READY.map((e) => e.domain));
      assert.equal(await page.locator('.st-part[aria-pressed="true"]').getAttribute("id"), "st-part-ready");
      await page.keyboard.press("Space");
      await settled(page, ALL);
      assert.equal(await tones(page), "not,ready");
      assert.equal(await page.locator('.st-part[aria-pressed="true"]').count(), 0);
      // A sector: its names only, counted among the names read, and the hem keeps the whole lists' numbers.
      assert.deepEqual(await page.locator("#st-sector option").allTextContents(), ["All sectors", "Banks & payments (20)", "News & media (19)", "Other popular sites (57)"]);
      await page.locator("#st-sector").selectOption("bank");
      await settled(page, "Banks & payments: 12 ready and 8 not yet among the 96 best-known names read for this page.");
      assert.deepEqual((await names(page)).sort(), READY.concat(NOT_YET).filter((e) => e.sector === "bank").map((e) => e.domain).sort());
      assert.equal(await page.locator("#st-num").innerText(), "62.5%");
      await page.locator("#st-part-not").click();
      await settled(page, "Banks & payments, not yet: 8 among the 96 best-known names read for this page.");
      assert.equal(await tones(page), "not");
      await fits(page, "a sector"); await shot(page, "sector");
      assert.equal(asked, 2, "a filter asked the server again");

      // Your own site: the answer weaves one marked stitch in, in the state the answer gave.
      await page.evaluate(() => scrollTo(0, 0));
      assert.equal(await page.locator("#st-you:visible").count(), 0);
      await page.locator("#sp-go").click();
      assert.match(await page.locator("#sp-note").innerText(), /Type a website address/);
      await page.locator("#sp-d").fill("https://RISK.example/shop?x=1");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Not yet.");
      assert.match(await page.locator("#sp-why").innerText(), /2035 to 2040/);
      assert.equal(await page.locator("#sp-act").getAttribute("href"), "/risk.example#make-safe");
      assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/start?d=risk.example", "the answer's address left /start");
      assert.equal(await page.locator(".sp-go:visible").count(), 1, "more than one main button");
      assert.equal(await page.locator("#st-find-t").textContent(), "See risk.example in the fabric");
      assert.equal(await page.locator("#st-find").getAttribute("data-tone"), "not");
      await fits(page, "not yet"); await shot(page, "not-yet");
      // The filter is on "Banks & payments, not yet": going to the stitch shows everything again.
      await page.locator("#st-find").click();
      const mine = page.locator(`${REAL}.fb-you`);
      await page.waitForFunction(() => { const a = document.querySelector("#st-cloth .fb-set:not([aria-hidden]) .fb-you"); if (!a) return false; const r = a.getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight; });
      assert.equal(await mine.count(), 1);
      assert.equal(await mine.getAttribute("data-tone"), "not");
      assert.equal(await mine.getAttribute("href"), "/r/risk.example");
      assert.equal(await mine.locator(".fb-n").innerText(), "risk.example");
      assert.equal((await mine.locator(".fb-here").textContent()).toLowerCase(), "you are here");
      assert.equal(await mine.getAttribute("data-tip"), "Not yet \u00b7 your check, just now");
      assert.ok(await page.evaluate(() => document.activeElement.classList.contains("fb-you")), "the stitch is not where the keyboard is");
      assert.equal(await page.locator("#st-hem").getAttribute("data-show"), "all");
      assert.equal(await page.locator("#st-sector").inputValue(), "");
      assert.match(await caption(page), / risk\.example is woven in: you are here\.$/);
      // It is one more stitch, not one more site in the numbers.
      assert.equal(await page.locator("#st-num").innerText(), "62.5%");
      assert.equal(await page.locator("#st-ready-n").innerText(), "400 sites");
      if (!reduced) {
        // Its row is held, so it stays where it was put.
        await page.waitForTimeout(700);
        const at = (await mine.boundingBox()).x;
        await page.evaluate(() => document.activeElement.blur());
        await page.mouse.move(2, 2);
        await page.waitForTimeout(900);
        assert.ok(Math.abs((await mine.boundingBox()).x - at) < 1, "the held row moved");
        assert.ok(await drifting(page) > 0, "holding one row stopped the others");
      }
      await fits(page, "own stitch"); await shot(page, "own-stitch");
      // Another check replaces it, and with the filter on "all" it is there on the first screen, without scrolling.
      await page.goto(`${base}/start?d=safe.example`, { waitUntil: "networkidle" });
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Yes.");
      assert.equal(asked, 2, "a reload in the same tab asked for the lists again");
      await page.waitForFunction(() => document.querySelectorAll("#st-cloth .fb-set:not([aria-hidden]) .fb-you").length === 1);
      assert.equal(await mine.getAttribute("data-tone"), "ready");
      assert.equal(await page.locator(`${REAL} .fb-n`).evaluateAll((els) => els.filter((e) => e.textContent === "risk.example").length), 0);
      assert.equal(await page.locator("#st-find").getAttribute("data-tone"), "ready");
      if (!reduced) assert.ok(await page.evaluate(() => { const r = document.querySelector("#st-cloth .fb-set:not([aria-hidden]) .fb-you").getBoundingClientRect(); return scrollY === 0 && r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth; }), "the new stitch is not on the first screen");
      await shot(page, "yes");
      // "Can't tell" adds none; asking again takes it out.
      await page.locator("#sp-again").click();
      await page.waitForFunction(() => !document.querySelector("#st-cloth .fb-you"));
      assert.equal(await page.locator("#st-you:visible").count(), 0);
      assert.doesNotMatch(await caption(page), /you are here/);
      await page.locator("#sp-d").fill("unseen.example");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      assert.match(await page.locator("#sp-word").innerText(), /^Can.t tell\.$/);
      await page.waitForTimeout(300);
      assert.equal(await page.locator("#st-cloth .fb-you").count(), 0, "a stitch was woven for an answer that could not tell");
      assert.equal(await page.locator("#st-you:visible").count(), 0);
      await fits(page, "can't tell");
      // A site the lists already name is not woven twice.
      await page.goBack();
      await page.locator("#sp-ask").waitFor();
      ANSWERS["bravo.example"] = ANSWERS["risk.example"];
      await page.locator("#sp-d").fill("bravo.example");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      await page.waitForFunction(() => document.querySelectorAll("#st-cloth .fb-set:not([aria-hidden]) .fb-you").length === 1);
      assert.equal(await page.locator(`${REAL} .fb-n`).evaluateAll((els) => els.filter((e) => e.textContent === "bravo.example").length), 1);
      assert.equal(await mine.getAttribute("data-tone"), "not", "the answer just given did not replace the older stitch");
      // The one next action at the foot: back to the box.
      await page.locator("#st-up").click();
      await page.waitForFunction(() => scrollY === 0);
      assert.equal(await page.evaluate(() => document.activeElement.id), "sp-again");
      await page.close();

      // Nothing checked on this server: one plain line, no number, no names, nothing to filter.
      const before = asked;
      page = await open("empty");
      assert.equal(asked, before + 2);
      assert.match(await page.locator("#st-say").innerText(), /^No well-known site has been checked on this server yet/);
      assert.equal(await page.locator("#board .fb-st, #board .fb-row").count(), 0);
      assert.equal(await page.locator("#st-hem:visible, #st-weave:visible, #st-foot:visible, #st-method:visible, #st-you:visible").count(), 0);
      assert.equal(await page.evaluate(() => document.getAnimations().length), 0);
      await page.locator("#sp-d").fill("risk.example");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Not yet.");
      assert.equal(await page.locator("#st-you:visible, #board .fb-st").count(), 0, "a stitch with no fabric to weave it into");
      await page.goBack();
      await page.locator("#sp-ask").waitFor();
      await fits(page, "no data"); await shot(page, "none", true);
      await page.close();

      // The lists cannot be read: the same, and the question still answers.
      page = await open("down", "/start?d=safe.example");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Yes.");
      assert.match(await page.locator("#st-say").innerText(), /^The board can\u2019t be read right now\. The check above still works\.$/);
      assert.equal(await page.locator("#board .fb-st").count(), 0);
      assert.equal(await page.locator("#st-hem:visible, #st-weave:visible, #st-foot:visible, #st-method:visible, #st-you:visible").count(), 0);
      await page.locator("#st-up").click();
      assert.equal(await page.evaluate(() => document.activeElement.id), "sp-again");
      await page.locator("#sp-again").click();
      assert.equal(await page.locator("#sp-d").inputValue(), "");
      assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/start");
      await fits(page, "lists down"); await shot(page, "down", true);
      await page.close();

      assert.deepEqual(errors, []); assert.deepEqual(foreign, []);
      await context.close();
    }
    console.log("PASS: /start asks one question and weaves who is ready and who is not yet into one fabric, on one screen, on a desktop and a phone");
  } finally { await browser.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
