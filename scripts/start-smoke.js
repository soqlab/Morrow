// /start in a real browser: the first screen holds the question, which answers as /simple does, and
// the routing fabric beside it, down to a small phone. The wheel is made from the two lists and from
// nothing else: every name once, best-known first, as text, a real link to its record that the keyboard
// reaches and a screen reader hears with its state, grade, sector and date. It turns by drag, by a click
// on a name, by the two buttons, by Spin and by the arrow keys, never by the mouse wheel; it turns by
// itself only while nobody is using it, and nothing moves in a hidden tab, off the screen, under "Hold
// still" or under reduced motion. The two figures and the sectors show other parts of what was already
// read, with no further request; typing turns the wheel to a match; a check puts the visitor's site on
// the wheel once, marked as theirs and never counted, and keeps it in this browser only; "can't tell"
// adds nothing; the year slider says what it does in words; sound starts off; empty and unreadable
// lists say so in one line. A desktop and a phone, no script errors, nothing asked of another origin.
// Every answer is stubbed.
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
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const SECTORS = [["bank", "Banks & payments"], ["news", "News & media"], ["other", "Other popular sites"]];
const OLD = "2026-12-10T09:30:00Z", FRESH = new Date(Date.now() - 90 * 1000).toISOString();
const SOURCE = "https://estimate.example/report-2025", Y0 = new Date().getUTCFullYear(), Y1 = 2042;
const QUIET = "No account needed. Morrow connects to the site the way a browser does.";
const site = (domain, i, more) => {
  const s = SECTORS[i % 5 === 0 ? 0 : i % 5 === 1 ? 1 : 2];
  return { domain, sector: s[0], sector_name: s[1], grade: "B", checked_at: i % 4 === 0 ? FRESH : OLD, key_exchange: "X25519MLKEM768", ...more };
};
const name = (i) => WORDS[i % 26] + (i < 26 ? "" : "-" + Math.floor(i / 26));
const day = (iso) => { const d = new Date(iso); return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
const READY = Array.from({ length: 60 }, (_, i) => site(`${name(i)}.example`, i, { post_quantum: true }));
const NOT_YET = Array.from({ length: 37 }, (_, i) => site(`not-${name(i)}.example`, i, { grade: "C", key_exchange: "x25519", reply: null, decrypt_year_low: 2035, decrypt_year_high: 2040, source_url: SOURCE }));
NOT_YET[0].source_url = "javascript:alert(1)";
NOT_YET[1].domain = "a-rather-long-name-of-an-organisation.example";
NOT_YET[2].reply = { text: "<b>We switch in March.</b>", at: "2026-12-23T08:00:00Z" };
NOT_YET[3].domain = "<b>bold</b>.example";
delete NOT_YET[5].decrypt_year_low; delete NOT_YET[5].decrypt_year_high;
// One name the page leaves off the wheel: it stays in the list and in the counts, and typing it still finds it.
NOT_YET[36].domain = "stripchat.com";
const ON_WHEEL = NOT_YET.slice(0, 36), N = READY.length + ON_WHEEL.length;
// 400 of 640 ready: the lists' own counts, not the number of rows sent.
const LISTS = {
  full: { ready: { entries: READY, count: 400, sectors: SECTORS }, not: { entries: NOT_YET, count: 240, sectors: SECTORS } },
  empty: { ready: { entries: [], count: 0 }, not: { entries: [], count: 0 } },
};
const BY = {};
READY.forEach((e) => { BY[e.domain] = { e, tone: "ready" }; });
NOT_YET.forEach((e) => { BY[e.domain] = { e, tone: "not" }; });
// The order the wheel must keep: both lists best-known first, mixed in the lists' own proportion.
const MIXED = (() => {
  const out = [], r = READY.length, n = ON_WHEEL.length;
  for (let i = 0, j = 0; i < r || j < n;) out.push(j >= n || (i < r && (i + 1) * n <= (j + 1) * r) ? READY[i++].domain : ON_WHEEL[j++].domain);
  return out;
})();
const NOTS = ON_WHEEL.map((e) => e.domain), READYS = READY.map((e) => e.domain);
const word = (tone) => (tone === "ready" ? "Ready" : "Not yet");
// What a screen reader hears after a name: its state in words, grade, sector, date, and where it stands.
const label = (d, k, n) => {
  const { e, tone } = BY[d];
  return `. ${word(tone)}, grade ${e.grade}, ${e.sector_name}, checked ${day(e.checked_at)}${e.checked_at === FRESH ? ", in the last 24 hours" : ""}, ${k} of ${n}`
    + (e.reply ? `. Owner\u2019s reply, ${day(e.reply.at)}: \u201c${e.reply.text}\u201d` : "");
};
const link = (d) => `#st-cloth a[href="/r/${encodeURIComponent(d)}"]`;
// The nine rows in sight when `d` is at the centre of a wheel of `list`.
const window9 = (list, d) => { const c = list.indexOf(d), n = list.length; return Array.from({ length: 9 }, (_, i) => list[(c - 4 + i + n) % n]); };
(async () => {
  const browser = await chromium.launch();
  try {
    for (const [view, width, height, colorScheme] of [["desktop-dark", 1280, 800, "dark"], ["phone-light", 360, 740, "light"]]) {
      const reduced = view === "phone-light";
      const context = await browser.newContext({ viewport: { width, height }, colorScheme, reducedMotion: reduced ? "reduce" : "no-preference", hasTouch: reduced });
      // Counted from outside: every animation frame the page asks for, and every sound it gets ready to make.
      await context.addInitScript(() => {
        const raf = window.requestAnimationFrame, Audio = window.AudioContext;
        window.__frames = 0; window.__sound = 0;
        window.requestAnimationFrame = function (f) { window.__frames++; return raf.call(window, f); };
        if (Audio) window.AudioContext = function () { window.__sound++; return new Audio(); };
      });
      const errors = [], foreign = [];
      let asked = 0;
      const open = async (mode, path) => {
        const page = await context.newPage();
        page.on("pageerror", (e) => errors.push(String(e)));
        page.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("data:")) foreign.push(r.url()); });
        await page.route("**/api/public/grade/*", async (r) => {
          const body = ANSWERS[decodeURIComponent(r.request().url().split("/").pop())];
          await new Promise((ok) => setTimeout(ok, 500));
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
      const shot = async (page, what, fullPage) => { if (shots) { await page.waitForTimeout(700); await page.screenshot({ path: `${shots}/${view}-${what}.png`, fullPage: !!fullPage }); } };
      const text = (page, id) => page.locator("#" + id).textContent();
      const rec = (page) => text(page, "st-rec-d");
      const comes = (page, d) => page.waitForFunction((n) => document.getElementById("st-rec-d").textContent === n, d, { timeout: 8000 });
      // The site at the centre of the wheel: its link, and what the strip under the wheel says about it.
      const row = (page) => page.evaluate(() => {
        const a = document.querySelector('#st-cloth a[tabindex="0"]'), t = (id) => document.getElementById(id).textContent, open = document.getElementById("st-rec-a");
        return { name: a.querySelector(".fb-n").textContent, href: a.getAttribute("href"), tone: a.getAttribute("data-tone"), label: a.querySelector(".sr-only").textContent,
          d: t("st-rec-d"), s: t("st-rec-s"), k: t("st-rec-k"), t: t("st-rec-t"), open: open.getAttribute("href"), say: open.getAttribute("aria-label"), count: t("st-count"),
          stops: document.querySelectorAll('#st-cloth a[tabindex="0"]').length, items: document.querySelectorAll("#st-cloth > [role=listitem]").length, links: document.querySelectorAll("#st-cloth a").length,
          focused: document.activeElement === a };
      });
      // Once round with the arrow key, reading each site as it comes to the centre.
      const walk = async (page, n) => {
        const out = [];
        await page.locator('#st-cloth a[tabindex="0"]').focus();
        for (let i = 0; i < n; i++) { out.push(await row(page)); await page.keyboard.press("ArrowDown"); }
        return out;
      };
      const inSight = (page) => page.locator("#st-cloth a").evaluateAll((els) => els.map((a) => [a.querySelector(".fb-n").textContent, a.getAttribute("data-tone")]));
      const frames = (page) => page.evaluate(() => window.__frames);
      const picture = (page) => page.evaluate(() => {
        const c = document.getElementById("st-canvas"), d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
        let h = 7;
        for (let i = 0; i < d.length; i += 4) h = (Math.imul(h, 31) + d[i] + d[i + 1] * 3 + d[i + 3] * 7) | 0;
        return h;
      });
      // Does anything move: frames asked for, and whether the picture changed, over a short while.
      const moving = async (page) => {
        const f = await frames(page), p = await picture(page);
        await page.waitForTimeout(450);
        return ((await frames(page)) - f > 0 ? "frames " : "") + (p !== (await picture(page)) ? "changed" : "");
      };
      // The pointer resting on the fabric, on no name: the wheel does not turn by itself under it.
      const park = async (page) => {
        const b = await page.locator("#st-weave").boundingBox();
        await page.mouse.move(b.x + b.width * 0.18 + 3, b.y + b.height * 0.85);
        await page.mouse.move(b.x + b.width * 0.18, b.y + b.height * 0.85);
      };
      // The plain parts of the test are run with the fabric held still (a phone under reduced motion is still already).
      const quiet = async (page) => { if (!reduced && (await page.locator("#st-hold").getAttribute("aria-pressed")) !== "true") await page.locator("#st-hold").click(); };
      const lands = async (page) => {
        let was = await rec(page), same = 0;
        while (same < 4) { await page.waitForTimeout(200); const now = await rec(page); same = now === was ? same + 1 : 0; was = now; }
        return was;
      };
      // Nothing drawn reaches the right edge of the card: a long name is cut, never pushed off it.
      const edgeClear = (page) => page.evaluate(() => {
        const c = document.getElementById("st-canvas"), k = c.width / c.clientWidth, w = Math.round(8 * k), d = c.getContext("2d").getImageData(c.width - w, 0, w, c.height).data;
        for (let i = 3; i < d.length; i += 4) if (d[i] > 120) return false;
        return true;
      });
      const figures = async (page) => (await text(page, "st-num")) + " " + (await text(page, "st-ready-n")) + " " + (await text(page, "st-not-n")) + " " + (await text(page, "st-not-u"));
      const mine = (page) => page.evaluate(() => JSON.parse(localStorage.getItem("morrow_start_sites") || "[]").map((m) => m.d + ":" + m.tone));
      const chips = (page) => page.locator("#st-chips .st-chip").evaluateAll((els) => els.map((c) => c.getAttribute("data-d")));
      const firstScreen = (page) => page.evaluate(() => {
        const r = (id) => document.getElementById(id).getBoundingClientRect(), inside = (b) => b.width > 0 && b.top >= 0 && b.bottom <= innerHeight && b.left >= 0 && b.right <= innerWidth;
        const card = r("st-card");
        return { box: inside(r("sp-d")), button: inside(r("sp-go")), share: inside(r("st-num")), card: inside(card), half: card.top + card.height / 2 <= innerHeight && card.left >= 0 && card.right <= innerWidth,
          names: Array.from(document.querySelectorAll("#st-cloth a")).filter((a) => inside(a.getBoundingClientRect())).length, y: scrollY };
      });

      // The first screen: the question, one box, one button, and the fabric card with the figures and the wheel.
      let page = await open("full");
      assert.equal((await page.request.get(`${base}/start`)).headers()["x-robots-tag"], "noindex");
      assert.equal(await page.locator("input[type=text]:visible").count(), 1);
      assert.equal(await page.locator(".sp-go:visible").count(), 1, "more than one main button");
      assert.equal(asked, 2, "the two lists are asked for once each");
      if (!reduced) { await park(page); await page.waitForTimeout(1700); }
      assert.equal(await rec(page), MIXED[4], "the wheel does not open on the best-known names");
      for (const [w, h] of reduced ? [[360, 640], [390, 780], [360, 740]] : [[1366, 768], [1440, 900], [1280, 800]]) {
        await page.setViewportSize({ width: w, height: h });
        await page.waitForTimeout(400);
        const seen = await firstScreen(page);
        assert.ok(seen.box && seen.button && seen.share && seen.y === 0, `${w}x${h}: the question and the figures are not both on the first screen: ${JSON.stringify(seen)}`);
        assert.ok(reduced ? seen.half : seen.card, `${w}x${h}: the fabric card is not on the first screen: ${JSON.stringify(seen)}`);
        assert.ok(seen.names >= (reduced ? 3 : 9), `${w}x${h}: only ${seen.names} names of the wheel on the first screen`);
        await fits(page, `${w}x${h}`);
      }
      if (!reduced) await park(page);
      assert.equal(await figures(page), "62.5% 400 240 sites");
      assert.equal(await text(page, "st-num-sr"), "Ready: 62.5 percent, 400 of 640 well-known sites.");
      assert.equal(await text(page, "st-num-not-sr"), "Not yet: 37.5 percent, 240 sites.");
      assert.match(await text(page, "st-new"), FRESH.slice(0, 10) === new Date().toISOString().slice(0, 10) ? /^\d\d:\d\d UTC today$/ : /^\d+ [A-Z][a-z]{2} \d{4}$/);
      assert.equal(await page.locator("#st-new time").getAttribute("datetime"), FRESH);
      const ALL = `On the wheel: the ${N} best-known names, 60 ready and 36 not yet, in the lists\u2019 own proportion.`;
      assert.equal(await text(page, "st-now"), ALL);
      // The fabric is drawn, and a real list lies over it: nine rows in sight, one of them the Tab stop.
      assert.ok(await page.evaluate(() => { const c = document.getElementById("st-canvas"), d = c.getContext("2d").getImageData(c.width / 2, 0, c.width / 2, c.height).data; let n = 0; for (let i = 3; i < d.length; i += 4) if (d[i] > 120) n++; return n > 150; }), `${view}: the wheel is not drawn`);
      assert.deepEqual((await inSight(page)).map((x) => x[0]), MIXED.slice(0, 9));
      assert.ok(await page.locator("#st-cloth a").evaluateAll((els) => els.every((a) => { const r = a.getBoundingClientRect(); return r.width > 40 && r.left >= 0 && r.right <= innerWidth; })), `${view}: a name is off the screen`);
      assert.ok(await edgeClear(page), `${view}: something is drawn into the edge of the card`);
      assert.equal(await page.locator("#st-snd").getAttribute("aria-pressed"), "false");
      assert.equal(await page.locator("#st-off:visible").count(), 1, "the page does not say that a name is left off the wheel");
      await shot(page, "first-screen");

      if (reduced) {
        // Reduced motion: no frame is ever asked for, nothing animates, and there is nothing to hold still.
        assert.equal(await frames(page), 0, "a frame was asked for under reduced motion");
        assert.equal(await page.evaluate(() => document.getAnimations().length), 0, "something moves under reduced motion");
        assert.equal(await moving(page), "");
        assert.equal(await page.locator("#st-hold:visible").count(), 0);
        // The wheel steps: a tap on a name brings it to the centre, a second tap opens its record.
        await page.locator(link(MIXED[6])).tap();
        assert.equal(await rec(page), MIXED[6]);
        assert.equal(new URL(page.url()).pathname, "/start", "the first tap opened the record");
        await page.locator(link(MIXED[6])).tap();
        await page.waitForURL(`${base}/r/${encodeURIComponent(MIXED[6])}`);
        await page.goBack();
        await page.locator("#st-cloth a").first().waitFor({ state: "attached" });
        // A finger swiped sideways turns it, and the page under it does not go anywhere.
        const before = await rec(page);
        await page.evaluate(() => {
          const box = document.getElementById("st-weave"), r = box.getBoundingClientRect(), y = r.top + r.height * 0.3;
          const ev = (type, x, on) => on.dispatchEvent(new PointerEvent(type, { pointerId: 9, pointerType: "touch", isPrimary: true, clientX: r.left + x, clientY: y, button: 0, bubbles: true }));
          ev("pointerdown", 260, box);
          for (let x = 250; x >= 120; x -= 10) ev("pointermove", x, box);
          ev("pointerup", 120, window);
        });
        assert.notEqual(await rec(page), before, "a swipe did not turn the wheel");
        assert.equal(new URL(page.url()).pathname, "/start");
        const at = MIXED.indexOf(await rec(page));
        await page.locator("#st-next").tap();
        assert.equal(await rec(page), MIXED[(at + 1) % N]);
        await page.locator("#st-prev").tap();
        assert.equal(await rec(page), MIXED[at]);
      } else {
        // The dots travel and the wheel turns by one, but only while nobody is using it.
        await page.mouse.move(2, 2);
        assert.equal(await moving(page), "frames changed", "nothing moves on the fabric");
        await comes(page, MIXED[5]);
        await park(page);
        await page.waitForTimeout(3300);
        assert.equal(await rec(page), MIXED[5], "the wheel turned under the pointer");
        // The mouse wheel is the page's: it does not turn the fabric.
        await page.mouse.wheel(0, 200);
        await page.waitForTimeout(300);
        assert.equal(await rec(page), MIXED[5], "the mouse wheel was taken from the page");
        await page.evaluate(() => scrollTo(0, 0));
        await park(page);
        // Hold still: pressed, nothing moves with the pointer away; pressed again, it moves.
        await page.locator("#st-hold").click();
        assert.equal(await page.locator("#st-hold").getAttribute("aria-pressed"), "true");
        await page.mouse.move(2, 2);
        await page.waitForTimeout(200);
        assert.equal(await moving(page), "", "Hold still did not hold");
        await page.locator("#st-hold").click();
        await park(page);
        assert.equal(await moving(page), "frames changed");
        // A hidden tab stops it at once; a card off the screen is not run.
        await page.evaluate(() => { Object.defineProperty(document, "hidden", { value: true, configurable: true }); document.dispatchEvent(new Event("visibilitychange")); });
        assert.equal(await moving(page), "", "the fabric runs in a hidden tab");
        await page.evaluate(() => { delete document.hidden; document.dispatchEvent(new Event("visibilitychange")); });
        assert.equal(await moving(page), "frames changed");
        await page.setViewportSize({ width: 700, height: 160 });
        await page.evaluate(() => scrollTo(0, document.documentElement.scrollHeight));
        await page.waitForTimeout(500);
        assert.ok(await page.evaluate(() => document.getElementById("st-card").getBoundingClientRect().bottom < -20), "the foot of the page is too short to test this");
        assert.equal(await moving(page), "", "the fabric runs while it is off the screen");
        await page.setViewportSize({ width, height });
        await page.evaluate(() => scrollTo(0, 0));
        await park(page);
        await page.waitForTimeout(500);
        assert.equal(await moving(page), "frames changed");
        // A click on a name brings it to the centre; the name at the centre is a link like any other.
        let at = MIXED.indexOf(await rec(page));
        await page.locator(link(MIXED[(at + 2) % N])).click();
        await comes(page, MIXED[(at + 2) % N]);
        assert.equal(new URL(page.url()).pathname, "/start", "a click on a name off the centre opened its record");
        await page.locator('#st-cloth a[tabindex="0"]').click();
        await page.waitForURL(`${base}/r/${encodeURIComponent(MIXED[(at + 2) % N])}`);
        await page.goBack();
        await page.locator("#st-cloth a").first().waitFor({ state: "attached" });
        await park(page);
        await page.waitForTimeout(1700);
        // The wheel is pulled by hand, follows the hand, runs on a little, and letting go is not a click.
        at = MIXED.indexOf(await rec(page));
        const grip = await page.locator('#st-cloth a[tabindex="0"]').boundingBox();
        await page.mouse.move(grip.x + 60, grip.y + grip.height / 2);
        await page.mouse.down();
        await page.mouse.move(grip.x + 60, grip.y + grip.height / 2 - 130, { steps: 10 });
        assert.equal(await page.locator("#st-weave.fb-drag").count(), 1);
        assert.notEqual(await rec(page), MIXED[at], "the wheel does not follow the hand");
        await page.mouse.up();
        let turned = (MIXED.indexOf(await lands(page)) - at + N) % N;
        assert.ok(turned >= 2 && turned <= 12, `a 130px pull turned the wheel by ${turned}`);
        assert.equal(new URL(page.url()).pathname, "/start", "a pull was taken for a click");
        assert.equal(await page.locator("#st-weave.fb-drag").count(), 0);
        // The two buttons turn it by one; Spin takes it somewhere else and it comes to rest on a site.
        at = MIXED.indexOf(await rec(page));
        await page.locator("#st-next").click();
        await comes(page, MIXED[(at + 1) % N]);
        await page.locator("#st-prev").click();
        await comes(page, MIXED[at]);
        await page.locator("#st-lucky").click();
        await park(page);
        turned = (MIXED.indexOf(await lands(page)) - at + N) % N;
        assert.ok(turned >= 14 && turned <= 43, `Spin turned the wheel by ${turned}`);
        // The keyboard: one Tab stop on the wheel, a ring that can be seen, the arrows turn it and focus follows.
        await page.mouse.move(2, 2);
        await page.locator("#st-part-not").focus();
        await page.keyboard.press("Tab");
        at = MIXED.indexOf(await rec(page));
        const focus = () => page.evaluate(() => document.activeElement.id || document.activeElement.getAttribute("href"));
        assert.equal(await focus(), "/r/" + encodeURIComponent(MIXED[at]));
        assert.notEqual(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "none", "no focus ring on a name");
        for (const [key, by] of [["ArrowDown", 1], ["PageDown", 5], ["ArrowUp", -1], ["PageUp", -5], ["ArrowRight", 1]]) {
          at = (at + by + N) % N;
          await page.keyboard.press(key);
          await comes(page, MIXED[at]);
          assert.equal(await focus(), "/r/" + encodeURIComponent(MIXED[at]), `focus did not follow ${key}`);
        }
        // With the keyboard on the wheel it does not turn by itself.
        await page.waitForTimeout(3300);
        assert.equal(await rec(page), MIXED[at], "the wheel turned away from the keyboard");
        await page.keyboard.press("Tab");
        assert.equal(await focus(), "st-rec-a", "more than one Tab stop on the wheel");
        await page.keyboard.press("Shift+Tab");
        await page.keyboard.press("Enter");
        await page.waitForURL(`${base}/r/${encodeURIComponent(MIXED[at])}`);
        await page.goBack();
        await page.locator("#st-cloth a").first().waitFor({ state: "attached" });
        assert.equal(await page.evaluate(() => window.__sound), 0);
      }
      assert.equal(asked, 2, "turning the wheel asked the server again");

      // The whole wheel, once round: only the lists' names, each once, in their order, as text, each a link
      // to its record, each said with its state, grade, sector and date; the strip under it says the same.
      await quiet(page);
      const round = await walk(page, N);
      const from = MIXED.indexOf(round[0].name);
      assert.ok(from >= 0);
      round.forEach((r, i) => {
        const k = (from + i) % N, d = MIXED[k], { e, tone } = BY[d];
        assert.equal(r.name, d, `row ${k} of the wheel is out of order`);
        assert.equal(r.href, "/r/" + encodeURIComponent(d));
        assert.equal(r.tone, tone);
        assert.equal(r.label, label(d, k + 1, N));
        assert.deepEqual([r.d, r.s, r.k, r.t, r.open, r.say, r.count], [d, `${word(tone)} \u00b7 grade ${e.grade}`, e.key_exchange, day(e.checked_at), "/r/" + encodeURIComponent(d), "Open the dated record of " + d, `${k + 1} / ${N} best known`]);
        assert.deepEqual([r.stops, r.items, r.links, r.focused], [1, 9, 9, true], `row ${k}: the list over the wheel is not nine links with one Tab stop`);
      });
      assert.equal(new Set(round.map((r) => r.name)).size, N, "a name is on the wheel twice");
      assert.ok(round.some((r) => r.name === "<b>bold</b>.example"), "a name was read as markup");
      assert.ok(!round.some((r) => r.name === "stripchat.com"), "a name that is left off the wheel is on it");
      assert.equal(await rec(page), round[0].name, "once round does not come back to where it began");
      assert.equal(await page.locator("#st-cloth b, #st-rec-d b, #st-chips b, #sp-note b").count(), 0, "markup from a list reached the page");
      await fits(page, "the fabric"); await shot(page, "fabric", true);

      // A wide fallback font and the long name at the centre: still nothing at the edge, and a new theme is drawn.
      while ((await rec(page)) !== "a-rather-long-name-of-an-organisation.example") await page.keyboard.press("ArrowDown");
      const first = await picture(page);
      await page.evaluate(() => document.documentElement.style.setProperty("--mono", "Verdana, Arial, sans-serif"));
      await page.locator("[data-theme-toggle]").click();
      await page.waitForTimeout(300);
      assert.notEqual(await picture(page), first, "the fabric was not drawn again for the new theme");
      assert.ok(await edgeClear(page), `${view}: a long name in a wide font is drawn into the edge of the card`);
      await fits(page, "a wide font"); await shot(page, "wide-font");
      await page.evaluate(() => document.documentElement.style.removeProperty("--mono"));
      await page.locator("[data-theme-toggle]").click();
      await page.waitForTimeout(300);
      assert.equal(await picture(page), first, "the first theme did not come back as it was");

      // The two figures are the filter: one pressed shows only that part, pressed again shows all; by mouse and by keyboard.
      await page.locator("#st-part-not").click();
      assert.equal(await text(page, "st-now"), "Not yet: the 36 best-known of 240.");
      assert.deepEqual(await inSight(page), window9(NOTS, await rec(page)).map((d) => [d, "not"]));
      assert.equal(await page.locator('.st-fig[aria-pressed="true"]').getAttribute("id"), "st-part-not");
      assert.equal(await page.locator("#st-card").getAttribute("data-show"), "not");
      assert.equal(await text(page, "st-count"), `${NOTS.indexOf(await rec(page)) + 1} / 36 not yet`);
      await fits(page, "not yet"); await shot(page, "only-not-yet");
      await page.locator("#st-part-ready").focus();
      await page.keyboard.press("Enter");
      assert.equal(await text(page, "st-now"), "Ready: the 60 best-known of 400.");
      assert.deepEqual(await inSight(page), window9(READYS, await rec(page)).map((d) => [d, "ready"]));
      assert.equal(await page.locator('.st-fig[aria-pressed="true"]').getAttribute("id"), "st-part-ready");
      await page.keyboard.press("Space");
      assert.equal(await text(page, "st-now"), ALL);
      assert.equal(await page.locator('.st-fig[aria-pressed="true"]').count(), 0);
      assert.deepEqual((await inSight(page)).map((x) => x[0]), window9(MIXED, await rec(page)));
      // A sector: its names only, counted among the names read, and the figures keep the whole lists' numbers.
      assert.deepEqual(await page.locator("#st-sector option").allTextContents(), ["All sectors", "Banks & payments (20)", "News & media (19)", "Other popular sites (57)"]);
      await page.locator("#st-sector").selectOption("bank");
      assert.equal(await text(page, "st-now"), "Banks & payments: 12 ready and 8 not yet among the 97 best-known names read for this page.");
      const banks = await walk(page, 20);
      assert.deepEqual(banks.map((r) => r.name).sort(), READY.concat(ON_WHEEL).filter((e) => e.sector === "bank").map((e) => e.domain).sort());
      assert.equal(await figures(page), "62.5% 400 240 sites");
      await page.locator("#st-part-not").click();
      assert.equal(await text(page, "st-now"), "Banks & payments, not yet: 8 among the 97 best-known names read for this page.");
      const few = await inSight(page);
      assert.deepEqual([few.length, new Set(few.map((x) => x[0])).size, few.every((x) => x[1] === "not")], [8, 8, true], "eight names are not shown once each");
      await fits(page, "a sector"); await shot(page, "sector");
      await page.locator("#st-sector").selectOption("");
      await page.locator("#st-part-not").click();
      assert.equal(await text(page, "st-now"), ALL);
      assert.equal(asked, 2, "a filter asked the server again");

      // The year: a real slider, said in words, an estimate from the list and never a date for a site.
      assert.ok(Y0 < 2034, "the lists' estimate is about to begin: this part of the test needs new years");
      const year = page.locator("#st-yr");
      assert.deepEqual([await year.getAttribute("min"), await year.getAttribute("max"), await year.inputValue(), await year.getAttribute("aria-valuetext")], [String(Y0), String(Y1), String(Y0), "Today"]);
      assert.equal(await page.locator("#st-src-a").getAttribute("href"), SOURCE, "the estimate's source is not the list's own https address");
      assert.equal(await text(page, "st-src-a"), "estimate.example");
      assert.deepEqual(await page.locator("#st-yr-band").evaluate((b) => [parseFloat(b.style.left).toFixed(1), parseFloat(b.style.width).toFixed(1)]), [((2035 - Y0) / (Y1 - Y0) * 100).toFixed(1), (5 / (Y1 - Y0) * 100).toFixed(1)]);
      await page.locator('#st-cloth a[tabindex="0"]').focus();
      while ((await row(page)).tone !== "not") await page.keyboard.press("ArrowDown");
      await year.focus();
      for (let y = Y0; y < 2034; y++) await page.keyboard.press("ArrowRight");
      const said = async () => [await year.getAttribute("aria-valuetext"), await text(page, "st-yr-v"), await page.locator("#st-hero").getAttribute("data-year"), await text(page, "st-not-k")];
      assert.deepEqual(await said(), ["If it arrives in 2034", "If it arrives in 2034", "shut", "Not yet"]);
      await page.keyboard.press("ArrowRight");
      assert.deepEqual(await said(), ["If it arrives in 2035: what the not-yet sites send today could be read", "If it arrives in 2035", "open", "Could be read"]);
      assert.equal(await text(page, "st-now"), "If a quantum computer arrives in 2035, what the not-yet sites send today could be read.");
      assert.equal(await text(page, "st-rec-s"), "Recorded today, could be read \u00b7 grade C");
      await page.keyboard.press("End");
      assert.equal(await year.getAttribute("aria-valuetext"), `If it arrives in ${Y1}: what the not-yet sites send today could be read`);
      await fits(page, "the year"); await shot(page, "year");
      await page.keyboard.press("Home");
      assert.deepEqual(await said(), ["Today", "Today", "shut", "Not yet"]);
      assert.equal(await text(page, "st-now"), "Before the estimate, nothing changes.");
      assert.equal(await text(page, "st-rec-s"), "Not yet \u00b7 grade C");

      // Typing turns the wheel: the same name, then one that starts with it, then one that holds it; the note says what was found.
      const ask = page.locator("#sp-d"), found = (d) => `${d} is on the fabric: ${BY[d].tone === "ready" ? "ready" : "not yet"} at Morrow\u2019s newest check, ${day(BY[d].e.checked_at)}. Press Check for a new reading.`;
      await page.evaluate(() => scrollTo(0, 0));
      await ask.fill("n");
      assert.equal(await text(page, "sp-note"), QUIET);
      await ask.fill("not-ch");
      assert.equal(await rec(page), "not-charlie.example");
      assert.equal(await text(page, "sp-note"), found("not-charlie.example"));
      await ask.fill("HARLIE.EX");
      assert.equal(await rec(page), "charlie.example");
      assert.equal(await text(page, "sp-note"), found("charlie.example"));
      await ask.fill("https://www.not-echo.example/shop?x=1");
      assert.equal(await rec(page), "not-echo.example");
      await shot(page, "typed");
      await ask.fill("zzqq");
      assert.equal(await text(page, "sp-note"), "Not among the best-known sites here. Press Check and Morrow connects to it now.");
      assert.equal(await rec(page), "not-echo.example");
      // A name that is in the lists but not on the wheel takes a row while it is typed, and leaves with it.
      await ask.fill("stripch");
      assert.equal(await rec(page), "stripchat.com");
      assert.equal(await text(page, "sp-note"), found("stripchat.com"));
      await page.locator("#st-part-ready").click();
      await ask.fill("not-ch");
      assert.equal(await rec(page), "not-charlie.example");
      assert.equal(await page.locator("#st-card").getAttribute("data-show"), "ready");
      assert.equal(await page.locator(link("stripchat.com")).count(), 0);
      await ask.fill("");
      assert.equal(await text(page, "sp-note"), QUIET);
      assert.equal(await page.locator(link("not-charlie.example")).count(), 0, "a typed name stayed on a wheel that does not show it");
      assert.equal(await figures(page), "62.5% 400 240 sites");
      assert.equal(asked, 2, "typing asked the server again");

      // Your own site: the answer puts one row on the wheel, marked as yours, in the state the answer gave.
      // The filter is still on "ready": a site that is not yet shows everything again.
      assert.equal(await page.locator("#st-mine:visible").count(), 0);
      await page.locator("#sp-go").click();
      assert.match(await page.locator("#sp-note").innerText(), /Type a website address/);
      await ask.fill("https://RISK.example/shop?x=1");
      await page.keyboard.press("Enter");
      await page.locator('#main[data-state="busy"]').waitFor();
      await shot(page, "checking");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Not yet.");
      assert.match(await page.locator("#sp-why").innerText(), /2035 to 2040/);
      assert.equal(await page.locator("#sp-act").getAttribute("href"), "/risk.example#make-safe");
      assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/start?d=risk.example", "the answer's address left /start");
      assert.equal(await page.locator(".sp-go:visible").count(), 1, "more than one main button");
      const today = day(new Date().toISOString());
      const yours = async (d, tone) => {
        await comes(page, d);
        const r = await row(page);
        assert.deepEqual([r.name, r.href, r.tone, r.label, r.s, r.t, r.count], [d, "/r/" + d, tone, `. ${word(tone)}, your check, ${today}`, `Yours \u00b7 ${word(tone)}`, `your check, ${today}`, "Yours"]);
        assert.equal(await page.locator("#st-cloth .fb-you").count(), 1);
        assert.equal(await page.locator(link(d)).count(), 1, "your site is on the wheel twice");
        assert.equal(await page.locator(".st-rec-kx:visible").count(), 0, "a key exchange is shown for a row that has none");
      };
      await yours("risk.example", "not");
      assert.equal(await page.locator("#st-card").getAttribute("data-show"), "all");
      assert.equal(await page.locator('.st-fig[aria-pressed="true"]').count(), 0);
      // It is one more row, not one more site in the numbers; and it is kept in this browser only.
      assert.equal(await figures(page), "62.5% 400 240 sites");
      assert.equal(await text(page, "st-now"), ALL);
      assert.deepEqual(await mine(page), ["risk.example:not"]);
      assert.equal(await text(page, "st-mine-n"), "0 ready \u00b7 1 not yet \u00b7 kept in this browser only");
      assert.equal(await page.locator('#st-chips .st-chip[data-tone="not"][data-d="risk.example"]').count(), 1);
      if (reduced) assert.equal(await page.evaluate(() => document.getAnimations().length), 0, "an answer moves under reduced motion");
      await fits(page, "not yet"); await shot(page, "not-yet");
      // Another check takes its place on the wheel; both stay in "Your sites", the newest first.
      await page.goto(`${base}/start?d=safe.example`, { waitUntil: "networkidle" });
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Yes.");
      assert.equal(asked, 2, "a reload in the same tab asked for the lists again");
      await yours("safe.example", "ready");
      assert.equal(await page.locator(link("risk.example")).count(), 0);
      assert.deepEqual(await mine(page), ["safe.example:ready", "risk.example:not"]);
      assert.equal(await text(page, "st-mine-n"), "1 ready \u00b7 1 not yet \u00b7 kept in this browser only");
      if (!reduced) {
        // The answer rises letter by letter and reads as one word; with the answer shown the wheel stays on the site.
        assert.equal(await page.locator("#sp-word").getAttribute("aria-label"), "Yes.");
        assert.equal(await page.locator("#sp-word > span[aria-hidden=true]").count(), 4);
        await page.mouse.move(2, 2);
        await page.waitForTimeout(3300);
        assert.equal(await rec(page), "safe.example", "the wheel left the site that was just checked");
      }
      await shot(page, "yes");
      // Asking again takes the row off the wheel and leaves the chip; the chip puts it back; its cross forgets it.
      await page.locator("#sp-again").click();
      await page.waitForFunction(() => !document.querySelector("#st-cloth .fb-you"));
      assert.deepEqual(await chips(page), ["safe.example", "risk.example"]);
      await quiet(page);
      await page.locator('#st-chips .st-chip[data-d="risk.example"] .st-chip-go').click();
      await yours("risk.example", "not");
      await shot(page, "your-sites");
      await page.locator('#st-chips .st-chip[data-d="risk.example"] .st-chip-x').click();
      assert.equal(await page.locator("#st-cloth .fb-you").count(), 0);
      assert.deepEqual(await mine(page), ["safe.example:ready"]);
      assert.equal(await text(page, "st-now"), "risk.example removed from your sites.");
      // "Can't tell" adds nothing, and says so.
      await page.evaluate(() => scrollTo(0, 0));
      await ask.fill("unseen.example");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      assert.match(await page.locator("#sp-word").innerText(), /^Can.t tell\.$/);
      await page.waitForTimeout(300);
      assert.equal(await page.locator("#st-cloth .fb-you").count(), 0, "a row was put on the wheel for an answer that could not tell");
      assert.equal(await text(page, "st-now"), "unseen.example: Morrow couldn\u2019t tell, so it is not put on the wheel.");
      assert.deepEqual(await mine(page), ["safe.example:ready"]);
      await fits(page, "can't tell");
      // A site that does not answer: the question says so, and nothing is added.
      await page.goBack();
      await page.locator("#sp-ask").waitFor();
      await ask.fill("nowhere.example");
      await page.keyboard.press("Enter");
      await page.locator('#sp-d[aria-invalid="true"]').waitFor();
      assert.equal(await page.locator("#st-cloth .fb-you").count(), 0);
      assert.deepEqual(await mine(page), ["safe.example:ready"]);
      // A site the lists already name takes the place of its own row: it is on the wheel once, where it was.
      ANSWERS["bravo.example"] = ANSWERS["risk.example"];
      await ask.fill("bravo.example");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      await yours("bravo.example", "not");
      await quiet(page);
      const again = await walk(page, N);
      assert.deepEqual(again.map((r) => r.name), MIXED.map((_, i) => MIXED[(MIXED.indexOf("bravo.example") + i) % N]), "your site moved the names of the wheel");
      assert.equal(again.filter((r) => r.tone === "not").length, 37, "the newer answer did not replace the older row");
      assert.equal(await figures(page), "62.5% 400 240 sites");
      delete ANSWERS["bravo.example"];
      // What this browser kept is read as data: eight at most, and nothing that is not a plain name.
      await page.evaluate(() => localStorage.setItem("morrow_start_sites", JSON.stringify([{ d: "<b>x</b>.example", tone: "not", at: "x" }, { d: "odd.example", tone: "maybe", at: "x" }, "x", null]
        .concat(Array.from({ length: 9 }, (_, i) => ({ d: "kept-" + i + ".example", tone: i % 2 ? "ready" : "not", at: "2026-12-01T00:00:00Z" }))))));
      await page.goto(`${base}/start`, { waitUntil: "networkidle" });
      assert.deepEqual(await chips(page), Array.from({ length: 8 }, (_, i) => `kept-${i}.example`));
      assert.equal(await text(page, "st-mine-n"), "4 ready \u00b7 4 not yet \u00b7 kept in this browser only");
      assert.equal(await page.locator("#st-chips .st-chip").first().locator(".sr-only").textContent(), ", not yet, your check of 1 Dec 2026. Show it on the wheel.");
      await page.locator("#sp-d").fill("risk.example");
      if (reduced) await page.keyboard.press("Enter");
      else {
        // Pressed with a pointer and with motion allowed, the button answers with a ripple.
        await page.locator("#sp-go").click();
        await page.locator("#sp-go .st-rip").waitFor({ state: "attached" });
      }
      await page.locator("#sp-ans").waitFor();
      await yours("risk.example", "not");
      assert.deepEqual(await chips(page), ["risk.example"].concat(Array.from({ length: 7 }, (_, i) => `kept-${i}.example`)));
      assert.equal(asked, 2);
      // Sound: off until it is turned on, and the choice is kept in this browser.
      assert.equal(await page.evaluate(() => window.__sound), 0, "the page got ready to make a sound that nobody asked for");
      assert.equal(await page.evaluate(() => localStorage.getItem("morrow_start_sound")), null);
      assert.deepEqual([await text(page, "st-snd"), await page.locator("#st-snd").getAttribute("aria-pressed")], ["Sound off", "false"]);
      await page.locator("#st-snd").click();
      assert.deepEqual([await text(page, "st-snd"), await page.locator("#st-snd").getAttribute("aria-pressed"), await page.evaluate(() => localStorage.getItem("morrow_start_sound"))], ["Sound on", "true", "on"]);
      await page.locator("#st-snd").click();
      assert.deepEqual([await text(page, "st-snd"), await page.evaluate(() => localStorage.getItem("morrow_start_sound"))], ["Sound off", "off"]);
      if (reduced) assert.equal(await frames(page), 0, "a frame was asked for under reduced motion");
      await page.evaluate(() => localStorage.removeItem("morrow_start_sites"));
      await page.close();

      // Nothing checked on this server: one plain line, no number, no names, nothing to filter or to turn.
      const before = asked;
      page = await open("empty");
      assert.equal(asked, before + 2);
      assert.match(await page.locator("#st-say").innerText(), /^No well-known site has been checked on this server yet/);
      assert.equal(await page.locator("#board a:visible, #st-chips .st-chip").count(), 0);
      assert.equal(await page.locator("#st-hem:visible, #st-cloth:visible, #st-rec:visible, #st-spin:visible, #st-foot:visible, #st-method:visible, #st-year:visible, #st-mine:visible").count(), 0);
      assert.equal(await page.evaluate(() => document.getAnimations().length), 0);
      await page.locator("#sp-d").fill("risk.example");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Not yet.");
      assert.equal(await page.locator("#board a:visible, #st-mine:visible").count(), 0, "a name with no fabric to put it on");
      await page.goBack();
      await page.locator("#sp-ask").waitFor();
      await fits(page, "no data"); await shot(page, "none", true);
      await page.evaluate(() => localStorage.removeItem("morrow_start_sites"));
      await page.close();

      // The lists cannot be read: the same, and the question still answers.
      page = await open("down", "/start?d=safe.example");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Yes.");
      assert.match(await page.locator("#st-say").innerText(), /^The board can\u2019t be read right now\. The check above still works\.$/);
      assert.equal(await page.locator("#board a:visible").count(), 0);
      assert.equal(await page.locator("#st-hem:visible, #st-cloth:visible, #st-rec:visible, #st-spin:visible, #st-foot:visible, #st-method:visible, #st-year:visible").count(), 0);
      await page.locator("#sp-again").click();
      assert.equal(await page.locator("#sp-d").inputValue(), "");
      assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, "/start");
      await fits(page, "lists down"); await shot(page, "down", true);
      await page.evaluate(() => localStorage.removeItem("morrow_start_sites"));
      await page.close();

      assert.deepEqual(errors, []); assert.deepEqual(foreign, []);
      await context.close();
    }
    console.log("PASS: /start asks one question and shows who is ready and who is not yet on one routing fabric that can be turned, on a desktop and a phone");
  } finally { await browser.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
