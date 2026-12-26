// /start in a real browser: the question fills the first screen and answers as /simple does; the
// board below it counts up once, names only what the lists gave it, links each name to its record,
// and says so in one line when the lists are empty or cannot be read. A desktop and a phone, no
// script errors, nothing requested from another origin. Every answer is stubbed; no site is contacted.
const { chromium } = require("../.tools/video/node_modules/playwright");
const assert = require("node:assert/strict");
const base = (process.env.MORROW_E2E_BASE_URL || "http://127.0.0.1:8001").replace(/\/$/, "");
const shots = process.env.MORROW_SHOTS || "";
const exposure = { recorded_traffic_at_risk: true, decrypt_year_low: 2035, decrypt_year_high: 2040 };
const ANSWERS = {
  "risk.example": { grade: "C", key_exchange: { post_quantum: false }, exposure },
  "safe.example": { grade: "A", key_exchange: { post_quantum: true }, exposure: { recorded_traffic_at_risk: false } },
};
const site = (domain, day, more) => ({ domain, sector: "x", sector_name: "X", grade: "B", checked_at: `2026-12-${day}T09:30:00Z`, ...more });
const READY = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"].map((n, i) => site(`${n}.example`, 10 + i));
const NOT_YET = [
  site("a-rather-long-name-of-an-organisation.example", 21, { grade: "C", reply: null }),
  site("november.example", 22, { grade: "D", reply: { text: "<b>We switch in March.</b>", at: "2026-12-23T08:00:00Z" } }),
  site("oscar.example", 23, { grade: "C", reply: null }),
];
// 40 of 64 ready: the lists' own counts, not the number of rows sent.
const LISTS = {
  full: { ready: { entries: READY, count: 40 }, not: { entries: NOT_YET, count: 24 } },
  empty: { ready: { entries: [], count: 0 }, not: { entries: [], count: 0 } },
};
(async () => {
  const browser = await chromium.launch();
  try {
    for (const [name, width, height, colorScheme] of [["desktop-dark", 1280, 800, "dark"], ["phone-light", 360, 740, "light"]]) {
      const reduced = name === "phone-light";
      const context = await browser.newContext({ viewport: { width, height }, colorScheme, reducedMotion: reduced ? "reduce" : "no-preference" });
      const errors = [], foreign = [];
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
          assert.equal(u.searchParams.get("order"), "popular", "the board must ask for best-known first");
          return mode === "down" ? r.fulfill({ status: 404, json: { detail: "Not Found" } }) : r.fulfill({ json: LISTS[mode][kind] });
        };
        await page.route(/\/api\/public\/checked-safe\?/, list("ready"));
        await page.route(/\/api\/public\/not-ready\?/, list("not"));
        await page.goto(`${base}${path || "/start"}`, { waitUntil: "networkidle" });
        return page;
      };
      const fits = async (page, what) => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name}: ${what} scrolls sideways`);
      const shot = async (page, what, fullPage) => { if (shots) { await page.waitForTimeout(950); await page.screenshot({ path: `${shots}/${name}-${what}.png`, fullPage: !!fullPage }); } };
      const texts = (page, sel) => page.locator(sel).evaluateAll((els) => els.filter((e) => e.getClientRects().length).map((e) => e.textContent));

      // The first screen: the question, one box, one button; the board starts under it.
      let page = await open("full");
      assert.equal((await page.request.get(`${base}/start`)).headers()["x-robots-tag"], "noindex");
      assert.ok(await page.evaluate(() => document.getElementById("board").getBoundingClientRect().top >= innerHeight), `${name}: the board is on the first screen`);
      assert.ok(await page.evaluate(() => document.getElementById("st-down").getBoundingClientRect().bottom <= innerHeight), `${name}: the way down is off the first screen`);
      assert.equal(await page.locator("input:visible").count(), 1);
      assert.equal(await page.locator(".sp-go:visible").count(), 1, "more than one main button");
      await fits(page, "the question"); await shot(page, "ask");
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
      await fits(page, "not yet"); await shot(page, "not-yet");
      await page.goBack();
      await page.locator("#sp-ask").waitFor();

      // The board: the share counts up once it is scrolled to (or is simply there), from the lists' counts.
      const number = () => page.locator("#st-num").innerText();
      if (reduced) assert.equal(await number(), "62.5%", "reduced motion: the number must be there at once");
      else assert.equal(await number(), "0.0%", "the count ran before the board was scrolled to");
      await page.locator("#st-down").click();
      await page.waitForFunction(() => document.getElementById("st-num").innerText === "62.5%");
      await page.waitForFunction(() => Math.abs(document.getElementById("board").getBoundingClientRect().top) < 12);
      assert.equal(await page.evaluate(() => document.activeElement.id), "st-h");
      assert.equal(new URL(page.url()).hash, "", "the way down changed the address");
      assert.equal(await page.locator("#st-num-sr").innerText(), "62.5 percent");
      assert.equal(await page.locator("#st-say").innerText(), "are ready for quantum computers: 40 of 64.");
      assert.equal(await page.locator("#st-bar").getAttribute("aria-label"), "62.5% ready, 37.5% not yet");
      await page.waitForFunction(() => { const b = document.getElementById("st-bar"), y = document.getElementById("st-bar-yes"); return Math.abs(y.offsetWidth / b.offsetWidth - 0.625) < 0.01; });
      assert.equal((await page.locator("#st-ready-n").innerText()) + "/" + (await page.locator("#st-not-n").innerText()), "40/24");
      // Names in the order the list gave them, each a link to its record with the date of its check.
      const shown = reduced ? 6 : 8;
      assert.deepEqual(await texts(page, "#st-ready .st-name"), READY.slice(0, shown).map((e) => e.domain));
      assert.deepEqual(await texts(page, "#st-not .st-name"), NOT_YET.map((e) => e.domain));
      assert.deepEqual(await page.locator("#st-not a").evaluateAll((els) => els.map((a) => a.getAttribute("href"))), NOT_YET.map((e) => "/r/" + e.domain));
      assert.equal(await page.locator("#st-ready .st-row").first().locator("time").textContent(), "checked 10 Dec 2026");
      assert.equal(await page.locator("#st-not .st-reply").innerText(), "Owner\u2019s reply, 23 Dec 2026: \u201c<b>We switch in March.</b>\u201d", "a reply was read as markup");
      await page.locator("#st-not").scrollIntoViewIfNeeded();
      await page.locator("#st-not .st-row").last().scrollIntoViewIfNeeded();
      // Every name arrives (a timeout here means one stayed invisible).
      await page.waitForFunction(() => Array.from(document.querySelectorAll(".st-row")).filter((r) => r.getClientRects().length).every((r) => getComputedStyle(r).opacity === "1"));
      await fits(page, "the board"); await shot(page, "board", true);
      // It counted once: scrolling away and back does not start it again, and nothing keeps moving.
      await page.evaluate(() => scrollTo(0, 0));
      await page.locator("#st-share").scrollIntoViewIfNeeded();
      await page.mouse.move(1, 1);
      await page.waitForTimeout(1500);
      assert.equal(await number(), "62.5%");
      assert.equal(await page.evaluate(() => document.getAnimations().filter((a) => a.playState === "running").length), 0, "something is still moving");
      // The one next action: back to the box, ready to type.
      await page.locator("#st-up").click();
      await page.waitForFunction(() => scrollY === 0);
      assert.equal(await page.evaluate(() => document.activeElement.id), "sp-d");
      // Keyboard focus can be seen on a name.
      await page.locator("#st-down").focus();
      await page.keyboard.press("Tab");
      assert.equal(await page.evaluate(() => document.activeElement.getAttribute("href")), "/r/alpha.example");
      assert.notEqual(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "none", "no focus ring on a name");
      await page.close();

      // Nothing checked on this server: one plain line, no number, no names.
      page = await open("empty");
      await page.locator("#board").scrollIntoViewIfNeeded();
      assert.match(await page.locator("#st-say").innerText(), /^No well-known site has been checked on this server yet/);
      assert.equal(await page.locator("#st-down:visible").count(), 0, "a way down to names that are not there");
      assert.equal(await page.locator("#board .st-row, #board .st-none").count(), 0);
      assert.equal(await page.locator("#st-share:visible, #st-bar:visible, #st-cols:visible, #st-method:visible").count(), 0);
      await fits(page, "no data"); await shot(page, "none");
      await page.close();

      // The lists cannot be read: the same, and the question still answers.
      page = await open("down", "/start?d=safe.example");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await page.locator("#sp-word").innerText(), "Yes.");
      assert.match(await page.locator("#st-say").innerText(), /^The board can\u2019t be read right now\. The check above still works\.$/);
      assert.equal(await page.locator("#board .st-row").count(), 0);
      assert.equal(await page.locator("#st-share:visible, #st-bar:visible, #st-cols:visible, #st-method:visible, #st-down:visible").count(), 0);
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
    console.log("PASS: /start asks one question, then names who is ready and who is not yet, on a desktop and a phone");
  } finally { await browser.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
