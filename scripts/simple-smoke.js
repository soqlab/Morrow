// /simple in a real browser: every answer, a wrong address, Back, a shared link, phone width, no
// script errors, and nothing requested from another origin. Answers are stubbed; no site is contacted.
const { chromium } = require("../.tools/video/node_modules/playwright");
const assert = require("node:assert/strict");
const base = (process.env.MORROW_E2E_BASE_URL || "http://127.0.0.1:8001").replace(/\/$/, "");
const shots = process.env.MORROW_SHOTS || "";
const exposure = { recorded_traffic_at_risk: true, decrypt_year_low: 2035, decrypt_year_high: 2040 };
const ANSWERS = {
  "risk.example": { grade: "C", key_exchange: { post_quantum: false }, exposure },
  "safe.example": { grade: "A", key_exchange: { post_quantum: true }, exposure: { recorded_traffic_at_risk: false } },
  "dated.example": { grade: "C", key_exchange: { post_quantum: false }, exposure, ca_p256: { affected: true, headline: "<b>This site's certificate chain will be blocked by Chrome on 15 March 2027.</b>" } },
  "unseen.example": { grade: "F", key_exchange: { post_quantum: false, observed: false }, exposure: {} },
};
(async () => {
  const browser = await chromium.launch();
  try {
    for (const [name, width, height, colorScheme] of [["desktop-dark", 1280, 800, "dark"], ["phone-light", 360, 740, "light"]]) {
      const page = await (await browser.newContext({ viewport: { width, height }, colorScheme, reducedMotion: name === "phone-light" ? "reduce" : "no-preference" })).newPage();
      const errors = [], foreign = [];
      page.on("pageerror", (e) => errors.push(String(e)));
      page.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("data:")) foreign.push(r.url()); });
      await page.route("**/api/public/grade/*", (r) => {
        const body = ANSWERS[decodeURIComponent(r.request().url().split("/").pop())];
        return r.fulfill(body ? { json: body } : { status: 504, json: { error: "unresolvable", detail: "x" } });
      });
      const fits = async (what) => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name}: ${what} scrolls sideways`);
      const shot = async (what) => { if (shots) { await page.waitForTimeout(950); await page.screenshot({ path: `${shots}/${name}-${what}.png` }); } };
      const word = () => page.locator("#sp-word").innerText();
      await page.goto(`${base}/simple`, { waitUntil: "networkidle" });
      await fits("the question"); await shot("ask");
      await page.locator("#sp-go").click();
      assert.match(await page.locator("#sp-note").innerText(), /Type a website address/);
      await page.locator("#sp-d").fill("https://RISK.example/shop?x=1");
      await page.keyboard.press("Enter");
      await page.locator("#sp-ans").waitFor();
      assert.equal(await word(), "Not yet.");
      assert.match(await page.locator("#sp-why").innerText(), /2035 to 2040/);
      assert.equal(await page.locator("#sp-act").getAttribute("href"), "/risk.example#make-safe");
      assert.equal(await page.evaluate(() => document.activeElement.id), "sp-word");
      assert.equal(await page.locator(".sp-go:visible").count(), 1, "more than one main button");
      await fits("not yet"); await shot("not-yet");
      await page.goBack();
      await page.locator("#sp-ask").waitFor();
      await page.locator("#sp-d").fill("nowhere.example");
      await page.locator("#sp-go").click();
      await page.getByText("There's no website at nowhere.example").waitFor();
      await shot("wrong");
      for (const [d, w] of [["safe.example", "Yes."], ["unseen.example", "Can't tell."], ["dated.example", "Not yet."]]) {
        await page.goto(`${base}/simple?d=${d}`, { waitUntil: "networkidle" });
        await page.locator("#sp-ans").waitFor();
        assert.equal(await word(), w); await fits(d); await shot(d.split(".")[0]);
      }
      assert.match(await page.locator("#sp-also").innerText(), /^<b>This site/, "answer text was read as markup");
      await page.locator("#sp-again").click();
      assert.equal(await page.locator("#sp-d").inputValue(), "");
      assert.deepEqual(errors, []); assert.deepEqual(foreign, []);
      await page.context().close();
    }
    console.log("PASS: /simple gives one answer and one button, on a desktop and a phone");
  } finally { await browser.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
