// /march-2027 in a real browser: the countdown before and after the date, every answer, a wrong
// address, checks switched off (with and without a stored answer), Re-check, Back, a shared link,
// phone width, keyboard focus, no script errors, and nothing requested from another origin.
// Answers are stubbed; no site is contacted.
const { chromium } = require("../.tools/video/node_modules/playwright");
const assert = require("node:assert/strict");
const base = (process.env.MORROW_E2E_BASE_URL || "http://127.0.0.1:8001").replace(/\/$/, "");
const shots = process.env.MORROW_SHOTS || "";
const CHROME = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o";
const common = { sources: [{ who: "Chrome", url: CHROME }], checked: "2026-12-18", board_url: "/threat",
  leaf_note: "Only the certificate authorities' keys count. A site's own certificate key on P-256 is not affected by this change." };
const grade = (domain, ca) => Object.assign({ domain, grade: "C", scanned_at: "2026-12-26T09:30:00Z", cached: false, key_exchange: { post_quantum: false } }, ca ? { ca_p256: Object.assign({}, common, ca) } : {});
const AFFECTED = { state: "affected", affected: true, broken: false, severity: "high",
  headline: "<b>This site's certificate chain will be blocked by Chrome on 15 March 2027.</b>",
  detail: "Its chain includes a certificate authority with an ECDSA P-256 key: Test CA E1.",
  deadlines: [{ id: "CA_P256_CHAIN_BLOCKED", who: "Chrome, Edge and Apple", date: "2027-03-15", days_left: 79, passed: false, severity: "high", source_url: CHROME, text: "Chrome, Edge and Apple devices block this chain on 15 March 2027, in 79 days." }],
  fix: "Ask your certificate provider for a certificate whose whole chain, every intermediate and the root, uses ECDSA P-384 or RSA (3072-bit or more) CA keys, then install it with the new intermediates. Your site's own key does not have to change for this.",
  chain: { checked: true, cas: [{ role: "intermediate", subject: "Test CA E1", key: "ECDSA P-256", p256: true }, { role: "root", subject: "Test Root X2", key: "ECDSA P-384", p256: false }] } };
const CLEAR = { state: "not_affected", affected: false, broken: false, severity: "info", deadlines: [], fix: "",
  headline: "Not affected by the March 2027 deadline: no P-256 certificate authority in its chain.",
  detail: "Checked every certificate authority in the chain it serves, up to its root: Test Root X1, RSA 4096.",
  chain: { checked: true, cas: [{ role: "intermediate", subject: "Test CA R3", key: "RSA 2048", p256: false }, { role: "root", subject: "Test Root X1", key: "RSA 4096", p256: false }] } };
const UNKNOWN = { state: "unknown", affected: null, broken: false, severity: "info", deadlines: [], fix: "",
  headline: "Could not tell: the server sent no intermediate certificate, so the chain to the root is unknown.",
  detail: "Serve the full chain (leaf plus intermediates); clients that cannot fetch the missing certificate already fail." };
const OFF = { status: 503, json: { error: "disabled", detail: "The public grade is switched off on this server." } };
const LIVE = { "hit.example": AFFECTED, "clear.example": CLEAR, "dark.example": UNKNOWN, "old.example": null };
const STORED = { "kept.example": CLEAR };
(async () => {
  const browser = await chromium.launch();
  try {
    for (const [name, width, height, colorScheme] of [["desktop-dark", 1280, 800, "dark"], ["phone-light", 360, 740, "light"]]) {
      const context = await browser.newContext({ viewport: { width, height }, colorScheme, reducedMotion: name === "phone-light" ? "reduce" : "no-preference" });
      const page = await context.newPage();
      const errors = [], foreign = [], asked = [];
      page.on("pageerror", (e) => errors.push(String(e)));
      page.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("data:")) foreign.push(r.url()); });
      await page.route("**/api/public/grade/*", (r) => {
        const url = new URL(r.request().url()), d = decodeURIComponent(url.pathname.split("/").pop());
        asked.push(d + url.search);
        if (url.searchParams.get("stored")) return r.fulfill(d in STORED ? { json: grade(d, STORED[d]) } : { status: 404, json: { error: "not_graded", detail: "x" } });
        if (d in LIVE) return r.fulfill({ json: grade(d, LIVE[d]) });
        if (d === "off.example" || d in STORED) return r.fulfill(OFF);
        return r.fulfill({ status: 504, json: { error: "unresolvable", detail: "x" } });
      });
      const fits = async (what) => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name}: ${what} scrolls sideways`);
      const shot = async (what, fullPage) => { if (shots) { await page.waitForTimeout(950); await page.screenshot({ path: `${shots}/${name}-${what}.png`, fullPage: !!fullPage }); } };
      const word = () => page.locator("#mr-word").innerText();
      const text = async (sel) => (await page.locator(sel).innerText()).replace(/\s+/g, " ").trim();

      // Before the date: 26 Dec 2026 12:00 UTC is 78 days and 12 hours short of it.
      await page.clock.setFixedTime(new Date("2026-12-26T12:00:00Z"));
      await page.goto(`${base}/march-2027`, { waitUntil: "networkidle" });
      assert.equal(await text("#mr-count"), "78 days 12 hours 0 minutes until 00:00 UTC on 15 March 2027");
      assert.equal(await page.locator(".mr-sec h2").count(), 7);
      assert.equal(await page.locator("#mr-ans").isVisible(), false);
      await fits("the question"); await shot("ask"); await shot("page", true);

      // The keyboard reaches the box and the button, and the button shows where focus is.
      await page.locator("#mr-d").focus();
      await page.keyboard.press("Tab");
      assert.equal(await page.evaluate(() => document.activeElement.id), "mr-go");
      assert.notEqual(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "none", "no focus ring on Check");

      await page.locator("#mr-go").click();
      assert.match(await text("#mr-note"), /Type a website address/);
      await page.locator("#mr-d").fill("https://HIT.example/shop?x=1");
      await page.keyboard.press("Enter");
      await page.locator("#mr-ans").waitFor();
      assert.equal(await word(), "Affected.");
      assert.equal(await page.locator("#mr-act").getAttribute("href"), "/hit.example#make-safe");
      assert.equal(await page.evaluate(() => document.activeElement.id), "mr-word");
      assert.match(page.url(), /\/march-2027\?d=hit\.example$/);
      assert.equal(await page.locator('#mr-chain .cd[data-state="affected"]').count(), 1);
      assert.match(await text("#mr-chain .cd-h"), /^<b>This site/, "answer text was read as markup");
      assert.equal(await page.locator("#mr-chain .cd-h b").count(), 0, "answer text was read as markup");
      assert.match(await text("#mr-chain"), /in 79 days\. source/);
      assert.match(await text("#mr-chain"), /What to do: Ask your certificate provider/);
      assert.equal(await page.locator('#mr-chain a[href="/march-2027"]').count(), 0, "the page links to itself");
      await page.locator("#mr-chain summary").click();
      assert.match(await text("#mr-chain .cd-chain"), /intermediate: Test CA E1 · ECDSA P-256/);
      assert.match(await text("#mr-when"), /sent on 26 Dec 2026, 09:30 UTC/);
      assert.equal(await page.locator(".mr-go:visible").count(), 2, "the Check button and one action");
      await fits("affected"); await shot("affected"); await shot("affected-page", true);
      await page.locator("#mr-fresh").click();
      await page.waitForFunction(() => document.getElementById("main").getAttribute("data-state") === "answer");
      assert.ok(asked.includes("hit.example?fresh=1"), "Re-check now did not ask for a fresh check");
      assert.equal(await word(), "Affected.");

      await page.goBack();
      await page.locator("#mr-ans").waitFor({ state: "hidden" });
      assert.equal(await page.locator("#mr-d").inputValue(), "");
      await page.locator("#mr-d").fill("nowhere.example");
      await page.locator("#mr-go").click();
      await page.getByText("There's no website at nowhere.example").waitFor();
      assert.equal(await page.locator("#mr-ans").isVisible(), false);
      await shot("wrong");

      for (const [d, w, href] of [["clear.example", "Not affected.", "/clear.example"], ["dark.example", "Couldn't tell.", "/dark.example#march-2027"], ["old.example", "Couldn't tell.", "/old.example#march-2027"]]) {
        await page.goto(`${base}/march-2027?d=${d}`, { waitUntil: "networkidle" });
        await page.locator("#mr-ans").waitFor();
        assert.equal(await word(), w);
        assert.equal(await page.locator("#mr-act").getAttribute("href"), href);
        await fits(d); await shot(d.split(".")[0]);
      }
      assert.match(await text("#mr-why"), /did not read the site's certificate chain/);
      assert.match(await text("#mr-when"), /^Morrow checked this site on 26 Dec 2026/);

      // Checks switched off on the server: said plainly, and never an answer that was not measured.
      await page.goto(`${base}/march-2027?d=off.example`, { waitUntil: "networkidle" });
      await page.getByText("Live checks are switched off on this server, so off.example was not checked").waitFor();
      assert.equal(await page.locator("#mr-ans").isVisible(), false);
      assert.ok(asked.includes("off.example?stored=1"));
      await fits("switched off"); await shot("off");
      await page.goto(`${base}/march-2027?d=kept.example`, { waitUntil: "networkidle" });
      await page.locator("#mr-ans").waitFor();
      assert.equal(await word(), "Not affected.");
      assert.equal(await text("#mr-why"), "Live checks are switched off on this server. This is the answer Morrow stored on 26 Dec 2026, 09:30 UTC, not a new check.");
      assert.equal(await page.locator("#mr-when").isVisible(), false);
      assert.equal(await page.locator("#mr-fresh").isVisible(), false);
      await fits("stored"); await shot("stored");
      await page.locator("#mr-again").click();
      assert.equal(await page.locator("#mr-d").inputValue(), "");
      assert.equal(await page.locator("#mr-ans").isVisible(), false);

      // After the date the same clock counts up, and says since.
      await page.clock.setFixedTime(new Date("2027-03-20T06:30:00Z"));
      await page.goto(`${base}/march-2027`, { waitUntil: "networkidle" });
      assert.equal(await text("#mr-count"), "5 days 6 hours 30 minutes since 00:00 UTC on 15 March 2027");
      assert.equal(await page.locator("#mr-count").getAttribute("data-past"), "1");
      await fits("after the date"); await shot("after");
      assert.deepEqual(errors, []); assert.deepEqual(foreign, []);
      await context.close();
    }
    console.log("PASS: /march-2027 counts to the date and from it, and answers affected, not affected or couldn't tell, on a desktop and a phone");
  } finally { await browser.close(); }
})().catch((e) => { console.error(e); process.exit(1); });
