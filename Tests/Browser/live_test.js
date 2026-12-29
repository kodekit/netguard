// Checks the installed app together with a browser on real sites. Run by scripts/system-test.sh.
//
//   node Tests/Browser/live_test.js EXTENSION_FOLDER PROFILE_FOLDER SCREENSHOT_FOLDER
//
// The profile is the default folder of Chrome, because that is where the app registers its helper.

const { chromium } = require("playwright");
const path = require("node:path");

const [extension, profile, shots] = process.argv.slice(2);
const ID = "dbgmdighjheajlbejomneagphdgjokmp";
let failed = 0;
const check = (name, isOK, detail = "") => {
  console.log(`${isOK ? "ok   " : "FAIL "} ${name}${isOK ? "" : " " + JSON.stringify(detail)}`);
  if (!isOK) failed++;
};
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

(async () => {
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium", viewport: { width: 1100, height: 760 }, deviceScaleFactor: 2,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
  worker.on("console", (message) => console.log("      worker:", message.text()));
  let count = 0;
  for (let round = 0; round < 60 && count < 1000; round++) {
    await wait(500);
    count = await worker.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).length);
  }
  check("the app compiles and sends the rules on first contact", count > 1000, count);

  for (const [name, address] of [["news", "https://www.theguardian.com/international"], ["video", "https://www.youtube.com/watch?v=aqz-KE-bpKQ"]]) {
    const page = await context.newPage();
    try {
      await page.goto(address, { waitUntil: "domcontentloaded", timeout: 20000 });
      await wait(3000);
      const tab = await worker.evaluate(async (url) => (await chrome.tabs.query({})).find((item) => item.url?.startsWith(url))?.id, new URL(page.url()).origin);
      if (name === "video") {
        // YouTube often asks data centres to sign in, and then there is no player to check.
        const player = await page.evaluate(() => ({ status: window.ytInitialPlayerResponse?.playabilityStatus?.status, fields: Object.keys(window.ytInitialPlayerResponse ?? {}) }));
        console.log("      YouTube player:", JSON.stringify(player));
        check("YouTube's player data has no ads", !player.fields.some((field) => /^ad|playerAds/.test(field)), player);
      } else {
        const popup = await context.newPage();
        await popup.setViewportSize({ width: 340, height: 480 });
        await popup.goto(`chrome-extension://${ID}/popup.html?tab=${tab}`);
        await popup.waitForFunction(() => !/Connecting/.test(document.body.innerText));
        check("the popup is connected to the installed app", await popup.locator("#status").innerText() === "Connected to the app");
        console.log("      hosts:", (await popup.locator("li").allInnerTexts()).join(" | ").replaceAll("\n", " "));
        await popup.screenshot({ path: path.join(shots, "chrome-popup-live.png") });
        await popup.close();
      }
    } catch (error) {
      check(`${name} page`, false, error.message.split("\n")[0]);
    }
    await page.close();
  }
  await wait(1500);                                            // the last report of blocked requests
  // The caller takes pictures of the app while the browser is connected.
  if (process.env.HOLD) await wait(Number(process.env.HOLD) * 1000);
  await context.close();
  console.log(`${failed} failed in the browser`);
  process.exit(failed ? 1 : 0);
})().catch((error) => { console.error(error); process.exit(1); });
