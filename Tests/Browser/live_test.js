// Checks the installed app together with a browser on real sites. Run by scripts/system-test.sh.
//
//   node Tests/Browser/live_test.js EXTENSION_FOLDER PROFILE_FOLDER SCREENSHOT_FOLDER
//
// The profile is the default folder of Chrome, because that is where the app registers its helper.

const { chromium } = require("playwright");
const path = require("node:path");
const dns = require("node:dns/promises");

const [extension, profile, shots] = process.argv.slice(2);
const ID = "dbgmdighjheajlbejomneagphdgjokmp";
let failed = 0;
const check = (name, isOK, detail = "") => {
  console.log(`${isOK ? "ok   " : "FAIL "} ${name}${isOK ? "" : " " + JSON.stringify(detail)}`);
  if (!isOK) failed++;
};
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Uses the buttons of the popup on a real site, and looks names up the way every other app does. */
async function blockAndAllow(context, worker) {
  const resolves = (host) => dns.lookup(host, { family: 4 }).then(() => true, () => false);
  const page = await context.newPage();
  await page.goto("https://en.wikipedia.org/wiki/Cat", { waitUntil: "load", timeout: 30000 });
  const pictures = () => page.evaluate(() => [...document.images].filter((image) => image.src.includes("//upload.wikimedia.org/") && image.naturalWidth > 1).length);
  const tab = await worker.evaluate(async () => (await chrome.tabs.query({ url: "https://en.wikipedia.org/*" }))[0].id);
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${ID}/popup.html?tab=${tab}`);
  const press = async (name, host) => {
    await popup.getByRole("button", { name: `${name} ${host}`, exact: true }).click();
    const names = [await resolves(host), await resolves("commons.wikimedia.org")];   // at once, before the page loads again
    await wait(5000);
    return names;
  };
  const before = await pictures();
  check("the page shows pictures", before > 0, before);
  let names = await press("Block", "upload.wikimedia.org");
  check("Block stops the host for the whole Mac at once", !names[0], names);
  check("Block leaves the other hosts of the domain alone", names[1], names);
  check("Block removes the pictures from the page", await pictures() === 0, await pictures());
  names = await press("Allow", "upload.wikimedia.org");
  check("Allow brings the host back at once", names[0], names);
  check("Allow brings the pictures back", await pictures() > 0, await pictures());
  await press("Reset", "upload.wikimedia.org");
  check("Reset leaves the host open", await resolves("upload.wikimedia.org") && await pictures() > 0);

  const choose = (action) => popup.evaluate((action) => chrome.runtime.sendMessage({ type: "setDomain", host: "ad.doubleclick.net", page: "en.wikipedia.org", hosts: [], action }), action);
  check("a list blocks two ad hosts", !await resolves("ad.doubleclick.net") && !await resolves("stats.g.doubleclick.net"));
  await choose("allow");
  await wait(1200);                                            // macOS keeps a blocked answer for a second
  check("Allow opens one of them", await resolves("ad.doubleclick.net"));
  check("and the other one stays blocked", !await resolves("stats.g.doubleclick.net"));
  await choose("reset");
  check("Reset blocks it again", !await resolves("ad.doubleclick.net"));
  await popup.close();
  await page.close();
}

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

  await blockAndAllow(context, worker);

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
