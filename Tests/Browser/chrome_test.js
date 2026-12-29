// Runs the extension in a real browser against the real `netguardd`, with a small local web site.
//
//   node Tests/Browser/chrome_test.js NETGUARDD [SCREENSHOT_FOLDER]
//
// CHROME names the browser. It must be Chromium or Chrome for Testing: branded Chrome ignores --load-extension.
// DATA uses an existing NetGuard folder instead of small test lists, and checks that Chrome accepts every rule in it.

const { chromium } = require("playwright");
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const binary = path.resolve(process.argv[2]);
const shots = process.argv[3] && path.resolve(process.argv[3]);
const work = fs.mkdtempSync(path.join(os.tmpdir(), "netguard-chrome-"));
const data = process.env.DATA ? path.resolve(process.env.DATA) : path.join(work, "data");
const profile = path.join(work, "profile");
const extension = path.resolve(__dirname, "../../Extension");
const ID = "dbgmdighjheajlbejomneagphdgjokmp";
let failed = 0;

function check(name, isOK, detail = "") {
  console.log(`${isOK ? "ok   " : "FAIL "} ${name}${isOK ? "" : " " + JSON.stringify(detail)}`);
  if (!isOK) failed++;
}
async function until(test, seconds = 10) {
  const end = Date.now() + seconds * 1000;
  let value;
  while (Date.now() < end) {
    try { value = await test(); } catch { value = undefined; }
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return value;
}
/** Plays the app. The extension filters only while it is open. */
let app;
const openApp = () => new Promise((resolve) => {
  app = spawn("python3", [path.join(__dirname, "../app_open.py"), data], { stdio: ["pipe", "pipe", "inherit"] });
  app.stdout.once("data", resolve);
});
const settings = () => JSON.parse(fs.readFileSync(path.join(data, "settings.json"), "utf8"));

const LIST = `
||ads.test^$third-party
/banner/*
/tracker.js$script
news.test##.promo
##.ad-box
###late-ad
##[data-sponsor]
@@/banner/allowed.png
`;
const PAGE = `<!doctype html><title>News</title>
<style>body{font:16px system-ui;margin:24px;max-width:760px} .card{border:1px solid #ccc;padding:12px;margin:10px 0}</style>
<h1 id="headline">Town library opens again</h1>
<p>The library on Main Street opens its doors on Monday after a year of repairs.</p>
<div class="promo card">Site specific advertisement</div>
<div class="ad-box card">General advertisement</div>
<div data-sponsor class="card">Sponsored by a shop</div>
<div id="newsletter" class="card">Subscribe to our newsletter</div>
<img id="blocked-image" src="/banner/ad.png" width="300" height="60">
<img id="allowed-image" src="/banner/allowed.png" width="20" height="20">
<iframe id="ad-frame" src="http://frame.ads.test:PORT/frame.html" width="300" height="60"></iframe>
<iframe id="dns-frame" src="http://dns-blocked.test:PORT/frame.html" width="300" height="60"></iframe>
<script src="http://cdn.test:PORT/tracker.js"></script>
<script src="http://cdn.test:PORT/library.js"></script>
<script src="http://sub.cdn.test:PORT/library.js"></script>
<iframe id="other-ad" src="http://other.ads.test:PORT/frame.html" width="300" height="60"></iframe>
<script>setTimeout(() => document.body.insertAdjacentHTML("beforeend", '<div id="late-ad" class="card">Late advertisement</div>'), 300)</script>`;

const requests = [];
const server = http.createServer((request, response) => {
  requests.push(`${request.headers.host.split(":")[0]}${request.url}`);
  if (request.url.endsWith(".js")) { response.setHeader("content-type", "text/javascript"); return response.end("window.loaded = (window.loaded ?? 0) + 1"); }
  if (request.url.endsWith(".png")) {
    response.setHeader("content-type", "image/svg+xml");
    return response.end('<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20"><rect width="20" height="20" fill="green"/></svg>');
  }
  response.setHeader("content-type", "text/html");
  response.end(request.url === "/frame.html" ? "<b>Advertisement</b>" : PAGE.replaceAll("PORT", server.address().port));
});

(async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  if (!process.env.DATA) {
    fs.mkdirSync(path.join(data, "lists"), { recursive: true });
    fs.writeFileSync(path.join(data, "lists/page.txt"), LIST);
    fs.writeFileSync(path.join(data, "lists/dns.txt"), "||dns-blocked.test^\n");
    const now = Date.now() / 1000;
    const list = (id, name, layers) => ({ id, name, layers, url: "https://example.invalid/" + id, category: "ads", enabled: true });
    const known = ["adguard-dns", "easylist", "easyprivacy", "urlhaus", "apple-telemetry", "easylist-cookies"].map((id) => ({ ...list(id, id, 1), enabled: false }));
    fs.writeFileSync(path.join(data, "settings.json"), JSON.stringify({ lists: [list("page", "Page list", 2), list("dns", "DNS list", 1), ...known] }));
    fs.writeFileSync(path.join(data, "lists.json"), JSON.stringify(Object.fromEntries(["page", "dns"].map((id) => [id, { lastChecked: now, lastUpdated: now, byteCount: 1, ruleCount: 0, unsupported: {} }]))));
  }

  await openApp();

  // Chromium reads native messaging hosts from its profile folder when that is not the default one.
  const wrapper = path.join(work, "host.sh");
  fs.writeFileSync(wrapper, `#!/bin/sh\nexec "${binary}" "$1" --data "${data}"\n`, { mode: 0o755 });
  const hosts = path.join(profile, "NativeMessagingHosts");
  fs.mkdirSync(hosts, { recursive: true });
  fs.writeFileSync(path.join(hosts, "io.github.kodekit.netguard.json"), JSON.stringify({
    name: "io.github.kodekit.netguard", description: "Test", path: wrapper, type: "stdio", allowed_origins: [`chrome-extension://${ID}/`],
  }));

  const context = await chromium.launchPersistentContext(profile, {
    channel: process.env.CHROME ? undefined : "chromium", executablePath: process.env.CHROME, headless: process.env.HEADED !== "1",
    viewport: { width: 1000, height: 760 }, deviceScaleFactor: 2,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, "--host-resolver-rules=MAP *.test 127.0.0.1"],
  });
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
  worker.on("console", (message) => console.log("      worker:", message.text()));
  check("the extension has the expected ID", worker.url().includes(ID), worker.url());

  const started = Date.now();
  const count = () => worker.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).length);
  await until(async () => (await worker.evaluate(() => chrome.storage.local.get("revision"))).revision, 50);
  const compiled = JSON.parse(fs.readFileSync(path.join(data, "compile.json"), "utf8")).browserRules;
  check(`Chrome accepts all ${compiled} rules`, compiled > 0 && await count() === compiled, await count());
  console.log(`      ready after ${Date.now() - started} ms`);
  if (process.env.DATA) return finish(context);

  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const open = async () => { requests.length = 0; await page.goto(`http://www.news.test:${port}/`); await page.waitForTimeout(900); };
  const isVisible = (selector) => page.locator(selector).isVisible();
  await open();
  check("hides the rule for this site", !await isVisible(".promo"));
  check("hides a class from the general rules", !await isVisible(".ad-box"));
  check("hides a general rule without class", !await isVisible("[data-sponsor]"));
  check("hides an element that appears later", await page.locator("#late-ad").count() === 1 && !await isVisible("#late-ad"));
  check("keeps the content", await isVisible("#headline") && await isVisible("#newsletter"));
  check("blocks by address", !requests.some((item) => item.endsWith("/banner/ad.png")) && !requests.includes("cdn.test/tracker.js"), requests);
  check("applies exceptions", requests.includes("www.news.test/banner/allowed.png") && await isVisible("#allowed-image"));
  check("loads normal scripts", requests.includes("cdn.test/library.js"));
  check("removes the box of a blocked picture and frame", !await isVisible("#blocked-image") && !await isVisible("#ad-frame"));
  check("removes the box of a frame that DNS blocks", !await isVisible("#dns-frame"));
  check("causes no script errors", errors.length === 0, errors);
  if (shots) await page.screenshot({ path: path.join(shots, "chrome-page-filtered.png"), clip: { x: 0, y: 0, width: 1000, height: 420 } });

  const tab = await worker.evaluate(async () => (await chrome.tabs.query({ url: "http://www.news.test/*" }))[0].id);
  const popup = await context.newPage();
  await popup.setViewportSize({ width: 340, height: 420 });
  const openPopup = async () => { await popup.goto(`chrome-extension://${ID}/popup.html?tab=${tab}`); await popup.waitForFunction(() => !/Connecting/.test(document.body.innerText)); };
  const row = (host) => popup.locator("li").filter({ has: popup.locator(`.name[title^="${host}\\a "]`) });
  const press = async (host, name) => { await row(host).getByRole("button", { name }).click(); await page.waitForTimeout(name === "Allow" ? 2200 : 900); };
  const reload = async () => { requests.length = 0; await page.reload().catch(() => {}); await page.waitForTimeout(600); };
  await openPopup();
  check("the popup is connected", await popup.locator("#status").innerText() === "Connected to the app");
  check("the popup lists the hosts of the page", await row("cdn.test").count() === 1 && /blocked/.test(await row("dns-blocked.test").innerText()), await popup.locator("ul").innerText());
  check("the popup marks hosts with blocked requests", /partly blocked/.test(await row("frame.ads.test").innerText()));
  if (shots) await popup.screenshot({ path: path.join(shots, "chrome-popup.png") });

  const rules = () => settings().userRules.map((rule) => rule.text).join();
  const loaded = (item) => requests.includes(item);

  await press("cdn.test", "Block");
  check("Block saves a rule for the exact host in the app", rules() === "|cdn.test^", rules());
  await reload();
  check("Block stops that host at once", !requests.some((item) => item.startsWith("cdn.test")), requests);
  check("Block leaves its subdomain alone", loaded("sub.cdn.test/library.js"), requests);
  await press("cdn.test", "Allow");
  check("Allow replaces the block", rules() === "@@|cdn.test^", rules());
  await reload();
  check("Allow lets the host load again, tracker included", loaded("cdn.test/library.js") && loaded("cdn.test/tracker.js"), requests);
  await press("cdn.test", "Reset");
  await reload();
  check("Reset removes the rule", rules() === "" && loaded("cdn.test/library.js") && !loaded("cdn.test/tracker.js"), requests);

  await press("frame.ads.test", "Allow");
  await reload();
  check("Allow opens one host that a list blocks", rules() === "@@|frame.ads.test^" && loaded("frame.ads.test/frame.html") && await isVisible("#ad-frame"), requests);
  check("Allow leaves the other hosts of that domain blocked", !loaded("other.ads.test/frame.html"), requests);
  await press("frame.ads.test", "Reset");

  // The host that is open right now.
  await press("www.news.test", "Block");
  await reload();
  check("Block works for the open page", rules() === "|www.news.test^" && !requests.some((item) => item.startsWith("www.news.test")), requests);
  const sibling = await context.newPage();
  await sibling.goto(`http://news.test:${port}/`);
  check("the same site without www still opens", await sibling.locator("#headline").isVisible());
  await openPopup();
  check("the popup works on the blocked page", /your rule/.test(await row("www.news.test").innerText()));
  await press("www.news.test", "Reset");
  await reload();
  check("Reset opens the page again", rules() === "" && await isVisible("#headline"), requests);
  await openPopup();

  await popup.locator("#filtering").click({ force: true });
  await until(() => popup.getByText("Not filtered").count());
  await page.waitForTimeout(900);
  check("the site switch adds the site to the app's allowlist", settings().allowlist.map((item) => item.domain + item.includeSubdomains).join() === "www.news.testfalse", settings().allowlist);
  check("ads show on the allowed site", await isVisible(".promo") && await isVisible(".ad-box") && requests.some((item) => item.endsWith("/banner/ad.png")));
  await sibling.reload(); await sibling.waitForTimeout(600);
  check("the site switch leaves other hosts of the site filtered", !await sibling.locator(".promo").isVisible());
  if (shots) await popup.screenshot({ path: path.join(shots, "chrome-popup-off.png") });
  await popup.locator("#filtering").click({ force: true });
  await until(() => settings().allowlist.length === 0);
  await page.waitForTimeout(900);
  check("the switch turns filtering on again", !await isVisible(".promo"));

  // The picker, as the popup starts it.
  await page.bringToFront();
  await worker.evaluate((id) => chrome.scripting.executeScript({ target: { tabId: id }, files: ["picker.js"] }), tab);
  const box = await page.locator("#newsletter").boundingBox();
  await page.mouse.move(box.x + 20, box.y + 20);
  await page.mouse.click(box.x + 20, box.y + 20);
  if (shots) await page.screenshot({ path: path.join(shots, "chrome-hide-element.png") });
  await page.keyboard.press("Enter");                          // the Hide button has the focus
  await until(() => settings().userRules.length);
  check("the picker saves a rule in the app", settings().userRules[0]?.text === "www.news.test###newsletter", settings().userRules);
  check("the picked element disappears", await until(async () => !await isVisible("#newsletter")));
  await open();
  check("and stays hidden", !await isVisible("#newsletter") && await isVisible("#headline"));

  // YouTube describes its ads in the data of the player. The page here has the same shape.
  await context.route("https://www.youtube.com/**", (route) => route.fulfill({
    contentType: route.request().url().endsWith("/player") ? "application/json" : "text/html",
    body: route.request().url().endsWith("/player") ? '{"playerResponse":{"videoDetails":{},"adSlots":[1]}}'
      : '<script>var ytInitialPlayerResponse = {"videoDetails":{"title":"A"},"adPlacements":[1],"playerAds":[1]};</script>',
  }));
  const video = await context.newPage();
  await video.goto("https://www.youtube.com/watch");
  const player = await video.evaluate(async () => ({
    first: Object.keys(window.ytInitialPlayerResponse), parsed: Object.keys(JSON.parse('{"adPlacements":[1],"streamingData":{}}')),
    next: Object.keys((await (await fetch("/player")).json()).playerResponse),
  }));
  check("removes ads from YouTube's player data", JSON.stringify(player) === '{"first":["videoDetails"],"parsed":["streamingData"],"next":["videoDetails"]}', player);
  await video.close();

  // Closing the app ends all blocking, and opening it brings everything back.
  const isOff = () => worker.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).some((rule) => rule.priority === 100));
  app.kill("SIGKILL");
  check("closing the app reaches the browser", await until(isOff, 5));
  await open();
  check("nothing is blocked while the app is closed", await isVisible(".promo") && await isVisible(".ad-box") && requests.some((item) => item.endsWith("/banner/ad.png"))
    && requests.includes("cdn.test/tracker.js"), requests);
  await openPopup();
  check("the popup says that the app is closed", await popup.locator("#status").innerText() === "NetGuard is closed");
  if (shots) await popup.screenshot({ path: path.join(shots, "chrome-popup-closed.png") });
  await openApp();
  check("opening the app reaches the browser", await until(async () => !await isOff(), 5));
  await open();
  check("and blocking is back", !await isVisible(".promo") && !requests.some((item) => item.endsWith("/banner/ad.png")), requests);

  // A change in the app reaches an open browser without a restart.
  execFileSync("python3", ["-c", `
import json, os
p = ${JSON.stringify(path.join(data, "settings.json"))}
s = json.load(open(p)); s["protectionEnabled"] = False
json.dump(s, open(p + ".new", "w")); os.replace(p + ".new", p)`]);
  await until(async () => await worker.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).some((rule) => rule.priority === 100)));
  await open();
  check("switching the app off reaches Chrome", await isVisible(".promo") && requests.some((item) => item.endsWith("/banner/ad.png")));
  await openPopup();
  check("the popup says so", await popup.locator("#status").innerText() === "Filtering is off");
  const connections = fs.readdirSync(path.join(data, "connections"));
  check("the app can see the connection", connections.length === 1, connections);
  await finish(context);
  check("the connection ends with the browser", await until(() => fs.readdirSync(path.join(data, "connections")).length === 0));
  report();

  async function finish(context) { await context.close(); if (process.env.DATA) report(); }
  function report() {
    server.close();
    fs.rmSync(work, { recursive: true, force: true });
    console.log(`\n${failed} failed`);
    process.exit(failed ? 1 : 0);
  }
})().catch((error) => { console.error(error); process.exit(1); });
