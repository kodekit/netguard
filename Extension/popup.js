// Shows the current site and changes the app's rules for it. Every choice is saved in the NetGuard app.

const byID = (id) => document.getElementById(id);
// ?tab=ID lets a test open the popup in a tab of its own.
const wanted = Number(new URLSearchParams(location.search).get("tab"));
const tab = wanted ? await chrome.tabs.get(wanted) : (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
const page = /^https?:/.test(tab?.url ?? "") ? new URL(tab.url).hostname : null;
// The page's own host is always there, also when a rule keeps the page from loading.
const hosts = page ? [...new Set([page, ...await hostsOnPage()])] : [];

byID("open").addEventListener("click", () => chrome.runtime.sendMessage({ type: "openApp" }).then(() => window.close()));
byID("hide").addEventListener("click", async () => {
  await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["picker.js"] });
  window.close();
});
byID("filtering").addEventListener("change", ({ target }) =>
  change({ type: "setSite", host: page, isOn: target.checked }, true));

show(await chrome.runtime.sendMessage({ type: "site", tab: tab?.id, host: page ?? "", hosts }));

/** Every host that the page and its frames asked for. Failed requests are included. */
async function hostsOnPage() {
  const collect = () => performance.getEntriesByType("resource").map((entry) => new URL(entry.name).hostname)
    .concat([...document.querySelectorAll("iframe[src],script[src],img[src]")].map((element) => new URL(element.src, location.href).hostname));
  const results = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func: collect }).catch(() => []);
  return [...new Set(results.flatMap((item) => item.result ?? []))].filter(Boolean);
}

async function change(message, reloads, wasBlocked = false) {
  for (const control of document.querySelectorAll("input,li button")) control.disabled = true;
  const answer = await chrome.runtime.sendMessage({ ...message, tab: tab.id, hosts });
  show(answer);
  if (!reloads || answer.error) return;
  // The browser remembers for a second that a name was blocked.
  if (wasBlocked) await new Promise((resolve) => setTimeout(resolve, 1200));
  await chrome.tabs.reload(tab.id);
}

function show({ site, blockedHere, error, isConnected, isOn, isAppOpen, ruleCount, needsReload }) {
  const status = byID("status");
  status.textContent = !isConnected ? "Not connected" : isOn ? "Connected to the app" : isAppOpen ? "Filtering is off" : "NetGuard is closed";
  status.className = !isConnected ? "problem" : isOn ? "on" : "";

  const messages = [];
  if (error) messages.push(error);
  if (needsReload) messages.push("NetGuard was updated. Reload this extension on chrome://extensions.");
  if (isConnected && isOn && !ruleCount) messages.push("The app is preparing the rules for this browser. This takes a few seconds.");
  if (isConnected && !isAppOpen) messages.push("Nothing is blocked while the NetGuard app is closed.");
  else if (isConnected && !isOn) messages.push("Filtering in this browser is off or paused in the NetGuard app.");
  byID("message").textContent = messages.join(" ");
  byID("message").hidden = !messages.length;

  byID("site").hidden = byID("domains").hidden = byID("hide").hidden = !page || !site || !isOn;
  if (byID("site").hidden) return;
  byID("host").textContent = page;
  byID("detail").textContent = site.isFiltering ? "Ads are filtered on this host" : "Not filtered. Domains blocked for the whole Mac stay blocked.";
  byID("filtering").checked = site.isFiltering;
  byID("filtering").disabled = false;
  byID("hide").disabled = !site.isFiltering;

  const seen = new Set();
  const partly = new Set(blockedHere);
  const order = (item) => item.host === page ? -1 : item.action === "blocked" ? 0 : partly.has(item.host) ? 1 : item.action === "allowed" ? 2 : 3;
  byID("list").replaceChildren(...site.hosts
    .filter((item) => !seen.has(item.host) && seen.add(item.host))
    .sort((a, b) => order(a) - order(b) || a.host.localeCompare(b.host))
    .map((item) => row(item, item.action === "passed" && partly.has(item.host))));
  byID("domains").hidden = !site.hosts.length;
}

function row(item, isPartlyBlocked) {
  const element = document.createElement("li");
  element.className = item.action;
  const name = document.createElement("span");
  name.className = "name";
  name.textContent = item.host;
  name.title = `${item.host}\n${item.source ?? "No rule"}`;
  const mark = document.createElement("span");
  mark.className = "mark";
  mark.textContent = item.isUserChoice ? "your rule" : item.action === "blocked" ? "blocked" : isPartlyBlocked ? "partly blocked" : "";
  const host = document.createElement("div");
  host.className = "host";
  host.append(name, mark);
  element.append(host);
  const button = (title, action) => {
    const control = document.createElement("button");
    control.textContent = title;
    control.setAttribute("aria-label", `${title} ${item.host}`);
    control.addEventListener("click", () => change({ type: "setDomain", host: item.host, page, action }, true, item.action === "blocked"));
    element.append(control);
  };
  if (item.isUserChoice) button("Reset", "reset");
  if (item.action === "blocked" || isPartlyBlocked) button("Allow", "allow");
  if (item.action !== "blocked") button("Block", "block");
  return element;
}
