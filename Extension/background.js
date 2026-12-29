// Connects pages and the popup with the NetGuard app. Nothing here decides what to block; see ChromeHost.swift for that.

import { ask, connect, handleState, problem } from "./app.js";
import { applyRules, isBlockingRule } from "./rules.js";

/** Latest state from the app. */
let state = null;
/** Hosts blocked by request rules per tab, for the popup: tab ID -> set of hosts. */
const blockedInTab = new Map();

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
chrome.declarativeNetRequest.setExtensionActionOptions({ displayActionCountAsBadgeText: true });
chrome.action.setBadgeBackgroundColor({ color: "#48484a" });
chrome.action.setBadgeTextColor({ color: "#ffffff" });

handleState(async (next) => {
  state = next;
  if (await reloadForNewVersion()) return;
  await Promise.all([applyRules(next), registerVideoScript(next.prunesVideoAds)]);
});

/** The app replaces the files of the extension when it is updated, and Chrome reads them again after a reload. */
async function reloadForNewVersion() {
  if (state.version === chrome.runtime.getManifest().version) return false;
  const { reloadedFor } = await chrome.storage.local.get("reloadedFor");
  if (reloadedFor === state.version) return false;           // the files are still old, so another reload would not help
  await chrome.storage.local.set({ reloadedFor: state.version });
  chrome.runtime.reload();
  return true;
}

// MARK: Video ads

let videoScriptQueue = Promise.resolve();

/** The script must run before those of the page, so Chrome injects it by itself instead of on request. */
function registerVideoScript(isWanted) {
  videoScriptQueue = videoScriptQueue.then(async () => {
    const registered = await chrome.scripting.getRegisteredContentScripts({ ids: ["video"] });
    if (isWanted && !registered.length) {
      await chrome.scripting.registerContentScripts([{
        id: "video", js: ["video.js"], matches: ["https://*.youtube.com/*", "https://*.youtube-nocookie.com/*"],
        runAt: "document_start", world: "MAIN", allFrames: true,
      }]);
    } else if (!isWanted && registered.length) {
      await chrome.scripting.unregisterContentScripts({ ids: ["video"] });
    }
  }).catch((error) => console.error("NetGuard video script:", error));
  return videoScriptQueue;
}

// MARK: Messages from pages and the popup

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Pages may only ask about themselves. Changes to rules come from the popup or from the element picker it starts.
  const isPopup = sender.url?.startsWith(chrome.runtime.getURL(""));
  const answer = isPopup ? fromPopup(message) : fromPage(message, sender);
  answer.then(sendResponse, (error) => sendResponse({ error: error.message }));
  return true;
});

async function fromPage(message, sender) {
  const host = hostOf(sender.url);
  const page = hostOf(sender.tab.url) || host;
  switch (message.type) {
    case "page":
    case "names": {
      const answer = await ask(message.type, { host, page, names: message.names, hosts: message.hosts });
      if (answer.css) await addStyle(sender, answer.css);
      return { isFiltering: answer.isFiltering ?? false, blockedHosts: answer.blockedHosts ?? [] };
    }
    case "hideElement": {
      if (sender.frameId !== 0) return { error: "Not allowed" };
      const answer = await ask("hideElement", { host, selector: message.selector });
      if (!answer.error) await addStyle(sender, message.selector + "{display:none!important}");
      return { error: answer.error };
    }
  }
  return { error: "Unknown message" };
}

/** Styles with the origin USER win over those of the page. */
async function addStyle(sender, css) {
  const target = { tabId: sender.tab.id, documentIds: [sender.documentId] };
  // The page can be gone by the time the app answers.
  await chrome.scripting.insertCSS({ target, css, origin: "USER" }).catch(() => {});
}

async function fromPopup({ tab, ...message }) {
  const blockedHere = [...blockedInTab.get(tab) ?? []];
  message.hosts = [...blockedHere, ...message.hosts ?? []];
  switch (message.type) {
    case "site":
      return withDetails(await ask("site", { host: message.host, hosts: message.hosts }), blockedHere);
    case "setSite":
    case "setDomain":
    case "openApp": {
      const { type, ...fields } = message;
      const answer = await ask(type, fields);
      // The new rules must be in place before the popup reloads the page.
      if (answer.state) { state = answer.state; await applyRules(state); await registerVideoScript(state.prunesVideoAds); }
      return withDetails(answer, blockedHere);
    }
  }
  return { error: "Unknown message" };
}

/** `blockedHere` names hosts of which Chrome stopped at least one request on this page. */
function withDetails(answer, blockedHere) {
  return {
    site: answer.site, blockedHere, error: answer.error, isConnected: !problem && state !== null, isOn: state?.isFiltering ?? false, isAppOpen: state?.isAppOpen ?? false,
    ruleCount: state?.ruleCount ?? 0, needsReload: state !== null && state.version !== chrome.runtime.getManifest().version,
  };
}

function hostOf(address) {
  try { return new URL(address).hostname; } catch { return ""; }
}

// MARK: Blocked requests

/** Waits a second, so that a page with many ads sends one report. */
let report = [];

// Chrome offers this event only to extensions loaded from a folder, which is how NetGuard is installed.
chrome.declarativeNetRequest.onRuleMatchedDebug?.addListener(({ request, rule }) => {
  if (!isBlockingRule(rule.ruleId)) return;
  const host = hostOf(request.url);
  if (!host) return;
  if (request.tabId >= 0) {
    if (!blockedInTab.has(request.tabId)) blockedInTab.set(request.tabId, new Set());
    blockedInTab.get(request.tabId).add(host);
    collapse(request);
  }
  if (report.length === 0) setTimeout(sendReport, 1000);
  if (report.length < 1000) report.push({ rule: rule.ruleId, host, type: request.type });
});

function sendReport() {
  const all = report;
  report = [];
  for (let start = 0; start < all.length; start += 100) ask("blocked", { blocked: all.slice(start, start + 100) });
}

/** Removes the empty box that a blocked frame or picture leaves behind. */
function collapse({ tabId, type, url, frameId, parentFrameId }) {
  if (type !== "sub_frame" && type !== "image") return;
  const target = type === "sub_frame" ? parentFrameId : frameId;
  if (target >= 0) chrome.tabs.sendMessage(tabId, { type: "collapse", url }, { frameId: target }).catch(() => {});
}

chrome.tabs.onUpdated.addListener((tabId, change) => { if (change.status === "loading" && change.url) blockedInTab.delete(tabId); });
chrome.tabs.onRemoved.addListener((tabId) => blockedInTab.delete(tabId));
