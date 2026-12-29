// Runs in every page and frame. It reports which classes, IDs and frame hosts occur, and the app answers with what to hide.
// Asking for the few that occur is far cheaper than giving every page the 13,000 general rules of the lists.

(() => {
  const DELAY = 60;
  const knownNames = new Set();
  const knownHosts = new Set();
  const blockedHosts = new Set();
  /** Elements that load something from another host, until the app has answered: host -> elements. */
  const elementsByHost = new Map();
  let newNames = [];
  let newHosts = [];
  let timer = 0;
  let observer = null;

  start();

  async function start() {
    const answer = await tell({ type: "page" });
    if (!answer?.isFiltering) return;
    observer = new MutationObserver((changes) => {
      for (const change of changes) for (const node of change.addedNodes) if (node.nodeType === Node.ELEMENT_NODE) scan(node);
      schedule();
    });
    observer.observe(document, { childList: true, subtree: true });
    // A picture from a blocked host fails to load and would leave a broken image. Error events do not bubble, but they can be captured.
    document.addEventListener("error", ({ target }) => {
      if (target instanceof HTMLImageElement) { addHost(target, target.currentSrc || target.src); schedule(); }
    }, true);
    if (document.documentElement) scan(document.documentElement);
    schedule();
  }

  function scan(root) {
    look(root);
    for (const element of root.querySelectorAll("[id],[class],iframe")) look(element);
  }

  function look(element) {
    if (element.id) addName("#" + element.id);
    for (const name of element.classList) addName("." + name);
    if (element.localName === "iframe" && element.src) addHost(element, element.src);
  }

  function addName(name) {
    if (knownNames.has(name)) return;
    knownNames.add(name);
    newNames.push(name);
  }

  function addHost(element, address) {
    let host;
    try { host = new URL(address, location.href).hostname; } catch { return; }
    if (!host || host === location.hostname) return;
    if (blockedHosts.has(host)) { hide(element); return; }
    if (elementsByHost.has(host)) elementsByHost.get(host).push(new WeakRef(element));
    else elementsByHost.set(host, [new WeakRef(element)]);
    if (knownHosts.has(host)) return;
    knownHosts.add(host);
    newHosts.push(host);
  }

  function schedule() {
    if (!timer && (newNames.length || newHosts.length)) timer = setTimeout(flush, DELAY);
  }

  async function flush() {
    timer = 0;
    const names = newNames.splice(0, 5000);
    const hosts = newHosts.splice(0, 500);
    schedule();
    const answer = await tell({ type: "names", names, hosts });
    for (const host of answer?.blockedHosts ?? []) blockedHosts.add(host);
    for (const host of hosts) {
      if (blockedHosts.has(host)) for (const element of elementsByHost.get(host) ?? []) hide(element.deref());
      elementsByHost.delete(host);
    }
  }

  function hide(element) { element?.style.setProperty("display", "none", "important"); }

  /** Stops quietly when the extension was reloaded or removed while the page is open. */
  async function tell(message) {
    try { return await chrome.runtime.sendMessage(message); } catch { observer?.disconnect(); return null; }
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type !== "collapse") return;
    for (const element of document.querySelectorAll("iframe,img")) {
      if (element.src === message.url || element.currentSrc === message.url) hide(element);
    }
  });
})();
