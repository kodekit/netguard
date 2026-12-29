// The connection to the NetGuard app. Chrome starts `netguardd` for it and keeps this worker alive while it is open.
// https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging

const HOST = "io.github.kodekit.netguard";
const RETRY_DELAY = 5000;

let port = null;
let ready = null;
let lastFailure = 0;
let nextID = 1;
const waiting = new Map();

/** Reason why the app cannot be reached, or null. */
export let problem = null;

/** Called with the state from the app after each connection and each change. */
let onState = () => {};
export function handleState(handler) { onState = handler; }

/** Connects when needed. Returns false when the app is not there. */
export function connect() {
  if (ready) return ready;
  if (Date.now() - lastFailure < RETRY_DELAY) return Promise.resolve(false);
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener(receive);
  port.onDisconnect.addListener(disconnected);
  const hello = send("hello", { browser: browserName(), version: chrome.runtime.getManifest().version });
  ready = hello.then((answer) => {
    if (!answer.state) return false;
    problem = null;
    // Not awaited: handing over thousands of rules takes a moment, and pages need their styles now.
    onState(answer.state);
    return true;
  });
  return ready;
}

/** Sends a request and returns the answer. An answer with `error` is a normal result. */
export async function ask(type, fields = {}) {
  if (!(await connect())) return { error: problem ?? "The NetGuard app does not answer." };
  return send(type, fields);
}

/** For requests that belong to a connection that is already open. */
export function send(type, fields = {}) {
  if (!port) return Promise.resolve({ error: problem });
  const id = nextID++;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    port.postMessage({ id, type, ...fields });
  });
}

function receive(message) {
  const resolve = waiting.get(message.id);
  if (resolve) {
    waiting.delete(message.id);
    resolve(message);
  } else if (message.state) {
    onState(message.state);
  }
}

function disconnected() {
  const reason = chrome.runtime.lastError?.message ?? "";
  problem = /not found|forbidden/i.test(reason)
    ? "Chrome cannot find the NetGuard app. Open the app and choose Settings, Set Up Chrome."
    : "The connection to the NetGuard app ended.";
  port = null;
  ready = null;
  lastFailure = Date.now();
  for (const resolve of waiting.values()) resolve({ error: problem });
  waiting.clear();
}

function browserName() {
  const brands = navigator.userAgentData?.brands.map((item) => item.brand) ?? [];
  return brands.find((name) => !/not.*brand|^chromium$/i.test(name)) ?? "Chromium";
}
