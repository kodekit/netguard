// Hands the rules from the app to Chrome. Chrome keeps them across restarts, so they are sent only after a change.
// https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest#dynamic-rules

import { send } from "./app.js";

// The same ranges as in ChromeCompiler.swift.
const FIRST_ALLOW = 500_000;
const FIRST_USER = 1_000_000;
const FIRST_USER_ALLOW = 1_500_000;

export function isBlockingRule(id) {
  return id < FIRST_ALLOW || (id >= FIRST_USER && id < FIRST_USER_ALLOW);
}

let queue = Promise.resolve();

/** Applies one state at a time, in the order of arrival. */
export function applyRules(state) {
  queue = queue.then(() => apply(state)).catch((error) => console.error("NetGuard rules:", error));
  return queue;
}

async function apply(state) {
  const applied = await chrome.storage.local.get({ user: "[]", revision: "", problem: null });
  const user = JSON.stringify(state.userRules);
  if (user !== applied.user) {
    await replace((id) => id >= FIRST_USER, state.userRules);
    await chrome.storage.local.set({ user });
  }
  if (state.revision && state.revision !== applied.revision) {
    const rules = [];
    let from = 0;
    while (from !== null) {
      const chunk = await send("rules", { from });
      // The app compiled again in the meantime. Its next state starts a new transfer.
      if (chunk.error || chunk.revision !== state.revision) return;
      for (const rule of chunk.rules) rules.push(rule);
      from = chunk.next ?? null;
    }
    await replace((id) => id < FIRST_USER, rules);
    await chrome.storage.local.set({ revision: state.revision });
  }
}

/** Swaps the rules in one step, so there is no moment without protection. */
async function replace(isOld, rules) {
  const current = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = current.map((rule) => rule.id).filter(isOld);
  // Chrome refuses the whole update for one invalid rule and names its ID. Leave that rule out and try again.
  for (let attempt = 0; attempt < 50; attempt++) {
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: rules });
      return;
    } catch (error) {
      const id = Number(/rule with id (\d+)/i.exec(error.message)?.[1]);
      const index = rules.findIndex((rule) => rule.id === id);
      if (index < 0) throw error;
      console.warn("NetGuard left out a rule:", error.message);
      rules = rules.toSpliced(index, 1);
    }
  }
  throw new Error("Too many invalid rules");
}
