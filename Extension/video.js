// Runs inside YouTube pages. YouTube serves ads from its own hosts, so no address tells them from the video.
// The player learns about ads from a few fields in its data. Without these fields it plays the video only.
// This depends on YouTube's current data format and can stop working when that changes.

(() => {
  const AD_FIELDS = ["adPlacements", "adSlots", "playerAds", "adBreakHeartbeatParams"];

  function prune(data) {
    if (!data || typeof data !== "object") return data;
    if (Array.isArray(data)) { for (const item of data) prune(item); return data; }
    for (const field of AD_FIELDS) if (field in data) delete data[field];
    if (data.playerResponse) prune(data.playerResponse);
    return data;
  }

  /** Keeps the function's own look (name, length, toString) and only changes its result. */
  function wrap(owner, name, change) {
    owner[name] = new Proxy(owner[name], { apply: (target, self, args) => change(Reflect.apply(target, self, args)) });
  }

  wrap(JSON, "parse", prune);
  wrap(Response.prototype, "json", (result) => result.then(prune));

  // The first video of a page is described by a global variable in the page itself.
  let first;
  Object.defineProperty(window, "ytInitialPlayerResponse", {
    configurable: true, enumerable: true,
    get: () => first,
    set: (value) => { first = prune(value); },
  });
})();
