// Lets the user point at an element and saves a rule for it in the NetGuard app. The popup starts it in the current page.

(() => {
  if (window.netguardPicker) return;
  window.netguardPicker = true;

  const holder = document.createElement("div");
  // The page's own styles and scripts cannot reach into a closed shadow tree.
  const root = holder.attachShadow({ mode: "closed" });
  root.innerHTML = `
    <style>
      #box { position: fixed; z-index: 2147483646; pointer-events: none; border: 2px solid #8b5cf6; background: #8b5cf644; border-radius: 3px; }
      #bar { position: fixed; z-index: 2147483647; left: 50%; bottom: 20px; transform: translateX(-50%); display: flex; gap: 8px; align-items: center;
             max-width: 92vw; padding: 10px 12px; border: 1px solid #2d2f49; border-radius: 10px; background: #0b0c17; color: #f2f4f8; font: 13px/1.4 system-ui, sans-serif; }
      #text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 46vw; }
      button { flex: none; padding: 6px 10px; border: 1px solid #2d2f49; border-radius: 7px; background: #1c1e31; color: inherit; font: inherit; cursor: pointer; }
      #save { background: #8b5cf6; }
      [hidden] { display: none !important; }
    </style>
    <div id="box" hidden></div>
    <div id="bar" role="dialog" aria-label="Hide an element">
      <span id="text" role="status">Click the element to hide</span>
      <button id="wider" hidden>Larger area</button>
      <button id="save" hidden>Hide</button>
      <button id="cancel">Cancel</button>
    </div>`;
  const part = (id) => root.getElementById(id);
  document.documentElement.append(holder);

  let element = null;
  let isChosen = false;

  const events = { mousemove: move, click: choose, keydown: key, scroll: draw };
  for (const [name, handler] of Object.entries(events)) window.addEventListener(name, handler, true);
  // Keep the page from reacting while the user points at it.
  const swallow = (event) => { if (!isOurs(event)) { event.preventDefault(); event.stopImmediatePropagation(); } };
  for (const name of ["mousedown", "mouseup", "pointerdown", "pointerup"]) window.addEventListener(name, swallow, true);

  part("wider").addEventListener("click", () => { if (canHide(element.parentElement)) select(element.parentElement); });
  part("save").addEventListener("click", save);
  part("cancel").addEventListener("click", stop);

  function isOurs(event) { return event.composedPath().includes(holder); }
  function canHide(candidate) { return candidate && candidate !== document.body && candidate !== document.documentElement && candidate !== document.head; }

  function move(event) {
    if (isChosen || isOurs(event)) return;
    element = canHide(event.target) ? event.target : null;
    draw();
  }

  function choose(event) {
    if (isOurs(event)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (canHide(event.target)) select(event.target);
  }

  function select(target) {
    element = target;
    isChosen = true;
    part("text").textContent = selectorFor(element);
    part("save").hidden = false;
    part("wider").hidden = !canHide(element.parentElement);
    part("save").focus();
    draw();
  }

  function key(event) { if (event.key === "Escape") { event.stopImmediatePropagation(); stop(); } }

  function draw() {
    const box = part("box");
    box.hidden = !element;
    if (!element) return;
    const { left, top, width, height } = element.getBoundingClientRect();
    Object.assign(box.style, { left: left + "px", top: top + "px", width: width + "px", height: height + "px" });
  }

  async function save() {
    const answer = await chrome.runtime.sendMessage({ type: "hideElement", selector: selectorFor(element) });
    if (answer?.error) part("text").textContent = answer.error; else stop();
  }

  function stop() {
    for (const [name, handler] of Object.entries(events)) window.removeEventListener(name, handler, true);
    for (const name of ["mousedown", "mouseup", "pointerdown", "pointerup"]) window.removeEventListener(name, swallow, true);
    holder.remove();
    delete window.netguardPicker;
  }

  /** The shortest selector that finds only this element: its ID, its classes, or the path from the nearest one with an ID. */
  function selectorFor(target) {
    const isUnique = (selector) => document.querySelectorAll(selector).length === 1;
    // Names with many digits are usually generated and change on the next visit. Rules are limited to ASCII.
    const isStable = (name) => /^[\x21-\x7e]+$/.test(name) && !/\d{4,}/.test(name) && !/[{}\\]/.test(CSS.escape(name));
    const own = (node) => {
      if (node.id && isStable(node.id) && isUnique("#" + node.id)) return "#" + node.id;
      const classes = [...node.classList].filter(isStable).slice(0, 4).map((name) => "." + name).join("");
      const selector = node.localName + classes;
      return classes && isUnique(selector) ? selector : null;
    };
    const path = [];
    for (let node = target; canHide(node); node = node.parentElement) {
      const short = own(node);
      if (short) { path.unshift(short); return path.join(" > "); }
      const position = [...node.parentElement.children].filter((item) => item.localName === node.localName).indexOf(node) + 1;
      path.unshift(`${node.localName}:nth-of-type(${position})`);
    }
    return ["body", ...path].join(" > ");
  }
})();
