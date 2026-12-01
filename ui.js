/* CIPNFT interface kit: header, footer, dialogs, toasts, formatting and the capsule sheet.
 * Every element is built with DOM APIs; on-chain and decrypted text is only ever set as text.
 */
(function () {
  "use strict";
  const C = window.CIPNFT;

  // ---------------------------------------------------------------------------------------------
  // Elements
  // ---------------------------------------------------------------------------------------------
  function safeHref(v) {
    const s = String(v == null ? "" : v).trim();
    if (/^(\.{0,2}\/|#|\?)/.test(s)) return s;
    if (/^(https:|mailto:)/i.test(s)) return s;
    if (/^[a-z0-9_-]+\.html([?#].*)?$/i.test(s)) return s;
    return "#";
  }

  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v == null || v === false) continue;
        if (k === "class") el.className = v;
        else if (k === "text") el.textContent = String(v);
        else if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
        else if (k === "dataset") Object.assign(el.dataset, v);
        else if (k === "href") el.setAttribute("href", safeHref(v));
        else if (k === "value" || k === "checked" || k === "disabled" || k === "selected") el[k] = v;
        else el.setAttribute(k, v === true ? "" : String(v));
      }
    }
    append(el, children);
    return el;
  }

  function append(el, children) {
    for (const c of [].concat(children).flat(Infinity)) {
      if (c == null || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }

  // replaceChildren that skips null/false (the DOM method would insert the text "null")
  function fill(el, ...children) {
    el.replaceChildren();
    return append(el, children);
  }

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  // ---------------------------------------------------------------------------------------------
  // Icons (24 x 24, stroked)
  // ---------------------------------------------------------------------------------------------
  const ICONS = {
    search: ["M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0z", "m15 15 6 6"],
    lock: ["M6 11h12v9H6z", "M8.5 11V8a3.5 3.5 0 0 1 7 0v3"],
    key: ["M11 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0z", "M11 12h10", "M17.5 12v3", "M21 12v2.5"],
    curve: ["M3 18c3-1 4.5-4 5.5-7S11 4 14 4s3.5 3 3.5 5-1.2 4-3.2 4.5S10 13 9 15s1 5 6 5h6"],
    lattice: ["M5 5h.01M12 5h.01M19 5h.01M5 12h.01M12 12h.01M19 12h.01M5 19h.01M12 19h.01M19 19h.01", "M5 5l7 7 7-7M5 19l7-7 7 7"],
    copy: ["M9 9h11v11H9z", "M5 15H4V4h11v1"],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v6H4V6h6"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    alert: ["M12 4 2.8 20h18.4z", "M12 10v4.5M12 17.2v.3"],
    info: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M12 11v5M12 7.8v.3"],
    menu: ["M4 7h16M4 12h16M4 17h16"],
    close: ["M6 6l12 12M18 6 6 18"],
    eye: ["M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"],
    download: ["M12 4v11", "M7.5 10.5 12 15l4.5-4.5", "M4 19h16"],
    upload: ["M12 15V4", "M7.5 8.5 12 4l4.5 4.5", "M4 19h16"],
    wallet: ["M4 7h14a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4z", "M4 7V6a2 2 0 0 1 2-2h10", "M16 13.5h.01"],
    shield: ["M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6z"],
    clock: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M12 7v5l3 2"],
    doc: ["M7 3h7l5 5v13H7z", "M14 3v5h5", "M10 13h6M10 17h6"],
    chain: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.6 4.5L20 16", "M20 20v-4h-4"]
  };

  function icon(name, label) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "16");
    svg.setAttribute("height", "16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", name === "lattice" ? "1.5" : "1.6");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    if (label) { svg.setAttribute("role", "img"); svg.setAttribute("aria-label", label); }
    else svg.setAttribute("aria-hidden", "true");
    for (const d of ICONS[name] || []) {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      if (name === "lattice" && d.includes("h.01")) p.setAttribute("stroke-width", "3.2");
      svg.appendChild(p);
    }
    return svg;
  }

  // ---------------------------------------------------------------------------------------------
  // Formatting
  // ---------------------------------------------------------------------------------------------
  const sym = () => C.nativeSymbol();

  function amount(wei, opts = {}) {
    return h("span", { class: "price" + (opts.class ? " " + opts.class : "") },
      C.formatAmount(wei, opts.decimals == null ? 4 : opts.decimals), h("span", { class: "unit", text: sym() }));
  }

  function amountText(wei, decimals = 4) {
    return `${C.formatAmount(wei, decimals)} ${sym()}`;
  }

  function bytesText(n) {
    const b = Math.max(0, Number(n) || 0);
    if (b < 1024) return `${b} ${b === 1 ? "byte" : "bytes"}`;
    const kb = b / 1024;
    return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB`;
  }

  function contentBytes(cipherLen) {
    return Math.max(0, Number(cipherLen || 0) - 40);
  }

  function dateText(sec) {
    if (!sec) return "—";
    try {
      return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(sec * 1000));
    } catch (_) {
      return new Date(sec * 1000).toISOString().replace("T", " ").slice(0, 16);
    }
  }

  function relTime(sec, nowSec) {
    const now = nowSec || C.nowSec();
    const d = Number(sec) - now;
    const abs = Math.abs(d);
    const units = [["day", 86400], ["hour", 3600], ["minute", 60]];
    let unit = "second", val = d;
    for (const [u, s] of units) { if (abs >= s) { unit = u; val = Math.round(d / s); break; } }
    try { return new Intl.RelativeTimeFormat(undefined, { numeric: "auto" }).format(val, unit); }
    catch (_) { return d >= 0 ? `in ${Math.abs(val)} ${unit}s` : `${Math.abs(val)} ${unit}s ago`; }
  }

  function modeText(encMode) {
    return Number(encMode) === C.ENC_MODE_PQC ? "Post-quantum" : "Classic";
  }

  function modeTag(encMode) {
    const pqc = Number(encMode) === C.ENC_MODE_PQC;
    return h("span", { class: "mode", title: pqc ? "ML-KEM-768 key envelope" : "X25519 key envelope" },
      icon(pqc ? "lattice" : "curve"), pqc ? "Post-quantum" : "Classic");
  }

  function tag(text, tone) {
    return h("span", { class: "tag", dataset: tone ? { tone } : null, text });
  }

  function isMe(addr) {
    return !!(addr && C.state.address && String(addr).toLowerCase() === C.state.address.toLowerCase());
  }

  // ---------------------------------------------------------------------------------------------
  // Clipboard, addresses, links
  // ---------------------------------------------------------------------------------------------
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(String(text));
    } catch (_) {
      const ta = h("textarea", { class: "visually-hidden" });
      ta.value = String(text);
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch (__) {}
      ta.remove();
    }
  }

  function copyButton(text, label = "Copy") {
    const b = h("button", { class: "icon-btn", type: "button", title: label, "aria-label": label }, icon("copy"));
    b.addEventListener("click", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      await copyText(text);
      toast("Copied.", { tone: "ok", timeout: 1800 });
    });
    return b;
  }

  function explorerLink(kind, value, label) {
    const url = C.explorerUrl(kind, value);
    if (!url) return null;
    return h("a", { class: "icon-btn", href: url, target: "_blank", rel: "noopener noreferrer", title: label || "Open in explorer", "aria-label": label || "Open in explorer" }, icon("external"));
  }

  function addressView(addr, opts = {}) {
    if (!addr) return h("span", { class: "muted", text: "—" });
    const me = isMe(addr);
    return h("span", { class: "value-row" },
      h("span", { class: "mono", title: String(addr), text: opts.full ? String(addr) : C.shortAddr(addr) }),
      me ? h("span", { class: "muted small", text: "(you)" }) : null,
      opts.copy === false ? null : copyButton(addr, "Copy address"),
      explorerLink("address", addr, "Open address in explorer"));
  }

  function hashView(hash, opts = {}) {
    if (!hash) return h("span", { class: "muted", text: "—" });
    return h("span", { class: "value-row" },
      h("span", { class: "mono", title: String(hash), text: opts.full ? String(hash) : C.shortHash(hash) }),
      copyButton(hash, opts.copyLabel || "Copy"));
  }

  function txLink(hash, text = "View transaction") {
    const url = C.explorerUrl("tx", hash);
    return url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text }) : null;
  }

  // ---------------------------------------------------------------------------------------------
  // Toasts
  // ---------------------------------------------------------------------------------------------
  let toastRoot = null;
  function toast(message, opts = {}) {
    if (!toastRoot) {
      toastRoot = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
      document.body.appendChild(toastRoot);
    }
    const tone = opts.tone || "info";
    const close = h("button", { class: "icon-btn", type: "button", "aria-label": "Dismiss" }, icon("close"));
    const el = h("div", { class: "toast", dataset: { tone } }, h("div", { class: "toast-msg" }, message, opts.link || null), close);
    const remove = () => { el.remove(); };
    close.addEventListener("click", remove);
    toastRoot.appendChild(el);
    while (toastRoot.children.length > 4) toastRoot.firstElementChild.remove();
    const t = opts.timeout === 0 ? 0 : (opts.timeout || (tone === "bad" ? 9000 : 5200));
    if (t) setTimeout(remove, t);
    return el;
  }

  function errorToast(e, prefix) {
    if (C.isUserRejected(e)) { toast("Cancelled in your wallet.", { tone: "warn" }); return; }
    const msg = C.fmtErr(e);
    toast(prefix ? `${prefix} ${msg}` : msg, { tone: "bad" });
    if (window.console && e) console.warn(e);
  }

  // ---------------------------------------------------------------------------------------------
  // Dialogs
  // ---------------------------------------------------------------------------------------------
  const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

  const openDialogs = [];   // only the topmost dialog answers keys

  function dialog({ title, body, actions = [], wide = false, dismissible = true, initialFocus }) {
    const prevFocus = document.activeElement;
    let resolve;
    const done = new Promise(r => { resolve = r; });
    const titleId = "dlg-" + Math.random().toString(36).slice(2, 9);
    const closeBtn = dismissible ? h("button", { class: "icon-btn", type: "button", "aria-label": "Close" }, icon("close")) : null;
    const actionsEl = h("div", { class: "dialog-actions" });
    const box = h("div", { class: "dialog" + (wide ? " wide" : ""), role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, tabindex: "-1" },
      h("div", { class: "dialog-head" }, h("h2", { class: "dialog-title", id: titleId, text: title }), closeBtn),
      h("div", { class: "dialog-body" }, body),
      actionsEl);
    const backdrop = h("div", { class: "dialog-backdrop" }, box);

    let closed = false;
    function close(value) {
      if (closed) return;
      closed = true;
      document.removeEventListener("keydown", onKey, true);
      const i = openDialogs.indexOf(box);
      if (i >= 0) openDialogs.splice(i, 1);
      backdrop.remove();
      if (!document.querySelector(".dialog-backdrop")) document.body.classList.remove("has-dialog");
      try { if (prevFocus && prevFocus.focus) prevFocus.focus(); } catch (_) {}
      resolve(value);
    }
    function onKey(e) {
      if (openDialogs[openDialogs.length - 1] !== box) return;
      if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); if (dismissible) close(undefined); return; }
      if (e.key === "Tab") {
        const f = $$(FOCUSABLE, box).filter(x => x.offsetParent !== null);
        if (!f.length) return;
        const first = f[0], last = f[f.length - 1], at = document.activeElement;
        const outside = at === box || !box.contains(at);
        if (e.shiftKey && (outside || at === first)) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && (outside || at === last)) { e.preventDefault(); first.focus(); }
      }
    }
    for (const a of actions) {
      const b = h("button", { class: `btn btn-${a.tone || "secondary"}`, type: "button", text: a.label });
      b.addEventListener("click", async () => {
        if (a.onClick) {
          const keep = await a.onClick(b, close);
          if (keep === true) return;
        }
        close(a.value);
      });
      actionsEl.appendChild(b);
    }
    if (!actions.length) actionsEl.remove();
    if (closeBtn) closeBtn.addEventListener("click", () => close(undefined));
    backdrop.addEventListener("mousedown", (e) => { if (e.target === backdrop && dismissible) close(undefined); });
    document.addEventListener("keydown", onKey, true);
    openDialogs.push(box);
    document.body.appendChild(backdrop);
    document.body.classList.add("has-dialog");
    // Focus the dialog itself, so it is announced from its title and Enter confirms nothing by accident.
    const target = (initialFocus && $(initialFocus, box)) || box;
    setTimeout(() => { try { target.focus(); } catch (_) {} }, 0);
    return { el: box, close, done };
  }

  function confirmDialog({ title, body, okText = "Continue", cancelText = "Cancel", tone = "primary", links }) {
    const content = [];
    for (const para of String(body || "").split(/\n{2,}/)) content.push(h("p", { text: para }));
    if (links && links.length) {
      content.push(h("p", null, links.map(l => h("a", { href: l.href, target: "_blank", rel: "noopener", text: l.text }))));
    }
    const d = dialog({
      title,
      body: content,
      actions: [{ label: cancelText, tone: "secondary", value: false }, { label: okText, tone, value: true }]
    });
    return d.done.then(v => v === true);
  }

  // Run an action from a button: busy state while it runs, errors shown as toasts.
  async function run(btn, busyLabel, fn) {
    if (btn && btn.dataset.busy) return undefined;
    let old = null;
    if (btn) {
      btn.dataset.busy = "1";
      old = Array.from(btn.childNodes);
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.replaceChildren(h("span", { class: "spin", "aria-hidden": "true" }), busyLabel || "Working…");
    }
    try {
      return await fn();
    } catch (e) {
      errorToast(e);
      return undefined;
    } finally {
      if (btn) {
        btn.replaceChildren(...old);
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
        delete btn.dataset.busy;
      }
    }
  }

  // ---------------------------------------------------------------------------------------------
  // The capsule sheet
  // ---------------------------------------------------------------------------------------------
  function _hexBytes(hex) {
    const s = String(hex || "").replace(/^0x/, "");
    const out = [];
    for (let i = 0; i + 1 < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16) || 0);
    return out;
  }

  // Redaction lines drawn from the capsule's real ciphertext: more data, more lines; bar widths
  // come from the ciphertext bytes, so every capsule has its own pattern.
  function redactionPlan(cipherPreviewHex, cipherLen, seed) {
    let bytes = _hexBytes(cipherPreviewHex).slice(24); // after the 24-byte nonce: ciphertext bytes
    if (bytes.length < 8) {
      bytes = [];
      let x = (Number(seed) || 7) * 2654435761 >>> 0;
      for (let i = 0; i < 64; i++) { x = (x * 1103515245 + 12345) >>> 0; bytes.push(x >>> 24); }
    }
    const len = Math.max(Number(cipherLen) || 0, 40);
    const lines = Math.max(2, Math.min(9, Math.round(2 + Math.log2(len / 40) * 0.85)));
    const n = bytes.length;
    let k = 0;
    const plan = [];
    for (let i = 0; i < lines; i++) {
      const last = i === lines - 1;
      const target = last ? 30 + (bytes[(k + 3) % n] % 40) : 86 + (bytes[(k + 5) % n] % 14);
      const words = [];
      let used = 0;
      for (;;) {
        const w = 6 + (bytes[k++ % n] % 24);
        if (used + w > target) { if (!words.length) words.push(target); break; }
        words.push(w);
        used += w + 2.4;
      }
      plan.push(words);
    }
    return plan;
  }

  function redactionEl(cap) {
    const plan = redactionPlan(cap.cipherPreviewHex, cap.cipherLen, cap.tokenId);
    return h("div", { class: "redact", "aria-hidden": "true" },
      plan.map(words => h("div", { class: "redact-line" },
        words.map(w => h("span", { class: "redact-bar", style: `width:${w}%` })))));
  }

  /**
   * cap: { tokenId, title, encMode, open, priceWei, cipherLen, cipherPreviewHex, owner, eraseActive, erased }
   * opts: { href, footer (Node), actions (Nodes), headNote (Node), plaintext (string), level (number) }
   */
  function capsuleSheet(cap, opts = {}) {
    const erased = cap.erased || cap.eraseActive;
    const titleText = cap.title || "Untitled";
    // opts.level: heading level of the title in its context (0 = not a heading, e.g. an illustration)
    const level = opts.level === 0 ? 0 : (opts.level || 3);
    const titleEl = h(level ? `h${level}` : "p", { class: "capsule-title" }, opts.href ? h("a", { href: opts.href, text: titleText }) : titleText);
    const body = h("div", { class: "capsule-body" });
    if (opts.plaintext != null) {
      body.append(h("pre", { class: "capsule-plain reveal", text: opts.plaintext }));
    } else {
      body.append(redactionEl(cap));
      const size = contentBytes(cap.cipherLen);
      body.append(h("p", { class: "visually-hidden", text: erased ? "The sealed data has been erased." : `Sealed content, ${bytesText(size)}.` }));
      if (erased) body.append(h("p", { class: "capsule-sealed-note", text: cap.eraseActive ? "Data is being erased." : "Data erased from current state." }));
    }
    const foot = opts.footer !== undefined ? opts.footer : h("div", { class: "capsule-foot" },
      h("span", { class: "capsule-size", text: erased ? "No sealed data" : `${bytesText(contentBytes(cap.cipherLen))} sealed` }),
      cap.open ? amount(cap.priceWei) : h("span", { class: "muted small", text: "Not for sale" }));
    const el = h("article", { class: "capsule" + (opts.href ? " is-link" : "") + (erased ? " is-erased" : ""), dataset: { token: String(cap.tokenId) } },
      h("div", { class: "capsule-head" },
        h("span", { class: "capsule-no", text: `Capsule #${cap.tokenId}` }),
        opts.headNote || modeTag(cap.encMode)),
      titleEl,
      h("div", { class: "capsule-seal", "aria-hidden": "true" }),
      body,
      opts.actions && opts.actions.length ? h("div", { class: "capsule-actions" }, opts.actions) : null,
      foot);
    return el;
  }

  // Swap the redaction for the opened content: the one animation in the interface.
  function unseal(sheet, plaintext) {
    const body = $(".capsule-body", sheet);
    if (!body) return;
    const show = () => body.replaceChildren(h("pre", { class: "capsule-plain reveal", text: plaintext }));
    const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduce || !$(".redact", body)) { show(); return; }
    sheet.classList.add("is-unsealing");
    $$(".redact-bar", body).forEach((b, i) => { b.style.transitionDelay = `${Math.min(i * 18, 360)}ms`; });
    setTimeout(() => { sheet.classList.remove("is-unsealing"); show(); }, 620);
  }

  function emptyState({ title, body, action, level = 3 }) {
    return h("div", { class: "empty" }, h(`h${level}`, { class: "empty-title", text: title }), body ? h("p", { text: body }) : null, action || null);
  }

  function skeletons(n) {
    return Array.from({ length: n }, () => h("div", { class: "skeleton", "aria-hidden": "true" }));
  }

  // ---------------------------------------------------------------------------------------------
  // Header, notices and footer
  // ---------------------------------------------------------------------------------------------
  const NAV = [
    { id: "dashboard", href: "./dashboard.html", text: "Dashboard", icon: "lattice" },
    { id: "market", href: "./marketplace.html", text: "Marketplace", icon: "chain" }
  ];
  const VAULT_NAV = [
    { view: "overview", text: "Vault overview", icon: "wallet" },
    { view: "seal", text: "New capsule", icon: "doc" },
    { view: "capsules", text: "Your capsules", icon: "lock" },
    { view: "deals", text: "Offers & deals", icon: "chain" },
    { view: "open", text: "Open a capsule", icon: "eye" },
    { view: "keys", text: "Keys & access", icon: "key" }
  ];
  let headerTools = null;
  let noticeHost = null;
  let activePage = null;

  function navLink(n, active) {
    return h("a", { class: "studio-nav-link", href: n.href, "aria-current": n.id === active ? "page" : null }, icon(n.icon), h("span", {text:n.text}));
  }
  function resourceNav(active) {
    return h("nav", {class:"studio-resource-nav", "aria-label":"Protocol resources"},
      h("a", {class:"studio-nav-link",href:"./dashboard.html#security"},icon("shield"),"Encryption"),
      h("a", {class:"studio-nav-link",href:"./CIPNFT_on_GenesisL1_Whitepaper.pdf"},icon("doc"),"Whitepaper"),
      h("a", {class:"studio-nav-link",href:"./terms.html","aria-current":active === "terms" ? "page":null},icon("check"),"Protocol terms"),
      h("a", {class:"studio-nav-link",href:"./disclaimer.html"},icon("info"),"Disclaimer"));
  }
  function mountChrome(active) {
    activePage = active;
    document.body.dataset.page = active;
    const skip = h("a", {class:"skip-link",href:"#main",text:"Skip to content"});
    const menuBtn = h("button", {class:"icon-btn menu-btn",type:"button","aria-label":"Workspace navigation","aria-expanded":"false"},icon("menu"));
    headerTools = h("div", {class:"header-tools"});
    const header = h("header", {class:"site-header"}, h("div", {class:"container"},
      menuBtn,
      h("a", {class:"brand",href:"./index.html","aria-label":"CIPNFT Workspace, home"},h("span",{class:"brand-mark","aria-hidden":"true"}),"CIPNFT"," ",h("span",{class:"studio-product-tag",text:"Workspace"})),
      h("span",{class:"header-context",text:"Confidential research infrastructure"}),headerTools));
    noticeHost = h("div",{class:"notices"});
    const slot = $("#app-header");
    if (slot) slot.replaceWith(skip,header,noticeHost); else document.body.prepend(skip,header,noticeHost);
    const vaultRail = active === "vault" ? $(".rail") : null;
    const rail = vaultRail || h("nav",{class:"rail","aria-label":"Personal vault"},VAULT_NAV.map(n => h("a",{href:`./mint.html#${n.view}`},icon(n.icon),h("span",{text:n.text}))));
    if (vaultRail) {
      $$("a[data-view]",vaultRail).forEach(el => {
        const n = VAULT_NAV.find(x => x.view === el.dataset.view);
        if (n) {
          const count = el.querySelector(".count");
          el.replaceChildren(icon(n.icon),h("span",{text:n.text}));
          if (count) el.append(count);
        }
      });
    }
    const sidebar = h("aside",{class:"studio-sidebar","aria-label":"Workspace sidebar"},
      h("div",{class:"sidebar-project"},h("span",{class:"sidebar-project-icon"},icon("lock")),h("div",null,h("strong",{text:"Research workspace"}),h("span",{text:"CIPNFT on GenesisL1"}))),
      h("div",{class:"sidebar-label",text:"Workspace"}),h("nav",{class:"sidebar-main-nav","aria-label":"Workspace"},NAV.map(n=>navLink(n,active))),
      h("div",{class:"sidebar-label",text:"Personal vault"}),rail,
      h("div",{class:"sidebar-label",text:"Protocol"}),resourceNav(active),
      h("div",{class:"sidebar-bottom"},h("div",null,icon("shield"),h("span",{text:"Encrypted in your browser"})),h("p",{text:"Your private keys stay on your device."}),h("a",{href:"./cipnft-pqc-paper.pdf",text:"Read the security design"})));
    header.after(sidebar);
    menuBtn.addEventListener("click",()=>{
      const links = [h("div",{class:"sidebar-label",text:"Workspace"}),...NAV.map(n=>navLink(n,active)),h("div",{class:"sidebar-label",text:"Personal vault"}),...VAULT_NAV.map(n=>h("a",{class:"studio-nav-link",href:`./mint.html#${n.view}`},icon(n.icon),n.text)),h("div",{class:"sidebar-label",text:"Protocol"}),resourceNav(active)];
      const d = dialog({title:"Workspace navigation",body:h("nav",{"aria-label":"Workspace menu"},links)});
      $$("a",d.el).forEach(a=>a.addEventListener("click",()=>d.close()));
      menuBtn.setAttribute("aria-expanded","true");
      d.done.then(()=>menuBtn.setAttribute("aria-expanded","false"));
    });
    const footSlot = $("#app-footer"), footer = buildFooter();
    if (footSlot) footSlot.replaceWith(footer); else document.body.append(footer);
    document.querySelectorAll("[data-icon]").forEach(el=>{if(!el.querySelector("svg"))el.prepend(icon(el.dataset.icon));});
    renderHeader();
  }
  function buildFooter() {
    const notice = h("aside",{class:"disclaimer-banner","aria-label":"Important information before using CIPNFT"},
      h("span",{class:"disclaimer-banner-icon"},icon("info")),
      h("div",{class:"disclaimer-banner-copy"},h("strong",{text:"Understand what stays private — and what does not."}),
        h("p",{text:"Ciphertext and transaction metadata are public on-chain. Protect your keys: lost keys can mean lost access, and disclosed content cannot be recalled."})),
      h("a",{class:"disclaimer-banner-link",href:"./disclaimer.html",text:"Read the disclaimer"}));
    return h("footer",{class:"site-footer"},h("div",{class:"container"},notice),h("div",{class:"container studio-footer"},
      h("span",{text:"CIPNFT"}),h("span",{id:"footer-version",text:C.chainName()}),h("span",{id:"footer-contract",class:"mono"}),
      h("nav",{"aria-label":"Footer"},h("a",{href:"./index.html",text:"About CIPNFT"}),h("a",{href:"./CIPNFT_on_GenesisL1_Whitepaper.pdf",text:"Documentation"}),h("a",{href:"https://github.com/GenesisL1/cipnft",target:"_blank",rel:"noopener noreferrer",text:"Source code"}),h("a",{href:"./terms.html",text:"Terms"}),h("a",{href:"./disclaimer.html",text:"Disclaimer"}))));
  }

  function netState() {
    const s = C.state;
    if (s.readError || s.contractOk === false) return { state: "bad", text: "Network unavailable" };
    if (C.isWrongChain()) return { state: "warn", text: "Wrong network" };
    return { state: s.contractOk ? "ok" : "idle", text: C.chainName() };
  }

  function renderHeader() {
    if (!headerTools) return;
    const ns = netState();
    const net = h("button", { class: "net", type: "button", dataset: { state: ns.state }, title: ns.text },
      h("span", { class: "net-dot", "aria-hidden": "true" }), h("span", { class: "net-label", text: ns.text }));
    net.addEventListener("click", () => {
      if (ns.state === "warn") run(null, null, () => C.switchToExpectedChain());
      else showNetworkDialog();
    });
    const addr = C.state.address;
    let wallet;
    if (addr) {
      wallet = h("div", { class: "menu" });
      const btn = h("button", { class: "btn btn-secondary wallet-btn", type: "button", "aria-haspopup": "menu", "aria-expanded": "false" },
        icon("wallet"), h("span", { class: "addr", text: C.shortAddr(addr) }));
      btn.addEventListener("click", (e) => { e.stopPropagation(); toggleWalletMenu(wallet, btn); });
      wallet.append(btn);
    } else {
      wallet = h("button", { class: "btn btn-primary wallet-btn", type: "button" },
        h("span", { class: "label-full", text: "Connect wallet" }), h("span", { class: "label-short", text: "Connect" }));
      wallet.addEventListener("click", () => connect(wallet));
    }
    headerTools.replaceChildren(net, wallet);
    renderNotices();
    const v = $("#footer-version");
    if (v) v.textContent = C.state.contractVersion ? `${C.chainName()}, contract ${C.state.contractVersion === "1.0" ? "v1.0" : "v" + C.state.contractVersion}` : C.chainName();
    const fc = $("#footer-contract");
    if (fc && C.state.contractAddress) {
      const url = C.explorerUrl("address", C.state.contractAddress);
      fc.replaceChildren(url
        ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", title: C.state.contractAddress, "aria-label": `${C.shortAddr(C.state.contractAddress)}: contract ${C.state.contractAddress} on the explorer`, text: C.shortAddr(C.state.contractAddress) })
        : h("span", { title: C.state.contractAddress, text: C.shortAddr(C.state.contractAddress) }));
    }
  }

  // A small popup menu. Arrow keys, Home and End move between items; Escape and Tab close it
  // and return focus to the button that opened it.
  function popupMenu(host, btn, children, style) {
    const open = $(".menu-pop", host);
    if (open) { open.dispatchEvent(new Event("menu:close")); return null; }
    const pop = h("div", { class: "menu-pop", role: "menu", style: style || null }, children);
    const items = () => $$(".menu-item", pop);
    items().forEach(el => { el.setAttribute("role", "menuitem"); el.setAttribute("tabindex", "-1"); });
    let closed = false;
    function close(refocus) {
      if (closed) return;
      closed = true;
      pop.remove();
      btn.setAttribute("aria-expanded", "false");
      document.removeEventListener("click", outside, true);
      if (refocus) btn.focus();
    }
    function outside(e) { if (!host.contains(e.target)) close(false); }
    pop.addEventListener("menu:close", () => close(false));
    pop.addEventListener("keydown", (e) => {
      const list = items();
      const i = list.indexOf(document.activeElement);
      const go = (j) => { e.preventDefault(); if (list.length) list[(j + list.length) % list.length].focus(); };
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(true); }
      else if (e.key === "Tab") { e.preventDefault(); close(true); }
      else if (e.key === "ArrowDown") go(i + 1);
      else if (e.key === "ArrowUp") go(i < 0 ? -1 : i - 1);
      else if (e.key === "Home") go(0);
      else if (e.key === "End") go(-1);
    });
    pop.addEventListener("click", (e) => { if (e.target.closest(".menu-item")) close(false); });
    host.append(pop);
    btn.setAttribute("aria-expanded", "true");
    setTimeout(() => document.addEventListener("click", outside, true), 0);
    const first = items()[0];
    if (first) first.focus();
    return { el: pop, close };
  }

  function toggleWalletMenu(host, btn) {
    const addr = C.state.address;
    const url = C.explorerUrl("address", addr);
    popupMenu(host, btn, [
      h("div", { class: "menu-head" }, h("div", { class: "small muted", text: C.state.walletName ? `Connected with ${C.state.walletName}` : "Connected" }), h("span", { class: "mono", text: addr })),
      h("button", { class: "menu-item", type: "button", on: { click: () => { copyText(addr); toast("Address copied.", { tone: "ok", timeout: 1800 }); } } }, icon("copy"), "Copy address"),
      url ? h("a", { class: "menu-item", href: url, target: "_blank", rel: "noopener noreferrer" }, icon("external"), "View on explorer") : null,
      h("a", { class: "menu-item", href: "./mint.html#keys" }, icon("key"), "Encryption keys"),
      h("button", { class: "menu-item", type: "button", on: { click: () => C.disconnect() } }, icon("close"), "Disconnect")
    ]);
  }

  function renderNotices() {
    if (!noticeHost) return;
    noticeHost.replaceChildren();
    const s = C.state;
    if (s.readError || s.contractOk === false) {
      noticeHost.append(h("div", { class: "notice-bar", dataset: { tone: "bad" }, role: "alert" },
        h("div", { class: "container" }, icon("alert"),
          h("span", { text: s.readError || "The CIPNFT contract could not be read." }),
          h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Retry", on: { click: () => location.reload() } }))));
    } else if (C.isWrongChain()) {
      const btn = h("button", { class: "btn btn-secondary btn-sm", type: "button", text: `Switch to ${C.chainName()}` });
      btn.addEventListener("click", () => run(btn, "Switching…", () => C.switchToExpectedChain()));
      noticeHost.append(h("div", { class: "notice-bar", dataset: { tone: "warn" }, role: "status" },
        h("div", { class: "container" }, icon("alert"),
          h("span", { text: `Your wallet is on chain ${s.chainId}. CIPNFT runs on ${C.chainName()} (chain ${C.expectedChainId()}).` }), btn)));
    }
    if (s.ready && !s.contractIsCurrent) {
      const current = C.contractChoices().find(x => x.current);
      const btn = h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Use the current contract" });
      btn.addEventListener("click", () => C.selectContract(current.address));
      noticeHost.append(h("div", { class: "notice-bar", dataset: { tone: "info" }, role: "status" },
        h("div", { class: "container" }, icon("info"),
          h("span", { text: `You are using an earlier CIPNFT contract: ${s.contractLabel}. Its capsules, offers, keys and Terms are separate from the current contract.` }), btn)));
    }
  }

  function showNetworkDialog() {
    const s = C.state;
    const choices = C.contractChoices();
    const switcher = choices.length > 1 ? h("div", { class: "stack", style: "--gap:10px;margin-top:20px" },
      h("h3", { class: "section-title", text: "Contracts" }),
      h("p", { class: "small muted", text: "Each contract has its own capsules, offers, keys and Terms. Earlier contracts stay available for the capsules made there." }),
      choices.map(x => {
        const inUse = x.address.toLowerCase() === String(s.contractAddress || "").toLowerCase();
        const row = h("div", { class: "cluster", style: "--gap:12px;justify-content:space-between" },
          h("div", null, h("div", { text: x.label + (x.current ? " (current)" : "") }), addressView(x.address)),
          inUse ? tag("In use", "ok") : h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Use this contract", on: { click: () => C.selectContract(x.address) } }));
        return row;
      })) : null;
    dialog({
      title: "Network",
      body: [h("dl", { class: "facts" },
        h("dt", { text: "Network" }), h("dd", { text: `${C.chainName()} (chain ${C.expectedChainId() || s.readChainId || "?"})` }),
        h("dt", { text: "Contract" }), h("dd", null, s.contractLabel && choices.length > 1 ? h("div", { text: s.contractLabel }) : null, addressView(s.contractAddress)),
        h("dt", { text: "Contract version" }), h("dd", { text: s.contractVersion ? (s.contractVersion === "1.0" ? "1.0 (first deployment)" : s.contractVersion) : "—" }),
        h("dt", { text: "Your wallet" }), h("dd", { text: s.address ? (C.isWrongChain() ? `Chain ${s.chainId} (wrong network)` : `Chain ${s.chainId}`) : "Not connected" }),
        h("dt", { text: "Status" }), h("dd", { text: s.readError || (s.contractOk ? "Contract reachable" : "Checking…") })), switcher],
      actions: [{ label: "Close", tone: "secondary" }]
    });
  }

  // Connect, choosing among several wallets if more than one is installed.
  async function connect(btn) {
    const wallets = C.listWallets();
    if (!wallets.length) { noWalletDialog(); return false; }
    let id = null;
    if (wallets.length > 1) {
      id = await chooseWallet(wallets);
      if (!id) return false;
    }
    const ok = await run(btn, "Connecting…", async () => { await C.connectWallet(id); return true; });
    return !!ok;
  }

  function chooseWallet(wallets) {
    let picked = null;
    const list = h("div", { class: "stack", style: "--gap:8px" }, wallets.map(w => {
      const b = h("button", { class: "btn btn-secondary btn-block", type: "button", style: "justify-content:flex-start" },
        w.icon ? h("img", { src: w.icon, alt: "", width: "22", height: "22" }) : icon("wallet"), w.name);
      b.addEventListener("click", () => { picked = w.id; d.close(w.id); });
      return b;
    }));
    const d = dialog({ title: "Choose a wallet", body: list });
    return d.done.then(v => v || picked);
  }

  function noWalletDialog() {
    const mobile = /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent || "");
    const body = mobile
      ? [h("p", { text: "This browser has no wallet. Open this page inside your wallet app's browser:" }),
         h("div", { class: "stack", style: "--gap:8px" }, C.walletDeepLinks().map(l => h("a", { class: "btn btn-secondary btn-block", href: l.href, text: `Open in ${l.name}` })))]
      : [h("p", { text: "CIPNFT needs a browser wallet, such as MetaMask or Rabby, to sign transactions. Browsing the marketplace and reading capsule details works without one." }),
         h("p", null, h("a", { href: "https://metamask.io/download/", target: "_blank", rel: "noopener noreferrer", text: "Get MetaMask" }), " or ",
           h("a", { href: "https://rabby.io/", target: "_blank", rel: "noopener noreferrer", text: "Get Rabby" }))];
    dialog({ title: "No wallet found", body, actions: [{ label: "Close", tone: "secondary" }] });
  }

  // ---------------------------------------------------------------------------------------------
  // Global wiring
  // ---------------------------------------------------------------------------------------------
  const walletHandlers = [];
  function onWallet(fn) { walletHandlers.push(fn); }

  window.addEventListener("cipnft:wallet", (e) => {
    renderHeader();
    const reason = e.detail && e.detail.reason;
    if (reason === "bootstrap") return;
    for (const fn of walletHandlers) { try { fn(reason); } catch (err) { console.warn(err); } }
  });

  window.addEventListener("cipnft:tx", (e) => {
    const d = e.detail || {};
    if (d.stage === "sent") toast(`${d.label}: sent, waiting for confirmation.`, { tone: "info", link: txLink(d.hash, "View"), timeout: 6000 });
    else if (d.stage === "confirmed") toast(`${d.label}: confirmed.`, { tone: "ok", link: txLink(d.hash, "View") });
  });

  async function start(active, onReady) {
    try { await C.init(); } catch (e) {
      document.body.prepend(h("div", { class: "notice-bar", dataset: { tone: "bad" } }, h("div", { class: "container", text: String(e.message || e) })));
      return;
    }
    C.hooks.confirm = confirmDialog;
    mountChrome(active);
    try { await C.bootstrap(); } catch (_) {}
    renderHeader();
    if (onReady) {
      try { await onReady(); } catch (e) { errorToast(e); }
    }
  }

  window.UI = {
    h, append, fill, $, $$, icon, safeHref,
    amount, amountText, bytesText, contentBytes, dateText, relTime, modeText, modeTag, tag, isMe,
    copyText, copyButton, explorerLink, addressView, hashView, txLink,
    toast, errorToast, dialog, confirmDialog, run,
    redactionPlan, capsuleSheet, unseal, emptyState, skeletons,
    popupMenu, mountChrome, renderHeader, connect, noWalletDialog, onWallet, start
  };
})();
