/* CIPNFT Vault: set up keys, seal capsules, manage them, deliver keys and complete purchases. */
(function () {
  "use strict";
  const C = window.CIPNFT;
  const U = window.UI;
  const { h, $, $$ } = U;

  const VIEWS = ["overview", "seal", "capsules", "deals", "open", "keys"];
  const TITLES = { overview: "Vault", seal: "Seal a document", capsules: "Your capsules", deals: "Deals", open: "Open a capsule", keys: "Keys" };
  // anchors used by earlier versions of this page
  const ALIASES = {
    "key-login-card": "keys", "terms-card": "overview", "tokenize-card": "seal", "load-token-card": "open",
    "owner-decrypt-card": "open", "view-key-card": "open", "my-vault-card": "capsules",
    "incoming-offers-card": "deals", "my-offers-card": "deals"
  };
  const ERASE_WORDS_PER_TX = 600;

  let renderSeq = 0;
  let currentView = null;
  const draft = { title: "", content: "", mode: null, viewKey: false, viewKeyText: "", sealed: null };

  // ---------------------------------------------------------------------------------------------
  // Small helpers
  // ---------------------------------------------------------------------------------------------
  function viewHead(title, text, extra) {
    return h("div", { class: "view-head" }, h("div", { class: "page-head-row" }, h("h2", { text: title }), extra || null), text ? h("p", { text }) : null);
  }

  function panel(...children) {
    return h("section", { class: "panel" }, ...children);
  }

  function callout(tone, title, text, ...extra) {
    return h("div", { class: "callout", dataset: tone ? { tone } : null },
      h("p", null, title ? h("strong", { text: title + " " }) : null, text || ""), ...extra);
  }

  function btn(label, tone, onClick, attrs) {
    const b = h("button", Object.assign({ class: `btn btn-${tone || "secondary"}`, type: "button", text: label }, attrs || {}));
    if (onClick) b.addEventListener("click", () => onClick(b));
    return b;
  }

  function linkBtn(label, href, tone) {
    return h("a", { class: `btn btn-${tone || "secondary"}`, href, text: label });
  }

  function connectEmpty() {
    const b = h("button", { class: "btn btn-primary", type: "button", text: "Connect wallet" });
    b.addEventListener("click", () => U.connect(b));
    return U.emptyState({ title: "Connect a wallet", body: "Your capsules, offers and keys belong to a wallet address. Connect one to continue.", action: b });
  }

  function wrongChainEmpty() {
    const b = h("button", { class: "btn btn-primary", type: "button", text: `Switch to ${C.chainName()}` });
    b.addEventListener("click", () => U.run(b, "Switching…", () => C.switchToExpectedChain()));
    return U.emptyState({ title: "Wrong network", body: `Your wallet is on chain ${C.state.chainId}. Switch it to ${C.chainName()} to continue.`, action: b });
  }

  function connectPrompt(view, title, text) {
    view.append(viewHead(title, text), connectEmpty());
  }

  function wrongChainPrompt(view, title) {
    view.append(viewHead(title), wrongChainEmpty());
  }

  function modeName(mode) {
    return Number(mode) === C.ENC_MODE_PQC ? "post-quantum" : "Classic";
  }

  function seedFileText(mode) {
    const s = C.state;
    const pqc = mode === "pqc";
    const seed = pqc ? s.pqcSeedHex : s.classicSeedHex;
    return (pqc ? "CIPNFT PQC Seed Export (ML-KEM-768)\n\n" : "CIPNFT Classic Seed Export\n\n") +
      `Contract: ${s.contractAddress}\nChain ID: ${C.contractChainId()}\nWallet: ${s.address}\n\n` +
      `${pqc ? "PQC_SEED_HEX" : "SEED_HEX"}=${seed}\n\n` +
      "Keep this secret. Anyone with this seed can open every capsule sealed to this key.\n";
  }

  function backupKey(mode) {
    const a = (C.state.address || "0x").slice(2, 8).toLowerCase();
    C.downloadText(`cipnft-${mode === "pqc" ? "pqc" : "classic"}-seed-${a}.txt`, seedFileText(mode));
  }

  function parseSeed(text, mode) {
    const t = String(text || "").trim();
    const re = mode === "pqc" ? /PQC_SEED_HEX=(0x[0-9a-fA-F]+)/ : /(?:^|\n)\s*SEED_HEX=(0x[0-9a-fA-F]+)/;
    const m = t.match(re);
    if (m) return m[1];
    if (/^0x[0-9a-fA-F]+$/.test(t)) return t;
    if (/^[0-9a-fA-F]+$/.test(t)) return "0x" + t;
    throw new Error(mode === "pqc" ? "Paste the post-quantum seed (0x…) or choose its backup file." : "Paste the Classic seed (0x… 64 hex characters) or choose its backup file.");
  }

  function parseViewKey(text) {
    const t = String(text || "").trim();
    const m = t.match(/VIEW_KEY=(\S+)/);
    return m ? m[1] : t;
  }

  function readFileText(file) {
    return new Promise((resolve, reject) => {
      if (!file) { resolve(""); return; }
      if (file.size > 1024 * 1024) { reject(new Error("That file is larger than 1 MB.")); return; }
      const r = new FileReader();
      r.onload = () => resolve(String(r.result || ""));
      r.onerror = () => reject(new Error("The file could not be read."));
      r.readAsText(file);
    });
  }

  function fileButton(label, accept, onText) {
    const input = h("input", { type: "file", accept, class: "visually-hidden", tabindex: "-1", "aria-label": label });
    const b = h("button", { class: "btn btn-quiet btn-sm", type: "button" }, U.icon("upload"), label);
    b.addEventListener("click", () => input.click());
    input.addEventListener("change", async () => {
      try { onText(await readFileText(input.files[0]), input.files[0]); } catch (e) { U.errorToast(e); }
      input.value = "";
    });
    return h("span", null, b, input);
  }

  function downloadViewKey(text, tokenId) {
    C.downloadText(`cipnft-view-key${tokenId != null ? "-" + tokenId : ""}.txt`,
      `CIPNFT View Key\n\nContract: ${C.state.contractAddress}\nChainId: ${C.contractChainId()}\n${tokenId != null ? `Capsule: ${tokenId}\n` : ""}\nVIEW_KEY=${text}\n`);
  }

  // ---------------------------------------------------------------------------------------------
  // Routing
  // ---------------------------------------------------------------------------------------------
  function route() {
    let id = location.hash.replace(/^#/, "");
    let arg = null;
    const m = /^open-(\d+)$/.exec(id);
    if (m) { id = "open"; arg = Number(m[1]); }
    if (ALIASES[id]) id = ALIASES[id];
    if (!VIEWS.includes(id)) id = "overview";
    const q = new URLSearchParams(location.search).get("tokenId");
    if (id === "open" && arg == null && q && /^\d+$/.test(q)) arg = Number(q);
    return { id, arg };
  }

  async function render() {
    const { id, arg } = route();
    if (id !== "seal") draft.sealed = null;   // the success panel shows once, then a fresh form
    currentView = id;
    const seq = ++renderSeq;
    for (const a of $$(".rail a[data-view]")) {
      if (a.dataset.view === id) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    document.title = `${TITLES[id]} · CIPNFT`;
    const view = $("#view");
    view.replaceChildren();
    const stale = () => seq !== renderSeq;
    try {
      await ({ overview: viewOverview, seal: viewSeal, capsules: viewCapsules, deals: viewDeals, open: viewOpen, keys: viewKeys }[id])(view, arg, stale);
    } catch (e) {
      if (!stale()) view.append(callout("bad", "This view could not be loaded.", C.fmtErr(e)));
    }
    renderRailFoot();
  }

  // ---------------------------------------------------------------------------------------------
  // Rail: counts and account summary
  // ---------------------------------------------------------------------------------------------
  async function refreshCounts() {
    const capsEl = $("#count-capsules");
    const dealsEl = $("#count-deals");
    if (!C.state.address || C.state.contractOk !== true) { capsEl.hidden = true; dealsEl.hidden = true; return; }
    try {
      const [ids, mine] = await Promise.all([C.getOwnedTokenIds(), C.getOffersForBuyer().catch(() => [])]);
      capsEl.textContent = String(ids.length);
      capsEl.hidden = ids.length === 0;
      const now = await C.chainNowSec();
      let todo = mine.filter(o => o.expiry >= now && o.deliveryState === "current").length;
      const incoming = await Promise.all(ids.map(id => C.getOffersForToken(id).catch(() => [])));
      todo += incoming.flat().filter(o => o.expiry >= now && o.deliveryState !== "current").length;
      dealsEl.textContent = String(todo);
      dealsEl.hidden = todo === 0;
      dealsEl.dataset.tone = todo ? "info" : "";
    } catch (_) {}
  }

  async function renderRailFoot() {
    const foot = $("#rail-foot");
    if (!C.state.address) { foot.replaceChildren(h("span", { text: "Not connected" })); return; }
    const ks = await C.keyStatus().catch(() => null);
    const keyText = !ks ? "" : ks.classic.ready && ks.pqc.ready ? "Classic and post-quantum keys ready"
      : ks.classic.ready ? "Classic key ready" : ks.pqc.ready ? "Post-quantum key ready" : "No key ready";
    foot.replaceChildren(
      h("span", { class: "mono", title: C.state.address, text: C.shortAddr(C.state.address) }),
      h("span", { text: keyText }),
      h("span", { text: C.state.tosAcceptedCurrent ? `Terms v${C.state.tosVersionCurrent} accepted` : "Terms not accepted" }));
  }

  // ---------------------------------------------------------------------------------------------
  // Overview
  // ---------------------------------------------------------------------------------------------
  async function viewOverview(view, _arg, stale) {
    const s = C.state;
    if (s.address && C.isWrongChain()) { wrongChainPrompt(view, "Overview"); return; }
    const ks = s.address ? await C.keyStatus() : null;
    const pending = s.address ? await C.getPendingPayments().catch(() => 0n) : 0n;
    if (stale()) return;

    const hasLocal = !!(ks && (ks.classic.local || ks.pqc.local));
    const registered = !!(ks && (ks.classic.ready || ks.pqc.ready));
    const steps = [
      {
        done: !!s.address, title: "Connect a wallet",
        text: s.address ? `Connected as ${C.shortAddr(s.address)}.` : "Your wallet signs transactions and identifies you on-chain.",
        action: s.address ? null : (() => { const b = btn("Connect wallet", "primary"); b.addEventListener("click", () => U.connect(b)); return b; })()
      },
      {
        done: hasLocal, title: "Create your encryption key",
        text: hasLocal ? "A key is on this device. Keep its backup somewhere safe." : "Your wallet signs a message and the key is derived from the signature. It stays in this browser; you download a backup.",
        action: s.address && !hasLocal ? btn("Create key", "primary", (b) => createClassicKey(b)) : null
      },
      {
        done: registered, title: "Register it on-chain",
        text: registered ? "Sellers can deliver capsule keys to you, and you can seal capsules." : "Publishes the public half of your key, so capsule keys can be encrypted to you.",
        action: hasLocal && !registered ? btn("Register key", "primary", (b) => registerKey(b, ks.classic.local ? "classic" : "pqc")) : null
      },
      {
        done: !!(s.address && s.tosAcceptedCurrent), title: "Accept the Terms",
        text: s.tosAcceptedCurrent ? `You accepted version ${s.tosVersionCurrent}.` : "Required to seal capsules, make offers and deliver keys. They bind buyer and seller in every sale.",
        action: s.address && !s.tosAcceptedCurrent ? h("span", { class: "cluster" }, btn("Accept Terms", "primary", (b) => U.run(b, "Confirm in your wallet…", async () => { await C.acceptCurrentTos(); render(); })), h("a", { href: "./terms.html", text: "Read" })) : null
      }
    ];
    const allDone = steps.every(x => x.done);
    view.append(viewHead(allDone ? "Overview" : "Get started", allDone
      ? "You are set up to seal capsules, sell them and buy others."
      : "Four steps, once per wallet. After that you can seal capsules, sell them and buy others."));

    const list = h("ol", { class: "steps" }, steps.map(x => h("li", { class: "step", dataset: { done: String(x.done) } },
      h("span", { class: "step-n", "aria-hidden": "true" }),
      h("div", null, h("h3", null, x.title, x.done ? h("span", { class: "visually-hidden", text: " (done)" }) : null), h("p", { text: x.text })),
      h("div", { class: "step-action" }, x.action))));
    view.append(panel(list));

    if (pending > 0n) view.append(creditedPanel(pending));

    if (allDone) {
      view.append(panel(
        h("div", { class: "panel-head" }, h("div", null, h("h2", { text: "Next" }), h("p", { text: "Seal a document, or find something to buy." }))),
        h("div", { class: "cluster" }, linkBtn("Seal a document", "#seal", "primary"), linkBtn("Your capsules", "#capsules"), linkBtn("Deals", "#deals"), linkBtn("Browse the marketplace", "./marketplace.html"))));
    }
  }

  function creditedPanel(pending) {
    const input = h("input", { class: "input mono", id: "withdraw-to", value: C.state.address || "", spellcheck: "false", autocomplete: "off" });
    const b = btn(`Withdraw ${U.amountText(pending, 18)}`, "primary", (el) => U.run(el, "Confirm in your wallet…", async () => {
      await C.withdrawPayments(input.value.trim());
      U.toast("Credited funds withdrawn.", { tone: "ok" });
      render();
    }));
    return panel(
      h("div", { class: "panel-head" }, h("div", null, h("h2", { text: "Credited funds" }),
        h("p", { text: "Refunds or sale proceeds that could not be sent to your address directly. They are yours; withdraw them to any address." })),
        U.amount(pending, { decimals: 18 })),
      h("div", { class: "field" }, h("label", { class: "label", for: "withdraw-to", text: "Send to" }), input),
      h("div", { style: "margin-top:14px" }, b));
  }

  // ---------------------------------------------------------------------------------------------
  // Keys
  // ---------------------------------------------------------------------------------------------
  async function createClassicKey(b) {
    await U.run(b, "Sign in your wallet…", async () => {
      await C.deriveKeyFromSignature();
      await afterKeyCreated("classic");
    });
  }

  async function afterKeyCreated(mode) {
    await U.dialog({
      title: "Back up your key",
      body: [
        h("p", { text: `Your ${mode === "pqc" ? "post-quantum" : "Classic"} key is on this device. Download the backup and keep it somewhere safe and private.` }),
        callout("warn", "Without the key, no one can open your capsules.", "CIPNFT cannot recover lost keys, and some wallets sign differently each time, so signing again may not recreate it.")
      ],
      actions: [
        { label: "Download backup", tone: "secondary", onClick: () => { backupKey(mode); U.toast("Backup downloaded.", { tone: "ok" }); return true; } },
        { label: "Done", tone: "primary" }
      ]
    }).done;
    render();
  }

  async function registerKey(b, mode) {
    const pqc = mode === "pqc";
    const ks = await C.keyStatus();
    const k = pqc ? ks.pqc : ks.classic;
    const replacing = k.registered && !k.matches;
    const ok = await U.confirmDialog({
      title: replacing ? "Replace your registered key?" : "Register your key",
      body: (replacing
        ? `A different ${pqc ? "post-quantum" : "Classic"} key is registered for this account. Capsules sealed or delivered to the old key still need the old key to open; keep its backup.\n\n`
        : "") + "Registering publishes the public half of this key, so capsule keys can be encrypted to it. Make sure you have downloaded the backup first.",
      okText: replacing ? "Replace key" : "Register key",
      tone: replacing ? "danger" : "primary"
    });
    if (!ok) return;
    await U.run(b, "Confirm in your wallet…", async () => {
      if (pqc) await C.registerPqcPubKey(); else await C.registerPubKey();
      U.toast(`${pqc ? "Post-quantum" : "Classic"} key registered.`, { tone: "ok" });
      render();
    });
  }

  function importDialog(mode) {
    const pqc = mode === "pqc";
    const ta = h("textarea", { class: "textarea mono", id: "seed-in", rows: "4", spellcheck: "false", autocomplete: "off", placeholder: pqc ? "PQC_SEED_HEX=0x… or 0x…" : "SEED_HEX=0x… or 0x…" });
    ta.style.minHeight = "110px";
    const d = U.dialog({
      title: `Import your ${pqc ? "post-quantum" : "Classic"} key`,
      body: [
        h("p", { text: "Paste the seed, or choose the backup file you downloaded. It stays in this browser." }),
        h("div", { class: "field" }, h("div", { class: "label-row" }, h("label", { class: "label", for: "seed-in", text: "Seed" }),
          fileButton("Choose backup file", ".txt,text/plain", (t) => { ta.value = t; })), ta)
      ],
      actions: [
        { label: "Cancel", tone: "secondary" },
        {
          label: "Import key", tone: "primary", onClick: async (b) => {
            const done = await U.run(b, "Importing…", async () => {
              const seed = parseSeed(ta.value, mode);
              if (pqc) await C.importPqcSeed(seed); else C.importSeed(seed);
              return true;
            });
            if (!done) return true;
            U.toast("Key imported.", { tone: "ok" });
            render();
            return false;
          }
        }
      ]
    });
    return d.done;
  }

  function showSeedDialog(mode) {
    const pqc = mode === "pqc";
    const seed = pqc ? C.state.pqcSeedHex : C.state.classicSeedHex;
    U.dialog({
      title: "Your secret seed",
      body: [
        callout("warn", "Anyone who sees this can open your capsules.", "Do not share it, screenshot it or paste it into other sites."),
        h("pre", { class: "hexbox", text: seed }),
      ],
      actions: [
        { label: "Copy", tone: "secondary", onClick: () => { U.copyText(seed); U.toast("Seed copied.", { tone: "ok" }); return true; } },
        { label: "Close", tone: "primary" }
      ]
    });
  }

  async function forgetKey(b, mode) {
    const pqc = mode === "pqc";
    const ok = await U.confirmDialog({
      title: "Forget this key on this device?",
      body: "The key is removed from this browser. Your registration on-chain stays. To open your capsules again you will need the backup (or, for a signed key, the same wallet signature).",
      okText: "Forget key", tone: "danger"
    });
    if (!ok) return;
    if (pqc) C.clearPqcSeed(); else C.clearSeed();
    U.toast("Key removed from this device.", { tone: "ok" });
    render();
  }

  function keyCard(mode, k) {
    const pqc = mode === "pqc";
    const title = pqc ? "Post-quantum key" : "Classic key";
    const algo = pqc ? "ML-KEM-768 (NIST FIPS 203), with XChaCha20-Poly1305" : "X25519 sealed box (libsodium)";
    let status, tone;
    if (k.matches) { status = "Ready: on this device and registered"; tone = "ok"; }
    else if (k.local && k.registered) { status = "This device has a different key than the one registered"; tone = "bad"; }
    else if (k.local) { status = "On this device, not registered yet"; tone = "warn"; }
    else if (k.registered) { status = "Registered, but not on this device"; tone = "warn"; }
    else { status = "Not set up"; tone = null; }

    const fingerprint = pqc ? (k.localPubKeyHash || k.onchainPubKeyHash) : (k.localPubKey || k.onchainPubKey);
    const actions = h("div", { class: "actions" });
    if (!k.local) {
      if (pqc) {
        actions.append(btn("Generate key", k.registered ? "secondary" : "primary", (b) => U.run(b, "Generating…", async () => { await C.generatePqcKey(); await afterKeyCreated("pqc"); })));
        actions.append(btn("Create with wallet signature", "secondary", (b) => U.run(b, "Sign in your wallet…", async () => { await C.derivePqcKeyFromSignature(); await afterKeyCreated("pqc"); })));
      } else {
        actions.append(btn("Create with wallet signature", k.registered ? "secondary" : "primary", (b) => createClassicKey(b)));
      }
      actions.append(btn("Import", "secondary", () => importDialog(mode)));
    } else {
      if (!k.matches) actions.append(btn(k.registered ? "Register this key instead" : "Register on-chain", k.registered ? "danger" : "primary", (b) => registerKey(b, mode)));
      actions.append(h("button", { class: "btn btn-secondary", type: "button", on: { click: () => { backupKey(mode); U.toast("Backup downloaded.", { tone: "ok" }); } } }, U.icon("download"), "Download backup"));
      actions.append(btn("Show seed", "secondary", () => showSeedDialog(mode)));
      actions.append(btn("Import a different key", "quiet", () => importDialog(mode)));
      actions.append(btn("Forget on this device", "quiet", (b) => forgetKey(b, mode)));
    }
    const loginNote = k.loginType ? ({ signed: "Created from a wallet signature", imported: "Imported", generated: "Generated in this browser" })[k.loginType] : null;
    return panel(h("div", { class: "keycard" },
      h("div", { class: "keycard-head" },
        h("div", null, h("h3", null, U.icon(pqc ? "lattice" : "curve"), title), h("p", { class: "muted small", style: "margin:4px 0 0", text: algo })),
        h("span", { class: "status", dataset: tone ? { tone } : null, text: status })),
      fingerprint ? h("div", { class: "key-value" },
        h("span", { class: "small muted", text: pqc ? "Public key fingerprint (keccak-256)" : "Public key" }),
        h("span", { class: "value-row" }, h("span", { class: "mono", text: fingerprint }), U.copyButton(fingerprint, "Copy"))) : null,
      loginNote ? h("p", { class: "small muted", style: "margin:0", text: loginNote + "." }) : null,
      actions));
  }

  async function viewKeys(view, _arg, stale) {
    if (!C.state.address) { connectPrompt(view, "Keys", "Encryption keys for sealing, buying and opening capsules."); return; }
    if (C.isWrongChain()) { wrongChainPrompt(view, "Keys"); return; }
    const ks = await C.keyStatus();
    if (stale()) return;
    view.append(viewHead("Keys", "Your encryption keys stay in this browser. Only their public halves are registered on-chain, so capsule keys can be encrypted to you."));
    view.append(keyCard("classic", ks.classic), keyCard("pqc", ks.pqc));
    view.append(panel(h("h3", { class: "section-title", text: "Which key do I need?" }),
      h("p", { class: "muted", style: "margin:6px 0 0", text: "Each capsule uses one kind of key, chosen when it was sealed. To buy a Classic capsule you need a registered Classic key; for a post-quantum capsule, a registered post-quantum key. Most people start with a Classic key and add a post-quantum key when they need one." })));
  }

  // ---------------------------------------------------------------------------------------------
  // Seal
  // ---------------------------------------------------------------------------------------------
  async function viewSeal(view, _arg, stale) {
    view.append(viewHead("Seal a document", "The content is encrypted in this browser before anything is sent. The title, size and owner are public; the content opens only with your key."));
    if (draft.sealed) { renderSealed(view); return; }
    if (!C.state.address) { view.append(connectEmpty()); return; }
    if (C.isWrongChain()) { view.append(wrongChainEmpty()); return; }
    const ks = await C.keyStatus();
    if (stale()) return;
    if (!draft.mode) draft.mode = ks.pqc.ready && !ks.classic.ready ? "pqc" : "classic";

    // title
    const titleIn = h("input", { class: "input", id: "seal-title", value: draft.title, maxlength: "200", autocomplete: "off", placeholder: "e.g. Neuroprobe microfluidic method" });
    const titleCount = h("span", { class: "counter" });
    const titleErr = h("p", { class: "field-error", hidden: true });
    // content
    const contentIn = h("textarea", { class: "textarea", id: "seal-content", spellcheck: "true", placeholder: "Paste or type the notes, data or method to seal. Plain text, Markdown or JSON." });
    contentIn.value = draft.content;
    const contentCount = h("span", { class: "counter" });
    // mode
    const modeChoice = (mode, title, desc) => {
      const k = mode === "pqc" ? ks.pqc : ks.classic;
      const input = h("input", { type: "radio", name: "seal-mode", value: mode, checked: draft.mode === mode });
      return h("label", { class: "choice" }, input, h("span", { class: "choice-body" },
        h("span", { class: "choice-title" }, U.icon(mode === "pqc" ? "lattice" : "curve"), title),
        h("span", { class: "choice-desc", text: desc }),
        h("span", { class: "status", dataset: { tone: k.ready ? "ok" : "warn" }, text: k.ready ? "Your key is ready" : "Set up this key first" })));
    };
    const modes = h("div", { class: "choices", role: "radiogroup", "aria-label": "Encryption" },
      modeChoice("classic", "Classic", "X25519 key envelope. The smaller, cheaper option."),
      modeChoice("pqc", "Post-quantum", "ML-KEM-768 key envelope, for work that must stay confidential for decades."));
    // view key
    const vkCheck = h("input", { type: "checkbox", id: "seal-vk", checked: draft.viewKey });
    const vkBox = h("div", { class: "stack", style: "--gap:10px; margin-top:12px" });
    const renderVk = () => {
      vkBox.replaceChildren();
      if (!draft.viewKey) return;
      if (!draft.viewKeyText) draft.viewKeyText = C.randomViewKeyText();
      const out = h("input", { class: "input mono", readonly: true, value: draft.viewKeyText, "aria-label": "View key" });
      vkBox.append(
        h("div", { class: "input-group" }, out),
        h("div", { class: "cluster" },
          h("button", { class: "btn btn-secondary btn-sm", type: "button", on: { click: () => { U.copyText(draft.viewKeyText); U.toast("View key copied.", { tone: "ok" }); } } }, U.icon("copy"), "Copy"),
          h("button", { class: "btn btn-secondary btn-sm", type: "button", on: { click: () => downloadViewKey(draft.viewKeyText) } }, U.icon("download"), "Download"),
          btn("New view key", "quiet", () => { draft.viewKeyText = C.randomViewKeyText(); renderVk(); }, { class: "btn btn-quiet btn-sm" })),
        h("p", { class: "hint", text: "Anyone you give this view key to can read the content without owning the capsule. Save it now; it is also remembered in this browser." }));
    };
    vkCheck.addEventListener("change", () => { draft.viewKey = vkCheck.checked; renderVk(); updateSummary(); });
    renderVk();

    // summary
    const sum = {
      title: h("dd", { text: "—" }), size: h("dd", { text: "—" }), mode: h("dd", { text: "—" }), vk: h("dd", { text: "—" }),
      fee: h("span", { class: "nums", text: "—" })
    };
    const submit = h("button", { class: "btn btn-primary btn-lg btn-block", type: "button", text: "Seal and mint" });
    const readiness = h("div");
    const summary = h("aside", { class: "panel summary", "aria-label": "Summary" },
      h("h3", { class: "section-title", text: "Summary" }),
      h("dl", { class: "facts", style: "margin-top:10px" },
        h("dt", { text: "Title" }), sum.title, h("dt", { text: "Content" }), sum.size,
        h("dt", { text: "Encryption" }), sum.mode, h("dt", { text: "View key" }), sum.vk),
      h("div", { class: "fee-total" }, h("span", { text: "Fee" }), sum.fee),
      h("div", { style: "margin-top:18px" }, readiness, submit),
      h("p", { class: "hint", style: "margin:12px 0 0", text: "Gas is paid separately in your wallet." }));

    let feeSeq = 0;
    async function updateSummary() {
      draft.title = titleIn.value;
      draft.content = contentIn.value;
      const t = C.checkTitle(titleIn.value);
      titleCount.textContent = `${t.bytes} of ${C.MAX_TITLE_BYTES} bytes, ${t.words} of ${C.MAX_TITLE_WORDS} words`;
      titleCount.classList.toggle("is-over", t.bytes > C.MAX_TITLE_BYTES || t.words > C.MAX_TITLE_WORDS);
      const showErr = titleIn.value.trim() !== "" && !t.ok;
      titleErr.hidden = !showErr;
      titleErr.textContent = showErr ? t.error : "";
      titleIn.classList.toggle("is-invalid", showErr);
      const bytes = C.utf8Len(contentIn.value);
      contentCount.textContent = `${U.bytesText(bytes)} of ${U.bytesText(C.MAX_PLAINTEXT)}`;
      contentCount.classList.toggle("is-over", bytes > C.MAX_PLAINTEXT);
      contentIn.classList.toggle("is-invalid", bytes > C.MAX_PLAINTEXT);
      sum.title.textContent = t.title || "—";
      sum.size.textContent = U.bytesText(bytes);
      sum.mode.textContent = draft.mode === "pqc" ? "Post-quantum" : "Classic";
      sum.vk.textContent = draft.viewKey ? "Yes" : "No";
      const k = draft.mode === "pqc" ? ks.pqc : ks.classic;
      readiness.replaceChildren();
      if (!k.ready) {
        readiness.append(callout("warn", "Set up your key first.", `Sealing with ${draft.mode === "pqc" ? "post-quantum" : "Classic"} encryption needs your registered ${draft.mode === "pqc" ? "post-quantum" : "Classic"} key on this device.`, h("a", { href: "#keys", text: "Go to Keys" })));
        readiness.lastChild.style.marginBottom = "14px";
      }
      submit.disabled = !k.ready || !t.ok || bytes === 0 || bytes > C.MAX_PLAINTEXT;
      const seq = ++feeSeq;
      if (bytes > C.MAX_PLAINTEXT) { sum.fee.textContent = "—"; return; }
      try {
        const fee = await C.getMintFee(bytes);
        if (seq === feeSeq) sum.fee.textContent = U.amountText(fee, 18);
      } catch (_) { if (seq === feeSeq) sum.fee.textContent = "—"; }
    }
    titleIn.addEventListener("input", updateSummary);
    contentIn.addEventListener("input", updateSummary);
    modes.addEventListener("change", (e) => { if (e.target && e.target.name === "seal-mode") { draft.mode = e.target.value; updateSummary(); } });

    submit.addEventListener("click", async () => {
      const t = C.checkTitle(titleIn.value);
      const bytes = C.utf8Len(contentIn.value);
      const fee = await C.getMintFee(bytes).catch(() => null);
      const ok = await U.confirmDialog({
        title: "Seal this capsule?",
        body: `The title “${t.title}” will be public. The content (${U.bytesText(bytes)}) is encrypted to your ${draft.mode === "pqc" ? "post-quantum" : "Classic"} key; only you can open it${draft.viewKey ? ", and anyone you give the view key to" : ""}.\n\n` +
          `Fee: ${fee != null ? U.amountText(fee, 18) : "see your wallet"}, plus gas.\n\nKeep the backup of your key: without it no one can open this capsule.`,
        okText: "Seal and mint"
      });
      if (!ok) return;
      await U.run(submit, "Encrypting and minting…", async () => {
        const r = await C.mintEncrypted({
          title: t.title, plaintextUtf8: contentIn.value,
          enableViewKey: draft.viewKey, viewKeyText: draft.viewKeyText,
          encMode: draft.mode === "pqc" ? C.ENC_MODE_PQC : C.ENC_MODE_CLASSIC
        });
        draft.sealed = r;
        draft.title = ""; draft.content = ""; draft.viewKey = false; draft.viewKeyText = "";
        refreshCounts();
        render();
      });
    });

    const contentField = h("div", { class: "field" },
      h("div", { class: "label-row" }, h("label", { class: "label", for: "seal-content", text: "Content" }), contentCount),
      contentIn,
      h("div", { class: "label-row" },
        h("span", { class: "hint", text: "Encrypted in this browser. Only the ciphertext is sent." }),
        fileButton("Load a text file", ".txt,.md,.json,.csv,.tsv,.xml,.yaml,.yml,text/*,application/json", (text, file) => {
          contentIn.value = text;
          if (!titleIn.value.trim() && file && file.name) titleIn.value = file.name.replace(/\.[^.]+$/, "").replace(/[_-]+/g, " ").split(/\s+/).slice(0, 5).join(" ").slice(0, 60);
          updateSummary();
        })));
    const form = panel(
      h("div", { class: "field" },
        h("div", { class: "label-row" }, h("label", { class: "label", for: "seal-title", text: "Title" }), titleCount),
        titleIn, titleErr, h("p", { class: "hint", style: "margin:0", text: "Public. Up to 5 words; anyone can read it." })),
      h("div", { style: "height:22px" }),
      contentField,
      h("div", { style: "height:22px" }),
      h("fieldset", { class: "field", style: "border:0; padding:0; margin:0" }, h("legend", { class: "label", style: "margin-bottom:8px", text: "Encryption" }), modes),
      h("div", { style: "height:22px" }),
      h("div", { class: "field" },
        h("label", { class: "check", for: "seal-vk" }, vkCheck, h("span", { class: "check-text" }, h("span", { class: "label", text: "Add a view key" }),
          h("span", { class: "hint", text: "Share read access with reviewers or partners without giving up ownership." }))),
        vkBox));
    view.append(h("div", { class: "form-grid" }, form, summary));
    updateSummary();
  }

  function renderSealed(view) {
    const r = draft.sealed;
    const host = h("div", { class: "stack", style: "--gap:20px" });
    view.append(host);
    host.append(callout("ok", `Capsule #${r.tokenId} is sealed.`, BigInt(r.feeWei || 0) > 0n ? `Fee paid: ${U.amountText(r.feeWei, 18)}.` : "No minting fee was charged.", U.txLink(r.txHash) || ""));
    const sheetHost = h("div", { style: "max-width:460px" });
    host.append(sheetHost, h("div", { class: "cluster" },
      linkBtn("Open it", `#open-${r.tokenId}`, "primary"),
      linkBtn("List it for sale", "#capsules"),
      btn("Seal another", "quiet", () => { draft.sealed = null; render(); })));
    C.getCapsule(r.tokenId).then(cap => { if (cap) sheetHost.append(U.capsuleSheet(cap)); }).catch(() => {});
  }

  // ---------------------------------------------------------------------------------------------
  // Your capsules
  // ---------------------------------------------------------------------------------------------
  async function viewCapsules(view, _arg, stale) {
    if (!C.state.address) { connectPrompt(view, "Your capsules", "Capsules you own."); return; }
    if (C.isWrongChain()) { wrongChainPrompt(view, "Your capsules"); return; }
    view.append(viewHead("Your capsules", "List a capsule for sale, open it, rename it, or erase its data.", linkBtn("Seal a document", "#seal", "primary")));
    const grid = h("div", { class: "capsule-grid two" }, ...U.skeletons(2));
    view.append(grid);
    const caps = await C.getOwnedCapsules();
    if (stale()) return;
    if (!caps.length) {
      grid.className = "";
      grid.replaceChildren(U.emptyState({ title: "You have no capsules yet", body: "Seal a document and it appears here, ready to list or keep private.", action: linkBtn("Seal a document", "#seal", "primary") }));
      return;
    }
    grid.replaceChildren(...caps.map(capsuleTile));
  }

  function capsuleTile(cap) {
    const actions = [];
    const busy = cap.eraseActive;
    actions.push(linkBtn("Open", `#open-${cap.tokenId}`));
    if (!cap.erased) {
      actions.push(btn(cap.open ? "Change price" : "List for sale", cap.open ? "secondary" : "primary", () => listDialog(cap), { class: `btn btn-${cap.open ? "secondary" : "primary"} btn-sm`, disabled: busy }));
      if (cap.open) actions.push(btn("Unlist", "secondary", (b) => unlist(b, cap), { class: "btn btn-secondary btn-sm" }));
    }
    actions.push(moreMenu(cap));
    for (const a of actions) if (a.classList && a.classList.contains("btn") && !a.classList.contains("btn-sm")) a.classList.add("btn-sm");
    const foot = h("div", { class: "capsule-foot" },
      h("span", { class: "capsule-size", text: cap.erased ? "Data erased" : cap.eraseActive ? "Erasing…" : `${U.bytesText(U.contentBytes(cap.cipherLen))} sealed` }),
      cap.open ? h("span", { class: "cluster", style: "--gap:8px" }, U.tag("Listed", "ok"), U.amount(cap.priceWei)) : h("span", { class: "muted small", text: "Not listed" }));
    return U.capsuleSheet(cap, { actions, footer: foot });
  }

  function moreMenu(cap) {
    const host = h("div", { class: "menu" });
    const b = h("button", { class: "btn btn-quiet btn-sm", type: "button", "aria-haspopup": "menu", "aria-expanded": "false", text: "More" });
    const item = (label, fn, danger) => h("button", { class: "menu-item" + (danger ? " danger" : ""), type: "button", on: { click: fn } }, label);
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      U.popupMenu(host, b, [
        item("Rename", () => renameDialog(cap)),
        !cap.erased ? item("Erase data", () => eraseDialog(cap), true) : null,
        item("Burn", () => burnDialog(cap), true)
      ], "left:0; right:auto");
    });
    host.append(b);
    return host;
  }

  function listDialog(cap) {
    const min = C.state.minOfferPriceWei;
    const input = h("input", { class: "input nums", id: "list-price", inputmode: "decimal", autocomplete: "off", value: cap.open ? C.formatAmount(cap.priceWei, 18).replace(/,/g, "") : "" });
    const err = h("p", { class: "field-error", hidden: true });
    U.dialog({
      title: cap.open ? `Change the price of capsule #${cap.tokenId}` : `List capsule #${cap.tokenId} for sale`,
      body: [
        h("div", { class: "field" }, h("label", { class: "label", for: "list-price", text: "Price" }),
          h("div", { class: "input-group" }, input, h("span", { class: "suffix", text: C.nativeSymbol() })), err,
          h("p", { class: "hint", style: "margin:0", text: `Buyers escrow exactly this amount when they make an offer.${min > 0n ? ` Minimum ${U.amountText(min, 18)}.` : ""}` })),
        h("p", { class: "small", text: "Offers made at an earlier price can still be delivered after you unlist the capsule." })
      ],
      initialFocus: "#list-price",
      actions: [
        { label: "Cancel", tone: "secondary" },
        {
          label: cap.open ? "Update price" : "List for sale", tone: "primary", onClick: async (b) => {
            let wei;
            try {
              wei = C.parseAmount(input.value);
              if (min > 0n && wei < min) throw new Error(`The minimum price is ${U.amountText(min, 18)}.`);
            } catch (e) { err.textContent = e.message; err.hidden = false; input.classList.add("is-invalid"); return true; }
            const ok = await U.run(b, "Confirm in your wallet…", async () => { await C.setListing(cap.tokenId, true, wei); return true; });
            if (!ok) return true;
            U.toast(`Capsule #${cap.tokenId} is listed at ${U.amountText(wei, 18)}.`, { tone: "ok" });
            render();
            return false;
          }
        }
      ]
    });
  }

  async function unlist(b, cap) {
    await U.run(b, "Confirm in your wallet…", async () => {
      await C.setListing(cap.tokenId, false, 0n);
      U.toast(`Capsule #${cap.tokenId} is no longer listed.`, { tone: "ok" });
      render();
    });
  }

  function renameDialog(cap) {
    const input = h("input", { class: "input", id: "rename-title", value: cap.title, autocomplete: "off" });
    const count = h("span", { class: "counter" });
    const err = h("p", { class: "field-error", hidden: true });
    const upd = () => { const t = C.checkTitle(input.value); count.textContent = `${t.bytes} of ${C.MAX_TITLE_BYTES} bytes, ${t.words} of ${C.MAX_TITLE_WORDS} words`; count.classList.toggle("is-over", !t.ok && input.value.trim() !== ""); };
    input.addEventListener("input", upd);
    upd();
    U.dialog({
      title: `Rename capsule #${cap.tokenId}`,
      body: [
        h("div", { class: "field" }, h("div", { class: "label-row" }, h("label", { class: "label", for: "rename-title", text: "Title" }), count), input, err),
        h("p", { class: "small", text: "The title is public. Renaming makes any delivery you have made for this capsule out of date; buyers then need a new delivery." })
      ],
      initialFocus: "#rename-title",
      actions: [
        { label: "Cancel", tone: "secondary" },
        {
          label: "Rename", tone: "primary", onClick: async (b) => {
            const t = C.checkTitle(input.value);
            if (!t.ok) { err.textContent = t.error; err.hidden = false; return true; }
            const ok = await U.run(b, "Confirm in your wallet…", async () => { await C.setTitle(cap.tokenId, t.title); return true; });
            if (!ok) return true;
            U.toast("Renamed.", { tone: "ok" });
            render();
            return false;
          }
        }
      ]
    });
  }

  function eraseDialog(cap) {
    const words = C.eraseWordsFor(cap.cipherLen, cap.encMode);
    const steps = Math.max(1, Math.ceil(words / ERASE_WORDS_PER_TX));
    const progress = h("p", { class: "small muted", hidden: true });
    U.dialog({
      title: `Erase the data of capsule #${cap.tokenId}?`,
      body: [
        h("p", { text: "This clears the encrypted content, your key envelope and any view key from the contract's current state. The capsule stays yours, but it can no longer be opened or sold." }),
        callout("warn", "This cannot be undone, and it is not a deletion from history.", "Past blockchain state, archives and copies anyone has made keep the ciphertext. Anyone who already opened the capsule keeps what they read."),
        h("p", { class: "small", text: steps > 1 ? `Erasing takes ${steps} transactions.` : "Erasing takes one transaction." }),
        progress
      ],
      actions: [
        { label: "Cancel", tone: "secondary" },
        {
          label: "Erase data", tone: "danger", onClick: async (b) => {
            const ok = await U.run(b, "Erasing…", async () => {
              progress.hidden = false;
              for (let i = 1; i <= steps + 2; i++) {
                progress.textContent = `Transaction ${Math.min(i, steps)} of ${steps}. Confirm each one in your wallet.`;
                await C.eraseTokenData(cap.tokenId, ERASE_WORDS_PER_TX);
                const st = await C.getEraseState(cap.tokenId);
                if (!st.active) return true;
              }
              return true;
            });
            if (!ok) return true;
            U.toast(`The data of capsule #${cap.tokenId} is erased.`, { tone: "ok" });
            render();
            return false;
          }
        }
      ]
    });
  }

  async function burnDialog(cap) {
    const ok = await U.confirmDialog({
      title: `Burn capsule #${cap.tokenId}?`,
      body: (cap.erased ? "" : "Erase its data first if you want it cleared from current contract state; burning alone leaves it there.\n\n") +
        "Burning destroys the token for good. Open offers on it can still be cancelled by their buyers.",
      okText: "Burn capsule", tone: "danger"
    });
    if (!ok) return;
    await U.run(null, null, async () => {
      await C.burn(cap.tokenId);
      U.toast(`Capsule #${cap.tokenId} burned.`, { tone: "ok" });
      refreshCounts();
      render();
    });
  }

  // ---------------------------------------------------------------------------------------------
  // Deals
  // ---------------------------------------------------------------------------------------------
  async function viewDeals(view, _arg, stale) {
    if (!C.state.address) { connectPrompt(view, "Deals", "Offers on your capsules and offers you have made."); return; }
    if (C.isWrongChain()) { wrongChainPrompt(view, "Deals"); return; }
    view.append(viewHead("Deals", "Deliver keys to buyers, and check deliveries before you pay. A buyer’s escrow moves only when the buyer completes the purchase."));
    const sellerHost = panel(h("p", { class: "muted", text: "Loading offers on your capsules…" }));
    const buyerHost = panel(h("p", { class: "muted", text: "Loading your offers…" }));
    view.append(buyerHost, sellerHost);
    const [caps, mine, now, pending] = await Promise.all([
      C.getOwnedCapsules(), C.getOffersForBuyer(), C.chainNowSec(), C.getPendingPayments().catch(() => 0n)
    ]);
    if (stale()) return;
    const incoming = (await Promise.all(caps.map(async cap => (await C.getOffersForToken(cap.tokenId)).map(o => Object.assign(o, { capsule: cap }))))).flat();
    if (stale()) return;
    if (pending > 0n) view.insertBefore(creditedPanel(pending), buyerHost);
    renderBuyerOffers(buyerHost, mine, now);
    renderSellerOffers(sellerHost, incoming, now);
  }

  function rowTitle(tokenId, cap) {
    return h("div", { class: "row-title" }, h("a", { href: `#open-${tokenId}`, text: cap ? (cap.title || "Untitled") : `Capsule #${tokenId}` }));
  }

  function renderBuyerOffers(host, rows, now) {
    const head = h("div", { class: "panel-head" }, h("div", null, h("h2", { text: "Your offers" }), h("p", { text: "Capsules you have offered to buy." })));
    if (!rows.length) {
      host.replaceChildren(head, h("p", { class: "muted", style: "margin:0" }, "You have no open offers. ", h("a", { href: "./marketplace.html", text: "Browse the marketplace" })));
      return;
    }
    const list = h("div", { class: "rows" });
    for (const o of rows) {
      const expired = o.expiry < now;
      const actions = h("div", { class: "row-actions" });
      let state, tone;
      if (!o.capsule) { state = "Capsule burned"; tone = "bad"; }
      else if (expired) { state = "Expired"; tone = "warn"; }
      else if (o.deliveryState === "current") { state = "Key delivered: check it"; tone = "info"; }
      else if (o.deliveryState === "stale") { state = "Delivery out of date"; tone = "warn"; }
      else { state = "Waiting for the seller"; tone = null; }

      if (expired) {
        actions.append(btn("Reclaim escrow", "primary", (b) => U.run(b, "Confirm in your wallet…", async () => {
          await C.refundExpiredOffer(o.tokenId, C.state.address);
          U.toast("Escrow returned.", { tone: "ok" });
          refreshCounts(); render();
        }), { class: "btn btn-primary btn-sm" }));
      } else {
        if (o.deliveryState === "current" && o.capsule) actions.append(btn("Check and buy", "primary", () => checkAndBuy(o), { class: "btn btn-primary btn-sm" }));
        actions.append(btn("Cancel offer", "secondary", (b) => cancelOffer(b, o), { class: "btn btn-secondary btn-sm" }));
      }
      list.append(h("div", { class: "row" },
        h("div", null, rowTitle(o.tokenId, o.capsule), h("div", { class: "row-meta" },
          h("span", { text: `Capsule #${o.tokenId}` }),
          h("span", { text: `${expired ? "Expired" : "Expires"} ${U.relTime(o.expiry, now)}` }))),
        h("div", { class: "row-state" }, U.tag(state, tone), U.amount(o.amountWei)),
        actions));
    }
    host.replaceChildren(head, list);
  }

  async function cancelOffer(b, o) {
    const delivered = o.deliveryState === "current";
    const ok = await U.confirmDialog({
      title: "Cancel this offer?",
      body: delivered
        ? `You have received a delivery for this capsule. Cancelling returns your ${U.amountText(o.amountWei, 18)} escrow. The delivery and your cancellation stay on-chain, and the Terms you accepted govern payment for a correct delivery.\n\nIf the delivered key does not work, cancelling is the right step.`
        : `Your ${U.amountText(o.amountWei, 18)} escrow is returned to your wallet.`,
      okText: delivered ? "Cancel anyway" : "Cancel offer",
      cancelText: "Keep offer",
      tone: delivered ? "danger" : "primary"
    });
    if (!ok) return;
    await U.run(b, "Confirm in your wallet…", async () => {
      await C.cancelOffer(o.tokenId);
      U.toast("Offer cancelled. Your escrow was returned.", { tone: "ok" });
      refreshCounts(); render();
    });
  }

  function checkLine(ok, text) {
    return h("li", { style: "display:flex; gap:10px; align-items:flex-start" },
      h("span", { style: `color:var(--${ok ? "ok" : "bad"}); margin-top:2px` }, U.icon(ok ? "check" : "close")), h("span", { text }));
  }

  async function checkAndBuy(o) {
    const area = h("div", { class: "stack", style: "--gap:16px" }, h("p", { class: "loading" }, h("span", { class: "spin", "aria-hidden": "true" }), "Opening the delivery with your key…"));
    const d = U.dialog({ title: `Check capsule #${o.tokenId}`, body: area, wide: true });
    let res;
    try {
      res = await C.verifyDeliveryForBuyer(o.tokenId, C.state.address, { withPlaintext: true });
    } catch (e) {
      U.fill(area, callout("bad", "The delivery could not be checked.", C.fmtErr(e)),
        e && e.code === "NO_LOCAL_KEY" ? h("div", null, linkBtn("Go to Keys", "#keys")) : null);
      return;
    }
    if (!res.ok) {
      U.fill(area, callout("bad", "Do not pay for this delivery.", res.message),
        h("div", { class: "cluster" }, btn("Close", "secondary", () => d.close())));
      return;
    }
    const v11 = await C.isV11();
    const pay = h("button", { class: "btn btn-primary", type: "button", text: `Complete purchase for ${U.amountText(res.amountWei, 18)}` });
    pay.addEventListener("click", () => U.run(pay, "Confirm in your wallet…", async () => {
      await C.finalizeOffer(o.tokenId, v11 ? res.deliveryHash : res.fingerprint);
      d.close();
      U.toast(`Capsule #${o.tokenId} is yours.`, { tone: "ok", link: h("a", { href: `#open-${o.tokenId}`, text: "Open it" }) });
      refreshCounts();
      render();
    }));
    U.fill(area,
      h("ul", { style: "list-style:none; margin:0; padding:0; display:grid; gap:8px; color:var(--ink)" },
        checkLine(true, "The delivered key opens with your encryption key."),
        checkLine(true, "It matches the key commitment recorded when the capsule was sealed."),
        checkLine(true, `It decrypts the sealed content (${U.bytesText(res.plaintextBytes)}).`)),
      res.viewWrapSet ? callout("warn", "The seller added a view key.", "Anyone holding that view key, including the seller, can read this capsule after you buy it. Complete the purchase only if you agreed to this.") : null,
      h("div", null, h("h3", { class: "section-title", style: "margin-bottom:8px", text: "Contents" }), h("div", { class: "reveal-box" }, h("pre", { text: res.plaintext }))),
      h("dl", { class: "facts" },
        h("dt", { text: "Seller" }), h("dd", null, U.addressView(res.seller)),
        h("dt", { text: "You pay" }), h("dd", null, U.amount(res.amountWei, { decimals: 18 })),
        v11 ? h("dt", { text: "Delivery hash" }) : null, v11 ? h("dd", null, U.hashView(res.deliveryHash)) : null),
      h("p", { class: "small", style: "margin:0", text: v11
        ? "Completing the purchase pays exactly this delivery: if the seller changes it before your transaction lands, the payment is refused."
        : "This contract version does not bind payment to the checked delivery. Complete the purchase promptly." }),
      h("div", { class: "cluster", style: "justify-content:flex-end" }, btn("Not now", "secondary", () => d.close()), pay));
  }

  function renderSellerOffers(host, rows, now) {
    const head = h("div", { class: "panel-head" }, h("div", null, h("h2", { text: "Offers on your capsules" }), h("p", { text: "Deliver the key to a buyer. You are paid when the buyer completes the purchase." })));
    if (!rows.length) {
      host.replaceChildren(head, h("p", { class: "muted", style: "margin:0", text: "No offers yet. Buyers find listed capsules in the marketplace." }));
      return;
    }
    const list = h("div", { class: "rows" });
    for (const o of rows) {
      const cap = o.capsule;
      const expired = o.expiry < now;
      const priceMismatch = cap.open && o.amountWei !== cap.priceWei;
      let state, tone;
      if (expired) { state = "Expired"; tone = "warn"; }
      else if (o.deliveryState === "current") { state = "Delivered: waiting for the buyer"; tone = "info"; }
      else if (o.deliveryState === "stale") { state = "Delivery out of date"; tone = "warn"; }
      else { state = "Waiting for your delivery"; tone = null; }
      const actions = h("div", { class: "row-actions" });
      if (expired) {
        actions.append(btn("Return escrow", "quiet", (b) => U.run(b, "Confirm in your wallet…", async () => {
          await C.refundExpiredOffer(o.tokenId, o.buyer);
          U.toast("Escrow returned to the buyer.", { tone: "ok" });
          render();
        }), { class: "btn btn-quiet btn-sm" }));
      } else {
        actions.append(btn(o.deliveryState === "none" ? "Deliver key" : o.deliveryState === "stale" ? "Deliver again" : "Replace delivery",
          o.deliveryState === "current" ? "secondary" : "primary", () => deliverDialog(o), { class: `btn btn-${o.deliveryState === "current" ? "secondary" : "primary"} btn-sm` }));
        if (o.deliveryState === "current") actions.append(btn("Revoke", "quiet", (b) => revoke(b, o), { class: "btn btn-quiet btn-sm" }));
      }
      list.append(h("div", { class: "row" },
        h("div", null, rowTitle(o.tokenId, cap), h("div", { class: "row-meta" },
          h("span", null, "Buyer ", U.addressView(o.buyer)),
          h("span", { text: `${expired ? "Expired" : "Expires"} ${U.relTime(o.expiry, now)}` })),
          priceMismatch && !expired ? h("p", { class: "small", style: "margin:6px 0 0; color:var(--warn)", text: `Offered ${U.amountText(o.amountWei)}; the listing price is now ${U.amountText(cap.priceWei)}. Unlist the capsule to deliver at the offered amount.` }) : null),
        h("div", { class: "row-state" }, U.tag(state, tone), U.amount(o.amountWei)),
        actions));
    }
    host.replaceChildren(head, list);
  }

  function deliverDialog(o) {
    const choice = (value, title, desc, checked) => h("label", { class: "choice" },
      h("input", { type: "radio", name: "deliver-vk", value, checked: !!checked }),
      h("span", { class: "choice-body" }, h("span", { class: "choice-title", text: title }), h("span", { class: "choice-desc", text: desc })));
    const newKey = C.randomViewKeyText();
    const vkHost = h("div");
    const choices = h("div", { class: "stack", style: "--gap:10px" },
      choice("none", "No view key", "Recommended. Only the buyer can read the capsule after the sale.", true),
      choice("new", "New view key", "The buyer receives the capsule with a view key you choose to share."));
    const keepHolder = h("div");
    C.getTokenBundle(o.tokenId).then(b => {
      if (b.viewWrapBytes && b.viewWrapBytes.length) keepHolder.replaceWith(choice("keep", "Keep the current view key", "Everyone who has the capsule’s current view key can still read it after the sale.", false));
      else keepHolder.remove();
    }).catch(() => keepHolder.remove());
    choices.append(keepHolder);
    choices.addEventListener("change", () => {
      const v = (choices.querySelector("input[name=deliver-vk]:checked") || {}).value;
      vkHost.replaceChildren();
      if (v === "new") vkHost.append(h("div", { class: "key-value" }, h("span", { class: "small muted", text: "New view key" }),
        h("span", { class: "value-row" }, h("span", { class: "mono", text: newKey }), U.copyButton(newKey, "Copy view key"))));
    });
    U.dialog({
      title: `Deliver the key of capsule #${o.tokenId}`,
      body: [
        h("p", { text: `The capsule key is re-encrypted to the buyer’s registered key and posted on-chain. The buyer checks it and then pays ${U.amountText(o.amountWei, 18)} from escrow.` }),
        callout(null, "You are paid only when the buyer completes the purchase.", "Until then the buyer can withdraw. The delivery and any withdrawal stay on-chain, and the accepted Terms govern payment for a correct delivery."),
        h("fieldset", { style: "border:0; padding:0; margin:0" }, h("legend", { class: "label", style: "margin-bottom:8px", text: "View key" }), choices),
        vkHost
      ],
      wide: true,
      actions: [
        { label: "Cancel", tone: "secondary" },
        {
          label: "Deliver key", tone: "primary", onClick: async (b) => {
            const mode = (choices.querySelector("input[name=deliver-vk]:checked") || {}).value || "none";
            const ok = await U.run(b, "Confirm in your wallet…", async () => {
              await C.deliverOffer({ tokenId: o.tokenId, buyerAddr: o.buyer, viewKeyMode: mode, newViewKeyText: mode === "new" ? newKey : undefined });
              return true;
            });
            if (!ok) return true;
            U.toast(`Key delivered for capsule #${o.tokenId}. The buyer can now check it and pay.`, { tone: "ok" });
            refreshCounts(); render();
            return false;
          }
        }
      ]
    });
  }

  async function revoke(b, o) {
    const ok = await U.confirmDialog({
      title: "Revoke this delivery?",
      body: "The buyer can no longer complete the purchase with it. The delivered key stays in the blockchain history, so a buyer who already opened it keeps the contents.",
      okText: "Revoke delivery", tone: "danger"
    });
    if (!ok) return;
    await U.run(b, "Confirm in your wallet…", async () => {
      await C.revokeDelivery(o.tokenId, o.buyer);
      U.toast("Delivery revoked.", { tone: "ok" });
      render();
    });
  }

  // ---------------------------------------------------------------------------------------------
  // Open a capsule
  // ---------------------------------------------------------------------------------------------
  async function viewOpen(view, arg, stale) {
    view.append(viewHead("Open a capsule", "Read a capsule you own, or one you have a view key for. Decryption happens in this browser."));
    const input = h("input", { class: "input nums", id: "open-id", inputmode: "numeric", autocomplete: "off", placeholder: "Capsule number", value: arg != null ? String(arg) : "" });
    const go = h("button", { class: "btn btn-primary", type: "submit", text: "Open" });
    const form = h("form", { class: "cluster", style: "--gap:10px; max-width:420px" }, h("label", { class: "visually-hidden", for: "open-id", text: "Capsule number" }), h("div", { style: "flex:1" }, input), go);
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const v = input.value.trim().replace(/^#/, "");
      if (!/^\d+$/.test(v)) { U.toast("Enter a capsule number.", { tone: "warn" }); return; }
      location.hash = `#open-${v}`;
    });
    view.append(panel(form));
    if (arg == null) return;
    const out = h("div", { style: "margin-top:24px" }, h("div", { class: "skeleton", style: "min-height:220px" }));
    view.append(out);
    const cap = await C.getCapsule(arg);
    if (stale()) return;
    if (!cap) { out.replaceChildren(callout("warn", `Capsule #${arg} does not exist.`, "It may have been burned, or the number is wrong.")); return; }
    const bundle = await C.getTokenBundle(arg);
    if (stale()) return;
    renderOpen(out, cap, bundle);
  }

  function renderOpen(out, cap, bundle) {
    const sheet = U.capsuleSheet(cap);
    const mine = U.isMe(cap.owner);
    const hasVk = bundle.viewWrapBytes.length > 0;
    const side = h("div", { class: "stack", style: "--gap:18px" });
    const result = h("div", { class: "stack", style: "--gap:10px" });
    let plaintext = null;

    const showPlain = (text, how) => {
      plaintext = text;
      U.unseal(sheet, text);
      result.replaceChildren(callout("ok", "Opened.", how),
        h("div", { class: "cluster" },
          h("button", { class: "btn btn-secondary btn-sm", type: "button", on: { click: () => { U.copyText(plaintext); U.toast("Contents copied.", { tone: "ok" }); } } }, U.icon("copy"), "Copy text"),
          h("button", { class: "btn btn-secondary btn-sm", type: "button", on: { click: () => C.downloadText(`cipnft-capsule-${cap.tokenId}.txt`, plaintext) } }, U.icon("download"), "Download")));
    };

    side.append(h("dl", { class: "facts" },
      h("dt", { text: "Owner" }), h("dd", null, U.addressView(cap.owner)),
      h("dt", { text: "Encryption" }), h("dd", { text: cap.encMode === C.ENC_MODE_PQC ? "Post-quantum (ML-KEM-768)" : "Classic (X25519)" }),
      h("dt", { text: "Sealed content" }), h("dd", { text: cap.erased ? "Erased" : U.bytesText(U.contentBytes(cap.cipherLen)) }),
      h("dt", { text: "View key" }), h("dd", { text: hasVk ? "Set" : "None" }),
      h("dt", { text: "Listing" }), h("dd", null, cap.open ? U.amount(cap.priceWei) : h("span", { class: "muted", text: "Not listed" })),
      h("dt", { text: "Key commitment" }), h("dd", null, U.hashView(cap.dekHash))));

    if (cap.erased || cap.eraseActive) {
      side.append(callout("warn", "No sealed data.", cap.eraseActive ? "The owner is erasing this capsule's data." : "The owner erased this capsule's data from contract state."));
    } else {
      if (mine) {
        const b = btn("Open with your key", "primary", (el) => U.run(el, "Decrypting…", async () => {
          const dek = await C.decryptDEKAsOwner(bundle.ownerEncDEKBytes, bundle.encMode);
          C.verifyDekHash(dek, bundle.dekHash);
          showPlain(C.decryptMetaCipher(bundle.metaCipherBytes, dek), "Decrypted with your key, in this browser.");
        }));
        side.append(h("div", null, b));
      }
      if (hasVk) {
        const vkIn = h("input", { class: "input mono", id: "vk-in", autocomplete: "off", spellcheck: "false", placeholder: "Paste the view key", value: C.loadViewKey(cap.tokenId) || "" });
        const vkBtn = btn("Open with view key", mine ? "secondary" : "primary", (el) => U.run(el, "Decrypting…", async () => {
          const key = parseViewKey(vkIn.value);
          if (!key) throw new Error("Paste the view key first.");
          let dek;
          try { dek = C.decryptDEKWithViewKey(bundle.viewWrapBytes, key); } catch (_) { throw new Error("That view key does not open this capsule."); }
          C.verifyDekHash(dek, bundle.dekHash);
          showPlain(C.decryptMetaCipher(bundle.metaCipherBytes, dek), "Decrypted with the view key, in this browser.");
        }));
        side.append(h("div", { class: "field" },
          h("div", { class: "label-row" }, h("label", { class: "label", for: "vk-in", text: "View key" }), fileButton("Choose file", ".txt,text/plain", (t) => { vkIn.value = parseViewKey(t); })),
          vkIn, h("div", { style: "margin-top:4px" }, vkBtn)));
      }
      if (!mine && !hasVk) {
        side.append(callout(null, "Only the owner can open this capsule.", cap.open ? "It is listed for sale: buy it to receive the key." : "Its owner can share a view key or sell it to you."),
          cap.open ? h("div", null, linkBtn("See it in the marketplace", `./marketplace.html#capsule-${cap.tokenId}`)) : null);
      }
    }
    side.append(result);

    const hex = h("pre", { class: "hexbox", hidden: true, text: bundle.metaCipherHex });
    const toggle = btn("Show ciphertext", "quiet", () => { hex.hidden = !hex.hidden; toggle.textContent = hex.hidden ? "Show ciphertext" : "Hide ciphertext"; }, { class: "btn btn-quiet btn-sm" });
    side.append(h("div", null, toggle, hex));

    out.replaceChildren(h("div", { class: "capsule-grid two", style: "align-items:start" }, sheet, side));
  }

  // ---------------------------------------------------------------------------------------------
  // Start
  // ---------------------------------------------------------------------------------------------
  window.addEventListener("hashchange", () => render());
  window.addEventListener("beforeunload", (e) => {
    if (currentView === "seal" && !draft.sealed && draft.content && draft.content.trim()) { e.preventDefault(); e.returnValue = ""; }
  });
  // The seal form keeps its fields in `draft`, so re-rendering after a wallet change loses nothing.
  U.onWallet(() => {
    render();
    refreshCounts();
  });
  U.start("vault", async () => {
    await render();
    refreshCounts();
  });
})();
