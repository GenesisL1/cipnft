/* CIPNFT marketplace page */
(function () {
  "use strict";
  const C = window.CIPNFT;
  const U = window.UI;
  const { h, $ } = U;

  const PAGE_SIZE = 12;
  const SEARCH_LIMIT = 480;   // newest listings read when searching, filtering or sorting
  let page = 0;
  let visibleItems = [];
  let lastRes = null;         // the page shown when no filter is active
  let allItems = null;        // newest listings (up to SEARCH_LIMIT), read once on demand
  let allLoading = null;
  let renderSeq = 0;
  let myOffers = new Map();   // tokenId -> offer row of the connected account

  // ---------------------------------------------------------------------------------------------
  // Grid
  // ---------------------------------------------------------------------------------------------
  async function loadMyOffers() {
    myOffers = new Map();
    if (!C.state.address) return;
    try {
      for (const o of await C.getOffersForBuyer(C.state.address)) myOffers.set(o.tokenId, o);
    } catch (_) {}
  }

  function card(cap) {
    const mine = U.isMe(cap.owner);
    const offer = myOffers.get(cap.tokenId);
    const note = h("span", { class: "cluster", style: "--gap:10px" },
      mine ? U.tag("Yours") : offer ? U.tag("Your offer", "info") : null, U.modeTag(cap.encMode));
    return U.capsuleSheet(cap, { href: `#capsule-${cap.tokenId}`, headNote: note, level: 2 });
  }

  async function load() {
    const grid = $("#market-grid");
    grid.replaceChildren(...U.skeletons(3));
    grid.style.display = "";
    visibleItems = [];
    lastRes = null;
    allItems = null;
    allLoading = null;
    ["market-search", "market-mode", "market-sort"].forEach(id => $("#" + id).disabled = true);
    $("#filter-summary").textContent = "Reading public listings from GenesisL1…";
    let res;
    try {
      [res] = await Promise.all([C.getListedLatest(page, PAGE_SIZE), loadMyOffers()]);
    } catch (e) {
      $("#market-count").textContent = "Listings unavailable";
      $("#market-pager").hidden = true;
      $("#filter-summary").textContent = "";
      const retry = h("button", { class: "btn btn-secondary", type: "button", text: "Try again", on: { click: load } });
      grid.replaceChildren(U.emptyState({ title: "The marketplace could not be loaded", level: 2, body: C.fmtErr(e), action: retry }));
      grid.style.display = "block";
      return;
    }
    ["market-search", "market-mode", "market-sort"].forEach(id => $("#" + id).disabled = false);
    $("#filter-summary").textContent = "";
    grid.style.display = "";
    $("#market-count").textContent = res.total === 1 ? "1 capsule listed" : `${res.total} capsules listed`;
    if (!res.items.length) {
      grid.style.display = "block";
      grid.replaceChildren(U.emptyState({
        title: "Nothing is listed right now", level: 2,
        body: "Sealed capsules appear here when their owners list them for sale.",
        action: h("a", { class: "btn btn-primary", href: "./mint.html#seal", text: "Seal a document" })
      }));
      $("#market-pager").hidden = true;
      return;
    }
    visibleItems = res.items;
    lastRes = res;
    await renderFiltered();
  }

  function filtersActive() {
    return !!($("#market-search").value || "").trim() || $("#market-mode").value !== "all" || $("#market-sort").value !== "newest";
  }

  // Search, filters and sorting cover all listings (the newest SEARCH_LIMIT), not just one page.
  async function loadAll() {
    if (allItems) return allItems;
    if (!allLoading) {
      allLoading = (async () => {
        const total = lastRes ? lastRes.total : 0;
        if (total <= PAGE_SIZE) return visibleItems.slice();
        const size = 48;
        const pages = Math.ceil(Math.min(total, SEARCH_LIMIT) / size);
        const out = [];
        for (let p = 0; p < pages; p++) out.push(...(await C.getListedLatest(p, size)).items);
        return out;
      })();
    }
    try {
      allItems = await allLoading;
    } finally {
      allLoading = null;
    }
    return allItems;
  }

  async function renderFiltered() {
    const seq = ++renderSeq;
    const grid = $("#market-grid");
    const summary = $("#filter-summary");
    if (!lastRes) return;
    if (!filtersActive()) {
      grid.style.display = "";
      grid.replaceChildren(...visibleItems.map(card));
      summary.textContent = "";
      renderPager(lastRes);
      return;
    }
    $("#market-pager").hidden = true;
    let pool;
    if (!allItems) summary.textContent = "Searching all listings…";
    try {
      pool = await loadAll();
    } catch (e) {
      if (seq !== renderSeq) return;
      summary.textContent = `All listings could not be read (${C.fmtErr(e)}). Showing this page only.`;
      pool = visibleItems;
    }
    if (seq !== renderSeq) return;
    const q = ($("#market-search").value || "").trim().toLowerCase();
    const mode = $("#market-mode").value;
    const sort = $("#market-sort").value;
    const items = pool.filter(cap => (!q || String(cap.title || "").toLowerCase().includes(q) || String(cap.tokenId).includes(q.replace(/^#/, ""))) && (mode === "all" || Number(cap.encMode) === Number(mode)));
    if (sort === "price-low") items.sort((a, b) => a.priceWei < b.priceWei ? -1 : a.priceWei > b.priceWei ? 1 : 0);
    if (sort === "price-high") items.sort((a, b) => a.priceWei > b.priceWei ? -1 : a.priceWei < b.priceWei ? 1 : 0);
    grid.style.display = items.length ? "" : "block";
    grid.replaceChildren(...(items.length ? items.map(card) : [U.emptyState({ title: "No matching capsules", level: 2, body: "Try another title, capsule number or encryption mode." })]));
    if (pool !== visibleItems) {
      const total = lastRes.total;
      const covered = pool.length < total ? `the newest ${pool.length} of ${total} listed capsules` : (total === 1 ? "the 1 listed capsule" : `all ${total} listed capsules`);
      summary.textContent = (q || mode !== "all") ? `${items.length} matching, from ${covered}.` : `Sorted across ${covered}.`;
    }
  }

  function renderPager(res) {
    const pager = $("#market-pager");
    if (res.totalPages <= 1) { pager.hidden = true; return; }
    pager.hidden = false;
    const newer = h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Newer", disabled: res.pageIndex === 0 });
    const older = h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Older", disabled: res.pageIndex >= res.totalPages - 1 });
    newer.addEventListener("click", () => { page = Math.max(0, page - 1); load(); window.scrollTo({ top: 0 }); });
    older.addEventListener("click", () => { page = page + 1; load(); window.scrollTo({ top: 0 }); });
    pager.replaceChildren(newer, h("span", { class: "counter", text: `Page ${res.pageIndex + 1} of ${res.totalPages}` }), older);
  }

  // ---------------------------------------------------------------------------------------------
  // Capsule detail
  // ---------------------------------------------------------------------------------------------
  function facts(cap) {
    const pqc = cap.encMode === C.ENC_MODE_PQC;
    return h("dl", { class: "facts" },
      h("dt", { text: "Price" }), h("dd", null, cap.open ? U.amount(cap.priceWei, { decimals: 18 }) : h("span", { class: "muted", text: "Not for sale" })),
      h("dt", { text: "Owner" }), h("dd", null, U.addressView(cap.owner)),
      h("dt", { text: "Encryption" }), h("dd", { text: pqc ? "Post-quantum (ML-KEM-768 key envelope)" : "Classic (X25519 key envelope)" }),
      h("dt", { text: "Sealed content" }), h("dd", { text: cap.erased ? "Erased" : U.bytesText(U.contentBytes(cap.cipherLen)) }),
      h("dt", { text: "Key commitment" }), h("dd", null, U.hashView(cap.dekHash, { copyLabel: "Copy key commitment" })),
      h("dt", { text: "Terms at sealing" }), h("dd", { text: `Version ${cap.tosVersion}` }));
  }

  function callout(tone, title, text, ...extra) {
    return h("div", { class: "callout", dataset: tone ? { tone } : null },
      h("p", null, title ? h("strong", { text: title + " " }) : null, text || ""), ...extra);
  }

  async function openDetail(id) {
    let cap;
    try { cap = await C.getCapsule(id); } catch (e) { U.errorToast(e); return; }
    if (!cap) { U.toast(`Capsule #${id} does not exist.`, { tone: "warn" }); clearHash(id); return; }
    const area = h("div", { class: "stack", style: "--gap:14px" }, h("p", { class: "muted", text: "Checking your position…" }));
    const body = [
      h("p", { class: "muted", style: "margin:0", text: `Capsule #${cap.tokenId}. Its contents stay sealed until the owner delivers the key to a buyer.` }),
      facts(cap),
      h("hr", { class: "divider" }),
      area
    ];
    const d = U.dialog({ title: cap.title || "Untitled", body, wide: true });
    d.done.then(() => clearHash(id));
    const refresh = async () => {
      const fresh = await C.getCapsule(id).catch(() => cap);
      if (fresh) cap = fresh;
      await renderArea(area, cap, refresh);
      load();
    };
    await renderArea(area, cap, refresh);
  }

  function clearHash(id) {
    if (location.hash === `#capsule-${id}`) history.replaceState(null, "", location.pathname + location.search);
  }

  async function renderArea(area, cap, refresh) {
    const modeName = U.modeText(cap.encMode);
    if (!C.state.address) {
      const b = h("button", { class: "btn btn-primary", type: "button", text: "Connect wallet" });
      b.addEventListener("click", async () => { if (await U.connect(b)) refresh(); });
      area.replaceChildren(h("h3", { class: "section-title", text: "Make an offer" }),
        h("p", { class: "muted", text: "Connect a wallet to make an offer. Your escrow stays in the contract until you complete the purchase, cancel, or the offer expires." }), h("div", null, b));
      return;
    }
    if (U.isMe(cap.owner)) {
      area.replaceChildren(callout(null, "This is your capsule.", "Manage its listing and offers in your Vault."),
        h("div", null, h("a", { class: "btn btn-secondary", href: "./mint.html#deals", text: "Open Vault" })));
      return;
    }
    let offer;
    try { offer = await C.getOffer(cap.tokenId, C.state.address); } catch (e) { area.replaceChildren(callout("bad", null, C.fmtErr(e))); return; }
    if (offer.expiry) { await renderExistingOffer(area, cap, offer, refresh); return; }

    if (!cap.open) { area.replaceChildren(callout(null, "Not for sale.", "The owner has not listed this capsule.")); return; }
    if (cap.erased || cap.eraseActive) { area.replaceChildren(callout("warn", "No sealed data.", "The owner erased this capsule's data, so there is nothing to buy.")); return; }
    if (C.state.minOfferPriceWei > 0n && cap.priceWei < C.state.minOfferPriceWei) {
      area.replaceChildren(callout("warn", "Offers are not possible.", `The price is below the protocol minimum of ${U.amountText(C.state.minOfferPriceWei)}.`));
      return;
    }
    const ks = await C.keyStatus();
    const need = cap.encMode === C.ENC_MODE_PQC ? ks.pqc : ks.classic;
    const keysLink = h("div", null, h("a", { class: "btn btn-secondary", href: "./mint.html#keys", text: "Set up keys" }));
    if (!need.registered) {
      area.replaceChildren(callout("warn", `A ${modeName} key is needed.`, `This capsule uses ${modeName.toLowerCase()} encryption. Create and register a ${modeName.toLowerCase()} key first: the seller delivers the capsule key to it.`), keysLink);
      return;
    }
    if (!need.local) {
      area.replaceChildren(callout("warn", "Your key is not on this device.", `Import your registered ${modeName.toLowerCase()} key before making an offer, or you will not be able to open the delivery.`), keysLink);
      return;
    }
    if (!need.matches) {
      area.replaceChildren(callout("bad", "Key mismatch.", `The ${modeName.toLowerCase()} key on this device is not the one registered for your account. Import the registered key, or register this one.`), keysLink);
      return;
    }
    renderOfferForm(area, cap, refresh);
  }

  function renderOfferForm(area, cap, refresh) {
    const capDays = C.state.maxOfferDurationSec ? Math.floor(C.state.maxOfferDurationSec / 86400) : 30;
    const options = [1, 3, 7, 14, 30].filter(d => d <= Math.max(1, capDays));
    const def = options.includes(3) ? 3 : options[options.length - 1];
    const select = h("select", { class: "select", id: "offer-days" },
      options.map(d => h("option", { value: String(d), selected: d === def, text: d === 1 ? "1 day" : `${d} days` })));
    const btn = h("button", { class: "btn btn-primary", type: "button", text: `Make offer for ${U.amountText(cap.priceWei, 18)}` });
    btn.addEventListener("click", () => U.run(btn, "Confirm in your wallet…", async () => {
      const days = Number(select.value);
      const expiry = (await C.chainNowSec()) + days * 86400;
      await C.createOffer(cap.tokenId, expiry, cap.priceWei);
      U.toast(`Offer made on capsule #${cap.tokenId}. The seller can now deliver the key.`, { tone: "ok" });
      await refresh();
    }));
    area.replaceChildren(
      h("h3", { class: "section-title", text: "Make an offer" }),
      h("div", { class: "field" }, h("label", { class: "label", for: "offer-days", text: "Offer expires in" }), select),
      h("p", { class: "hint", text: `You escrow ${U.amountText(cap.priceWei, 18)}. It stays in the contract until you complete the purchase, cancel the offer, or it expires. Making an offer binds you to the current Terms.` }),
      h("div", null, btn));
  }

  async function renderExistingOffer(area, cap, offer, refresh) {
    const rows = await C.getOffersForBuyer(C.state.address).catch(() => []);
    const row = rows.find(r => r.tokenId === cap.tokenId);
    const state = row ? row.deliveryState : "none";
    const now = await C.chainNowSec();
    const expired = offer.expiry < now;
    const info = h("dl", { class: "facts" },
      h("dt", { text: "Your offer" }), h("dd", null, U.amount(offer.amountWei, { decimals: 18 })),
      h("dt", { text: expired ? "Expired" : "Expires" }), h("dd", { text: `${U.dateText(offer.expiry)} (${U.relTime(offer.expiry, now)})` }));
    const parts = [h("h3", { class: "section-title", text: "Your offer" }), info];
    const actions = h("div", { class: "cluster" });

    if (expired) {
      parts.push(callout("warn", "This offer has expired.", "Reclaim your escrow; nothing was bought."));
      const b = h("button", { class: "btn btn-primary", type: "button", text: "Reclaim escrow" });
      b.addEventListener("click", () => U.run(b, "Confirm in your wallet…", async () => {
        await C.refundExpiredOffer(cap.tokenId, C.state.address);
        U.toast("Escrow returned.", { tone: "ok" });
        await refresh();
      }));
      actions.append(b);
    } else {
      if (state === "current") {
        parts.push(callout("ok", "The key has been delivered.", "Check the delivery and complete the purchase in your Vault."));
        actions.append(h("a", { class: "btn btn-primary", href: "./mint.html#deals", text: "Check delivery" }));
      } else if (state === "stale") {
        parts.push(callout("warn", "The delivery is out of date.", "The capsule changed after the seller delivered. Ask the seller to deliver again, or cancel the offer."));
      } else {
        parts.push(callout(null, "Waiting for the seller.", "The seller delivers the key to your registered key. You will check it before paying."));
      }
      const cancel = h("button", { class: "btn btn-danger", type: "button", text: "Cancel offer" });
      cancel.addEventListener("click", async () => {
        const delivered = state === "current";
        const ok = await U.confirmDialog({
          title: "Cancel this offer?",
          body: delivered
            ? `You have received a delivery for this capsule. Cancelling returns your ${U.amountText(offer.amountWei, 18)} escrow. The delivery and your cancellation stay on-chain, and the Terms you accepted govern payment for a correct delivery.\n\nIf the delivered key does not work, cancelling is the right step.`
            : `Your ${U.amountText(offer.amountWei, 18)} escrow is returned to your wallet.`,
          okText: delivered ? "Cancel anyway" : "Cancel offer",
          cancelText: "Keep offer",
          tone: delivered ? "danger" : "primary"
        });
        if (!ok) return;
        await U.run(cancel, "Confirm in your wallet…", async () => {
          await C.cancelOffer(cap.tokenId);
          U.toast("Offer cancelled. Your escrow was returned.", { tone: "ok" });
          await refresh();
        });
      });
      actions.append(cancel);
    }
    parts.push(actions);
    area.replaceChildren(...parts);
  }

  function onHash() {
    const m = /^#capsule-(\d+)$/.exec(location.hash);
    if (m) openDetail(Number(m[1]));
  }

  window.addEventListener("hashchange", onHash);
  U.onWallet(() => load());
  $("#market-search").addEventListener("input", renderFiltered);
  $("#market-mode").addEventListener("change", renderFiltered);
  $("#market-sort").addEventListener("change", renderFiltered);
  $("#market-refresh").addEventListener("click", () => U.run($("#market-refresh"), "Refreshing…", load));
  U.start("market", async () => {
    await load();
    onHash();
  });
})();
