/* CIPNFT landing page */
(function () {
  "use strict";
  const C = window.CIPNFT;
  const { h, $, icon } = window.UI;

  const SAMPLE = {
    tokenId: 42,
    title: "Neuroprobe Microfluidic Method",
    encMode: 1,
    open: true,
    priceWei: 10n * 10n ** 18n,
    cipherLen: 1880,
    cipherPreviewHex: "0x" + Array.from({ length: 160 }, (_, i) => ((i * 97 + 31) % 251).toString(16).padStart(2, "0")).join("")
  };

  function ledgerItem(iconName, text) {
    return h("li", null, icon(iconName), h("span", { text }));
  }

  function renderLedger() {
    $("#ledger-public").replaceChildren(
      ledgerItem("doc", "Title and capsule number"),
      ledgerItem("wallet", "Owner, price, and every offer, delivery and sale"),
      ledgerItem("chain", "Size of the sealed content"),
      ledgerItem("check", "A commitment to the content key, so a buyer can check a delivered key"));
    $("#ledger-sealed").replaceChildren(
      ledgerItem("lock", "The content, encrypted with XChaCha20-Poly1305"),
      ledgerItem("key", "The content key, wrapped to the owner’s key (X25519 or ML-KEM-768)"),
      ledgerItem("shield", "Keys delivered to buyers, which only that buyer can open"));
  }

  function renderProof(v11) {
    const items = [
      h("span", null, icon("lock"), "Encrypted in your browser"),
      h("span", null, icon("lattice"), "Post-quantum option")
    ];
    if (v11) items.push(h("span", null, icon("shield"), "Contract v1.1, after Sherlock’s review"));
    $("#hero-proof").replaceChildren(...items);
    if (v11) {
      $("#trust-review").append(" Sherlock reviewed CIPNFT in November 2026; contract v1.1 addresses the findings.");
    }
  }

  async function renderSpecimen() {
    const fig = $("#specimen");
    let cap = null;
    try {
      const page = await C.getListedLatest(0, 1);
      cap = page.items[0] || null;
    } catch (_) {}
    const sheet = UI.capsuleSheet(cap || SAMPLE, { href: cap ? `./marketplace.html#capsule-${cap.tokenId}` : null, level: 0 });
    const caption = h("figcaption", { class: "specimen-caption", text: cap
      ? "Listed now on GenesisL1. Its title, size and price are public; the contents stay sealed."
      : "An example capsule. Its title, size and price are public; the contents stay sealed." });
    fig.replaceChildren(sheet, caption);
  }

  UI.start("home", async () => {
    renderLedger();
    let v11 = false;
    try { v11 = await C.isV11(); } catch (_) {}
    renderProof(v11);
    await renderSpecimen();
  });
})();
