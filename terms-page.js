/* CIPNFT Terms page: renders the on-chain Terms text as text (never as live HTML). */
(function () {
  "use strict";
  const C = window.CIPNFT;
  const U = window.UI;
  const { h, $ } = U;

  let shownVersion = null;

  // Plain-text Terms. Text with line breaks: blank lines separate paragraphs, "1) TITLE" and short
  // ALL-CAPS lines are headings. Text on one line (as stored on-chain today): the title, the
  // numbered sections, their headings, definitions and (a), (b)… items are found in the flow.
  function renderPlain(text) {
    const t = String(text).replace(/\r\n?/g, "\n").trim();
    const lines = t.split("\n").filter(l => l.trim());
    return lines.length >= 4 ? renderLines(lines) : renderFlow(t.replace(/\s+/g, " "));
  }

  function renderLines(lines) {
    const out = [];
    let para = [];
    const flush = () => { const t = para.join(" ").trim(); if (t) out.push(h("p", { text: t })); para = []; };
    const capsHeading = (s) => !/[a-z]/.test(s) && s.replace(/[^A-Z]/g, "").length >= 6 && s.length <= 110;
    lines.forEach((raw, i) => {
      const s = raw.trim();
      if (i === 0 && /terms/i.test(s) && s.length <= 120) { out.push(h("h2", { text: s })); return; }
      if (/^\d{1,2}[).]\s+/.test(s) && s.length <= 120) { flush(); out.push(h("h3", { text: s })); return; }
      if (capsHeading(s)) { flush(); out.push(h("h4", { text: s })); return; }
      para.push(s);
    });
    flush();
    return out;
  }

  function renderFlow(t) {
    const out = [];
    let rest = t;
    const title = /^(CIPNFT\s+TERMS\s+OF\s+SERVICE)\b\s*/i.exec(rest);
    if (title) { out.push(h("h2", { text: title[1] })); rest = rest.slice(title[0].length); }
    const parts = rest.split(/\s(?=\d{1,2}\)\s+\S)/);
    if (parts.length && !/^\d{1,2}\)\s/.test(parts[0])) out.push(h("p", { class: "terms-lede", text: parts.shift() }));
    for (const sec of parts) {
      const m = /^(\d{1,2})\)\s+(.*)$/.exec(sec);
      if (!m) { out.push(h("p", { text: sec })); continue; }
      const [head, body] = splitHeading(m[2]);
      out.push(h("h3", { text: `${m[1]}. ${head}` }));
      out.push(...renderBody(body));
    }
    return out;
  }

  // The heading is the run of capitals after "N)". A capitalised term that starts the body
  // ("CIPNFT is…") goes back to the body; when the body itself is in capitals, the heading ends
  // before its first "TO", "IN", "BY" or "THE".
  function splitHeading(s) {
    const tokens = s.split(" ");
    let i = 0;
    while (i < tokens.length && !/[a-z]/.test(tokens[i])) i++;
    if (i < tokens.length && i > 1 && /^[“"]?[A-Z0-9]+[”"]?$/.test(tokens[i - 1]) && /^[a-z]/.test(tokens[i])) i--;
    if (i > 10 || i === tokens.length) {
      const stop = tokens.findIndex((tk, k) => k >= 2 && /^(TO|IN|BY|THE)$/.test(tk));
      i = stop > 0 ? stop : Math.min(i, 6);
    }
    return [tokens.slice(0, i).join(" "), tokens.slice(i).join(" ")];
  }

  function splitLettered(body) {
    const first = body.search(/\(a\)\s/);
    if (first < 0) return null;
    const intro = body.slice(0, first).trim();
    let rest = body.slice(first);
    let letter = "a";
    const items = [];
    for (;;) {
      const next = String.fromCharCode(letter.charCodeAt(0) + 1);
      const pos = rest.indexOf(` (${next}) `);
      if (pos < 0) { items.push([letter, rest.slice(4).trim()]); break; }
      items.push([letter, rest.slice(4, pos).trim()]);
      rest = rest.slice(pos + 1);
      letter = next;
    }
    if (items.length < 2) return null;
    // sentences after the last item ("…these Terms. CIPNFT is designed…") are paragraphs of their own
    let trailing = "";
    const last = items[items.length - 1];
    const cut = last[1].search(/[.)]\.?\s(?=[A-Z])/);
    if (cut > 0) {
      const at = last[1].indexOf(" ", cut);
      trailing = last[1].slice(at + 1);
      last[1] = last[1].slice(0, at);
    }
    return { intro, items, trailing };
  }

  function definition(text) {
    const m = /^(“[^”]{1,40}”)(\s+means\b[\s\S]*)$/.exec(text);
    return m ? h("p", null, h("strong", { text: m[1] }), m[2]) : h("p", { text });
  }

  function renderBody(body) {
    const defs = body.split(/\s(?=“[^”]{1,40}” means\b)/);
    if (defs.length >= 3) return defs.map(definition);
    const list = splitLettered(body);
    if (list) {
      const out = [];
      if (list.intro) out.push(h("p", { text: list.intro }));
      out.push(h("ol", { class: "terms-items" }, list.items.map(([l, t]) => h("li", { dataset: { mark: `(${l})` }, text: t }))));
      if (list.trailing) out.push(h("p", { text: list.trailing }));
      return out;
    }
    return body ? [h("p", { text: body })] : [];
  }

  // HTML in the Terms is rebuilt element by element from an allowlist; only http(s) and mailto
  // links survive, and no attributes other than href are copied.
  const ALLOWED = new Set(["P", "BR", "STRONG", "EM", "B", "I", "U", "UL", "OL", "LI", "A", "H1", "H2", "H3", "H4", "CODE", "PRE", "BLOCKQUOTE"]);
  function safeLink(href) {
    try {
      const cleaned = String(href || "").replace(/[\u0000-\u001F\u007F\s]+/g, "");
      const u = new URL(cleaned, location.href);
      return /^(https?:|mailto:)$/.test(u.protocol) ? u.href : null;
    } catch (_) { return null; }
  }
  function rebuild(node) {
    const out = [];
    for (const ch of Array.from(node.childNodes)) {
      if (ch.nodeType === 3) { out.push(document.createTextNode(ch.textContent)); continue; }
      if (ch.nodeType !== 1) continue;
      const tag = ch.tagName.toUpperCase();
      if (!ALLOWED.has(tag)) { out.push(...rebuild(ch)); continue; }
      // Headings move one level down: the page title is the document's only h1.
      const name = /^H[1-4]$/.test(tag) ? "h" + Math.min(Number(tag[1]) + 1, 4) : tag.toLowerCase();
      const el = document.createElement(name);
      if (tag === "A") {
        const href = safeLink(ch.getAttribute("href"));
        if (href) { el.setAttribute("href", href); el.setAttribute("rel", "noopener noreferrer nofollow"); el.setAttribute("target", "_blank"); }
      }
      el.append(...rebuild(ch));
      out.push(el);
    }
    return out;
  }
  function renderHtml(text) {
    const doc = new DOMParser().parseFromString(String(text), "text/html");
    return rebuild(doc.body);
  }

  async function show(version) {
    const docEl = $("#terms-doc");
    docEl.replaceChildren(h("div", { class: "skeleton", "aria-hidden": "true" }));
    try {
      const t = await C.getTosText(version);
      shownVersion = t.version;
      const looksHtml = /<\s*(p|h[1-4]|ul|ol|br|strong|em|a)\b/i.test(t.text);
      const nodes = looksHtml ? renderHtml(t.text) : renderPlain(t.text);
      docEl.replaceChildren(...(nodes.length ? nodes : [h("p", { class: "muted", text: "This version has no text." })]));
      renderSide(t);
    } catch (e) {
      docEl.replaceChildren(U.emptyState({ title: "The Terms could not be loaded", level: 2, body: C.fmtErr(e),
        action: h("button", { class: "btn btn-secondary", type: "button", text: "Try again", on: { click: () => show(version) } }) }));
    }
  }

  function renderSide(t) {
    const s = C.state;
    const current = s.tosVersionCurrent;
    const side = $("#terms-side");
    const parts = [h("h2", { class: "section-title", text: `Version ${t.version}` })];
    if (current && t.version !== current) parts.push(h("p", { class: "small", style: "color:var(--warn)", text: `An older version. The current version is ${current}.` }));
    parts.push(h("dl", { class: "facts", style: "margin-top:8px" },
      h("dt", { text: "Text hash" }), h("dd", null, U.hashView(t.hash, { copyLabel: "Copy text hash" }))));
    if (current > 1) {
      const sel = h("select", { class: "select", id: "terms-version", "aria-label": "Version" },
        Array.from({ length: current }, (_, i) => current - i).map(v => h("option", { value: String(v), selected: v === t.version, text: v === current ? `Version ${v} (current)` : `Version ${v}` })));
      sel.addEventListener("change", () => show(Number(sel.value)));
      parts.push(h("div", { class: "field", style: "margin-top:16px" }, h("label", { class: "label", for: "terms-version", text: "Show version" }), sel));
    }
    const statusBox = h("div", { style: "margin-top:20px" });
    if (!s.address) {
      const b = h("button", { class: "btn btn-primary btn-block", type: "button", text: "Connect wallet to accept" });
      b.addEventListener("click", () => U.connect(b));
      statusBox.append(h("p", { class: "small muted", text: "Accepting is an on-chain transaction from your wallet." }), b);
    } else if (s.tosAcceptedCurrent) {
      statusBox.append(h("p", { class: "status", dataset: { tone: "ok" }, text: `You accepted version ${current}.` }));
    } else {
      const b = h("button", { class: "btn btn-primary btn-block", type: "button", text: `Accept version ${current}` });
      b.addEventListener("click", () => U.run(b, "Confirm in your wallet…", async () => {
        await C.acceptCurrentTos();
        U.toast(`You accepted the Terms, version ${current}.`, { tone: "ok" });
        renderSide(t);
      }));
      statusBox.append(h("p", { class: "status", dataset: { tone: "warn" }, text: "Not accepted yet" }),
        h("p", { class: "small muted", text: "Required to seal capsules, make offers and deliver keys. You only pay gas." }), b);
    }
    parts.push(statusBox);
    side.replaceChildren(...parts);
  }

  U.onWallet(() => { if (shownVersion) show(shownVersion); });
  U.start("terms", async () => {
    await show(C.state.tosVersionCurrent || undefined);
  });
})();
