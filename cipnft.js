/* CIPNFT core library (browser only, no build step).
 *
 * Wallet connection (EIP-1193 / EIP-6963), on-chain reads over the public RPC, and the client-side
 * cryptography of the protocol:
 *   - content: XChaCha20-Poly1305 under a random 32-byte DEK, AAD = (chainId, contract)
 *   - owner envelope: X25519 sealed box (Classic, 80 bytes) or ML-KEM-768 + XChaCha20-Poly1305
 *     (post-quantum, 1160 bytes)
 *   - optional view key: the DEK wrapped under BLAKE2b(view key text)
 *   - commitment: dekHash = keccak256(DEK)
 *
 * Works with the v1.1 contract (VERSION() == "1.1.0": finalize quotes the delivery hash, Terms
 * required for offers and deliveries) and with the v1.0 deployment (no VERSION()).
 *
 * The library has no HTML. The page UI installs CIPNFT.hooks.confirm for confirmations and listens
 * to the window events "cipnft:wallet" (connect, account or chain change) and "cipnft:tx"
 * (transaction sent / confirmed).
 */
(function () {
  "use strict";

  // URL of this script, for loading vendor modules relative to it.
  const SCRIPT_URL = (document.currentScript && document.currentScript.src) || location.href;

  // ---------------------------------------------------------------------------------------------
  // Contract interface
  // ---------------------------------------------------------------------------------------------
  const ABI = [
    "function admin() view returns (address)",
    "function tosVersionCurrent() view returns (uint256)",
    "function tosText(uint256 version) view returns (string)",
    "function tosHash(uint256 version) view returns (bytes32)",
    "function tosAccepted(address user, uint256 version) view returns (bool)",
    "function acceptTos(uint256 version)",
    "function perByteFeeWei() view returns (uint256)",
    "function flatMintFeeWei() view returns (uint256)",
    "function mintFeeFor(uint256 plaintextBytes) view returns (uint256)",
    "function maxOfferDurationSec() view returns (uint64)",
    "function minOfferPriceWei() view returns (uint256)",

    "function setEncryptionPublicKey(bytes32 pubKey)",
    "function encryptionPubKey(address) view returns (bytes32)",
    "function setPqcPublicKey(bytes pubKey)",
    "function pqcPubKey(address) view returns (bytes)",

    "function mint(string title, bytes metaCipher, bytes ownerEncDEK, bytes32 dekHash, bytes viewWrap, uint8 encMode) payable returns (uint256 tokenId)",
    "function getTokenData(uint256 tokenId) view returns (bytes metaCipher, bytes ownerEncDEK, bytes viewWrap, bytes32 dekHash)",
    "function titleOf(uint256 tokenId) view returns (string)",
    "function setTitle(uint256 tokenId, string newTitle)",
    "function getTokenCard(uint256 tokenId) view returns (string title, uint8 encMode, bool open, uint256 priceWei, uint32 cipherLen, bytes32 dekHash, bytes cipherPreview, uint32 tosVersion)",
    "function encryptionMode(uint256 tokenId) view returns (uint8)",
    "function tosVersionOf(uint256 tokenId) view returns (uint32)",
    "function ownerOf(uint256 tokenId) view returns (address)",
    "function ownedCount(address) view returns (uint256)",
    "function ownedTokenAt(address owner, uint256 index) view returns (uint256 tokenId)",

    "function getEraseState(uint256 tokenId) view returns (bool active, uint8 field, uint32 nextWord)",
    "function eraseTokenData(uint256 tokenId, uint256 maxWords)",
    "function burn(uint256 tokenId)",

    "function setListing(uint256 tokenId, bool open, uint256 priceWei)",
    "function listings(uint256 tokenId) view returns (bool open, uint256 priceWei)",
    "function listedCount() view returns (uint256)",
    "function listedTokenAt(uint256 index) view returns (uint256 tokenId)",

    "function createOffer(uint256 tokenId, uint64 expiry) payable",
    "function cancelOffer(uint256 tokenId)",
    "function refundExpiredOffer(uint256 tokenId, address buyer)",
    "function getOffer(uint256 tokenId, address buyer) view returns (uint256 amountWei, uint64 expiry, bytes32 buyerKeyRef)",
    "function offerCount(uint256 tokenId) view returns (uint256)",
    "function offerBuyerAt(uint256 tokenId, uint256 index) view returns (address buyer)",
    "function buyerOfferCount(address buyer) view returns (uint256)",
    "function buyerOfferTokenAt(address buyer, uint256 index) view returns (uint256 tokenId)",
    "function getDelivery(uint256 tokenId, address buyer) view returns (address seller, uint64 deliveredAt, uint32 nonce, bytes32 deliveryHash, bytes ownerEncDEK, bytes viewWrap)",
    "function deliverOffer(uint256 tokenId, address buyer, bytes newOwnerEncDEK, bytes newViewWrap)",
    "function revokeDelivery(uint256 tokenId, address buyer)",
    "function finalizeOffer(uint256 tokenId, bytes32 expectedDeliveryHash)",
    "function saleNonce(uint256 tokenId) view returns (uint32)",

    "function pendingPayments(address) view returns (uint256)",
    "function withdrawPayments(address to)",
    "function VERSION() view returns (string)",

    "event Minted(uint256 indexed tokenId, address indexed owner, bytes32 dekHash, uint256 cipherSize, uint32 tosVersion, uint256 feePaid)",
    "event OfferCreated(uint256 indexed tokenId, address indexed buyer, uint256 amountWei, uint64 expiry, bytes32 buyerKeyRef, uint32 tosVersion)",
    "event OfferDelivered(uint256 indexed tokenId, address indexed buyer, address indexed seller, uint256 amountWei, bytes32 deliveryHash, uint32 tosVersion)",
    "event OfferWithdrawnAfterDelivery(uint256 indexed tokenId, address indexed buyer, address indexed seller, uint256 amountWei, bytes32 deliveryHash)",
    "event OfferFinalized(uint256 indexed tokenId, address indexed buyer, address indexed seller, uint256 amountWei, bytes32 deliveryHash)",
    "event PaymentDeferred(address indexed to, uint256 amountWei)",

    "error AMOUNT_EXCEEDS_FEES()", "error ALREADY_MINTED()", "error BAD_DELIVERY()", "error BAD_ENC_MODE()",
    "error BAD_EXPIRY()", "error BAD_FIELD()", "error BAD_MAXWORDS()", "error BAD_OWNER_ENVELOPE()",
    "error BAD_PQC_PUBKEY()", "error BAD_PUBKEY()", "error BAD_TITLE()", "error BAD_TITLE_LEN()", "error BAD_VALUE()",
    "error BAD_VIEW_WRAP()", "error BUYER_KEY_CHANGED()", "error CIPHER_TOO_SMALL()", "error DELIVERY_MISMATCH()",
    "error EMPTY_TOS()", "error ERASE_IN_PROGRESS()", "error EXPIRED()", "error INSUFFICIENT_FEE()",
    "error META_TOO_LARGE()", "error NOTHING_TO_WITHDRAW()", "error NOT_ADMIN()", "error NOT_CURRENT_TOS()",
    "error NOT_DELIVERED()", "error NOT_EXPIRED()", "error NOT_LISTED()", "error NOT_MINTED()", "error NOT_OWNER()",
    "error NOT_SELLER()", "error NO_BUYER_KEYREF()", "error NO_BUYER_PQC_PUBKEY()", "error NO_BUYER_PUBKEY()",
    "error NO_DELIVERY()", "error NO_OFFER()", "error NO_PQC_PUBKEY()", "error NO_PUBKEY_SET()", "error NO_TOS()",
    "error OFFER_EXISTS()", "error OWNER_CANNOT_OFFER()", "error PLAINTEXT_TOO_LARGE()", "error PRICE_CHANGED()",
    "error REENTRANCY()", "error SELLER_NOT_OWNER()", "error STALE_DELIVERY()", "error TITLE_TOO_MANY_WORDS()",
    "error TOS_NOT_ACCEPTED()", "error TRANSFERS_DISABLED()", "error WITHDRAW_FAILED()", "error ZERO_ADDR()"
  ];

  // Functions whose shape differs on the v1.0 deployment (no VERSION()).
  const LEGACY_ABI_V10 = [
    "function getDelivery(uint256 tokenId, address buyer) view returns (address seller, uint64 deliveredAt, bytes ownerEncDEK, bytes viewWrap)",
    "function finalizeOffer(uint256 tokenId)",
    "error DISABLED_USE_ACCEPT_OFFER()", "error PAY_FAILED()", "error REFUND_FAILED()"
  ];

  // Domain tag of the v1.1 delivery hash (must match DELIVERY_TAG in cipnft.sol).
  const DELIVERY_TAG = "CIPNFT.delivery.v1";

  // ---------------------------------------------------------------------------------------------
  // Sizes (must match the contract)
  // ---------------------------------------------------------------------------------------------
  const MAX_PLAINTEXT = 64 * 1024;
  const NONCE_BYTES = 24;
  const AEAD_TAG_BYTES = 16;
  const VIEW_WRAP_BYTES = NONCE_BYTES + 32 + AEAD_TAG_BYTES;                      // 72
  const OWNER_ENVELOPE_BYTES_CLASSIC = 80;                                          // sealed box of 32 bytes
  const ENC_MODE_CLASSIC = 0;
  const ENC_MODE_PQC = 1;
  const PQC_PUBKEY_BYTES = 1184;
  const PQC_KEM_CT_BYTES = 1088;
  const PQC_OWNER_ENVELOPE_BYTES = PQC_KEM_CT_BYTES + NONCE_BYTES + 32 + AEAD_TAG_BYTES; // 1160
  const MAX_TITLE_BYTES = 80;
  const MAX_TITLE_WORDS = 5;
  const ZERO32 = "0x" + "00".repeat(32);

  const state = {
    ready: false,
    contractAddress: null,
    contractOk: null,          // false when no contract code at CONTRACT_ADDRESS on the RPC chain
    contractIsCurrent: true,   // false while an earlier contract (config PREVIOUS_CONTRACTS) is in use
    contractLabel: "",
    contractVersion: null,     // "1.1.0", or "1.0" for the first deployment
    readProvider: null,
    readContract: null,
    readChainId: null,
    readError: null,

    eip1193: null,             // chosen injected wallet
    walletName: null,
    provider: null,            // ethers BrowserProvider (rebuilt after a chain change)
    signer: null,
    address: null,
    chainId: null,             // the wallet's current chain
    contract: null,            // contract bound to the signer

    // protocol parameters (refreshOnchain)
    admin: null,
    tosVersionCurrent: null,
    tosHashCurrent: null,
    tosAcceptedCurrent: false,
    perByteFeeWei: 0n,
    flatMintFeeWei: 0n,
    maxOfferDurationSec: 0,
    minOfferPriceWei: 0n,

    // the connected account's registered keys
    classicOnchainPubKey: null,   // bytes32 hex, or null when unknown
    pqcOnchainPubKeyHash: null,   // keccak256 of the registered ML-KEM key, or null
    pqcOnchainPubKeyLen: null,

    // local encryption identities (seeds are kept in this browser's localStorage)
    classicSeedHex: null,
    classicLoginType: null,       // "signed" | "imported"
    classicEncPublicKey: null,
    classicEncPrivateKey: null,
    pqcSeedHex: null,
    pqcLoginType: null,           // "generated" | "signed" | "imported"
    pqcPubKeyBytes: null,

    preferredEncMode: "classic"
  };

  const hooks = {
    // Ask the user to confirm. opts: { title, body, okText, cancelText, tone, links: [{href, text}] }.
    // The page UI replaces this with its own dialog; body is plain text.
    confirm: async (opts) => window.confirm(`${opts.title || "Confirm"}\n\n${opts.body || ""}`)
  };

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder("utf-8", { fatal: false });

  function coded(code, message) {
    const e = new Error(message);
    e.code = code;
    return e;
  }

  function emit(name, detail) {
    try { window.dispatchEvent(new CustomEvent(name, { detail })); } catch (_) {}
  }

  // ---------------------------------------------------------------------------------------------
  // Configuration
  // ---------------------------------------------------------------------------------------------
  function cfg() {
    if (!window.CIPNFT_CONFIG) throw new Error("Missing config.js (CIPNFT_CONFIG).");
    return window.CIPNFT_CONFIG;
  }

  function nativeSymbol() {
    const s = window.CIPNFT_CONFIG && window.CIPNFT_CONFIG.NATIVE_SYMBOL;
    return (typeof s === "string" && s.trim()) ? s.trim() : "L1";
  }

  function chainName() {
    const s = window.CIPNFT_CONFIG && window.CIPNFT_CONFIG.CHAIN_NAME;
    return (typeof s === "string" && s.trim()) ? s.trim() : "GenesisL1";
  }

  function expectedChainId() {
    const v = window.CIPNFT_CONFIG && window.CIPNFT_CONFIG.EXPECTED_CHAIN_ID;
    if (v === null || v === undefined || v === "") return null;
    const n = Number(v);
    return Number.isFinite(n) ? n : null;
  }

  // The chain the contract lives on. Ciphertext AAD, the delivery hash and local key storage use
  // this, never the wallet's current chain (which may be wrong).
  function contractChainId() {
    return expectedChainId() || state.readChainId || state.chainId || null;
  }

  function explorerUrl(kind, value) {
    const base = window.CIPNFT_CONFIG && window.CIPNFT_CONFIG.EXPLORER_URL;
    if (!base || !value) return null;
    const root = String(base).replace(/\/+$/, "");
    if (!/^https:\/\//i.test(root)) return null;
    const v = encodeURIComponent(String(value));
    if (kind === "tx") return `${root}/tx/${v}`;
    if (kind === "address") return `${root}/address/${v}`;
    return null;
  }

  // ---------------------------------------------------------------------------------------------
  // Formatting and validation helpers
  // ---------------------------------------------------------------------------------------------
  function shortAddr(a) {
    if (!a) return "—";
    const s = String(a);
    return s.length > 12 ? s.slice(0, 6) + "…" + s.slice(-4) : s;
  }

  function shortHash(h, head = 10, tail = 6) {
    if (!h) return "—";
    const s = String(h);
    return s.length > head + tail + 1 ? s.slice(0, head) + "…" + s.slice(-tail) : s;
  }

  function formatAmount(wei, maxDecimals = 4) {
    try {
      const s = ethers.formatEther(BigInt(wei));
      const [i, f = ""] = s.split(".");
      const frac = f.replace(/0+$/, "").slice(0, maxDecimals);
      const int = i.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
      return frac ? `${int}.${frac}` : int;
    } catch (_) {
      return String(wei);
    }
  }

  function parseAmount(text) {
    const s = String(text == null ? "" : text).trim().replace(/,/g, "");
    if (!/^\d+(\.\d{1,18})?$/.test(s)) throw coded("BAD_AMOUNT", "Enter an amount like 5 or 2.5.");
    return ethers.parseEther(s);
  }

  function utf8Len(s) {
    return textEncoder.encode(String(s == null ? "" : s)).length;
  }

  // Same rules as the contract: 1–80 bytes of UTF-8, 1–5 words separated by ASCII whitespace.
  function checkTitle(title) {
    const t = String(title == null ? "" : title).trim();
    const b = textEncoder.encode(t);
    let words = 0;
    let inWord = false;
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      const space = (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d);
      if (space) inWord = false;
      else if (!inWord) { words++; inWord = true; }
    }
    let error = null;
    if (b.length === 0 || words === 0) error = "Enter a title.";
    else if (b.length > MAX_TITLE_BYTES) error = `Titles are at most ${MAX_TITLE_BYTES} bytes.`;
    else if (words > MAX_TITLE_WORDS) error = `Titles are at most ${MAX_TITLE_WORDS} words.`;
    return { title: t, bytes: b.length, words, ok: !error, error };
  }

  function validateTitle(title) {
    const r = checkTitle(title);
    if (!r.ok) throw coded("BAD_TITLE", r.error);
    return r.title;
  }

  function downloadText(filename, text, type = "text/plain;charset=utf-8") {
    const blob = new Blob([text], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }

  function nowSec() {
    return Math.floor(Date.now() / 1000);
  }

  // Chain time (latest block timestamp) from the public RPC; avoids clock skew.
  async function chainNowSec() {
    try {
      const p = await ensureReadProvider();
      const b = await p.getBlock("latest");
      if (b && b.timestamp) return Number(b.timestamp);
    } catch (_) {}
    return nowSec();
  }

  // ---------------------------------------------------------------------------------------------
  // Errors
  // ---------------------------------------------------------------------------------------------
  const ERROR_HINTS = {
    "TOS_NOT_ACCEPTED()": "Accept the current Terms first. They bind the buyer and the seller in every sale.",
    "NOT_CURRENT_TOS()": "These are not the current Terms. Reload the page and accept the current version.",
    "STALE_DELIVERY()": "This delivery is out of date: the capsule changed owner, title or data after it was made. The seller has to deliver again.",
    "DELIVERY_MISMATCH()": "The delivery changed after you checked it. Check it again before paying.",
    "ERASE_IN_PROGRESS()": "This capsule's data is being erased, so it cannot be delivered.",
    "SELLER_NOT_OWNER()": "The seller no longer owns this capsule.",
    "NOT_DELIVERED()": "The seller has not delivered the key yet.",
    "EXPIRED()": "This offer has expired. Reclaim the escrow instead.",
    "NOT_EXPIRED()": "This offer has not expired yet.",
    "NOTHING_TO_WITHDRAW()": "There are no credited funds to withdraw.",
    "TRANSFERS_DISABLED()": "Capsules cannot be transferred directly; they change owner only through a sale.",
    "NO_PUBKEY_SET()": "Register your Classic encryption key first.",
    "NO_PQC_PUBKEY()": "Register your post-quantum encryption key first.",
    "NO_BUYER_PUBKEY()": "A registered Classic encryption key is needed for this capsule.",
    "NO_BUYER_PQC_PUBKEY()": "A registered post-quantum encryption key is needed for this capsule.",
    "BUYER_KEY_CHANGED()": "The buyer changed their encryption key after making the offer. They need to make a new offer.",
    "OFFER_EXISTS()": "You already have an offer on this capsule. Cancel it to make a new one.",
    "OWNER_CANNOT_OFFER()": "You own this capsule.",
    "NOT_LISTED()": "This capsule is not listed for sale.",
    "PRICE_CHANGED()": "The price changed after this offer was made. Unlist the capsule to deliver at the offered amount, or ask the buyer for a new offer.",
    "NOT_OWNER()": "Only the owner of this capsule can do that.",
    "NOT_SELLER()": "Only the seller who made this delivery can revoke it.",
    "NO_OFFER()": "There is no offer from this account on this capsule.",
    "NO_DELIVERY()": "There is no delivery to revoke.",
    "NOT_MINTED()": "This capsule does not exist or has been burned.",
    "INSUFFICIENT_FEE()": "The fee changed. Try again.",
    "BAD_TITLE_LEN()": "Titles are 1–80 bytes.",
    "TITLE_TOO_MANY_WORDS()": "Titles are at most 5 words.",
    "BAD_TITLE()": "Enter a title.",
    "META_TOO_LARGE()": "Content is limited to 64 KiB.",
    "PLAINTEXT_TOO_LARGE()": "Content is limited to 64 KiB.",
    "WITHDRAW_FAILED()": "The destination address did not accept the payment. Choose another address.",
    "NOT_ADMIN()": "Only the contract admin can do that.",
    "REENTRANCY()": "The transaction was rejected. Try again."
  };

  function _extractRevertData(e) {
    const c = [e && e.data, e && e.data && e.data.data, e && e.info && e.info.error && e.info.error.data,
      e && e.error && e.error.data, e && e.error && e.error.data && e.error.data.data];
    for (const v of c) if (typeof v === "string" && v.startsWith("0x")) return v;
    return null;
  }

  let _errorIface = null;
  function revertName(e) {
    if (e && e.revert && e.revert.signature) return String(e.revert.signature);
    const data = _extractRevertData(e);
    if (!data || data.length < 10) return null;
    try {
      if (!_errorIface) _errorIface = new ethers.Interface(ABI.concat(LEGACY_ABI_V10).filter(f => f.startsWith("error ")));
      const parsed = _errorIface.parseError(data);
      return parsed ? parsed.signature : null;
    } catch (_) {
      return null;
    }
  }

  function isUserRejected(e) {
    if (!e) return false;
    if (e.code === "ACTION_REJECTED" || e.code === 4001) return true;
    if (e.info && e.info.error && e.info.error.code === 4001) return true;
    return /user (rejected|denied)|rejected the request/i.test(String(e.message || ""));
  }

  function fmtErr(e) {
    if (!e) return "Something went wrong.";
    if (isUserRejected(e)) return "You cancelled the request in your wallet.";
    const name = revertName(e);
    if (name === "BAD_EXPIRY()") {
      const days = state.maxOfferDurationSec ? Math.floor(state.maxOfferDurationSec / 86400) : null;
      return days ? `Choose an expiry between now and ${days} days from now.` : "Choose an expiry in the future.";
    }
    if (name === "BAD_VALUE()") {
      return `The price must be at least ${formatAmount(state.minOfferPriceWei)} ${nativeSymbol()}, and an offer must match the listed price.`;
    }
    if (name && ERROR_HINTS[name]) return ERROR_HINTS[name];
    if (name) return `The contract rejected this transaction (${name.replace("()", "")}).`;
    if (e.code === "INSUFFICIENT_FUNDS" || /insufficient funds/i.test(String(e.message || ""))) {
      return `Your wallet does not have enough ${nativeSymbol()} for this transaction and its gas.`;
    }
    if (e.code === "NETWORK_ERROR") return "The network changed or could not be reached. Try again.";
    if (typeof e.code === "string" && /^[A-Z_]+$/.test(e.code) && e.message && !e.shortMessage) return String(e.message);
    return String(e.shortMessage || e.message || e);
  }

  // ---------------------------------------------------------------------------------------------
  // Wallet discovery (EIP-6963, with window.ethereum as fallback)
  // ---------------------------------------------------------------------------------------------
  const _announced = [];   // { info, provider }
  function _onAnnounce(event) {
    const d = event && event.detail;
    if (!d || !d.provider || !d.info) return;
    const key = d.info.uuid || d.info.rdns || d.info.name;
    if (_announced.some(x => (x.info.uuid || x.info.rdns || x.info.name) === key || x.provider === d.provider)) return;
    _announced.push(d);
    emit("cipnft:wallets", { count: _announced.length });
  }
  try {
    window.addEventListener("eip6963:announceProvider", _onAnnounce);
    window.dispatchEvent(new Event("eip6963:requestProvider"));
  } catch (_) {}

  function _safeIcon(icon) {
    const s = String(icon || "");
    return /^data:image\/(svg\+xml|png|webp|jpeg|gif)[;,]/i.test(s) ? s : null;
  }

  function listWallets() {
    const out = _announced.map(d => ({
      id: d.info.rdns || d.info.uuid || d.info.name,
      name: String(d.info.name || "Wallet").slice(0, 40),
      icon: _safeIcon(d.info.icon),
      provider: d.provider
    }));
    if (window.ethereum && !out.some(w => w.provider === window.ethereum)) {
      out.push({ id: "injected", name: _walletLabel(window.ethereum), icon: null, provider: window.ethereum });
    }
    return out;
  }

  function _walletLabel(p) {
    if (!p) return "Wallet";
    if (p.isRabby) return "Rabby";
    if (p.isCoinbaseWallet) return "Coinbase Wallet";
    if (p.isBraveWallet) return "Brave Wallet";
    if (p.isTrust || p.isTrustWallet) return "Trust Wallet";
    if (p.isMetaMask) return "MetaMask";
    return "Browser wallet";
  }

  function hasWallet() {
    return listWallets().length > 0;
  }

  function _pickWallet(id) {
    const list = listWallets();
    if (!list.length) return null;
    let want = id;
    if (!want) {
      try { want = localStorage.getItem("cipnft:wallet"); } catch (_) {}
    }
    const chosen = (want && list.find(w => w.id === want)) ||
      list.find(w => w.provider === window.ethereum) || list[0];
    return chosen;
  }

  // Links that open this page inside a mobile wallet's browser.
  function walletDeepLinks() {
    const host = location.host;
    const path = location.pathname + location.search + location.hash;
    return [
      { name: "MetaMask", href: "https://metamask.app.link/dapp/" + host + (path.startsWith("/") ? path : "/" + path) },
      { name: "Trust Wallet", href: "https://link.trustwallet.com/open_url?coin_id=60&url=" + encodeURIComponent(location.href) }
    ];
  }

  // ---------------------------------------------------------------------------------------------
  // Initialisation and public reads (over the RPC, so pages work without a wallet)
  // ---------------------------------------------------------------------------------------------
  // Contracts the site can use: CONTRACT_ADDRESS (current) and earlier deployments listed in
  // PREVIOUS_CONTRACTS, so capsules made there stay reachable. The choice is kept in this browser;
  // a link with ?contract=0x... selects a listed contract.
  const CONTRACT_CHOICE_KEY = "cipnft:contract";

  function contractChoices() {
    const c = cfg();
    const list = [{ address: c.CONTRACT_ADDRESS, label: c.CONTRACT_LABEL || "Current contract", current: true }];
    for (const p of (Array.isArray(c.PREVIOUS_CONTRACTS) ? c.PREVIOUS_CONTRACTS : [])) {
      if (p && p.address) list.push({ address: p.address, label: p.label || "Previous contract", current: false });
    }
    const out = [];
    for (const x of list) {
      try { out.push({ address: ethers.getAddress(String(x.address)), label: String(x.label), current: x.current }); } catch (_) {
        if (x.current) throw new Error("CONTRACT_ADDRESS in config.js is not a valid address.");
      }
    }
    return out;
  }

  function _chosenContract(choices) {
    const find = (a) => a ? choices.find(x => x.address.toLowerCase() === String(a).toLowerCase()) : null;
    let fromUrl = null, stored = null;
    try { fromUrl = find(new URLSearchParams(location.search).get("contract")); } catch (_) {}
    if (fromUrl) {
      try { if (fromUrl.current) localStorage.removeItem(CONTRACT_CHOICE_KEY); else localStorage.setItem(CONTRACT_CHOICE_KEY, fromUrl.address); } catch (_) {}
      return fromUrl;
    }
    try { stored = find(localStorage.getItem(CONTRACT_CHOICE_KEY)); } catch (_) {}
    return stored || choices[0];   // an unlisted address, in the link or stored, is ignored
  }

  // Switch contract and reload the page (all state is per contract).
  function selectContract(address) {
    const hit = contractChoices().find(x => x.address.toLowerCase() === String(address || "").toLowerCase());
    if (!hit) throw coded("BAD_CONTRACT", "That contract is not listed in config.js.");
    try { if (hit.current) localStorage.removeItem(CONTRACT_CHOICE_KEY); else localStorage.setItem(CONTRACT_CHOICE_KEY, hit.address); } catch (_) {}
    const u = new URL(location.href);
    if (u.searchParams.has("contract")) {
      u.searchParams.delete("contract");
      location.replace(u.toString());
    } else {
      location.reload();   // replacing with the same URL would only move to its #fragment
    }
  }

  async function init() {
    if (state.ready) return state;
    cfg();
    if (!window.ethers) throw new Error("ethers did not load.");
    if (!window.sodium) throw new Error("libsodium did not load.");
    await sodium.ready;
    const chosen = _chosenContract(contractChoices());
    state.contractAddress = chosen.address;
    state.contractIsCurrent = chosen.current;
    state.contractLabel = chosen.label;
    if (state.contractAddress === ethers.ZeroAddress) state.contractOk = false;
    state.ready = true;
    return state;
  }

  async function ensureReadProvider() {
    if (state.readProvider) return state.readProvider;
    await init();
    const url = String(cfg().RPC_URL || "");
    if (!url) throw new Error("RPC_URL is missing in config.js.");
    const exp = expectedChainId();
    // A static network saves a chain-id round trip before every request; the chain is checked once here.
    state.readProvider = exp
      ? new ethers.JsonRpcProvider(url, exp, { staticNetwork: true })
      : new ethers.JsonRpcProvider(url);
    try {
      const actual = Number(await state.readProvider.send("eth_chainId", []));
      state.readChainId = actual;
      if (exp && actual !== exp) state.readError = `The configured RPC is on chain ${actual}, not ${exp}.`;
    } catch (_) {
      state.readChainId = exp;
    }
    return state.readProvider;
  }

  async function getReadContract() {
    if (state.readContract) return state.readContract;
    const p = await ensureReadProvider();
    state.readContract = new ethers.Contract(state.contractAddress, ABI, p);
    return state.readContract;
  }

  async function getContractVersion() {
    if (state.contractVersion) return state.contractVersion;
    const c = await getReadContract();
    try {
      state.contractVersion = String(await c.VERSION());
    } catch (e) {
      // v1.0 has no VERSION(): the call reverts or returns no data. Network errors are not cached.
      if (e && (e.code === "CALL_EXCEPTION" || e.code === "BAD_DATA")) state.contractVersion = "1.0";
      else throw e;
    }
    return state.contractVersion;
  }

  async function isV11() {
    return (await getContractVersion()) !== "1.0";
  }

  function _legacyContract(runner) {
    return new ethers.Contract(state.contractAddress, LEGACY_ABI_V10, runner);
  }

  function _ov(blockTag) {
    return blockTag != null ? { blockTag } : {};
  }

  // Protocol parameters and the connected account's status (Terms, registered keys).
  async function refreshOnchain() {
    await init();
    const p = await ensureReadProvider();
    let code;
    try {
      code = await p.getCode(state.contractAddress);
    } catch (e) {
      state.readError = "The network could not be reached.";
      throw coded("RPC_UNREACHABLE", "The GenesisL1 RPC could not be reached. Check your connection and try again.");
    }
    if (!code || code === "0x") {
      state.contractOk = false;
      state.readError = "No CIPNFT contract at the configured address.";
      throw coded("NO_CONTRACT", `No CIPNFT contract was found at ${state.contractAddress} on chain ${state.readChainId || "?"}.`);
    }
    state.contractOk = true;
    state.readError = null;
    const c = await getReadContract();
    const [adm, tv, pb, ff, md, mp] = await Promise.all([
      c.admin(), c.tosVersionCurrent(), c.perByteFeeWei(), c.flatMintFeeWei(), c.maxOfferDurationSec(), c.minOfferPriceWei()
    ]);
    state.admin = adm;
    state.tosVersionCurrent = Number(tv);
    state.perByteFeeWei = BigInt(pb);
    state.flatMintFeeWei = BigInt(ff);
    state.maxOfferDurationSec = Number(md);
    state.minOfferPriceWei = BigInt(mp);
    await getContractVersion().catch(() => null);

    if (state.address) {
      const [accepted, pk, pq] = await Promise.all([
        c.tosAccepted(state.address, state.tosVersionCurrent).catch(() => false),
        c.encryptionPubKey(state.address).catch(() => null),
        c.pqcPubKey(state.address).catch(() => null)
      ]);
      state.tosAcceptedCurrent = !!accepted;
      state.classicOnchainPubKey = (pk && String(pk).toLowerCase() !== ZERO32) ? String(pk).toLowerCase() : null;
      if (pq) {
        const b = ethers.getBytes(pq);
        state.pqcOnchainPubKeyLen = b.length;
        state.pqcOnchainPubKeyHash = b.length === PQC_PUBKEY_BYTES ? ethers.keccak256(b) : null;
      } else {
        state.pqcOnchainPubKeyLen = null;
        state.pqcOnchainPubKeyHash = null;
      }
    } else {
      state.tosAcceptedCurrent = false;
      state.classicOnchainPubKey = null;
      state.pqcOnchainPubKeyLen = null;
      state.pqcOnchainPubKeyHash = null;
    }
    return state;
  }

  // ---------------------------------------------------------------------------------------------
  // Wallet connection
  // ---------------------------------------------------------------------------------------------
  const _attached = new WeakSet();
  function _attachWalletEvents(p) {
    if (!p || typeof p.on !== "function" || _attached.has(p)) return;
    _attached.add(p);
    p.on("accountsChanged", (accts) => { _onAccountsChanged(accts).catch(() => {}); });
    p.on("chainChanged", (hex) => { _onChainChanged(hex).catch(() => {}); });
  }

  async function _bindSigner() {
    // ethers fixes the network per BrowserProvider, so a new one is made after a chain change.
    state.provider = new ethers.BrowserProvider(state.eip1193);
    state.provider.pollingInterval = 1500;   // receipts arrive sooner than with the 4 s default
    state.signer = await state.provider.getSigner();
    state.address = ethers.getAddress(await state.signer.getAddress());
    state.chainId = Number((await state.provider.getNetwork()).chainId);
    state.contract = new ethers.Contract(state.contractAddress, ABI, state.signer);
  }

  function _clearIdentity() {
    state.provider = null;
    state.signer = null;
    state.address = null;
    state.contract = null;
    _clearClassicInMemory();
    _clearPqcInMemory();
    state.tosAcceptedCurrent = false;
    state.classicOnchainPubKey = null;
    state.pqcOnchainPubKeyHash = null;
    state.pqcOnchainPubKeyLen = null;
  }

  // "Disconnect" is remembered: the page stays disconnected, even across reloads and wallet
  // account switches, until the user connects again.
  function _userDisconnected() {
    try { return localStorage.getItem("cipnft:disconnected") === "1"; } catch (_) { return false; }
  }

  async function _onAccountsChanged(accts) {
    if (!state.address && _userDisconnected()) return;
    const next = accts && accts[0] ? String(accts[0]) : null;
    if (next && state.address && next.toLowerCase() === state.address.toLowerCase()) return;
    _clearIdentity();
    if (next) {
      try {
        await _bindSigner();
        _loadSeeds();
        await refreshOnchain().catch(() => {});
      } catch (_) {}
    }
    emit("cipnft:wallet", { reason: next ? "account" : "disconnect" });
  }

  async function _onChainChanged(hex) {
    const id = parseInt(String(hex), 16);
    state.chainId = Number.isFinite(id) ? id : state.chainId;
    if (state.address && state.eip1193) {
      try { await _bindSigner(); } catch (_) {}
    } else {
      state.provider = null;
    }
    emit("cipnft:wallet", { reason: "chain" });
  }

  function isWrongChain() {
    const exp = expectedChainId();
    return !!(state.address && exp && state.chainId && state.chainId !== exp);
  }

  async function connectWallet(walletId) {
    await init();
    const w = _pickWallet(walletId);
    if (!w) throw coded("NO_WALLET", "No browser wallet was found.");
    state.eip1193 = w.provider;
    state.walletName = w.name;
    _attachWalletEvents(w.provider);
    try {
      await w.provider.request({ method: "eth_requestAccounts" });
    } catch (e) {
      if (isUserRejected(e)) throw coded("ACTION_REJECTED", "You cancelled the connection in your wallet.");
      throw e;
    }
    await _bindSigner();
    try { localStorage.setItem("cipnft:wallet", w.id); localStorage.removeItem("cipnft:disconnected"); } catch (_) {}
    _loadSeeds();
    await refreshOnchain().catch(() => {});
    emit("cipnft:wallet", { reason: "connect" });
    return state;
  }

  // Restore a previous connection without a wallet prompt.
  async function autoConnectIfAuthorized() {
    if (_userDisconnected()) return false;
    const w = _pickWallet();
    if (!w) return false;
    state.eip1193 = w.provider;
    state.walletName = w.name;
    _attachWalletEvents(w.provider);
    let accounts = [];
    try { accounts = await w.provider.request({ method: "eth_accounts" }); } catch (_) {}
    if (!accounts || !accounts.length) return false;
    try {
      await _bindSigner();
    } catch (_) {
      return false;
    }
    _loadSeeds();
    return true;
  }

  function disconnect() {
    // Wallets have no standard "disconnect"; forget the session in this page.
    _clearIdentity();
    try { localStorage.removeItem("cipnft:wallet"); localStorage.setItem("cipnft:disconnected", "1"); } catch (_) {}
    emit("cipnft:wallet", { reason: "disconnect" });
  }

  function chainParams() {
    const exp = expectedChainId();
    if (!exp) return null;
    const c = cfg();
    const p = {
      chainId: "0x" + exp.toString(16),
      chainName: chainName(),
      nativeCurrency: { name: nativeSymbol(), symbol: nativeSymbol(), decimals: 18 },
      rpcUrls: [String(c.WALLET_RPC_URL || c.RPC_URL)]
    };
    if (c.EXPLORER_URL) p.blockExplorerUrls = [String(c.EXPLORER_URL)];
    return p;
  }

  async function switchToExpectedChain() {
    const exp = expectedChainId();
    if (!exp || !state.eip1193) return;
    const hex = "0x" + exp.toString(16);
    try {
      await state.eip1193.request({ method: "wallet_switchEthereumChain", params: [{ chainId: hex }] });
    } catch (e) {
      const code = e && (e.code || (e.data && e.data.originalError && e.data.originalError.code));
      if (code === 4902 || /unrecognized chain|not been added/i.test(String(e && e.message))) {
        await state.eip1193.request({ method: "wallet_addEthereumChain", params: [chainParams()] });
      } else if (isUserRejected(e)) {
        throw coded("ACTION_REJECTED", `Switch your wallet to ${chainName()} to continue.`);
      } else {
        throw e;
      }
    }
    if (state.address) await _bindSigner();
    emit("cipnft:wallet", { reason: "chain" });
  }

  // Connected, on the right chain, contract present: ready to send transactions.
  async function ensureWritable() {
    await init();
    if (!state.address || !state.signer) await connectWallet();
    if (isWrongChain()) await switchToExpectedChain();
    if (isWrongChain()) throw coded("WRONG_CHAIN", `Switch your wallet to ${chainName()} to continue.`);
    if (state.contractOk !== true) await refreshOnchain();
  }

  async function bootstrap() {
    await init();
    try { await ensureReadProvider(); } catch (_) {}
    // Give EIP-6963 wallets a moment to announce themselves.
    if (!window.ethereum && !_announced.length) await new Promise(r => setTimeout(r, 120));
    try { await autoConnectIfAuthorized(); } catch (_) {}
    _loadPreferredEncMode();
    try { await refreshOnchain(); } catch (_) {}
    emit("cipnft:wallet", { reason: "bootstrap" });
    return state;
  }

  // Send a transaction and wait for it; reports progress with "cipnft:tx" events.
  async function _tx(label, send) {
    await ensureWritable();
    const tx = await send(state.contract);
    emit("cipnft:tx", { stage: "sent", label, hash: tx.hash });
    const receipt = await tx.wait();
    if (!receipt || receipt.status !== 1) throw coded("TX_FAILED", `${label} failed on-chain.`);
    emit("cipnft:tx", { stage: "confirmed", label, hash: tx.hash });
    return { hash: tx.hash, receipt };
  }

  // ---------------------------------------------------------------------------------------------
  // Terms
  // ---------------------------------------------------------------------------------------------
  async function getTosText(version) {
    const c = await getReadContract();
    const v = version || state.tosVersionCurrent || Number(await c.tosVersionCurrent());
    return { version: Number(v), text: String(await c.tosText(v)), hash: String(await c.tosHash(v)) };
  }

  async function acceptCurrentTos() {
    await ensureWritable();
    await refreshOnchain();
    const v = state.tosVersionCurrent;
    const r = await _tx(`Accept Terms v${v}`, c => c.acceptTos(v));
    await refreshOnchain();
    return r;
  }

  // Make sure the current Terms are accepted (asks first). v1.1 requires them for offers and
  // deliveries; every version requires them for minting (pass always=true).
  async function ensureTosAccepted(actionLabel, always = false) {
    if (!always && !(await isV11())) return;
    await refreshOnchain();
    if (state.tosAcceptedCurrent) return;
    const v = state.tosVersionCurrent;
    const ok = await hooks.confirm({
      title: `Accept the Terms (version ${v})`,
      body: `${actionLabel} needs your on-chain acceptance of the current CIPNFT Terms. They bind the buyer and the seller in every sale, including a buyer who withdraws after receiving a delivery.`,
      links: [{ href: "./terms.html", text: "Read the Terms" }],
      okText: "Accept Terms",
      cancelText: "Not now"
    });
    if (!ok) throw coded("TOS_DECLINED", "The Terms were not accepted.");
    await acceptCurrentTos();
  }

  // ---------------------------------------------------------------------------------------------
  // Local key storage
  // ---------------------------------------------------------------------------------------------
  function _lsKey(kind, chainId) {
    const addr = (state.address || "0x0").toLowerCase();
    const chain = String(chainId != null ? chainId : (contractChainId() || 0));
    const ca = (state.contractAddress || "0x0").toLowerCase();
    return `cipnft:${kind}:${chain}:${ca}:${addr}`;
  }

  function _lsGet(kind) {
    try {
      const v = localStorage.getItem(_lsKey(kind));
      if (v != null) return v;
      // Keys saved while the wallet was on another chain (older client) are still found.
      if (state.chainId && state.chainId !== contractChainId()) return localStorage.getItem(_lsKey(kind, state.chainId));
    } catch (_) {}
    return null;
  }

  function _lsSet(kind, value) {
    try { localStorage.setItem(_lsKey(kind), value); } catch (_) {}
  }

  function _lsDel(kind) {
    try {
      localStorage.removeItem(_lsKey(kind));
      if (state.chainId && state.chainId !== contractChainId()) localStorage.removeItem(_lsKey(kind, state.chainId));
    } catch (_) {}
  }

  function _prefKey() {
    return `cipnft:preferredEncMode:${contractChainId() || 0}:${(state.contractAddress || "0x0").toLowerCase()}`;
  }

  function _loadPreferredEncMode() {
    try {
      const v = localStorage.getItem(_prefKey());
      if (v === "classic" || v === "pqc") state.preferredEncMode = v;
    } catch (_) {}
  }

  function setPreferredEncMode(mode) {
    if (mode !== "classic" && mode !== "pqc") return;
    state.preferredEncMode = mode;
    try { localStorage.setItem(_prefKey(), mode); } catch (_) {}
  }

  function _loadSeeds() {
    _loadClassicSeed();
    _loadPqcSeed();
  }

  // ---------------------------------------------------------------------------------------------
  // Classic (X25519) key
  // ---------------------------------------------------------------------------------------------
  function _setClassicFromSeedBytes(seed32, loginType) {
    if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) throw coded("BAD_SEED", "A Classic seed is 32 bytes (64 hex characters).");
    const kp = sodium.crypto_box_seed_keypair(seed32);
    state.classicSeedHex = ethers.hexlify(seed32);
    state.classicLoginType = loginType || "signed";
    state.classicEncPublicKey = kp.publicKey;
    state.classicEncPrivateKey = kp.privateKey;
    _lsSet("classicSeed", state.classicSeedHex);
    _lsSet("classicLoginType", state.classicLoginType);
    return { seedHex: state.classicSeedHex, pubKeyHex: ethers.hexlify(kp.publicKey) };
  }

  function _clearClassicInMemory() {
    state.classicSeedHex = null;
    state.classicLoginType = null;
    state.classicEncPublicKey = null;
    state.classicEncPrivateKey = null;
  }

  function _loadClassicSeed() {
    const v = _lsGet("classicSeed");
    if (!v) return;
    try {
      const b = ethers.getBytes(v);
      if (b.length === 32) _setClassicFromSeedBytes(b, _lsGet("classicLoginType") || "signed");
    } catch (_) {}
  }

  // The signed message must stay byte-identical: it determines the derived key.
  async function deriveKeyFromSignature() {
    await ensureWritable();
    const origin = (location && location.origin) ? location.origin : "unknown";
    const msg =
`CIPNFT Classic Encryption Key Derivation v2

This signature derives a local encryption key used to encrypt/decrypt CIPNFT on-chain ciphertext.

Origin: ${origin}
Account: ${state.address}
Chain ID: ${state.chainId}
Contract: ${state.contractAddress}

Security notes:
- Do NOT sign this message on untrusted sites.
- Back up the derived seed (EXPORT). Some wallets may produce different signatures each time.`;
    const sig = await state.signer.signMessage(msg);
    const seed32 = ethers.getBytes(ethers.keccak256(ethers.getBytes(sig)));
    setPreferredEncMode("classic");
    return _setClassicFromSeedBytes(seed32, "signed");
  }

  function importSeed(seedHex) {
    let b;
    try { b = ethers.getBytes(String(seedHex || "").trim()); } catch (_) { throw coded("BAD_SEED", "A Classic seed is 32 bytes (64 hex characters)."); }
    setPreferredEncMode("classic");
    return _setClassicFromSeedBytes(b, "imported");
  }

  function clearSeed() {
    _clearClassicInMemory();
    _lsDel("classicSeed");
    _lsDel("classicLoginType");
  }

  async function registerPubKey() {
    if (!state.classicEncPublicKey) throw coded("NO_LOCAL_KEY", "Create or import your Classic key first.");
    const pubHex = ethers.hexlify(state.classicEncPublicKey);
    const r = await _tx("Register Classic key", c => c.setEncryptionPublicKey(pubHex));
    await refreshOnchain();
    return r;
  }

  async function getMyOnchainPubKey() {
    if (!state.address) throw coded("NOT_CONNECTED", "Connect a wallet first.");
    const c = await getReadContract();
    return await c.encryptionPubKey(state.address);
  }

  async function ensureClassicKey() {
    if (state.classicEncPublicKey && state.classicEncPrivateKey) return true;
    _loadClassicSeed();
    if (state.classicEncPublicKey && state.classicEncPrivateKey) return true;
    throw coded("NO_LOCAL_KEY", "Your Classic key is not on this device. Create or import it under Keys.");
  }

  // ---------------------------------------------------------------------------------------------
  // Post-quantum (ML-KEM-768) key
  // ---------------------------------------------------------------------------------------------
  let _mlkem = null;
  async function getMLKEM() {
    if (_mlkem) return _mlkem;
    try {
      if (typeof globalThis.CryptoKey === "undefined") globalThis.CryptoKey = class CryptoKey {};
      if (typeof globalThis.FinalizationRegistry === "undefined") {
        globalThis.FinalizationRegistry = class FinalizationRegistry { constructor() {} register() {} unregister() {} };
      }
      const mod = await import(new URL("./vendor/mlkem.js", SCRIPT_URL).href);
      _mlkem = mod.default;
      return _mlkem;
    } catch (e) {
      throw coded("MLKEM_LOAD", "The post-quantum module could not be loaded. Open the site over http(s), not as a local file.");
    }
  }

  async function _setPqcFromSeedBytes(seedBytes, loginType) {
    const mlkem = await getMLKEM();
    const sk = await mlkem.importKey("raw-seed", seedBytes, { name: "ML-KEM-768" }, false, ["decapsulateBits"]);
    const pk = await mlkem.getPublicKey(sk, ["encapsulateBits"]);
    const pkBytes = new Uint8Array(await mlkem.exportKey("raw-public", pk));
    if (pkBytes.length !== PQC_PUBKEY_BYTES) throw new Error(`Unexpected ML-KEM public key length: ${pkBytes.length}`);
    state.pqcSeedHex = ethers.hexlify(seedBytes);
    state.pqcLoginType = loginType || "generated";
    state.pqcPubKeyBytes = pkBytes;
    _lsSet("pqcSeed", state.pqcSeedHex);
    _lsSet("pqcLoginType", state.pqcLoginType);
    return { seedHex: state.pqcSeedHex, pubKeyLen: pkBytes.length, pubKeyHash: ethers.keccak256(pkBytes) };
  }

  function _clearPqcInMemory() {
    state.pqcSeedHex = null;
    state.pqcLoginType = null;
    state.pqcPubKeyBytes = null;
  }

  function _loadPqcSeed() {
    const v = _lsGet("pqcSeed");
    if (!v) return;
    state.pqcSeedHex = v;            // the public key is derived on first use (needs the module)
    state.pqcLoginType = _lsGet("pqcLoginType") || "generated";
    state.pqcPubKeyBytes = null;
  }

  async function ensurePqcKey() {
    if (state.pqcPubKeyBytes && state.pqcSeedHex) return true;
    if (!state.pqcSeedHex) _loadPqcSeed();
    if (state.pqcSeedHex) {
      await _setPqcFromSeedBytes(ethers.getBytes(state.pqcSeedHex), state.pqcLoginType || "generated");
      return true;
    }
    throw coded("NO_LOCAL_KEY", "Your post-quantum key is not on this device. Create or import it under Keys.");
  }

  async function generatePqcKey() {
    const mlkem = await getMLKEM();
    const { privateKey } = await mlkem.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const seedBytes = new Uint8Array(await mlkem.exportKey("raw-seed", privateKey));
    setPreferredEncMode("pqc");
    return await _setPqcFromSeedBytes(seedBytes, "generated");
  }

  // The signed message must stay byte-identical: it determines the derived key.
  async function derivePqcKeyFromSignature() {
    await ensureWritable();
    const origin = (location && location.origin) ? location.origin : "unknown";
    const msg =
`CIPNFT PQC Encryption Key Seed v1 (ML-KEM-768)

This signature derives a local post-quantum key seed used to decrypt PQ-enveloped CIPNFT tokens.

Origin: ${origin}
Account: ${state.address}
Chain ID: ${state.chainId}
Contract: ${state.contractAddress}

Security notes:
- Do NOT sign this message on untrusted sites.
- Back up the derived seed (EXPORT). Some wallets may produce different signatures each time.`;
    const sig = await state.signer.signMessage(msg);
    const seed = sodium.crypto_generichash(64, ethers.getBytes(sig));
    setPreferredEncMode("pqc");
    return await _setPqcFromSeedBytes(seed, "signed");
  }

  async function importPqcSeed(seedHex) {
    let b;
    try { b = ethers.getBytes(String(seedHex || "").trim()); } catch (_) { throw coded("BAD_SEED", "Paste the post-quantum seed as hex (0x…)."); }
    setPreferredEncMode("pqc");
    return await _setPqcFromSeedBytes(b, "imported");
  }

  function clearPqcSeed() {
    _clearPqcInMemory();
    _lsDel("pqcSeed");
    _lsDel("pqcLoginType");
  }

  async function registerPqcPubKey() {
    await ensurePqcKey();
    const r = await _tx("Register post-quantum key", c => c.setPqcPublicKey(state.pqcPubKeyBytes));
    await refreshOnchain();
    return r;
  }

  async function getMyOnchainPqcPubKey() {
    if (!state.address) throw coded("NOT_CONNECTED", "Connect a wallet first.");
    const c = await getReadContract();
    return ethers.getBytes(await c.pqcPubKey(state.address));
  }

  async function getOnchainPqcPubKey(addr) {
    const c = await getReadContract();
    return ethers.getBytes(await c.pqcPubKey(addr));
  }

  // Readiness of the connected account's keys, for the UI.
  async function keyStatus() {
    const classicLocal = state.classicEncPublicKey ? ethers.hexlify(state.classicEncPublicKey).toLowerCase() : null;
    let pqcLocalHash = null;
    if (state.pqcSeedHex) {
      try { await ensurePqcKey(); pqcLocalHash = ethers.keccak256(state.pqcPubKeyBytes); } catch (_) {}
    }
    const classic = {
      local: !!classicLocal,
      localPubKey: classicLocal,
      registered: !!state.classicOnchainPubKey,
      onchainPubKey: state.classicOnchainPubKey,
      matches: !!(classicLocal && state.classicOnchainPubKey && classicLocal === state.classicOnchainPubKey),
      loginType: state.classicLoginType
    };
    const pqc = {
      local: !!state.pqcSeedHex,
      localPubKeyHash: pqcLocalHash,
      registered: !!state.pqcOnchainPubKeyHash,
      onchainPubKeyHash: state.pqcOnchainPubKeyHash,
      matches: !!(pqcLocalHash && state.pqcOnchainPubKeyHash && pqcLocalHash.toLowerCase() === state.pqcOnchainPubKeyHash.toLowerCase()),
      loginType: state.pqcLoginType
    };
    classic.ready = classic.matches;
    pqc.ready = pqc.matches;
    return { classic, pqc };
  }

  // ---------------------------------------------------------------------------------------------
  // View keys
  // ---------------------------------------------------------------------------------------------
  function randomViewKeyText() {
    const b = sodium.randombytes_buf(32);
    return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function viewKeyToSymmetricKey(viewKeyText) {
    return sodium.crypto_generichash(32, textEncoder.encode(String(viewKeyText)));
  }

  // Same storage key as earlier clients, so view keys saved by them are found.
  function _viewKeyStorageKey(tokenId) {
    return `CIPNFT_VIEWKEY_${contractChainId()}_${state.contractAddress}_${tokenId}`;
  }

  function saveViewKey(tokenId, viewKeyText) {
    try { localStorage.setItem(_viewKeyStorageKey(tokenId), String(viewKeyText)); } catch (_) {}
  }

  function loadViewKey(tokenId) {
    try { return localStorage.getItem(_viewKeyStorageKey(tokenId)); } catch (_) { return null; }
  }

  // ---------------------------------------------------------------------------------------------
  // Encryption (formats unchanged since v1.0)
  // ---------------------------------------------------------------------------------------------
  function deriveAAD() {
    // Binds ciphertext to (chainId, contract), so it cannot be replayed under another contract.
    const chain = contractChainId();
    if (!chain || !state.contractAddress) return new Uint8Array([]);
    return ethers.getBytes(ethers.solidityPacked(["uint256", "address"], [chain, state.contractAddress]));
  }

  function _encryptMetaCipher(plaintextBytes, dekBytes) {
    const nonce = sodium.randombytes_buf(NONCE_BYTES);
    const cipher = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintextBytes, deriveAAD(), null, nonce, dekBytes);
    const out = new Uint8Array(nonce.length + cipher.length);
    out.set(nonce, 0);
    out.set(cipher, nonce.length);
    return out;
  }

  function _wrapViewKey(dekBytes, viewKeyText) {
    const k = viewKeyToSymmetricKey(viewKeyText);
    const nonce = sodium.randombytes_buf(NONCE_BYTES);
    const c = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(dekBytes, null, null, nonce, k);
    const out = new Uint8Array(nonce.length + c.length);
    out.set(nonce, 0);
    out.set(c, nonce.length);
    return out;
  }

  function _wrapDekClassic(dekBytes, pubKey32) {
    if (!pubKey32 || pubKey32.length !== 32) throw new Error("Invalid Classic public key.");
    return sodium.crypto_box_seal(dekBytes, pubKey32);
  }

  async function _wrapDekPqc(dekBytes, pqcPubKey) {
    if (!pqcPubKey || pqcPubKey.length !== PQC_PUBKEY_BYTES) throw new Error(`Invalid ML-KEM public key (need ${PQC_PUBKEY_BYTES} bytes).`);
    const mlkem = await getMLKEM();
    const pk = await mlkem.importKey("raw-public", pqcPubKey, { name: "ML-KEM-768" }, true, ["encapsulateBits"]);
    const { ciphertext, sharedKey } = await mlkem.encapsulateBits({ name: "ML-KEM-768" }, pk);
    const ct = new Uint8Array(ciphertext);
    const shared = new Uint8Array(sharedKey);
    if (ct.length !== PQC_KEM_CT_BYTES) throw new Error(`Unexpected KEM ciphertext length: ${ct.length}`);
    if (shared.length !== 32) throw new Error(`Unexpected KEM shared key length: ${shared.length}`);
    const nonce = sodium.randombytes_buf(NONCE_BYTES);
    const wrapped = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(dekBytes, deriveAAD(), null, nonce, shared);
    const env = new Uint8Array(ct.length + nonce.length + wrapped.length);   // kemCt || nonce || wrapped DEK
    env.set(ct, 0);
    env.set(nonce, ct.length);
    env.set(wrapped, ct.length + nonce.length);
    return env;
  }

  async function encryptMetadata(plaintextUtf8, ownerKeyBytes, opts) {
    const plaintext = textEncoder.encode(String(plaintextUtf8 == null ? "" : plaintextUtf8));
    if (plaintext.length > MAX_PLAINTEXT) throw coded("TOO_LARGE", `Content is ${plaintext.length} bytes; the limit is ${MAX_PLAINTEXT}.`);
    const encMode = (opts && typeof opts.encMode === "number") ? opts.encMode : ENC_MODE_CLASSIC;
    const dek = sodium.randombytes_buf(32);
    const metaCipher = _encryptMetaCipher(plaintext, dek);
    let ownerEncDEK;
    if (encMode === ENC_MODE_CLASSIC) {
      ownerEncDEK = _wrapDekClassic(dek, ownerKeyBytes);
      if (ownerEncDEK.length !== OWNER_ENVELOPE_BYTES_CLASSIC) throw new Error("Classic envelope length mismatch.");
    } else if (encMode === ENC_MODE_PQC) {
      ownerEncDEK = await _wrapDekPqc(dek, ownerKeyBytes);
      if (ownerEncDEK.length !== PQC_OWNER_ENVELOPE_BYTES) throw new Error("Post-quantum envelope length mismatch.");
    } else {
      throw new Error("Unknown encryption mode.");
    }
    let viewWrap = new Uint8Array([]);
    if (opts && opts.enableViewKey) {
      if (!opts.viewKeyText || String(opts.viewKeyText).length < 16) throw coded("BAD_VIEW_KEY", "The view key must be at least 16 characters.");
      viewWrap = _wrapViewKey(dek, opts.viewKeyText);
    }
    return { plaintextBytes: plaintext.length, dek, dekHash: ethers.keccak256(dek), metaCipher, ownerEncDEK, viewWrap, encMode };
  }

  function decryptMetaCipher(metaCipherBytes, dekBytes) {
    if (!metaCipherBytes || metaCipherBytes.length < NONCE_BYTES + AEAD_TAG_BYTES) throw coded("NO_DATA", "This capsule has no encrypted data (it may have been erased).");
    const nonce = metaCipherBytes.slice(0, NONCE_BYTES);
    const cipher = metaCipherBytes.slice(NONCE_BYTES);
    const pt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, cipher, deriveAAD(), nonce, dekBytes);
    return textDecoder.decode(pt);
  }

  async function _unwrapDekClassic(env) {
    if (!env || env.length !== OWNER_ENVELOPE_BYTES_CLASSIC) throw coded("BAD_ENVELOPE", "This envelope is not a Classic envelope.");
    await ensureClassicKey();
    return sodium.crypto_box_seal_open(env, state.classicEncPublicKey, state.classicEncPrivateKey);
  }

  async function _unwrapDekPqc(env) {
    if (!env || env.length !== PQC_OWNER_ENVELOPE_BYTES) throw coded("BAD_ENVELOPE", "This envelope is not a post-quantum envelope.");
    await ensurePqcKey();
    const kemCt = env.slice(0, PQC_KEM_CT_BYTES);
    const nonce = env.slice(PQC_KEM_CT_BYTES, PQC_KEM_CT_BYTES + NONCE_BYTES);
    const wrapped = env.slice(PQC_KEM_CT_BYTES + NONCE_BYTES);
    const mlkem = await getMLKEM();
    const sk = await mlkem.importKey("raw-seed", ethers.getBytes(state.pqcSeedHex), { name: "ML-KEM-768" }, false, ["decapsulateBits"]);
    const shared = new Uint8Array(await mlkem.decapsulateBits({ name: "ML-KEM-768" }, sk, kemCt));
    if (shared.length !== 32) throw new Error("Unexpected KEM shared key length.");
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, wrapped, deriveAAD(), nonce, shared);
  }

  async function decryptDEKAsOwner(env, encMode) {
    const mode = (typeof encMode === "number") ? encMode : (env && env.length === PQC_OWNER_ENVELOPE_BYTES ? ENC_MODE_PQC : ENC_MODE_CLASSIC);
    if (mode === ENC_MODE_CLASSIC) return await _unwrapDekClassic(env);
    if (mode === ENC_MODE_PQC) return await _unwrapDekPqc(env);
    throw new Error("Unknown encryption mode.");
  }

  function decryptDEKWithViewKey(viewWrapBytes, viewKeyText) {
    if (!viewWrapBytes || viewWrapBytes.length !== VIEW_WRAP_BYTES) throw coded("NO_VIEW_KEY", "This capsule has no view key.");
    const k = viewKeyToSymmetricKey(viewKeyText);
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, viewWrapBytes.slice(NONCE_BYTES), null, viewWrapBytes.slice(0, NONCE_BYTES), k);
  }

  function verifyDekHash(dekBytes, dekHashHex) {
    if (ethers.keccak256(dekBytes).toLowerCase() !== String(dekHashHex).toLowerCase()) {
      throw coded("HASH_MISMATCH", "The key does not match this capsule's commitment.");
    }
    return true;
  }

  // ---------------------------------------------------------------------------------------------
  // Capsules: reads
  // ---------------------------------------------------------------------------------------------
  async function getMintFee(plaintextBytes) {
    const c = await getReadContract();
    return BigInt(await c.mintFeeFor(plaintextBytes));
  }

  function _card(res) {
    return {
      title: String(res.title !== undefined ? res.title : res[0]),
      encMode: Number(res.encMode !== undefined ? res.encMode : res[1]),
      open: Boolean(res.open !== undefined ? res.open : res[2]),
      priceWei: BigInt(res.priceWei !== undefined ? res.priceWei : res[3]),
      cipherLen: Number(res.cipherLen !== undefined ? res.cipherLen : res[4]),
      dekHash: String(res.dekHash !== undefined ? res.dekHash : res[5]),
      cipherPreviewHex: String(res.cipherPreview !== undefined ? res.cipherPreview : res[6]),
      tosVersion: Number(res.tosVersion !== undefined ? res.tosVersion : res[7])
    };
  }

  async function getTokenCard(tokenId) {
    const c = await getReadContract();
    return Object.assign({ tokenId: Number(tokenId) }, _card(await c.getTokenCard(tokenId)));
  }

  // Card + owner + erase state. Returns null if the capsule does not exist (or was burned).
  async function getCapsule(tokenId) {
    const c = await getReadContract();
    let card, owner;
    try {
      [card, owner] = await Promise.all([c.getTokenCard(tokenId), c.ownerOf(tokenId)]);
    } catch (e) {
      if (revertName(e) === "NOT_MINTED()" || (e && e.code === "CALL_EXCEPTION")) return null;
      throw e;
    }
    const erase = await c.getEraseState(tokenId).catch(() => [false, 0, 0]);
    const out = Object.assign({ tokenId: Number(tokenId), owner: String(owner) }, _card(card));
    out.eraseActive = Boolean(erase[0]);
    out.erased = !out.eraseActive && out.cipherLen === 0;
    return out;
  }

  // Full token data, every read pinned to one block when blockTag is given.
  async function getTokenBundle(tokenId, blockTag) {
    const c = await getReadContract();
    const ov = _ov(blockTag);
    const [data, encMode, owner, title, listing, tosVersion, erase] = await Promise.all([
      c.getTokenData(tokenId, ov), c.encryptionMode(tokenId, ov), c.ownerOf(tokenId, ov), c.titleOf(tokenId, ov),
      c.listings(tokenId, ov), c.tosVersionOf(tokenId, ov), c.getEraseState(tokenId, ov)
    ]);
    const [metaCipher, ownerEncDEK, viewWrap, dekHash] = data;
    return {
      tokenId: Number(tokenId), title: String(title), encMode: Number(encMode), owner: String(owner),
      open: !!listing[0], priceWei: BigInt(listing[1]), tosVersion: Number(tosVersion),
      eraseActive: Boolean(erase[0]),
      metaCipherHex: metaCipher, ownerEncDEKHex: ownerEncDEK, viewWrapHex: viewWrap, dekHash,
      metaCipherBytes: ethers.getBytes(metaCipher), ownerEncDEKBytes: ethers.getBytes(ownerEncDEK), viewWrapBytes: ethers.getBytes(viewWrap)
    };
  }

  // Listed capsules, newest listing index first.
  async function getListedLatest(pageIndex, pageSize) {
    const c = await getReadContract();
    const total = Number(await c.listedCount());
    const size = Math.max(1, Math.min(48, Number(pageSize || 12)));
    if (total === 0) return { items: [], total: 0, pageIndex: 0, totalPages: 0 };
    const totalPages = Math.ceil(total / size);
    const p = Math.max(0, Math.min(totalPages - 1, Number(pageIndex || 0)));
    const end = total - p * size;
    const start = Math.max(0, end - size);
    const idxs = [];
    for (let i = end - 1; i >= start; i--) idxs.push(i);
    const ids = await Promise.all(idxs.map(i => c.listedTokenAt(i)));
    const items = (await Promise.all(ids.map(id => getCapsule(Number(id))))).filter(Boolean);
    return { items, total, pageIndex: p, totalPages };
  }

  async function getOwnedTokenIds(addr) {
    const c = await getReadContract();
    const owner = addr || state.address;
    if (!owner) return [];
    const n = Number(await c.ownedCount(owner));
    const ids = await Promise.all(Array.from({ length: n }, (_, i) => c.ownedTokenAt(owner, i)));
    return ids.map(Number).sort((a, b) => a - b);
  }

  async function getOwnedCapsules(addr) {
    const ids = await getOwnedTokenIds(addr);
    return (await Promise.all(ids.map(getCapsule))).filter(Boolean);
  }

  // ---------------------------------------------------------------------------------------------
  // Capsules: owner actions
  // ---------------------------------------------------------------------------------------------
  async function mintEncrypted({ title, plaintextUtf8, enableViewKey, viewKeyText, encMode }) {
    await ensureWritable();
    await ensureTosAccepted("Sealing a capsule", true);
    const mode = (typeof encMode === "number") ? encMode : ENC_MODE_CLASSIC;
    const t = validateTitle(title);
    await refreshOnchain();
    let ownerKey;
    if (mode === ENC_MODE_CLASSIC) {
      await ensureClassicKey();
      if (!state.classicOnchainPubKey) throw coded("NOT_REGISTERED", "Register your Classic key before sealing.");
      if (ethers.hexlify(state.classicEncPublicKey).toLowerCase() !== state.classicOnchainPubKey) {
        throw coded("KEY_MISMATCH", "The Classic key on this device is not the one registered for your account. Import the registered key, or register this one.");
      }
      ownerKey = state.classicEncPublicKey;
    } else if (mode === ENC_MODE_PQC) {
      await ensurePqcKey();
      if (!state.pqcOnchainPubKeyHash) throw coded("NOT_REGISTERED", "Register your post-quantum key before sealing.");
      if (ethers.keccak256(state.pqcPubKeyBytes).toLowerCase() !== state.pqcOnchainPubKeyHash.toLowerCase()) {
        throw coded("KEY_MISMATCH", "The post-quantum key on this device is not the one registered for your account. Import the registered key, or register this one.");
      }
      ownerKey = state.pqcPubKeyBytes;
    } else {
      throw new Error("Unknown encryption mode.");
    }
    const enc = await encryptMetadata(plaintextUtf8, ownerKey, { enableViewKey, viewKeyText, encMode: mode });
    const fee = await getMintFee(enc.plaintextBytes);
    const r = await _tx("Seal capsule", c => c.mint(t, enc.metaCipher, enc.ownerEncDEK, enc.dekHash, enc.viewWrap, mode, { value: fee }));
    let tokenId = null;
    for (const log of r.receipt.logs || []) {
      try {
        const parsed = state.contract.interface.parseLog(log);
        if (parsed && parsed.name === "Minted") { tokenId = Number(parsed.args.tokenId); break; }
      } catch (_) {}
    }
    if (tokenId != null && enableViewKey) saveViewKey(tokenId, viewKeyText);
    return { tokenId, txHash: r.hash, feeWei: fee, plaintextBytes: enc.plaintextBytes };
  }

  async function setListing(tokenId, open, priceWei) {
    return _tx(open ? "List capsule" : "Unlist capsule", c => c.setListing(tokenId, open, open ? priceWei : 0n));
  }

  async function setTitle(tokenId, newTitle) {
    const t = validateTitle(newTitle);
    return _tx("Rename capsule", c => c.setTitle(tokenId, t));
  }

  async function getEraseState(tokenId) {
    const c = await getReadContract();
    const [active, field, nextWord] = await c.getEraseState(tokenId);
    return { active: !!active, field: Number(field), nextWord: Number(nextWord) };
  }

  // Storage words a capsule's data occupies (what a full erase clears).
  function eraseWordsFor(cipherLen, encMode) {
    const env = encMode === ENC_MODE_PQC ? PQC_OWNER_ENVELOPE_BYTES : OWNER_ENVELOPE_BYTES_CLASSIC;
    return Math.ceil(cipherLen / 32) + Math.ceil(env / 32) + Math.ceil(VIEW_WRAP_BYTES / 32) + 3;
  }

  async function eraseTokenData(tokenId, maxWords) {
    const mw = maxWords == null ? 600 : Number(maxWords);
    if (!Number.isFinite(mw) || mw <= 0) throw coded("BAD_MAXWORDS", "Choose how many storage words to clear per step.");
    return _tx("Erase capsule data", c => c.eraseTokenData(tokenId, mw));
  }

  async function burn(tokenId) {
    return _tx("Burn capsule", c => c.burn(tokenId));
  }

  // ---------------------------------------------------------------------------------------------
  // Offers, deliveries and purchases
  // ---------------------------------------------------------------------------------------------
  async function getOffer(tokenId, buyerAddr) {
    const c = await getReadContract();
    const [amountWei, expiry, buyerKeyRef] = await c.getOffer(tokenId, buyerAddr);
    return { amountWei: BigInt(amountWei), expiry: Number(expiry), buyerKeyRef: String(buyerKeyRef) };
  }

  async function getSaleNonce(tokenId, blockTag) {
    if (!(await isV11())) return 0;
    const c = await getReadContract();
    return Number(await c.saleNonce(tokenId, _ov(blockTag)));
  }

  // v1.1: (seller, deliveredAt, nonce, deliveryHash, ownerEncDEK, viewWrap); v1.0 has no nonce or hash.
  async function getDelivery(tokenId, buyerAddr, blockTag) {
    const ov = _ov(blockTag);
    let seller, deliveredAt, nonce = 0, deliveryHash = null, env, vw;
    if (await isV11()) {
      const c = await getReadContract();
      [seller, deliveredAt, nonce, deliveryHash, env, vw] = await c.getDelivery(tokenId, buyerAddr, ov);
    } else {
      [seller, deliveredAt, env, vw] = await _legacyContract(await ensureReadProvider()).getDelivery(tokenId, buyerAddr, ov);
    }
    const envBytes = ethers.getBytes(env);
    const vwBytes = ethers.getBytes(vw);
    return {
      seller: String(seller), deliveredAt: Number(deliveredAt), nonce: Number(nonce),
      deliveryHash: deliveryHash ? String(deliveryHash) : null,
      ownerEncDEKBytes: envBytes, viewWrapBytes: vwBytes,
      // identifies the delivered bytes on both versions (v1.0 has no delivery hash)
      fingerprint: ethers.keccak256(ethers.concat([envBytes, vwBytes]))
    };
  }

  function _deliveryState(d, nonce, owner) {
    if (!d || !d.deliveredAt) return "none";
    if (owner && d.seller && owner.toLowerCase() !== d.seller.toLowerCase()) return "stale";
    if (d.deliveryHash && d.nonce !== nonce) return "stale";
    return "current";
  }

  // Offers on one capsule (seller's view).
  async function getOffersForToken(tokenId) {
    const c = await getReadContract();
    const n = Number(await c.offerCount(tokenId));
    const buyers = await Promise.all(Array.from({ length: n }, (_, i) => c.offerBuyerAt(tokenId, i)));
    const [offers, dels, nonce, owner] = await Promise.all([
      Promise.all(buyers.map(b => getOffer(tokenId, b))),
      Promise.all(buyers.map(b => getDelivery(tokenId, b))),
      getSaleNonce(tokenId),
      c.ownerOf(tokenId).catch(() => null)
    ]);
    return buyers.map((b, i) => Object.assign({ tokenId: Number(tokenId), buyer: String(b) }, offers[i], {
      delivery: dels[i], deliveryState: _deliveryState(dels[i], nonce, owner ? String(owner) : null)
    }));
  }

  // Offers made by one account (buyer's view).
  async function getOffersForBuyer(buyerAddr) {
    const c = await getReadContract();
    const buyer = buyerAddr || state.address;
    const n = Number(await c.buyerOfferCount(buyer));
    const ids = (await Promise.all(Array.from({ length: n }, (_, i) => c.buyerOfferTokenAt(buyer, i)))).map(Number);
    return await Promise.all(ids.map(async (tid) => {
      const [offer, del, nonce, capsule] = await Promise.all([getOffer(tid, buyer), getDelivery(tid, buyer), getSaleNonce(tid), getCapsule(tid)]);
      return Object.assign({ tokenId: tid, buyer }, offer, {
        delivery: del, deliveryState: _deliveryState(del, nonce, capsule ? capsule.owner : null), capsule
      });
    }));
  }

  async function createOffer(tokenId, expirySec, valueWei) {
    await ensureWritable();
    await ensureTosAccepted("Making an offer");
    return _tx("Make offer", c => c.createOffer(tokenId, expirySec, { value: valueWei }));
  }

  async function cancelOffer(tokenId) {
    return _tx("Cancel offer", c => c.cancelOffer(tokenId));
  }

  async function refundExpiredOffer(tokenId, buyerAddr) {
    const buyer = buyerAddr || state.address;
    return _tx("Reclaim escrow", c => c.refundExpiredOffer(tokenId, buyer));
  }

  // Seller: re-wrap the capsule key to the buyer's registered key and post it.
  // viewKeyMode: "none" (default), "keep" (the capsule's current view key) or "new" (newViewKeyText).
  async function deliverOffer({ tokenId, buyerAddr, viewKeyMode = "none", newViewKeyText }) {
    await ensureWritable();
    await ensureTosAccepted("Delivering a key");
    const bundle = await getTokenBundle(tokenId);
    if (bundle.eraseActive) throw coded("ERASE_IN_PROGRESS", "This capsule's data is being erased, so it cannot be delivered.");
    if (bundle.owner.toLowerCase() !== state.address.toLowerCase()) throw coded("NOT_OWNER", "Only the owner can deliver.");
    const dek = await decryptDEKAsOwner(bundle.ownerEncDEKBytes, bundle.encMode);
    verifyDekHash(dek, bundle.dekHash);
    const offer = await getOffer(tokenId, buyerAddr);
    if (!offer.expiry) throw coded("NO_OFFER", "This buyer has no offer on this capsule.");
    if (offer.expiry < await chainNowSec()) throw coded("EXPIRED", "This offer has expired.");
    if (!offer.buyerKeyRef || offer.buyerKeyRef === ZERO32) throw coded("NO_BUYER_KEYREF", "The offer has no buyer key.");
    let env;
    if (bundle.encMode === ENC_MODE_CLASSIC) {
      env = sodium.crypto_box_seal(dek, ethers.getBytes(offer.buyerKeyRef));
    } else {
      const pk = await getOnchainPqcPubKey(buyerAddr);
      if (pk.length !== PQC_PUBKEY_BYTES) throw coded("NO_BUYER_PQC_PUBKEY", "The buyer has no post-quantum key registered.");
      if (ethers.keccak256(pk).toLowerCase() !== offer.buyerKeyRef.toLowerCase()) throw coded("BUYER_KEY_CHANGED", ERROR_HINTS["BUYER_KEY_CHANGED()"]);
      env = await _wrapDekPqc(dek, pk);
    }
    let vw = new Uint8Array([]);
    if (viewKeyMode === "keep") vw = bundle.viewWrapBytes;
    else if (viewKeyMode === "new") {
      if (!newViewKeyText || String(newViewKeyText).length < 16) throw coded("BAD_VIEW_KEY", "The view key must be at least 16 characters.");
      vw = _wrapViewKey(dek, newViewKeyText);
    }
    return _tx("Deliver key", c => c.deliverOffer(tokenId, buyerAddr, env, vw));
  }

  async function revokeDelivery(tokenId, buyerAddr) {
    return _tx("Revoke delivery", c => c.revokeDelivery(tokenId, buyerAddr));
  }

  /**
   * v1.1 delivery hash, computed from the delivery bytes the buyer verified:
   * keccak256(abi.encode(keccak256("CIPNFT.delivery.v1"), chainId, contract, tokenId, buyer, seller,
   *                      nonce, keccak256(ownerEncDEK), keccak256(viewWrap)))
   */
  function computeDeliveryHash({ chainId, contractAddress, tokenId, buyer, seller, nonce, ownerEncDEKBytes, viewWrapBytes }) {
    const enc = ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "uint256", "address", "uint256", "address", "address", "uint32", "bytes32", "bytes32"],
      [ethers.id(DELIVERY_TAG), BigInt(chainId), contractAddress, BigInt(tokenId), buyer, seller, Number(nonce),
        ethers.keccak256(ownerEncDEKBytes), ethers.keccak256(viewWrapBytes)]
    );
    return ethers.keccak256(enc);
  }

  const VERIFY_REASONS = {
    NO_OFFER: "You have no offer on this capsule.",
    EXPIRED: "Your offer has expired. Reclaim the escrow instead.",
    NOT_DELIVERED: "The seller has not delivered the key yet.",
    SELLER_NOT_OWNER: "The seller no longer owns this capsule. Cancel the offer to get your escrow back.",
    ERASE_IN_PROGRESS: "The seller is erasing this capsule's data. Cancel the offer to get your escrow back.",
    STALE_DELIVERY: "This delivery is out of date: the capsule changed after it was made. Ask the seller to deliver again.",
    DECRYPT_FAILED: "The delivered key does not open with your encryption key. Do not pay; ask the seller to deliver again or cancel the offer.",
    HASH_MISMATCH: "The delivered key is not this capsule's key. Do not pay; cancel the offer or ask the seller to deliver again.",
    META_DECRYPT_FAILED: "The delivered key does not decrypt the capsule. Do not pay.",
    DELIVERY_HASH_MISMATCH: "The delivery record does not match the delivered bytes. Do not pay.",
    DELIVERY_CHANGED: "The delivery changed after you checked it. Check it again before paying."
  };

  /**
   * Buyer: check a delivery before paying. Every read is pinned to one block, so the bytes checked
   * are exactly the bytes the returned deliveryHash commits to. With withPlaintext the decrypted
   * content is returned for the buyer to inspect.
   */
  async function verifyDeliveryForBuyer(tokenId, buyerAddr, opts = {}) {
    const fail = (reason) => ({ ok: false, reason, message: VERIFY_REASONS[reason] || reason });
    const v11 = await isV11();
    const p = await ensureReadProvider();
    const tag = opts.blockTag != null ? opts.blockTag : await p.getBlockNumber();
    const [block, offerRaw] = await Promise.all([p.getBlock(tag), (await getReadContract()).getOffer(tokenId, buyerAddr, _ov(tag))]);
    const expiry = Number(offerRaw[1]);
    if (!expiry) return fail("NO_OFFER");
    if (block && Number(block.timestamp) > expiry) return fail("EXPIRED");
    const [bundle, del] = await Promise.all([getTokenBundle(tokenId, tag), getDelivery(tokenId, buyerAddr, tag)]);
    if (!del.deliveredAt) return fail("NOT_DELIVERED");
    if (bundle.owner.toLowerCase() !== del.seller.toLowerCase()) return fail("SELLER_NOT_OWNER");
    if (v11) {
      if (bundle.eraseActive) return fail("ERASE_IN_PROGRESS");
      if (del.nonce !== await getSaleNonce(tokenId, tag)) return fail("STALE_DELIVERY");
    }
    let dek;
    try { dek = await decryptDEKAsOwner(del.ownerEncDEKBytes, bundle.encMode); } catch (e) {
      if (e && e.code === "NO_LOCAL_KEY") throw e;
      return fail("DECRYPT_FAILED");
    }
    try { verifyDekHash(dek, bundle.dekHash); } catch (_) { return fail("HASH_MISMATCH"); }
    let plaintext;
    try { plaintext = decryptMetaCipher(bundle.metaCipherBytes, dek); } catch (_) { return fail("META_DECRYPT_FAILED"); }
    let deliveryHash = null;
    if (v11) {
      deliveryHash = computeDeliveryHash({
        chainId: contractChainId(), contractAddress: state.contractAddress, tokenId, buyer: buyerAddr,
        seller: del.seller, nonce: del.nonce, ownerEncDEKBytes: del.ownerEncDEKBytes, viewWrapBytes: del.viewWrapBytes
      });
      if (!del.deliveryHash || deliveryHash.toLowerCase() !== del.deliveryHash.toLowerCase()) return fail("DELIVERY_HASH_MISMATCH");
    }
    const out = {
      ok: true, deliveryHash, fingerprint: del.fingerprint, blockTag: tag, seller: del.seller,
      amountWei: BigInt(offerRaw[0]), expiry, title: bundle.title, encMode: bundle.encMode,
      viewWrapSet: del.viewWrapBytes.length > 0, plaintextBytes: utf8Len(plaintext)
    };
    if (opts.withPlaintext) out.plaintext = plaintext;
    return out;
  }

  // Buyer: verify the delivery again and pay. expected (optional) is the deliveryHash (v1.1) or
  // fingerprint (v1.0) the buyer inspected; payment stops if the delivery changed since then.
  async function finalizeOffer(tokenId, expected) {
    await ensureWritable();
    const chk = await verifyDeliveryForBuyer(tokenId, state.address);
    if (!chk.ok) throw coded(chk.reason, chk.message);
    const v11 = await isV11();
    if (expected) {
      const now = String(v11 ? chk.deliveryHash : chk.fingerprint).toLowerCase();
      if (now !== String(expected).toLowerCase()) throw coded("DELIVERY_CHANGED", VERIFY_REASONS.DELIVERY_CHANGED);
    }
    if (v11) return _tx("Complete purchase", c => c.finalizeOffer(tokenId, chk.deliveryHash));
    return _tx("Complete purchase", () => _legacyContract(state.signer).finalizeOffer(tokenId));
  }

  // ---------------------------------------------------------------------------------------------
  // Credited payouts (v1.1)
  // ---------------------------------------------------------------------------------------------
  async function getPendingPayments(addr) {
    if (!(await isV11())) return 0n;
    const who = addr || state.address;
    if (!who) return 0n;
    const c = await getReadContract();
    return BigInt(await c.pendingPayments(who));
  }

  async function withdrawPayments(to) {
    if (!(await isV11())) throw coded("NOT_SUPPORTED", "This contract version has no credited payouts.");
    let dest;
    try { dest = ethers.getAddress(String(to || state.address).trim()); } catch (_) { throw coded("BAD_ADDRESS", "Enter a valid 0x address."); }
    return _tx("Withdraw credited funds", c => c.withdrawPayments(dest));
  }

  // ---------------------------------------------------------------------------------------------
  // Public API
  // ---------------------------------------------------------------------------------------------
  window.CIPNFT = {
    ABI, state, hooks,
    ENC_MODE_CLASSIC, ENC_MODE_PQC, PQC_PUBKEY_BYTES, PQC_OWNER_ENVELOPE_BYTES, OWNER_ENVELOPE_BYTES_CLASSIC,
    VIEW_WRAP_BYTES, MAX_PLAINTEXT, MAX_TITLE_BYTES, MAX_TITLE_WORDS,

    // config and formatting
    nativeSymbol, chainName, expectedChainId, contractChainId, explorerUrl, contractChoices, selectContract,
    shortAddr, shortHash, formatAmount, parseAmount, utf8Len, checkTitle, validateTitle, downloadText,
    nowSec, chainNowSec, fmtErr, revertName, isUserRejected,

    // wallet and chain
    init, bootstrap, ensureReadProvider, getReadContract, refreshOnchain, getContractVersion, isV11,
    listWallets, hasWallet, walletDeepLinks, connectWallet, autoConnectIfAuthorized, disconnect,
    isWrongChain, switchToExpectedChain, ensureWritable,

    // terms
    getTosText, acceptCurrentTos, ensureTosAccepted,

    // keys
    keyStatus, setPreferredEncMode,
    deriveKeyFromSignature, importSeed, clearSeed, registerPubKey, getMyOnchainPubKey, ensureClassicKey,
    generatePqcKey, derivePqcKeyFromSignature, importPqcSeed, clearPqcSeed, registerPqcPubKey, getMyOnchainPqcPubKey, ensurePqcKey,
    randomViewKeyText, viewKeyToSymmetricKey, saveViewKey, loadViewKey,

    // cryptography
    encryptMetadata, decryptDEKAsOwner, decryptDEKWithViewKey, verifyDekHash, decryptMetaCipher,

    // capsules
    getMintFee, mintEncrypted, getTokenCard, getCapsule, getTokenBundle, getListedLatest,
    getOwnedTokenIds, getOwnedCapsules, setListing, setTitle, getEraseState, eraseWordsFor, eraseTokenData, burn,

    // sales
    getOffer, getSaleNonce, getDelivery, getOffersForToken, getOffersForBuyer, createOffer, cancelOffer,
    refundExpiredOffer, deliverOffer, revokeDelivery, computeDeliveryHash, verifyDeliveryForBuyer, finalizeOffer,
    getPendingPayments, withdrawPayments
  };
})();
