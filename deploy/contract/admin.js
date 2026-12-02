/* CIPNFT contract administration: deploy v1.1, set fees, wind down an earlier contract and
 * publish Terms versions. Runs in the browser with the connected wallet; no key leaves it. */
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const CFG = window.CIPNFT_CONFIG || {};
  const CHAIN_ID = Number(CFG.EXPECTED_CHAIN_ID || 29);
  const CHAIN_NAME = String(CFG.CHAIN_NAME || "GenesisL1");
  const SYMBOL = String(CFG.NATIVE_SYMBOL || "L1");
  const EXPLORER = String(CFG.EXPLORER_URL || "").replace(/\/+$/, "");
  const ARTIFACT_URL = "./CryptonftEncryptedListingNFT.json";
  const DEFAULT_RULES = { maxDays: 7, minOfferWei: 10n ** 18n };   // set by the v1.1 constructor

  // Functions shared by v1.0 and v1.1 that this page uses.
  const ADMIN_ABI = [
    "function admin() view returns (address)",
    "function VERSION() view returns (string)",
    "function tosVersionCurrent() view returns (uint256)",
    "function tosText(uint256 version) view returns (string)",
    "function tosHash(uint256 version) view returns (bytes32)",
    "function flatMintFeeWei() view returns (uint256)",
    "function perByteFeeWei() view returns (uint256)",
    "function maxOfferDurationSec() view returns (uint64)",
    "function minOfferPriceWei() view returns (uint256)",
    "function accumulatedFees() view returns (uint256)",
    "function ownerOf(uint256 tokenId) view returns (address)",
    "function offerCount(uint256 tokenId) view returns (uint256)",
    "function offerBuyerAt(uint256 tokenId, uint256 index) view returns (address)",
    "function getOffer(uint256 tokenId, address buyer) view returns (uint256 amountWei, uint64 expiry, bytes32 buyerKeyRef)",
    "function setFees(uint256 perByteFeeWei_, uint256 flatMintFeeWei_)",
    "function setOfferRules(uint64 maxOfferDurationSec_, uint256 minOfferPriceWei_)",
    "function addTosVersion(string tosText_)",
    "function withdrawFees(address to, uint256 amountWei)",
    "function refundExpiredOffer(uint256 tokenId, address buyer)"
  ];

  let art = null;
  let readProvider = null;
  let provider = null, signer = null, account = null;
  let lastDeployment = null;
  let windState = null;

  // ------------------------------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------------------------------
  function el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null) continue;
      if (k === "text") e.textContent = v; else e.setAttribute(k, v);
    }
    for (const c of children.flat()) if (c != null) e.append(c);
    return e;
  }

  function log(list, text, tone) {
    const li = el("li", { text });
    if (tone) li.dataset.tone = tone;
    list.append(li);
    return li;
  }

  function txLink(hash) {
    return EXPLORER ? `${EXPLORER}/tx/${hash}` : hash;
  }

  function amount(wei) {
    return `${ethers.formatEther(wei)} ${SYMBOL}`;
  }

  function parseL1(input, label) {
    const v = String(input.value || "").trim();
    if (!/^\d+(\.\d{1,18})?$/.test(v)) throw new Error(`${label}: enter an amount such as 0, 1 or 0.001.`);
    return ethers.parseEther(v);
  }

  function errText(e) {
    if (!e) return "Unknown error.";
    if (e.code === "ACTION_REJECTED" || e.code === 4001 || (e.info && e.info.error && e.info.error.code === 4001)) return "Rejected in the wallet.";
    const data = e.data || (e.info && e.info.error && e.info.error.data) || (e.error && e.error.data);
    if (art && typeof data === "string" && data.length >= 10) {
      try { const p = new ethers.Interface(art.abi).parseError(data); if (p) return `The contract refused: ${p.name}.`; } catch (_) {}
    }
    return e.shortMessage || e.reason || e.message || String(e);
  }

  function termsInfo(text, infoEl) {
    const bytes = ethers.toUtf8Bytes(text);
    infoEl.textContent = text.length ? `${bytes.length.toLocaleString("en-US")} bytes, keccak256 ${ethers.keccak256(bytes)}` : "Empty.";
  }

  function getReadProvider() {
    if (provider) return provider;
    if (!readProvider) {
      if (!CFG.RPC_URL) throw new Error("RPC_URL is missing in config.js.");
      readProvider = new ethers.JsonRpcProvider(CFG.RPC_URL, CHAIN_ID, { staticNetwork: true });
    }
    return readProvider;
  }

  function contractAt(address, runner) {
    return new ethers.Contract(ethers.getAddress(address.trim()), ADMIN_ABI, runner || getReadProvider());
  }

  async function send(list, label, fn) {
    const line = log(list, `${label}: confirm in your wallet…`);
    try {
      const tx = await fn();
      line.textContent = `${label}: sent ${tx.hash}, waiting for confirmation…`;
      const r = await tx.wait();
      if (!r || r.status !== 1) throw new Error("The transaction failed.");
      line.textContent = `${label}: confirmed in block ${r.blockNumber}. ${txLink(tx.hash)}`;
      line.dataset.tone = "ok";
      return r;
    } catch (e) {
      line.textContent = `${label}: ${errText(e)}`;
      line.dataset.tone = "bad";
      throw e;
    }
  }

  // ------------------------------------------------------------------------------------------
  // Wallet
  // ------------------------------------------------------------------------------------------
  async function connect() {
    if (!window.ethereum) throw new Error("No browser wallet found. Install MetaMask or Rabby, or open this page in your wallet's browser.");
    const bp = new ethers.BrowserProvider(window.ethereum);
    await bp.send("eth_requestAccounts", []);
    let chain = Number(await bp.send("eth_chainId", []));
    if (chain !== CHAIN_ID) {
      try {
        await bp.send("wallet_switchEthereumChain", [{ chainId: "0x" + CHAIN_ID.toString(16) }]);
      } catch (_) {
        throw new Error(`Switch your wallet to ${CHAIN_NAME} (chain ${CHAIN_ID}) and connect again.`);
      }
      chain = Number(await bp.send("eth_chainId", []));
      if (chain !== CHAIN_ID) throw new Error(`Switch your wallet to ${CHAIN_NAME} (chain ${CHAIN_ID}) and connect again.`);
    }
    provider = new ethers.BrowserProvider(window.ethereum, CHAIN_ID);
    signer = await provider.getSigner();
    account = await signer.getAddress();
    const bal = await provider.getBalance(account);
    $("#wallet-status").textContent = `Connected: ${account} on ${CHAIN_NAME} (chain ${CHAIN_ID}). Balance ${amount(bal)}.`;
    if (!$("#fees-to").value) $("#fees-to").value = account;
    updateDeployButton();
  }

  // ------------------------------------------------------------------------------------------
  // Deploy
  // ------------------------------------------------------------------------------------------
  async function loadArtifact() {
    const r = await fetch(ARTIFACT_URL, { cache: "no-store" });
    if (!r.ok) throw new Error(`Could not load ${ARTIFACT_URL} (${r.status}).`);
    art = await r.json();
    const codeHash = ethers.keccak256(art.deployedBytecode);
    if (codeHash !== art.deployedBytecodeKeccak) throw new Error("The artifact's bytecode does not match its recorded hash.");
    const s = art.compiler.settings;
    const facts = $("#artifact-facts");
    facts.replaceChildren(
      el("dt", { text: "Contract" }), el("dd", { text: `${art.contractName} ${art.version}` }),
      el("dt", { text: "Compiler" }), el("dd", { text: `solc ${art.compiler.version}, optimizer ${s.optimizer && s.optimizer.enabled ? "on, " + s.optimizer.runs + " runs" : "off"}, EVM ${s.evmVersion}` }),
      el("dt", { text: "Runtime size" }), el("dd", { text: `${art.runtimeBytes.toLocaleString("en-US")} bytes` }),
      el("dt", { text: "Runtime code hash" }), el("dd", { class: "mono", text: art.deployedBytecodeKeccak }),
      el("dt", { text: "Source SHA-256" }), el("dd", { class: "mono", text: art.sourceSha256 }));
  }

  function updateDeployButton() {
    $("#deploy").disabled = !(art && account && $("#reviewed").checked && $("#terms").value.length > 0);
  }

  async function loadTermsFrom(address) {
    const c = contractAt(address);
    const v = await c.tosVersionCurrent();
    const text = await c.tosText(v);
    const hash = await c.tosHash(v);
    if (ethers.keccak256(ethers.toUtf8Bytes(text)) !== hash) throw new Error("The Terms text does not match its on-chain hash.");
    $("#terms").value = text;
    termsInfo(text, $("#terms-info"));
    $("#terms-info").textContent += ` (version ${v} of ${ethers.getAddress(address.trim())})`;
    updateDeployButton();
  }

  async function copyParams(address) {
    const c = contractAt(address);
    const [flat, perByte, maxDur, minOffer] = await Promise.all([c.flatMintFeeWei(), c.perByteFeeWei(), c.maxOfferDurationSec(), c.minOfferPriceWei()]);
    $("#flat-fee").value = ethers.formatEther(flat);
    $("#byte-fee").value = ethers.formatEther(perByte);
    $("#max-days").value = String(Number(maxDur) / 86400);
    $("#min-offer").value = ethers.formatEther(minOffer);
  }

  async function deploy() {
    const list = $("#deploy-log");
    list.replaceChildren();
    $("#deploy-result").hidden = true;
    const name = $("#name").value.trim(), symbol = $("#symbol").value.trim(), terms = $("#terms").value;
    if (!name || !symbol) throw new Error("Enter a collection name and symbol.");
    if (!terms) throw new Error("Enter the initial Terms.");
    const flat = parseL1($("#flat-fee"), "Flat sealing fee");
    const perByte = parseL1($("#byte-fee"), "Fee per content byte");
    const minOffer = parseL1($("#min-offer"), "Smallest offer");
    const days = Number($("#max-days").value);
    if (!Number.isInteger(days) || days < 1 || days > 365) throw new Error("Longest offer: enter a whole number of days from 1 to 365.");
    const maxDur = BigInt(days * 86400);

    const factory = new ethers.ContractFactory(art.abi, art.bytecode, signer);
    const line = log(list, "Deploy: confirm in your wallet…");
    let contract, address, receipt;
    try {
      contract = await factory.deploy(name, symbol, terms);
      const tx = contract.deploymentTransaction();
      line.textContent = `Deploy: sent ${tx.hash}, waiting for confirmation…`;
      receipt = await tx.wait();
      if (!receipt || receipt.status !== 1) throw new Error("The deployment failed.");
      address = await contract.getAddress();
      line.textContent = `Deployed at ${address} in block ${receipt.blockNumber}. ${txLink(tx.hash)}`;
      line.dataset.tone = "ok";
    } catch (e) {
      line.textContent = `Deploy: ${errText(e)}`;
      line.dataset.tone = "bad";
      throw e;
    }

    const code = await provider.getCode(address);
    if (code.toLowerCase() !== art.deployedBytecode.toLowerCase()) {
      log(list, "The deployed code differs from the artifact. Do not use this contract.", "bad");
      throw new Error("Deployed code mismatch.");
    }
    log(list, `Deployed code matches the artifact (keccak256 ${art.deployedBytecodeKeccak}).`, "ok");

    const c = contractAt(address, signer);
    if (flat !== 0n || perByte !== 0n) await send(list, "Set fees", () => c.setFees(perByte, flat));
    if (maxDur !== BigInt(DEFAULT_RULES.maxDays * 86400) || minOffer !== DEFAULT_RULES.minOfferWei) {
      await send(list, "Set offer rules", () => c.setOfferRules(maxDur, minOffer));
    }

    const r = contractAt(address, provider);
    const [version, admin, tosV, tosH, f1, f2, d, m] = await Promise.all([
      r.VERSION(), r.admin(), r.tosVersionCurrent(), r.tosHash(1), r.flatMintFeeWei(), r.perByteFeeWei(), r.maxOfferDurationSec(), r.minOfferPriceWei()]);
    const termsHash = ethers.keccak256(ethers.toUtf8Bytes(terms));
    const checks = [
      [version === art.version, `VERSION() is ${version}`],
      [admin === account, `admin() is ${admin}`],
      [tosV === 1n && tosH === termsHash, `Terms version 1 has hash ${tosH}`],
      [f1 === flat && f2 === perByte, `Fees: ${amount(f1)} flat, ${amount(f2)} per content byte`],
      [d === maxDur && m === minOffer, `Offers: up to ${Number(d) / 86400} days, at least ${amount(m)}`]
    ];
    for (const [ok, text] of checks) log(list, (ok ? "Checked: " : "Mismatch: ") + text, ok ? "ok" : "bad");
    if (checks.some(([ok]) => !ok)) throw new Error("A check failed; see above.");

    const block = await provider.getBlock(receipt.blockNumber);
    // The contract the site uses now becomes an earlier contract, followed by any it already lists.
    const previous = [];
    const addPrevious = (a, label) => {
      if (!a || !ethers.isAddress(a) || a.toLowerCase() === address.toLowerCase()) return;
      if (previous.some(x => x.address.toLowerCase() === a.toLowerCase())) return;
      previous.push({ address: ethers.getAddress(a), label });
    };
    addPrevious(CFG.CONTRACT_ADDRESS, CFG.CONTRACT_LABEL || "v1.0 (first deployment)");
    for (const p of (Array.isArray(CFG.PREVIOUS_CONTRACTS) ? CFG.PREVIOUS_CONTRACTS : [])) addPrevious(p && p.address, (p && p.label) || "Earlier contract");
    $("#config-snippet").textContent =
      `  CONTRACT_ADDRESS: "${address}",\n  CONTRACT_LABEL: "v${art.version.replace(/\.0$/, "")}",\n` +
      `  PREVIOUS_CONTRACTS: [\n${previous.map(p => `    { address: "${p.address}", label: "${p.label}" }`).join(",\n")}\n  ],\n` +
      `  DEPLOYMENT_BLOCK: ${receipt.blockNumber},`;
    lastDeployment = {
      network: CHAIN_NAME, chainId: CHAIN_ID, address, transaction: receipt.hash, block: receipt.blockNumber,
      time: new Date(Number(block.timestamp) * 1000).toISOString(), deployer: account,
      contract: art.contractName, version, compiler: art.compiler, runtimeCodeKeccak: art.deployedBytecodeKeccak,
      sourceSha256: art.sourceSha256, name, symbol, constructorArgs: factory.interface.encodeDeploy([name, symbol, terms]),
      terms: { version: 1, bytes: ethers.toUtf8Bytes(terms).length, keccak256: termsHash },
      fees: { flatWei: f1.toString(), perByteWei: f2.toString() },
      offerRules: { maxDurationSec: Number(d), minOfferWei: m.toString() },
      previousContracts: previous
    };
    $("#deploy-result").hidden = false;
    log(list, "Done. Download the deployment record, then verify the source on the explorer (deploy/README.md).", "ok");
  }

  // ------------------------------------------------------------------------------------------
  // Wind down
  // ------------------------------------------------------------------------------------------
  async function scan(clear = true) {
    const list = $("#wind-log");
    if (clear) list.replaceChildren();
    const address = ethers.getAddress($("#wind-address").value.trim());
    const p = getReadProvider();
    const c = contractAt(address, p);
    const line = log(list, "Reading the contract…");
    const [admin, fees, balance, latest] = await Promise.all([c.admin(), c.accumulatedFees(), p.getBalance(address), p.getBlock("latest")]);
    const now = BigInt(latest.timestamp);
    const offers = [];
    let id = 1, misses = 0, lastSeen = 0;
    while (misses < 20 && id < 100000) {
      const ids = Array.from({ length: 10 }, (_, i) => id + i);
      const rows = await Promise.all(ids.map(async (t) => {
        const [exists, n] = await Promise.all([c.ownerOf(t).then(() => true, () => false), c.offerCount(t)]);
        return { t, exists, n: Number(n) };
      }));
      for (const r of rows) {
        if (!r.exists && r.n === 0) misses++; else { misses = 0; lastSeen = r.t; }
        for (let i = 0; i < r.n; i++) {
          const buyer = await c.offerBuyerAt(r.t, i);
          const o = await c.getOffer(r.t, buyer);
          offers.push({ tokenId: r.t, buyer, amountWei: o.amountWei, expiry: o.expiry, expired: now > o.expiry });
        }
      }
      id += 10;
      line.textContent = `Reading the contract… token ${id - 1}`;
    }
    const escrow = offers.reduce((s, o) => s + o.amountWei, 0n);
    line.textContent = lastSeen ? `Read capsules 1 to ${lastSeen} (stopped after 20 ids with no capsule).` : "No capsules found.";
    line.dataset.tone = "ok";
    windState = { address, admin, fees, balance, offers };
    $("#wind-facts").replaceChildren(
      el("dt", { text: "Admin" }), el("dd", { class: "mono", text: admin }),
      el("dt", { text: "Balance" }), el("dd", { text: amount(balance) }),
      el("dt", { text: "Collected fees" }), el("dd", { text: amount(fees) }),
      el("dt", { text: "Open offers" }), el("dd", { text: `${offers.length}, holding ${amount(escrow)} (${offers.filter(o => o.expired).length} expired)` }),
      el("dt", { text: "Unaccounted" }), el("dd", { text: `${amount(balance - fees - escrow)} (credited payouts on v1.1, or coins sent directly)` }));
    $("#wind-offers").replaceChildren(offers.length ? el("table", { class: "offers" },
      el("thead", null, el("tr", null, ["Capsule", "Buyer", "Escrow", "Expiry", "State"].map(t => el("th", { scope: "col", text: t })))),
      el("tbody", null, offers.map(o => el("tr", null,
        el("td", { text: `#${o.tokenId}` }), el("td", { class: "mono", text: o.buyer }), el("td", { text: amount(o.amountWei) }),
        el("td", { text: new Date(Number(o.expiry) * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" }),
        el("td", { text: o.expired ? "Expired: refundable" : "Active" })))))
      : el("p", { class: "hint", text: "No open offers." }));
    $("#wind-actions").hidden = false;
    $("#refund").disabled = !offers.some(o => o.expired);
    $("#withdraw").disabled = fees === 0n;
  }

  async function refundExpired() {
    if (!signer) throw new Error("Connect a wallet first.");
    const list = $("#wind-log");
    const c = contractAt(windState.address, signer);
    for (const o of windState.offers.filter(x => x.expired)) {
      await send(list, `Refund ${amount(o.amountWei)} to ${o.buyer} (capsule #${o.tokenId})`, () => c.refundExpiredOffer(o.tokenId, o.buyer));
    }
    await scan(false);
  }

  async function withdrawFees() {
    if (!signer) throw new Error("Connect a wallet first.");
    if (account !== windState.admin) throw new Error(`Only the admin (${windState.admin}) can withdraw fees.`);
    const to = ethers.getAddress($("#fees-to").value.trim());
    const c = contractAt(windState.address, signer);
    await send($("#wind-log"), `Withdraw ${amount(windState.fees)} to ${to}`, () => c.withdrawFees(to, windState.fees));
    await scan(false);
  }

  // ------------------------------------------------------------------------------------------
  // Terms
  // ------------------------------------------------------------------------------------------
  async function publishTerms() {
    if (!signer) throw new Error("Connect a wallet first.");
    const text = $("#tos-text").value;
    if (!text) throw new Error("Enter the new Terms text.");
    const c = contractAt($("#tos-address").value, signer);
    const admin = await c.admin();
    if (admin !== account) throw new Error(`Only the admin (${admin}) can publish Terms.`);
    const list = $("#tos-log");
    await send(list, "Publish Terms", () => c.addTosVersion(text));
    const v = await contractAt($("#tos-address").value).tosVersionCurrent();
    log(list, `The contract's current Terms version is now ${v}.`, "ok");
  }

  // ------------------------------------------------------------------------------------------
  // Wiring
  // ------------------------------------------------------------------------------------------
  function guard(btn, fn, logSel) {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try { await fn(); }
      catch (e) { if (logSel) { const list = $(logSel); if (!list.lastElementChild || list.lastElementChild.dataset.tone !== "bad") log(list, errText(e), "bad"); } else alertLine(errText(e)); }
      finally { btn.disabled = false; updateDeployButton(); }
    });
  }

  function alertLine(text) {
    $("#wallet-status").textContent = text;
  }

  // Before the switch the configured contract is the one to copy from and wind down; after it,
  // the first earlier contract listed in config.js is.
  const earlier = (Array.isArray(CFG.PREVIOUS_CONTRACTS) && CFG.PREVIOUS_CONTRACTS[0] && CFG.PREVIOUS_CONTRACTS[0].address) || CFG.CONTRACT_ADDRESS || "";
  $("#terms-source").value = earlier;
  $("#wind-address").value = earlier;
  $("#tos-address").value = CFG.CONTRACT_ADDRESS || "";
  $("#terms").addEventListener("input", () => { termsInfo($("#terms").value, $("#terms-info")); updateDeployButton(); });
  $("#tos-text").addEventListener("input", () => termsInfo($("#tos-text").value, $("#tos-info")));
  $("#reviewed").addEventListener("change", updateDeployButton);
  $("#load-terms-file").addEventListener("click", () => $("#terms-file").click());
  $("#terms-file").addEventListener("change", async () => {
    const f = $("#terms-file").files[0];
    if (!f) return;
    $("#terms").value = await f.text();
    termsInfo($("#terms").value, $("#terms-info"));
    $("#terms-info").textContent += ` (from ${f.name})`;
    updateDeployButton();
  });
  guard($("#connect"), connect);
  guard($("#load-terms"), () => loadTermsFrom($("#terms-source").value), "#deploy-log");
  guard($("#copy-params"), () => copyParams($("#terms-source").value), "#deploy-log");
  guard($("#deploy"), deploy, "#deploy-log");
  guard($("#scan"), scan, "#wind-log");
  guard($("#refund"), refundExpired, "#wind-log");
  guard($("#withdraw"), withdrawFees, "#wind-log");
  guard($("#publish-tos"), publishTerms, "#tos-log");
  $("#copy-snippet").addEventListener("click", () => navigator.clipboard && navigator.clipboard.writeText($("#config-snippet").textContent));
  $("#download-record").addEventListener("click", () => {
    if (!lastDeployment) return;
    const blob = new Blob([JSON.stringify(lastDeployment, null, 2) + "\n"], { type: "application/json" });
    const a = el("a", { href: URL.createObjectURL(blob), download: `cipnft-deployment-${lastDeployment.chainId}-${lastDeployment.address}.json` });
    document.body.append(a); a.click(); a.remove();
  });
  loadArtifact().then(updateDeployButton, (e) => log($("#deploy-log"), errText(e), "bad"));
})();
