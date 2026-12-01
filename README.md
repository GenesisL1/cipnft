# CIPNFT --- Cipher/IP NFT (Encrypted Data, Fully On‑Chain)

**Protocol Whitepaper:** https://cipnft.com/CIPNFT_on_GenesisL1_Whitepaper.pdf
(v1.1, November 2026; LaTeX source in `whitepaper/`, v1.0 kept as
`whitepaper/CIPNFT_on_GenesisL1_Whitepaper_v1.0.pdf`)

**dApp urls:** 

- https://cipnft.com
- https://genesisl1.github.io/cipnft/
- localhost


**CIPNFT** (Cryptographic Information Protocol NFT) is a browser‑only
dApp + Solidity contract that lets you encrypt sensitive data locally in
your browser, then mint it as an NFT where the ciphertext lives directly
on‑chain.

> You tokenize knowledge and IP as an NFT while keeping the content
> private by default.

------------------------------------------------------------------------

## 🐇 Why CIPNFT Is Different

Most NFTs store only metadata and link to external storage (IPFS or
HTTP).\
CIPNFT stores encrypted ciphertext fully on‑chain.

Key properties:

-   ✅ Client‑side encryption (plaintext never leaves your device)
-   ✅ On‑chain ciphertext permanence
-   ✅ Cryptographic delivery marketplace flow
-   ✅ Verifiable finalize step, bound to the delivery the buyer checked
-   ✅ Fully static frontend (no backend required)

------------------------------------------------------------------------

## 🧠 Core Concept

CIPNFT turns encrypted data into a transferable blockchain asset.

Instead of: NFT → URL → External file

We have: NFT → On‑chain ciphertext → Decrypt with key

The blockchain becomes the vault.

------------------------------------------------------------------------

## 🔐 Full User Flow

The site has three parts: the landing page, the **Marketplace** and the
**Vault** (`mint.html`), where everything that needs your wallet happens.

### 1️⃣ Set up (Vault → Overview, once per wallet)

1.  Connect a wallet (EIP-6963 discovery; the site offers to switch your
    wallet to GenesisL1)
2.  Create your encryption key: Classic (X25519, derived from a wallet
    signature) and, if you want it, post‑quantum (ML‑KEM‑768, generated
    or derived from a signature); download the backup
3.  Register its public half on‑chain
4.  Accept the on‑chain Terms

⚠️ If you lose your keys, decryption access is permanently lost.

------------------------------------------------------------------------

### 2️⃣ Seal → Tokenize (Vault → Seal a document)

1.  Type or load the text, give it a public title (up to 5 words)
2.  Choose Classic or post‑quantum, and optionally a view key to share
3.  The browser encrypts locally; the mint stores the ciphertext on‑chain

The capsule now represents an encrypted container of value.

------------------------------------------------------------------------

### 3️⃣ Open (Vault → Open a capsule)

-   Owners open a capsule with their key, anyone else with its view key
-   Decryption happens in the browser; the text can be copied or
    downloaded
-   Earlier links (`verify.html?tokenId=N`) open the same view

------------------------------------------------------------------------

### 4️⃣ Marketplace Flow

Owner lists token →\
Buyer accepts the on‑chain Terms and makes an escrowed offer →\
Owner (bound by the same Terms) delivers the key re‑wrapped to the buyer →\
Buyer verifies the delivery in the browser →\
Buyer finalizes, quoting the delivery hash of what it verified →\
Token transfers and the escrow is released to the owner

The contract never pays the seller for a delivery the buyer has not
verified: finalization fails if the delivery was replaced or the token
changed since the buyer checked it.

Until finalization the buyer can withdraw the offer and recover the
escrow, because the contract cannot tell a faulty delivery from a
correct one. A buyer who withdraws after a correct delivery is in breach
of the Terms, not of the protocol; the chain records the delivery and
the withdrawal (`OfferWithdrawnAfterDelivery`). See whitepaper §9.6.

In the interface: sellers list capsules under **Your capsules** and
deliver keys under **Deals**; buyers make offers from the **Marketplace**
and use **Check and buy** under **Deals**, which shows the decrypted
contents and the delivery hash before anything is paid.

Refunds or proceeds that cannot be sent to an address are credited to
it; withdraw them to any address with `withdrawPayments(to)` (shown in
the Vault's Overview and Deals when there is a balance).

------------------------------------------------------------------------

## 🏗 Repository Structure

-   `cipnft.sol` --- NFT + encrypted payload + escrow logic
-   `cipnft.js` --- client library: wallets, keys, encryption, contract
    calls (works with contract v1.0 and v1.1); no HTML
-   `ui.js` --- interface toolkit: header, dialogs, toasts, capsule sheets
-   `index.html / home.js` --- Landing page
-   `marketplace.html / market.js` --- Listed capsules and offers
-   `mint.html / vault.js` --- Vault: overview, sealing, your capsules,
    deals, opening capsules, keys
-   `terms.html / terms-page.js` --- On‑chain Terms: reading and accepting
-   `verify.html` --- Redirect for earlier links to the Vault
-   `style.css`, `assets/` --- Styles, icon and self‑hosted IBM Plex fonts
    (SIL Open Font License, `assets/fonts/OFL-IBM-Plex.txt`)
-   `config.js` --- Network + contract config
-   `vendor/` --- ethers, libsodium, ML‑KEM (WebAssembly)
-   `tests/` --- Python contract tests; `tests/e2e/` browser tests
-   `whitepaper/` --- Whitepaper source (LaTeX) and v1.0 PDF
-   `CHANGELOG.md` --- Contract and dApp changes

The interface is plain HTML, CSS and JavaScript with no build step. It
never inserts HTML built from chain data: titles and contents are always
rendered as text, and Terms written in HTML are rebuilt element by
element from a small allowlist of tags.

------------------------------------------------------------------------

## 💻 Running Locally

### Python

``` bash
python3 -m http.server 8000
```

Open:

    http://localhost:8000/mint.html

No backend required.

------------------------------------------------------------------------

## 🧪 Tests

The contract tests are Python (web3 + eth-tester); each test deploys a
fresh contract on an in‑process EVM.

``` bash
pip install -r tests/requirements.txt
python3 -m unittest discover -s tests -v
```

The suite compiles the contract with solc 0.8.26 (downloaded by
py‑solc‑x on first run). To use a prebuilt artifact instead, set
`CIPNFT_ARTIFACT`; see the header of `tests/test_cipnft.py`. Besides a
test for each fix, it runs randomized sequences of offers, deliveries,
sales, refunds and erasures and checks after every step that the
contract's balance equals the escrow it owes plus credited payments.

The browser tests run the dApp in Chrome against a local chain: sales
on v1.1 (Classic and post‑quantum) and v1.0, compatibility with capsules
made by the v1.0 client, hostile titles, wallet and network changes,
keyboard use and a phone‑size screen. See `tests/e2e/README.md`.

``` bash
pip install -r tests/e2e/requirements.txt
python3 -m playwright install chromium
python3 tests/e2e/run_e2e.py
```

------------------------------------------------------------------------

## 🌍 Deployment

Works on: - GitHub Pages - Netlify - Vercel - Any static hosting

Ensure: - HTTPS enabled - Correct contract address in `config.js`

Contract compiler settings: solc 0.8.26, optimizer on (200 runs), EVM
version `paris`. Use the same settings to verify the source on the
explorer.

------------------------------------------------------------------------

## 🧬 Use Cases

-   Encrypted research datasets
-   Tokenized private IP
-   Time‑locked disclosures
-   Scientific provenance proofs
-   Secure digital licensing

------------------------------------------------------------------------

## 🔒 Security Notes

-   Plaintext stays in your browser
-   Ciphertext is public on-chain
-   Keys must be backed up securely
-   Delivery is disclosure: the buyer's payment after a correct delivery
    is a matter for the Terms (whitepaper §9.6)
-   Reviewed by Sherlock (November 2026); contract v1.1 addresses the
    findings (see `CHANGELOG.md` and whitepaper §16)

------------------------------------------------------------------------

## 📜 License

MIT License

------------------------------------------------------------------------

Part of the GenesisL1 ecosystem.
