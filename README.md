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

### 1️⃣ Key Login / Registration

-   Generate or import encryption keys
-   Save private + view keys securely
-   Optionally register key on‑chain

⚠️ If you lose your keys, decryption access is permanently lost.

------------------------------------------------------------------------

### 2️⃣ Encrypt → Tokenize

1.  Paste plaintext data
2.  Browser encrypts locally
3.  Mint NFT storing ciphertext on‑chain

The NFT now represents an encrypted container of value.

------------------------------------------------------------------------

### 3️⃣ View / Verify

-   Load token by ID
-   Fetch on‑chain ciphertext
-   Attempt decryption with your keys
-   Verify delivery status (if traded)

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

Refunds or proceeds that cannot be sent to an address are credited to
it; withdraw them to any address with `withdrawPayments(to)` (shown under
My Offers in the console).

------------------------------------------------------------------------

## 🏗 Repository Structure

-   `cipnft.sol` --- NFT + encrypted payload + escrow logic
-   `cipnft.js` --- shared client library (wallet, crypto, contract calls; works with contract v1.0 and v1.1)
-   `index.html / index.js` --- Landing page
-   `mint.html / mint_console.js` --- Console: keys, encrypt & mint, offers and deliveries
-   `marketplace.html / marketplace.js` --- Trading UI
-   `terms.html / terms.js` --- On‑chain TOS flow
-   `config.js` --- Network + contract config
-   `tests/` --- Python contract tests
-   `whitepaper/` --- Whitepaper source (LaTeX) and v1.0 PDF
-   `CHANGELOG.md` --- Contract and dApp changes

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
`CIPNFT_ARTIFACT`; see the header of `tests/test_cipnft.py`.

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
