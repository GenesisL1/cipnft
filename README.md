# CIPNFT — Confidential research portal

CIPNFT seals research and intellectual property in the browser, stores the encrypted capsule on GenesisL1, and provides a marketplace for escrowed exchanges. Portal v7 combines a wide, readable product portal, blue light and navy dark themes, and a separate research dashboard, marketplace and personal vault.

- [Website](https://cipnft.com/)
- [GitHub Pages](https://genesisl1.github.io/cipnft/)
- [Protocol whitepaper](./CIPNFT_on_GenesisL1_Whitepaper.pdf) (v1.1, December 2026)
- [Post-quantum paper](./cipnft-pqc-paper.pdf) (v1.1, December 2026)
- [Disclaimer](./disclaimer.html)
- [Security review](./SECURITY-REVIEW.md): the Sherlock findings and how contract v1.1 addresses each

## Run locally

The repository root is the complete website. No package installation, compilation, backend, API key or environment file is required. All fonts, illustrations and cryptographic libraries are included.

```sh
python3 -m http.server 8000
```

Open <http://localhost:8000/>. Wallet operations require HTTPS in production; localhost is suitable for development.

## Publish and deploy

- **Website at cipnft.com**: served by its own web server. [`deploy/server/`](./deploy/server) assembles the site's files and publishes them there with rsync. It also includes an nginx configuration for a new server.
- **GitHub Pages**: publishes **main / (root)** as a copy at <https://genesisl1.github.io/cipnft/>. The included `.nojekyll` lets assets be served without Jekyll processing, and relative links also work at `/cipnft/`. See [DEPLOY.md](./DEPLOY.md).
- **Contract**: [`deploy/contract/`](./deploy/contract) has the following:
  - the v1.1 release artifact;
  - a browser page that deploys it from your wallet and winds down the earlier contract;
  - `verify.py`, which publishes the source on the explorer;
  - `apply_config.py`, which points `config.js` at the new contract.

[deploy/README.md](./deploy/README.md) gives the release order and every step.

## Website structure

| File | Purpose |
| --- | --- |
| `index.html`, `front.css`, `front.js` | Wide product portal, navigation rail and direct tool entry points |
| `dashboard.html`, `dashboard.js` | Research workspace, public listings and setup guide |
| `marketplace.html`, `market.js` | Capsule discovery, search across all listings, and offers |
| `mint.html`, `vault.js` | Keys, sealing, owned capsules, offers and opening content |
| `terms.html`, `terms-page.js` | Current on-chain Terms and acceptance |
| `disclaimer.html` | Privacy, disclosure, escrow, IP and platform limitations |
| `verify.html` | Compatibility redirect for earlier capsule links |
| `cipnft.js` | Version-aware wallets, encryption and contract calls |
| `ui.js` | Shared navigation, dialogs, the network panel and interface components |
| `config.js` | Network, RPC, explorer, the contract in use and earlier contracts |
| `theme-init.js`, `theme.js`, `theme.css` | Early theme selection and a persistent light and dark switch |
| `style.css`, `platform.css`, `studio.css`, `readability.css`, `contrast.css` | Shared responsive styles |
| `assets/`, `og/`, `vendor/` | Self-hosted fonts, artwork, social image and libraries |
| `cipnft.sol` | Solidity source of contract v1.1 |
| `SECURITY-REVIEW.md` | The Sherlock findings, with the change, commits and tests for each |
| `deploy/` | Contract deployment and server publishing |
| `whitepaper/` | LaTeX sources of both papers, and their first editions |
| `tests/` | Contract tests and browser tests |

## Network and contracts

`config.js` sets the network and the contract the website uses:

| Setting | Value |
| --- | --- |
| `CONTRACT_ADDRESS` | the contract the website opens on: `0x05e4F1929947bE93a853F2de155fc1d6137f8446` (v1.0) until v1.1 is deployed |
| `CONTRACT_LABEL` | optional name shown for it, such as `"v1.1"` |
| `PREVIOUS_CONTRACTS` | optional earlier contracts: `[{ address, label }]` |
| `CHAIN_NAME`, `EXPECTED_CHAIN_ID`, `NATIVE_SYMBOL` | GenesisL1, `29`, L1 |
| `RPC_URL` | `https://rpc.genesisl1.org`, for public reads |
| `EXPLORER_URL` | `https://gl1x.com`, for transaction and address links |

The browser client detects the contract version and works with both v1.0 and v1.1. Publishing the website does **not** deploy, upgrade or migrate a contract. After v1.1 is deployed, `deploy/contract/apply_config.py` makes `config.js` name it and list v1.0 under `PREVIOUS_CONTRACTS`. The network panel then switches between the two, a notice shows while the earlier one is in use, and `?contract=0x…` opens the website on a listed contract. Each contract has its own capsules, offers, keys and Terms acceptance.

## Privacy and keys

Encryption and decryption happen in the browser. Public titles, ownership and ciphertext are on-chain. Anyone holding an appropriate decryption or view key can open the corresponding content. Back up keys before changing browser, device or origin: browser storage is specific to its origin, and lost keys cannot be recovered by the website.

For confidentiality that must outlast elliptic-curve cryptography, seal in post-quantum mode with a generated post-quantum key, not one created from a wallet signature. The [post-quantum paper](./cipnft-pqc-paper.pdf) explains why.

A seller's key delivery discloses content before settlement. Buyers can withdraw an offer before finalization; the applicable Terms describe obligations after a correct delivery. The website does not make disclosure reversible. The [disclaimer](./disclaimer.html) is a static operational notice, separate from the on-chain Terms.

## Papers

The whitepaper and the post-quantum paper are built from `whitepaper/` with pdflatex:

```sh
make -C whitepaper publish    # builds both PDFs and copies them to the repository root
```

Builds use a fixed date, so the same sources give byte-identical PDFs. The first editions (February 2026) are kept in `whitepaper/` and published with the website.

## Tests

The contract suite compiles Solidity 0.8.26 with optimizer enabled (200 runs), targeting Paris, and deploys to a local EVM, never to the live network.

```sh
python3 -m pip install -r tests/requirements.txt
python3 -m unittest discover -s tests -v
```

The browser tests drive the website in Chrome against a local chain: sales on v1.1 and v1.0, the switch to an earlier contract, the contract administration page, the v1.0 client's capsules and keys, phone screens, and both themes on every page, with optional axe-core accessibility checks. See [tests/e2e/README.md](./tests/e2e/README.md). These are development tools, not deployment requirements.

## License

MIT; see [LICENSE.txt](./LICENSE.txt). The IBM Plex font license is in `assets/fonts/`.
