# CIPNFT — Confidential research portal

CIPNFT seals research and intellectual property in the browser, stores the encrypted capsule on GenesisL1, and provides a marketplace for escrowed exchanges. Portal v7 combines a wide, readable product portal with blue light and dark themes with a separate research dashboard, marketplace and personal vault.

- [Website](https://cipnft.com/)
- [GitHub Pages](https://genesisl1.github.io/cipnft/)
- [Protocol whitepaper](./CIPNFT_on_GenesisL1_Whitepaper.pdf)
- [Post-quantum paper](./cipnft-pqc-paper.pdf)

## Run and deploy

The repository root is the complete website. No package installation, compilation, backend, API key or environment file is required. All fonts, illustrations and cryptographic libraries are included.

```sh
python3 -m http.server 8000
```

Open <http://localhost:8000/>. Wallet operations require HTTPS in production; localhost is suitable for development.

For GitHub Pages, publish **main / (root)** in **Settings → Pages → Deploy from a branch**. The included `.nojekyll` allows assets to be served without Jekyll processing. Relative application links also work at `/cipnft/`. See [DEPLOY.md](./DEPLOY.md) for deployment and verification.

## Website structure

| File | Purpose |
| --- | --- |
| `index.html`, `front.css`, `front.js` | Wide product portal, navigation rail and direct tool entry points |
| `dashboard.html`, `dashboard.js` | Research workspace, public listings and setup guide |
| `marketplace.html`, `market.js` | Capsule discovery and offers |
| `mint.html`, `vault.js` | Keys, sealing, owned capsules, offers and opening content |
| `terms.html`, `terms-page.js` | Current on-chain Terms and acceptance |
| `verify.html` | Compatibility redirect for earlier capsule links |
| `cipnft.js` | Version-aware wallets, encryption and contract calls |
| `disclaimer.html` | Privacy, disclosure, escrow, IP and platform limitations |
| `theme-init.js`, `theme.js`, `theme.css` | Early theme selection and a persistent light/dark switch |
| `config.js` | Network, RPC, explorer and existing contract address |
| `ui.js` | Shared navigation, dialogs and interface components |
| `style.css`, `platform.css`, `studio.css`, `readability.css`, `contrast.css` | Shared responsive styles |
| `assets/`, `og/`, `vendor/` | Self-hosted fonts, artwork, social image and libraries |
| `cipnft.sol` | v1.1 Solidity source supplied with the protocol update |
| `tests/`, `whitepaper/`, `CHANGELOG.md` | Protocol tests, paper source and protocol release notes |

## Network and contract

The frontend retains the configured contract at `0x05e4F1929947bE93a853F2de155fc1d6137f8446` on GenesisL1, chain ID `29`, using `https://rpc.genesisl1.org` for public reads and `https://gl1x.com` for explorer links.

The configured live contract is v1.0. The bundled source is v1.1, and the browser client supports both versions. Publishing this website does **not** deploy, upgrade or migrate a smart contract. Features that require v1.1 are detected at runtime; publishing the v1.1 source does not add them to the live v1.0 deployment. See [CHANGELOG.md](./CHANGELOG.md) for protocol changes.

## Privacy and keys

Encryption and decryption happen in the browser. Public titles, ownership and ciphertext are on-chain. Anyone holding an appropriate decryption or view key can open the corresponding content. Back up keys before changing browser, device or origin: browser storage is specific to its origin, and lost keys cannot be recovered by the website.

A seller's key delivery discloses content before settlement. Buyers can withdraw an offer before finalization; the applicable Terms describe obligations after a correct delivery. The website does not make disclosure reversible.

## Protocol tests

The supplied protocol suite compiles Solidity 0.8.26 with optimizer enabled (200 runs), targeting Paris. Tests deploy to a local EVM, never to the live network.

```sh
python3 -m pip install -r tests/requirements.txt
python3 -m unittest discover -s tests -v
```

Browser transaction tests and their dependencies are documented in [tests/e2e/README.md](./tests/e2e/README.md). These are optional development tools, not deployment requirements. They use the Dashboard as the wallet-enabled workbench; the product homepage intentionally does not load the wallet client.

## License

MIT; see [LICENSE.txt](./LICENSE.txt). Font licenses are included in `assets/fonts/`.

## Disclaimer

The disclaimer is a static operational notice; the existing on-chain Terms and wallet acceptance flow are separate.
