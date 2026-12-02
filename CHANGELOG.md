# Changelog

## Interface v7, deployment kit and papers (December 2026)

### Interface

- Portal v7 design: blue light and navy dark themes with a header switch that
  follows the system until the visitor chooses (`theme-init.js`, `theme.js`,
  `theme.css`), and a disclaimer page linked from the portal, the workspace
  navigation and the footers.
- Earlier contracts: `config.js` may name `CONTRACT_LABEL` and list
  `PREVIOUS_CONTRACTS`. The network panel switches contracts, a notice shows
  while an earlier one is in use, `?contract=0x…` selects a listed contract,
  and the footer shows the contract in use. Capsules sealed on v1.0 stay
  reachable after the site moves to v1.1.
- Marketplace search, mode filter and price sorting cover all listings, not
  only the current page.
- Wording: withdrawing after a delivery is described as a matter for the
  accepted Terms, not a breach; page descriptions say "key-based access";
  "Ciphertext in contract storage".
- Accessibility: the theme switch's accessible name starts with its visible
  label; the logo link's name contains its text; the Vault has a page heading
  on every screen size. In the dark theme, select arrows keep their size.
- Fonts the design never used (Inter Tight, Newsreader, IBM Plex Serif) are
  removed; the link preview image is re-rendered.
- Removed `web/config.js`, an unused copy of `config.js`.

### Deployment (`deploy/`)

- `deploy/contract/admin.html`: deploys contract v1.1 from the administrator's
  wallet, checks the deployed code against the release artifact, sets fees and
  offer rules, and gives the `config.js` lines; winds down an earlier contract
  (refund expired offers, withdraw fees); publishes Terms versions.
- The release artifact and its exact compiler input; `build.py` reproduces
  them, `verify.py` publishes the source on the GL1X explorer.
- `apply_config.py` points `config.js` at a new deployment from the
  administration page's deployment record, after checking the chain and the
  contract it replaces.
- `deploy/server/`: `build_site.py` and `publish.sh` assemble and copy the
  site's files. New files appear only after all have arrived, files the site
  no longer uses are removed last, and hidden files on the server (such as
  `.well-known/`) and paths given with `--keep` are left alone. An nginx
  configuration with HTTPS, caching and security headers, which never serves
  hidden files, is included for a new server.
- `deploy/README.md` gives the release order: merge, deploy, publish the
  source, switch `config.js`, publish the website, wind down v1.0.

### Security review

- `SECURITY-REVIEW.md` maps each CIPNFT finding of Sherlock's review to the
  change in contract v1.1.0, its commits and its tests.

### Papers

- Whitepaper v1.1 (December 2026): links to the website, source code and
  companion paper; references cited and corrected; hybrid envelopes
  corrected; N4 aligned with the Terms in force.
- Post-quantum paper v1.1 (December 2026), now with LaTeX source: matches the
  implementation (classic mode, the ML-KEM wrap, view keys, contract 1.1.0)
  and limits the signature-compromise claim to post-quantum keys generated
  independently of the wallet. Version 1.0 is kept in `whitepaper/`.
- Whitepaper typesetting: headings and references are set ragged right, and
  sentences that left wide gaps between words are reworded.

### Tests

- Browser scenarios for the contract switch, the administration page, and
  the themes (first paint, persistence, sync between tabs, every page in dark
  on desktop and phone with axe-core).

## 1.1.0 (November 2026)

Contract and dApp changes following Sherlock's security review of CIPNFT
(16–26 November 2026). Issue numbers refer to that review. The whitepaper
was revised to v1.1 to match. [SECURITY-REVIEW.md](./SECURITY-REVIEW.md)
lists the commits and tests for each finding.

### Contract fixes

- **#10, finalization bound to the verified delivery.** Each delivery stores a
  delivery hash over the chain, contract, token, buyer, seller, sale nonce and
  the delivered bytes. `finalizeOffer(tokenId, expectedDeliveryHash)` settles
  only if the stored delivery still has that hash (`DELIVERY_MISMATCH`). No
  delivery can be made while the token's data is being erased
  (`ERASE_IN_PROGRESS`).
- **#12, stale deliveries.** Per-token `saleNonce`, incremented on every
  transfer, on `setTitle` and when an erase starts. A delivery can be finalized
  only at the nonce it was made at (`STALE_DELIVERY`), so it never survives a
  change of ownership, even if the token returns to the same seller.
- **#13, payouts that cannot be sent.** Refunds, sale proceeds and excess mint
  fees are sent directly; if the recipient cannot receive native coin, the
  amount is credited to `pendingPayments` and withdrawn to any address with
  `withdrawPayments(to)`. No recipient can block a refund or lock escrow.
  Direct payouts forward at most `PAYOUT_GAS` (100,000) gas and copy no
  return data, so a recipient contract can neither burn the caller's gas nor
  return a large blob to make the transaction run out of gas; it is credited
  instead.
- **#25, dead code and documentation.** Removed `IERC721Receiver`, unused
  errors and the unused `OfferAccepted` event; transfer and approval functions
  revert with `TRANSFERS_DISABLED`; interface notes and comments corrected. The
  contract still reports ERC-721 through ERC-165 so wallets and explorers can
  index ownership; it is not freely transferable.
- **Plain transfers rejected.** `receive()` removed: native coin enters only
  through `mint` and `createOffer`.
- `VERSION()` returns `"1.1.0"`.

### By design (#11), now explicit

A buyer can still withdraw its escrow after a delivery until it finalizes: the
contract cannot tell a faulty delivery from a correct one, and disclosure
cannot be undone. Payment after a correct delivery is a matter for the Terms.
To support that:

- `createOffer` and `deliverOffer` require acceptance of the current on-chain
  Terms; the accepted version is recorded in `OfferCreated` and
  `OfferDelivered`.
- `OfferWithdrawnAfterDelivery` records a withdrawal or expiry refund after a
  delivery the buyer could still have finalized, with the delivery hash. A
  delivery the seller made unusable first (sale to someone else, title change,
  erase, burn) is not recorded against the buyer.
- `cancelOffer` NatSpec states the design; whitepaper §9.6 and non-goal N4.

### Interface changes (integrators)

- `finalizeOffer(uint256)` → `finalizeOffer(uint256 tokenId, bytes32 expectedDeliveryHash)`
- `getDelivery` returns `(seller, deliveredAt, nonce, deliveryHash, ownerEncDEK, viewWrap)`
- New: `VERSION`, `saleNonce(tokenId)`, `pendingPayments(address)`, `withdrawPayments(to)`
- Events: `OfferCreated` adds `tosVersion`; `OfferDelivered` adds
  `deliveryHash, tosVersion`; `OfferFinalized` adds `deliveryHash`; new
  `OfferWithdrawnAfterDelivery`, `PaymentDeferred`, `PaymentWithdrawn`;
  `OfferAccepted` removed
- Errors added: `DELIVERY_MISMATCH`, `STALE_DELIVERY`, `ERASE_IN_PROGRESS`,
  `NOTHING_TO_WITHDRAW`, `TRANSFERS_DISABLED`. Removed: `NOT_AUTH`,
  `PAY_FAILED`, `REFUND_FAILED`, `UNSAFE_RECEIVER`, `DISABLED_USE_ACCEPT_OFFER`
- Offers and deliveries now revert with `TOS_NOT_ACCEPTED` for accounts that
  have not accepted the current Terms

### dApp

New interface: a landing page, the Marketplace, and a Vault with Overview,
Seal a document, Your capsules, Deals, Open a capsule and Keys. Earlier
links (`verify.html?tokenId=N`, old Vault anchors) still work, and capsules
and keys made with the previous version open unchanged.

- Detects the contract version and works with both the v1.0 deployment and v1.1
- Buyer verification reads the delivery at one block, checks the offer, its
  expiry, that the seller still owns the token, the sale nonce and the erase
  state, and computes the delivery hash that finalization quotes. **Check and
  buy** shows the decrypted contents and the delivery hash before payment;
  payment stops if the delivery changed after the check
- Warns before finalizing a delivery whose view key was set by the seller, and
  before cancelling after a delivery (the Terms still apply)
- Asks for Terms acceptance before sealing, an offer or a delivery
- Shows credited payments with a withdraw form (Overview and Deals)
- Ciphertext authentication data, delivery hashes and locally stored keys use
  the contract's chain id, not the wallet's current chain
- Wallets: EIP-6963 discovery with a chooser, account and network changes
  followed without reloading, one-click switch to GenesisL1 (adding it to the
  wallet if needed), Disconnect remembered across reloads
- No HTML is built from chain data; titles and contents render as text, and
  HTML Terms are rebuilt from an allowlist (only http(s) and mailto links)
- Accessible: keyboard-operable dialogs and menus, visible focus, WCAG 2.2 AA
  contrast, works on phone screens
- Self-hosted IBM Plex fonts (no requests to font services), transaction links to
  the GL1X explorer, plain-language messages for contract errors
- `refundExpiredOffer` defaults to the connected account
- Removed the previous page scripts (`app.js`, `console.js`, `mint.js`,
  `mint_console.js`, `marketplace.js`, `index.js`, `terms.js`, `verify.js`,
  `effects.js`)

### Tests and documentation

- `tests/`: Python test suite (web3, eth-tester): each fix, the sale flow,
  payouts to contracts that reject, burn gas or return large data, and
  randomized sequences that check escrow accounting and the offer indexes
  after every step
- `tests/e2e/`: browser tests (Playwright, Python) of the dApp in Chrome
  against a local chain: sales on v1.1 and v1.0, the v1.0 client's capsules
  and keys, hostile content, wallet and network changes, keyboard use, phone
  screens, and optional axe-core accessibility checks
- Whitepaper v1.1 with LaTeX source in `whitepaper/`; v1.0 PDF kept

### Deployment

v1.1 is a new contract. Tokens minted on the v1.0 contract stay there. Deploy
v1.1 and point `config.js` to it as described in `deploy/README.md`. Compiler
settings: solc 0.8.26, optimizer 200 runs, EVM version `paris`.

## 1.0.0 (February 2026)

First release, deployed on GenesisL1 at
`0x05e4F1929947bE93a853F2de155fc1d6137f8446`; whitepaper v1.0.
