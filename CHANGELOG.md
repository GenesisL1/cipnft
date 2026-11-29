# Changelog

## 1.1.0 (November 2026)

Contract and dApp changes following Sherlock's security review of CIPNFT
(16–26 November 2026). Issue numbers refer to that review. The whitepaper
was revised to v1.1 to match.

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

- Detects the contract version and works with both the v1.0 deployment and v1.1
- Buyer verification reads the delivery at one block, checks the seller still
  owns the token, the sale nonce and the erase state, and computes the delivery
  hash that finalization quotes
- Warns before finalizing a delivery whose view key was set by the seller
- Asks for Terms acceptance before an offer or a delivery
- Shows credited payments with a withdraw button (My Offers)
- `refundExpiredOffer` defaults to the connected account
- Custom contract errors shown with plain-language hints

### Tests and documentation

- `tests/`: Python test suite (web3, eth-tester) covering each fix and the sale flow
- Whitepaper v1.1 with LaTeX source in `whitepaper/`; v1.0 PDF kept

### Deployment

v1.1 is a new contract. Tokens minted on the v1.0 contract stay there; set
`CONTRACT_ADDRESS` in `config.js` once v1.1 is deployed. Compiler settings:
solc 0.8.26, optimizer 200 runs, EVM version `paris`.

## 1.0.0 (February 2026)

First release, deployed on GenesisL1 at
`0x05e4F1929947bE93a853F2de155fc1d6137f8446`; whitepaper v1.0.
