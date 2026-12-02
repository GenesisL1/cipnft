# Security review: Sherlock, November 2026

Sherlock reviewed CIPNFT and GL1F between 16 and 26 November 2026. This page covers the five CIPNFT findings. For each one it gives the change in contract v1.1.0 (`cipnft.sol`), the commits and the tests. Issue numbers are Sherlock's. Sherlock's final report is forthcoming. The GL1F findings are not part of this repository.

| Issue | Finding | v1.1.0 | Commits | Tests |
| --- | --- | --- | --- | --- |
| 10 | Finalization was not bound to the delivery and token data the buyer verified | Fixed | `57bedd6` | `TestIssue10DeliveryBinding` |
| 11 | A buyer can decrypt a delivery and reclaim the full escrow | By design, now explicit and recorded on-chain | `da29668`, `dc21f4d` | `TestIssue11DesignAndEvidence` |
| 12 | A delivery revived when the token returned to the original seller | Fixed | `1d89587` | `TestIssue12StaleDeliveries` |
| 13 | Refunds pushed to a fixed recipient could permanently lock a contract buyer's escrow | Fixed | `b323d9d`, `234c42d` | `TestIssue13Payouts`, `TestPayoutsCannotBeGriefed` |
| 25 | Dead code, misleading interface notes and inaccurate comments | Fixed | `69b1b26` | `TestIssue25InterfacesAndTransfers` |

Each fix is its own commit, and the commit subjects start with "Sherlock issue" followed by the number. Two more changes came out of the work on these fixes:

- **Plain transfers rejected** (`f237b0b`).
- **Randomized invariant tests** across all the fixes (`f0457b9`).

The whitepaper (v1.1, Section 16, Table 1) and [CHANGELOG.md](./CHANGELOG.md) list the same outcomes.

## Issue 10: finalization bound to the verified delivery

**Finding.** `finalizeOffer(tokenId)` settled whatever delivery and token data were stored when it ran. After the buyer had checked a delivery, the seller could replace it with another `deliverOffer`, or erase the capsule with `eraseTokenData`. The buyer's pending finalization then paid for the changed state.

**Change.**

- `deliverOffer` stores a delivery hash and emits it in `OfferDelivered`:

  ```
  keccak256(abi.encode(keccak256("CIPNFT.delivery.v1"), chainId, contract, tokenId,
                       buyer, seller, saleNonce, keccak256(ownerEncDEK), keccak256(viewWrap)))
  ```

- `finalizeOffer(tokenId, expectedDeliveryHash)` settles only the delivery the buyer verified. If the stored delivery has any other hash, the call reverts with `DELIVERY_MISMATCH`. The client computes the hash from the bytes it checked.
- `setTitle` and the start of an erase increment the token's `saleNonce`. A change to the public title or to the encrypted data therefore makes outstanding deliveries stale (`STALE_DELIVERY`).
- `deliverOffer` reverts with `ERASE_IN_PROGRESS` while an erase is running.

**Commit.** `57bedd6` Sherlock issue 10: bind finalizeOffer to the delivery and token state the buyer verified

**Tests.** `TestIssue10DeliveryBinding` covers these cases:

- a replaced delivery;
- a partial and a full erase;
- a title change;
- a delivery attempted during an erase;
- a wrong hash.

In the browser tests (`scenario_v11`), a delivery replaced after the buyer checked it is not paid for.

**Whitepaper.** Section 9.5, Delivery binding.

## Issue 11: withdrawal after delivery (by design)

**Finding.** A buyer can decrypt a delivery and then take back the full escrow, with `cancelOffer` or, after expiry, through `refundExpiredOffer`.

**Why this is by design.** The contract cannot tell a faulty delivery from a correct one, because it cannot run X25519 or ML-KEM decapsulation. The buyer therefore keeps the right to reject a delivery until it finalizes. Removing that exit would let a seller post garbage and keep the buyer's money locked. No contract can undo a disclosure either. Payment after a correct delivery is an obligation under the Terms both parties accepted, enforced off-chain, not by the contract.

**Change.** v1.1 makes the legal route usable:

- `createOffer` requires the buyer to have accepted the current on-chain Terms, and `deliverOffer` requires the same of the seller (`TOS_NOT_ACCEPTED`).
- `OfferCreated` and `OfferDelivered` record the Terms version each party accepted.
- `OfferWithdrawnAfterDelivery(tokenId, buyer, seller, amountWei, deliveryHash)` records a withdrawal or an expiry refund made while the buyer could still have finalized the delivery. That means the seller still owned the token at the sale nonce of the delivery. A delivery the seller made unusable first (by selling the token to someone else, changing its title, erasing or burning it) is not recorded against the buyer.
- The delivered bytes are in the calldata of the delivering transaction, and the delivery hash is in `OfferDelivered`.
- The website warns both sides. A buyer who cancels after a delivery is told that the delivery and the cancellation stay on-chain, and that the accepted Terms govern payment for a correct delivery. A seller is told before delivering that payment comes only when the buyer completes the purchase.

**Commits.**

- `da29668` Sherlock issue 11 (by design): bind both parties to the Terms and record withdrawals after delivery
- `dc21f4d` Sherlock issue 11: record a withdrawal after delivery only while the delivery was current

**Tests.** `TestIssue11DesignAndEvidence` covers these cases:

- Terms required from the buyer and the seller;
- Terms versions recorded in the events;
- a withdrawal after delivery and an expiry refund after delivery are both recorded;
- no record when there was no delivery, when the seller made the delivery stale, when the token was sold to someone else, or after a burn.

**Whitepaper.** Section 9.6, Withdrawal after delivery, and non-goal N4.

## Issue 12: deliveries invalidated when the token changes hands

**Finding.** A delivery stayed valid for as long as its seller owned the token. A seller who sold the token elsewhere could not revoke the old delivery, because `revokeDelivery` requires ownership. If the token later came back to that seller, the old buyer could finalize at the old price.

**Change.** Each token has a `saleNonce`, incremented on every transfer. A delivery records the nonce it was made at, and `finalizeOffer` reverts with `STALE_DELIVERY` unless the token is still at that nonce. `getDelivery` returns the recorded nonce.

**Commit.** `1d89587` Sherlock issue 12: invalidate deliveries when the token changes hands

**Tests.** `TestIssue12StaleDeliveries`: a delivery is stale after a resale and buyback, and the nonce counts transfers.

**Whitepaper.** Section 9.5, Delivery binding.

## Issue 13: payouts that cannot be sent

**Finding.** Refunds, sale proceeds and excess mint fees were pushed to a fixed address, and the transaction reverted if that address could not receive native coin. A contract buyer without a payable receive function could never recover its escrow.

**Change.**

- Every payout goes through `_pay`. It sends directly. If that fails, it credits the amount to `pendingPayments[recipient]` and emits `PaymentDeferred`. The recipient calls `withdrawPayments(to)` to send the credit to any address (`PaymentWithdrawn`).
- A direct payout forwards at most `PAYOUT_GAS` (100,000 gas) and copies no return data. A recipient contract can therefore neither burn the caller's gas nor return a large blob to make finalization run out of gas. Such a recipient is credited instead.
- The errors `PAY_FAILED` and `REFUND_FAILED` are removed, because they can no longer occur.

**Commits.**

- `b323d9d` Sherlock issue 13: credit payouts that cannot be sent; add withdrawPayments(to)
- `234c42d` Sherlock issue 13: bound payout gas and ignore return data

**Tests.**

- `TestIssue13Payouts`: a contract buyer's cancellation and expiry refunds are credited and withdrawable, payouts to ordinary accounts are still sent directly, and the guards on `withdrawPayments` hold.
- `TestPayoutsCannotBeGriefed`: a seller contract that rejects payment, burns gas or returns about 300 KB cannot block finalization, and is credited. A seller contract that accepts payment is paid directly.

**Whitepaper.** Section 9.7, Payouts that cannot be sent.

## Issue 25: dead code and documentation

**Finding.** The contract had unused declarations and an error named after a function that does not exist. It also had an orphaned comment block and inaccurate interface notes and comments.

**Change.**

- Removed the unused `IERC721Receiver` interface, the unused errors `NOT_AUTH` and `UNSAFE_RECEIVER`, and the never-emitted `OfferAccepted` event.
- Renamed `DISABLED_USE_ACCEPT_OFFER` to `TRANSFERS_DISABLED`, because no `acceptOffer` function exists.
- Removed the comment block describing a one-step accept flow.
- Rewrote the contract header to describe:
  - the two-step deliver and finalize flow;
  - both envelope modes;
  - the Terms requirements and `pendingPayments`;
  - the ERC-721 surface: ownership reads and `Transfer` events follow ERC-721, and `approve`, `setApprovalForAll`, `transferFrom` and `safeTransferFrom` always revert.
- Corrected the token data and mint comments.

There is no behaviour change.

**Commit.** `69b1b26` Sherlock issue 25: remove dead code, correct interface docs and comments

**Tests.** `TestIssue25InterfacesAndTransfers`: the transfer and approval functions revert with `TRANSFERS_DISABLED`, and the removed declarations (with `PAY_FAILED`, `REFUND_FAILED` and `receive`) are gone from the ABI.

**Whitepaper.** Section 6.2, Why transfers are restricted.

## Other changes

**Plain transfers rejected.** v1.0 accepted native coin sent directly to the contract, but no function could return it. v1.1 has no `receive` function, so a plain transfer reverts. Native coin enters only through `mint` and `createOffer`.

- Commit: `f237b0b` Reject plain transfers: remove receive()
- Test: `test_plain_transfers_are_rejected`

**Invariants.** Seeded random walks run over every user action, with a contract among the buyers:

- After every step, the contract balance equals the collected fees plus escrow plus credited payouts.
- Every tenth step, the listing, offer and owner indexes are checked.
- Finalization succeeds exactly when the delivery is still valid, and a wrong delivery hash always fails.
- A withdrawal is recorded exactly when its delivery was current.

Commit: `f0457b9` Tests: randomized invariants for escrow, indexes and finalization. Test class: `TestRandomizedInvariants`.

## Check it yourself

```sh
git log --oneline --grep "Sherlock issue"            # the fix commits
pip install -r tests/requirements.txt
python3 -m unittest discover -s tests -v              # all 36 contract tests
python3 -m unittest discover -s tests -v -k Issue13 -k Griefed   # issue 13; -k Issue10, Issue11, Issue12 or Issue25 for the others
python3 deploy/contract/build.py                      # rebuild the release artifact and compare it
```

The release artifact is `deploy/contract/CryptonftEncryptedListingNFT.json`, compiled with solc 0.8.26 (optimizer, 200 runs, EVM version Paris). Its runtime code is 23,199 bytes, with keccak256 `0x7cb19d3f1b6082cc0f1ed2841157d9f75cd94b24336044da294eea42929e2b63`. `deploy/contract/verify.py` publishes the source of a deployment on the GL1X explorer after checking its code on the chain.

## Deployments

- **v1.1.0** is deployed from `deploy/contract/admin.html` (see [deploy/README.md](./deploy/README.md)). Once deployed, `config.js` names its address.
- **v1.0**, the first deployment, is at `0x05e4F1929947bE93a853F2de155fc1d6137f8446` on GenesisL1. It cannot be changed, so it still behaves as reviewed. Once `config.js` names v1.1, the website opens on v1.1. It keeps v1.0 reachable as an earlier contract for the capsules sealed there.
