"""
CIPNFT contract tests (Python, no Node.js).

Covers the v1.1 fixes for the Sherlock review (November 2026) and the main sale flow.
Every test deploys a fresh contract on an in-process EVM (eth-tester / py-evm).

Run from the repository root:

    pip install -r tests/requirements.txt
    python -m unittest discover -s tests -v

The suite compiles cipnft.sol and the helper contracts in tests/helpers with py-solc-x
(solc 0.8.26, optimizer 200 runs, evmVersion paris; solc is downloaded on first run).
To use a prebuilt artifact instead, set CIPNFT_ARTIFACT to a JSON file of the form
{"ContractName": {"abi": [...], "bin": "..."}} holding CryptonftEncryptedListingNFT,
NoReceiveBuyer and Puppet.
"""
import ast
import json
import os
import re
import unittest

from eth_abi import encode as abi_encode
from eth_tester import EthereumTester, PyEVMBackend
from web3 import EthereumTesterProvider, Web3
from web3.logs import DISCARD

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT_SOURCE = os.path.join(ROOT, "cipnft.sol")
HELPER_SOURCES = [os.path.join(ROOT, "tests", "helpers", name) for name in ("NoReceiveBuyer.sol", "Puppet.sol")]
SOLC_VERSION = "0.8.26"

ETH = 10**18
EIP170_LIMIT = 24576
DAY = 24 * 3600
CLASSIC, PQC = 0, 1
DELIVERY_TAG = Web3.keccak(text="CIPNFT.delivery.v1")
ZERO = "0x0000000000000000000000000000000000000000"


def _load_artifacts():
    path = os.environ.get("CIPNFT_ARTIFACT")
    if path:
        with open(path) as f:
            return json.load(f)
    import solcx

    if SOLC_VERSION not in [str(v) for v in solcx.get_installed_solc_versions()]:
        solcx.install_solc(SOLC_VERSION)
    out = solcx.compile_files(
        [CONTRACT_SOURCE, *HELPER_SOURCES],
        output_values=["abi", "bin"],
        solc_version=SOLC_VERSION,
        optimize=True,
        optimize_runs=200,
        evm_version="paris",
    )
    return {key.split(":")[-1]: {"abi": v["abi"], "bin": v["bin"]} for key, v in out.items()}


ARTIFACTS = _load_artifacts()
CIP = ARTIFACTS["CryptonftEncryptedListingNFT"]
HELPER = ARTIFACTS["NoReceiveBuyer"]
PUPPET = ARTIFACTS["Puppet"]

ERROR_SELECTORS = {}
for _item in CIP["abi"]:
    if _item["type"] == "error":
        _sig = _item["name"] + "(" + ",".join(i["type"] for i in _item["inputs"]) + ")"
        ERROR_SELECTORS[_item["name"]] = Web3.keccak(text=_sig)[:4].hex().removeprefix("0x")


def revert_data_hex(exc):
    """Revert data of a failed call, as hex without 0x, from web3 or eth-tester exceptions."""
    data = getattr(exc, "data", None)
    if isinstance(data, str) and data.startswith("0x"):
        return data[2:].lower()
    text = str(exc)
    literal = re.search(r"execution reverted: (b'[^']*'|b\"[^\"]*\")", text)
    if literal:
        return ast.literal_eval(literal.group(1)).hex()
    hexdata = re.search(r"0x([0-9a-fA-F]{8,})", text)
    return hexdata.group(1).lower() if hexdata else ""


def delivery_hash(chain_id, contract, token_id, buyer, seller, nonce, envelope, view_wrap):
    """The deliveryHash formula clients use (must match _deliveryHash in cipnft.sol)."""
    return Web3.keccak(abi_encode(
        ["bytes32", "uint256", "address", "uint256", "address", "address", "uint32", "bytes32", "bytes32"],
        [DELIVERY_TAG, chain_id, contract, token_id, buyer, seller, nonce, Web3.keccak(envelope), Web3.keccak(view_wrap)],
    ))


class Chain:
    def __init__(self):
        self.tester = EthereumTester(PyEVMBackend())
        self.w3 = Web3(EthereumTesterProvider(self.tester))
        accts = self.w3.eth.accounts
        self.admin, self.seller, self.buyer, self.buyer2, self.stranger = accts[:5]
        self.cip = self.deploy(CIP, ["CIPNFT", "CIPNFT", "Terms v1"])

    def deploy(self, art, args, sender=None):
        factory = self.w3.eth.contract(abi=art["abi"], bytecode=art["bin"])
        tx = factory.constructor(*args).transact({"from": sender or self.admin, "gas": 15_000_000})
        rc = self.w3.eth.wait_for_transaction_receipt(tx)
        assert rc.status == 1, "deployment failed"
        return self.w3.eth.contract(address=rc.contractAddress, abi=art["abi"])

    def send(self, fn, sender, value=0, gas=8_000_000):
        rc = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender, "value": value, "gas": gas}))
        assert rc.status == 1, "transaction reverted"
        return rc

    def now(self):
        return self.w3.eth.get_block("latest").timestamp

    def balance(self, addr):
        return self.w3.eth.get_balance(addr)

    def warp(self, ts):
        self.tester.time_travel(ts)
        self.tester.mine_blocks(1)

    @property
    def chain_id(self):
        return self.w3.eth.chain_id


class CipnftTestCase(unittest.TestCase):
    PRICE = 1 * ETH

    def setUp(self):
        self.c = Chain()
        self.cip = self.c.cip

    # ---- helpers -------------------------------------------------------------------------

    def assertReverts(self, fn, sender, error, value=0):
        """Simulate the call and require it to revert with the named custom error."""
        selector = ERROR_SELECTORS[error]
        try:
            fn.call({"from": sender, "value": value})
        except Exception as exc:  # web3 ContractCustomError, or eth-tester TransactionFailed
            got = revert_data_hex(exc)
            self.assertTrue(got.startswith(selector), f"expected {error} ({selector}), got {got or repr(exc)}")
            return
        self.fail(f"call succeeded, expected revert {error}")

    def register_classic(self, who, key_byte):
        self.c.send(self.cip.functions.setEncryptionPublicKey(bytes([key_byte]) * 32), who)

    def accept_tos(self, who):
        version = self.cip.functions.tosVersionCurrent().call()
        self.c.send(self.cip.functions.acceptTos(version), who)

    def mint_and_list(self, mode=CLASSIC, cipher_len=240, price=None):
        s = self.c.seller
        if mode == CLASSIC:
            self.register_classic(s, 0x11)
            envelope = b"\xaa" * 80
        else:
            self.c.send(self.cip.functions.setPqcPublicKey(b"\x31" * 1184), s)
            envelope = b"\xab" * 1160
        self.accept_tos(s)
        self.cipher = os.urandom(cipher_len)
        self.c.send(self.cip.functions.mint("Test capsule", self.cipher, envelope, Web3.keccak(b"dek"), b"", mode), s)
        self.tid = 1
        self.c.send(self.cip.functions.setListing(self.tid, True, price or self.PRICE), s)

    def make_offer(self, buyer=None, mode=CLASSIC, accept=True, key_byte=0x22, days=3):
        b = buyer or self.c.buyer
        if mode == CLASSIC:
            self.register_classic(b, key_byte)
        else:
            self.c.send(self.cip.functions.setPqcPublicKey(bytes([key_byte]) * 1184), b)
        if accept:
            self.accept_tos(b)
        expiry = self.c.now() + days * DAY
        price = self.cip.functions.listings(self.tid).call()[1]
        self.c.send(self.cip.functions.createOffer(self.tid, expiry), b, value=price)
        return expiry

    def deliver(self, envelope=None, view_wrap=b"", buyer=None, mode=CLASSIC):
        env = envelope if envelope is not None else (b"\xb1" * (80 if mode == CLASSIC else 1160))
        rc = self.c.send(self.cip.functions.deliverOffer(self.tid, buyer or self.c.buyer, env, view_wrap), self.c.seller)
        return rc, env

    def stored_delivery(self, buyer=None):
        seller, delivered_at, nonce, dhash, env, vw = self.cip.functions.getDelivery(self.tid, buyer or self.c.buyer).call()
        return {"seller": seller, "deliveredAt": delivered_at, "nonce": nonce, "hash": dhash, "envelope": env, "viewWrap": vw}

    def verified_hash(self, buyer=None):
        """What a buyer's client computes from the delivery bytes it verified."""
        d = self.stored_delivery(buyer)
        return delivery_hash(self.c.chain_id, self.cip.address, self.tid, buyer or self.c.buyer,
                             d["seller"], d["nonce"], d["envelope"], d["viewWrap"])


class TestSaleFlow(CipnftTestCase):
    def test_classic_sale_end_to_end(self):
        self.mint_and_list()
        self.make_offer()
        _, env = self.deliver()
        h = self.verified_hash()
        seller_before = self.c.balance(self.c.seller)
        rc = self.c.send(self.cip.functions.finalizeOffer(self.tid, h), self.c.buyer)

        self.assertEqual(self.cip.functions.ownerOf(self.tid).call(), self.c.buyer)
        self.assertEqual(self.cip.functions.getTokenData(self.tid).call()[1], env)
        self.assertEqual(self.c.balance(self.c.seller) - seller_before, self.PRICE)
        self.assertEqual(self.cip.functions.saleNonce(self.tid).call(), 1)
        ev = self.cip.events.OfferFinalized().process_receipt(rc, errors=DISCARD)[0]["args"]
        self.assertEqual(ev["deliveryHash"], h)
        self.assertEqual(ev["amountWei"], self.PRICE)

    def test_pqc_sale_end_to_end(self):
        self.mint_and_list(mode=PQC)
        self.make_offer(mode=PQC, key_byte=0x42)
        _, env = self.deliver(mode=PQC)
        self.c.send(self.cip.functions.finalizeOffer(self.tid, self.verified_hash()), self.c.buyer)
        self.assertEqual(self.cip.functions.ownerOf(self.tid).call(), self.c.buyer)
        self.assertEqual(len(self.cip.functions.getTokenData(self.tid).call()[1]), 1160)

    def test_stored_delivery_hash_matches_documented_formula(self):
        self.mint_and_list()
        self.make_offer()
        rc, _ = self.deliver(view_wrap=b"\xcc" * 72)
        d = self.stored_delivery()
        self.assertEqual(d["hash"], self.verified_hash())
        ev = self.cip.events.OfferDelivered().process_receipt(rc, errors=DISCARD)[0]["args"]
        self.assertEqual(ev["deliveryHash"], d["hash"])

    def test_only_the_buyer_can_finalize(self):
        self.mint_and_list()
        self.make_offer()
        self.deliver()
        h = self.verified_hash()
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, h), self.c.seller, "NO_OFFER")
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, h), self.c.stranger, "NO_OFFER")

    def test_runtime_size_under_eip170(self):
        size = len(self.c.w3.eth.get_code(self.cip.address))
        self.assertLess(size, EIP170_LIMIT)

    def test_version(self):
        self.assertEqual(self.cip.functions.VERSION().call(), "1.1.0")


class TestIssue10DeliveryBinding(CipnftTestCase):
    """#10: finalization must settle exactly the delivery and token state the buyer verified."""

    def setUp(self):
        super().setUp()
        self.mint_and_list()
        self.make_offer()
        self.deliver(envelope=b"\xb1" * 80)
        self.h_verified = self.verified_hash()

    def test_replaced_delivery_cannot_be_finalized_with_the_old_hash(self):
        self.deliver(envelope=b"\x00" * 80, view_wrap=b"\xee" * 72)  # seller swaps it after verification
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, self.h_verified), self.c.buyer, "DELIVERY_MISMATCH")
        # the buyer re-verifies the new delivery and can then decide
        self.c.send(self.cip.functions.finalizeOffer(self.tid, self.verified_hash()), self.c.buyer)

    def test_partial_erase_makes_the_delivery_stale(self):
        self.c.send(self.cip.functions.eraseTokenData(self.tid, 1), self.c.seller)
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, self.h_verified), self.c.buyer, "STALE_DELIVERY")

    def test_full_erase_makes_the_delivery_stale(self):
        self.c.send(self.cip.functions.eraseTokenData(self.tid, 10_000), self.c.seller)
        self.assertEqual(len(self.cip.functions.getTokenData(self.tid).call()[0]), 0)
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, self.h_verified), self.c.buyer, "STALE_DELIVERY")

    def test_title_change_makes_the_delivery_stale(self):
        self.c.send(self.cip.functions.setTitle(self.tid, "Different capsule"), self.c.seller)
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, self.h_verified), self.c.buyer, "STALE_DELIVERY")

    def test_no_delivery_while_an_erase_is_running(self):
        self.c.send(self.cip.functions.eraseTokenData(self.tid, 1), self.c.seller)
        self.assertReverts(self.cip.functions.deliverOffer(self.tid, self.c.buyer, b"\xb1" * 80, b""), self.c.seller, "ERASE_IN_PROGRESS")

    def test_wrong_hash_is_rejected(self):
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, b"\x01" * 32), self.c.buyer, "DELIVERY_MISMATCH")


class TestIssue12StaleDeliveries(CipnftTestCase):
    """#12: a delivery must not revive when the token returns to its original seller."""

    def test_delivery_is_stale_after_resale_and_buyback(self):
        c = self.c
        self.mint_and_list()
        self.make_offer()                     # buyer offers 1 L1
        self.deliver()                        # seller delivers to buyer, listing closes
        old_hash = self.verified_hash()

        # seller sells to buyer2 at 5 L1 instead
        c.send(self.cip.functions.setListing(self.tid, True, 5 * ETH), c.seller)
        self.make_offer(buyer=c.buyer2, key_byte=0x33)
        self.deliver(envelope=b"\xc2" * 80, buyer=c.buyer2)
        c.send(self.cip.functions.finalizeOffer(self.tid, self.verified_hash(c.buyer2)), c.buyer2)

        # seller buys it back at 5 L1
        c.send(self.cip.functions.setListing(self.tid, True, 5 * ETH), c.buyer2)
        self.accept_tos(c.buyer2)
        c.send(self.cip.functions.createOffer(self.tid, c.now() + DAY), c.seller, value=5 * ETH)
        c.send(self.cip.functions.deliverOffer(self.tid, c.seller, b"\xd1" * 80, b""), c.buyer2)
        seller_hash = delivery_hash(c.chain_id, self.cip.address, self.tid, c.seller, c.buyer2,
                                    self.cip.functions.saleNonce(self.tid).call(), b"\xd1" * 80, b"")
        c.send(self.cip.functions.finalizeOffer(self.tid, seller_hash), c.seller)
        self.assertEqual(self.cip.functions.ownerOf(self.tid).call(), c.seller)

        # the first buyer's old delivery must not be usable any more
        self.assertReverts(self.cip.functions.finalizeOffer(self.tid, old_hash), c.buyer, "STALE_DELIVERY")
        # and the first buyer can still take the escrow back
        c.send(self.cip.functions.cancelOffer(self.tid), c.buyer)

    def test_sale_nonce_counts_transfers(self):
        self.mint_and_list()
        self.assertEqual(self.cip.functions.saleNonce(self.tid).call(), 0)
        self.make_offer()
        self.deliver()
        self.assertEqual(self.stored_delivery()["nonce"], 0)
        self.c.send(self.cip.functions.finalizeOffer(self.tid, self.verified_hash()), self.c.buyer)
        self.assertEqual(self.cip.functions.saleNonce(self.tid).call(), 1)


class TestIssue13Payouts(CipnftTestCase):
    """#13: a recipient that cannot receive native coin must not lock its funds."""

    def setUp(self):
        super().setUp()
        self.mint_and_list()
        self.vault = self.c.deploy(HELPER, [], sender=self.c.stranger)
        version = self.cip.functions.tosVersionCurrent().call()
        self.c.send(self.vault.functions.setup(self.cip.address, version, b"\x55" * 32), self.c.stranger)
        self.expiry = self.c.now() + DAY
        self.c.send(self.vault.functions.offer(self.cip.address, self.tid, self.expiry), self.c.stranger, value=self.PRICE)

    def test_cancel_by_contract_buyer_is_credited_and_withdrawable(self):
        rc = self.c.send(self.vault.functions.cancel(self.cip.address, self.tid), self.c.stranger)
        deferred = self.cip.events.PaymentDeferred().process_receipt(rc, errors=DISCARD)[0]["args"]
        self.assertEqual((deferred["to"], deferred["amountWei"]), (self.vault.address, self.PRICE))
        self.assertEqual(self.cip.functions.pendingPayments(self.vault.address).call(), self.PRICE)

        before = self.c.balance(self.c.buyer2)
        self.c.send(self.vault.functions.withdraw(self.cip.address, self.c.buyer2), self.c.stranger)
        self.assertEqual(self.c.balance(self.c.buyer2) - before, self.PRICE)
        self.assertEqual(self.cip.functions.pendingPayments(self.vault.address).call(), 0)
        self.assertEqual(self.c.balance(self.cip.address), 0)

    def test_expired_refund_to_contract_buyer_is_credited(self):
        self.c.warp(self.expiry + 10)
        self.c.send(self.cip.functions.refundExpiredOffer(self.tid, self.vault.address), self.c.admin)
        self.assertEqual(self.cip.functions.pendingPayments(self.vault.address).call(), self.PRICE)

    def test_eoa_refunds_are_still_sent_directly(self):
        self.make_offer()
        before = self.c.balance(self.c.buyer)
        rc = self.c.send(self.cip.functions.cancelOffer(self.tid), self.c.buyer)
        gas = rc.gasUsed * rc.effectiveGasPrice
        self.assertEqual(self.c.balance(self.c.buyer) - before + gas, self.PRICE)
        self.assertEqual(self.cip.functions.pendingPayments(self.c.buyer).call(), 0)

    def test_withdraw_guards(self):
        self.assertReverts(self.cip.functions.withdrawPayments(self.c.buyer), self.c.buyer, "NOTHING_TO_WITHDRAW")
        self.assertReverts(self.cip.functions.withdrawPayments(ZERO), self.c.buyer, "ZERO_ADDR")


class TestPayoutsCannotBeGriefed(CipnftTestCase):
    """#13, hardened: a payout recipient gets bounded gas and its return data is ignored, so a
    seller contract that burns gas or returns a huge blob cannot make its own sale impossible to
    finalize (and then have the buyer's forced withdrawal recorded as a withdrawal after delivery)."""

    FINALIZE_GAS = 3_000_000  # what a wallet might send; ample for a normal finalize

    def setUp(self):
        super().setUp()
        c = self.c
        self.puppet = c.deploy(PUPPET, [], sender=c.stranger)
        version = self.cip.functions.tosVersionCurrent().call()
        for call in (
            self.cip.functions.setEncryptionPublicKey(b"\x66" * 32),
            self.cip.functions.acceptTos(version),
            self.cip.functions.mint("Puppet capsule", os.urandom(200), b"\xaa" * 80, Web3.keccak(b"dek"), b"", CLASSIC),
        ):
            self.exec_as_seller(call)
        self.tid = 1
        self.exec_as_seller(self.cip.functions.setListing(self.tid, True, self.PRICE))
        self.make_offer()
        self.exec_as_seller(self.cip.functions.deliverOffer(self.tid, c.buyer, b"\xb1" * 80, b""))

    def exec_as_seller(self, call):
        data = call._encode_transaction_data()
        return self.c.send(self.puppet.functions.exec(self.cip.address, data), self.c.stranger)

    def finalize_with_misbehaving_seller(self, mode):
        self.c.send(self.puppet.functions.setMode(mode), self.c.stranger)
        h = self.verified_hash()
        rc = self.c.send(self.cip.functions.finalizeOffer(self.tid, h), self.c.buyer, gas=self.FINALIZE_GAS)
        self.assertEqual(self.cip.functions.ownerOf(self.tid).call(), self.c.buyer)
        self.assertEqual(self.cip.functions.pendingPayments(self.puppet.address).call(), self.PRICE)
        deferred = self.cip.events.PaymentDeferred().process_receipt(rc, errors=DISCARD)[0]["args"]
        self.assertEqual((deferred["to"], deferred["amountWei"]), (self.puppet.address, self.PRICE))
        return rc

    def test_seller_returning_a_huge_blob_cannot_block_finalize(self):
        self.finalize_with_misbehaving_seller(3)

    def test_seller_burning_gas_costs_the_buyer_at_most_the_payout_gas(self):
        rc = self.finalize_with_misbehaving_seller(2)
        self.assertLess(rc.gasUsed, 400_000)

    def test_rejecting_seller_is_credited(self):
        self.finalize_with_misbehaving_seller(1)

    def test_credited_seller_withdraws_elsewhere(self):
        self.finalize_with_misbehaving_seller(3)
        before = self.c.balance(self.c.admin)
        self.exec_as_seller(self.cip.functions.withdrawPayments(self.c.admin))
        self.assertEqual(self.c.balance(self.c.admin) - before, self.PRICE)

    def test_accepting_contract_seller_is_paid_directly(self):
        self.c.send(self.puppet.functions.setMode(0), self.c.stranger)
        self.c.send(self.cip.functions.finalizeOffer(self.tid, self.verified_hash()), self.c.buyer)
        self.assertEqual(self.c.balance(self.puppet.address), self.PRICE)
        self.assertEqual(self.cip.functions.pendingPayments(self.puppet.address).call(), 0)


class TestIssue11DesignAndEvidence(CipnftTestCase):
    """#11 is by design (the buyer may withdraw until finalize); v1.1 binds both parties to the
    Terms and records a withdrawal after delivery on-chain."""

    def test_offer_requires_buyer_terms(self):
        self.mint_and_list()
        self.register_classic(self.c.buyer, 0x22)
        expiry = self.c.now() + DAY
        self.assertReverts(self.cip.functions.createOffer(self.tid, expiry), self.c.buyer, "TOS_NOT_ACCEPTED", value=self.PRICE)

    def test_delivery_requires_seller_to_accept_current_terms(self):
        self.mint_and_list()
        self.make_offer()
        self.c.send(self.cip.functions.addTosVersion("Terms v2"), self.c.admin)
        self.assertReverts(self.cip.functions.deliverOffer(self.tid, self.c.buyer, b"\xb1" * 80, b""), self.c.seller, "TOS_NOT_ACCEPTED")
        self.accept_tos(self.c.seller)
        self.deliver()

    def test_terms_versions_are_recorded_in_events(self):
        self.mint_and_list()
        b = self.c.buyer
        self.register_classic(b, 0x22)
        self.accept_tos(b)
        rc = self.c.send(self.cip.functions.createOffer(self.tid, self.c.now() + DAY), b, value=self.PRICE)
        self.assertEqual(self.cip.events.OfferCreated().process_receipt(rc, errors=DISCARD)[0]["args"]["tosVersion"], 1)
        rc, _ = self.deliver()
        self.assertEqual(self.cip.events.OfferDelivered().process_receipt(rc, errors=DISCARD)[0]["args"]["tosVersion"], 1)

    def test_buyer_can_still_withdraw_after_delivery_and_it_is_recorded(self):
        self.mint_and_list()
        self.make_offer()
        self.deliver()
        h = self.stored_delivery()["hash"]
        before = self.c.balance(self.c.buyer)
        rc = self.c.send(self.cip.functions.cancelOffer(self.tid), self.c.buyer)
        gas = rc.gasUsed * rc.effectiveGasPrice
        self.assertEqual(self.c.balance(self.c.buyer) - before + gas, self.PRICE)   # design: full refund
        ev = self.cip.events.OfferWithdrawnAfterDelivery().process_receipt(rc, errors=DISCARD)[0]["args"]
        self.assertEqual(ev["seller"], self.c.seller)
        self.assertEqual(ev["amountWei"], self.PRICE)
        self.assertEqual(ev["deliveryHash"], h)

    def test_expiry_refund_after_delivery_is_recorded(self):
        self.mint_and_list()
        expiry = self.make_offer(days=1)
        self.deliver()
        self.c.warp(expiry + 10)
        rc = self.c.send(self.cip.functions.refundExpiredOffer(self.tid, self.c.buyer), self.c.stranger)
        self.assertEqual(len(self.cip.events.OfferWithdrawnAfterDelivery().process_receipt(rc, errors=DISCARD)), 1)

    def test_withdrawal_without_delivery_emits_no_delivery_record(self):
        self.mint_and_list()
        self.make_offer()
        rc = self.c.send(self.cip.functions.cancelOffer(self.tid), self.c.buyer)
        self.assertEqual(len(self.cip.events.OfferWithdrawnAfterDelivery().process_receipt(rc, errors=DISCARD)), 0)

    def _withdrawal_records(self, rc):
        return self.cip.events.OfferWithdrawnAfterDelivery().process_receipt(rc, errors=DISCARD)

    def test_withdrawal_after_the_seller_made_the_delivery_stale_is_not_recorded(self):
        self.mint_and_list()
        self.make_offer()
        self.deliver()
        self.c.send(self.cip.functions.setTitle(self.tid, "Different capsule"), self.c.seller)
        rc = self.c.send(self.cip.functions.cancelOffer(self.tid), self.c.buyer)
        self.assertEqual(len(self._withdrawal_records(rc)), 0)
        self.assertEqual(len(self.cip.events.OfferCancelled().process_receipt(rc, errors=DISCARD)), 1)
        self.assertEqual(self.stored_delivery()["deliveredAt"], 0)

    def test_withdrawal_after_the_token_was_sold_to_someone_else_is_not_recorded(self):
        c = self.c
        self.mint_and_list()
        self.make_offer()
        self.deliver()                        # delivery to the first buyer closes the listing
        c.send(self.cip.functions.setListing(self.tid, True, self.PRICE), c.seller)
        self.make_offer(buyer=c.buyer2, key_byte=0x33)
        self.deliver(envelope=b"\xc2" * 80, buyer=c.buyer2)
        c.send(self.cip.functions.finalizeOffer(self.tid, self.verified_hash(c.buyer2)), c.buyer2)
        rc = c.send(self.cip.functions.cancelOffer(self.tid), c.buyer)
        self.assertEqual(len(self._withdrawal_records(rc)), 0)

    def test_withdrawal_after_burn_is_not_recorded(self):
        self.mint_and_list()
        self.make_offer()
        self.deliver()
        self.c.send(self.cip.functions.burn(self.tid), self.c.seller)
        rc = self.c.send(self.cip.functions.cancelOffer(self.tid), self.c.buyer)
        self.assertEqual(len(self._withdrawal_records(rc)), 0)


class TestIssue25InterfacesAndTransfers(CipnftTestCase):
    """#25 and plain transfers."""

    def test_erc721_transfer_surface_reverts_with_transfers_disabled(self):
        self.mint_and_list()
        s, x = self.c.seller, self.c.stranger
        fns = [
            self.cip.functions.transferFrom(s, x, self.tid),
            self.cip.functions.safeTransferFrom(s, x, self.tid),
            self.cip.functions.safeTransferFrom(s, x, self.tid, b""),
            self.cip.functions.approve(x, self.tid),
            self.cip.functions.setApprovalForAll(x, True),
        ]
        for fn in fns:
            self.assertReverts(fn, s, "TRANSFERS_DISABLED")
        self.assertTrue(self.cip.functions.supportsInterface(bytes.fromhex("80ac58cd")).call())

    def test_removed_declarations_are_gone(self):
        names = {i.get("name") for i in CIP["abi"]}
        for gone in ("DISABLED_USE_ACCEPT_OFFER", "NOT_AUTH", "UNSAFE_RECEIVER", "OfferAccepted", "PAY_FAILED", "REFUND_FAILED"):
            self.assertNotIn(gone, names)
        self.assertNotIn("receive", {i["type"] for i in CIP["abi"]})

    def test_plain_transfers_are_rejected(self):
        before = self.c.balance(self.cip.address)
        try:
            tx = self.c.w3.eth.send_transaction({"from": self.c.stranger, "to": self.cip.address, "value": 2 * ETH, "gas": 100_000})
            status = self.c.w3.eth.wait_for_transaction_receipt(tx).status
        except Exception:
            status = 0
        self.assertEqual(status, 0)
        self.assertEqual(self.c.balance(self.cip.address), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
