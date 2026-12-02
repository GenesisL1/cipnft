"""Browser tests of the CIPNFT dApp: real Chrome against a local chain.

Scenarios: a Classic sale and a post-quantum sale on v1.1, a sale on the v1.0 contract,
view keys, a delivery replaced after the buyer checked it, cancelling after a delivery,
hostile titles and content, account and chain switching, Disconnect, keyboard use of dialogs
and menus, switching to an earlier contract, the contract administration page (deploy,
wind down, Terms), a capsule and key made by the v1.0 client, the whole sale on a phone
screen, and the light and dark themes on every page.

    pip install -r tests/e2e/requirements.txt && python3 -m playwright install chromium
    python3 tests/e2e/run_e2e.py [scenario ...]

See tests/e2e/README.md for options (system Chrome, prebuilt artifacts, accessibility checks).
"""
import json
import os
import re
import subprocess
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import (  # noqa: E402
    PASSED, Actor, Env, browser, build_artifacts, build_site, check, phone_view, workdir)
from web3 import Web3  # noqa: E402

ETH = 10**18
SHOTS = os.environ.get("CIPNFT_E2E_OUT") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
ART = {}          # "v10" / "v11" -> artifact
HAVE_OLD = False  # v1.0 client available under /old

# ---------------------------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------------------------
def setup_classic(a):
    a.goto("mint.html#overview")
    p = a.page
    p.get_by_role("button", name="Create key").click()
    d = a.dialog("Back up your key")
    with p.expect_download() as dl:
        d.get_by_role("button", name="Download backup").click()
    backup = open(dl.value.path()).read()
    check("SEED_HEX=0x" in backup and a.address in backup, f"{a.name}: Classic key backup file downloaded")
    d.get_by_role("button", name="Done").click()
    p.get_by_role("button", name="Register key").click()
    a.dialog("Register your key").get_by_role("button", name="Register key").click()
    a.toast("Classic key registered.")
    check(p.locator(".step[data-done='true']").count() >= 3, f"{a.name}: overview shows key created and registered")
    return re.search(r"SEED_HEX=(0x[0-9a-f]+)", backup).group(1)


def setup_pqc(a, signed=False):
    a.goto("mint.html#keys")
    p = a.page
    card = p.locator("section.panel").filter(has_text="Post-quantum key")
    card.get_by_role("button", name="Create with wallet signature" if signed else "Generate key").click()
    d = a.dialog("Back up your key")
    with p.expect_download() as dl:
        d.get_by_role("button", name="Download backup").click()
    check("PQC_SEED_HEX=0x" in open(dl.value.path()).read(), f"{a.name}: post-quantum key backup downloaded")
    d.get_by_role("button", name="Done").click()
    card = p.locator("section.panel").filter(has_text="Post-quantum key")
    card.get_by_role("button", name="Register on-chain").click()
    a.dialog("Register your key").get_by_role("button", name="Register key").click()
    a.toast("Post-quantum key registered.")
    card = p.locator("section.panel").filter(has_text="Post-quantum key")
    card.locator(".status").filter(has_text="Ready").wait_for()
    check(True, f"{a.name}: post-quantum key ready")


def accept_terms_overview(a):
    a.goto("mint.html#overview")
    a.page.get_by_role("button", name="Accept Terms").click()
    a.page.locator(".step[data-done='true']").nth(3).wait_for()
    check(True, f"{a.name}: Terms accepted from the overview")


def seal(a, title, content, pqc=False, view_key=False, expect_terms_prompt=False):
    a.goto("mint.html#seal")
    p = a.page
    p.fill("#seal-title", title)
    p.fill("#seal-content", content)
    if pqc:
        p.locator("label.choice").filter(has_text="Post-quantum").click()
    vk = None
    if view_key:
        p.check("#seal-vk")
        vk = p.locator("input[aria-label='View key']").input_value()
    p.locator("aside.summary").get_by_role("button", name="Seal and mint").click()
    a.dialog("Seal this capsule?").get_by_role("button", name="Seal and mint").click()
    if expect_terms_prompt:
        a.dialog("Accept the Terms").get_by_role("button", name="Accept Terms").click()
    done = p.locator(".callout").filter(has_text="is sealed")
    done.wait_for(timeout=120000)
    tid = int(re.search(r"Capsule #(\d+) is sealed", done.inner_text()).group(1))
    check(tid > 0, f"{a.name}: sealed capsule #{tid} ({'post-quantum' if pqc else 'Classic'}{', view key' if view_key else ''})")
    return tid, vk


def list_for_sale(a, tid, price="2.5"):
    a.goto("mint.html#capsules")
    p = a.page
    card = p.locator(f"article.capsule[data-token='{tid}']")
    card.get_by_role("button", name="List for sale").click()
    d = a.dialog(f"List capsule #{tid} for sale")
    d.locator("#list-price").fill(price)
    d.get_by_role("button", name="List for sale").click()
    a.toast(f"Capsule #{tid} is listed")
    check(True, f"{a.name}: listed capsule #{tid} at {price}")


def make_offer(a, tid, expect_terms_prompt=True):
    a.goto(f"marketplace.html#capsule-{tid}")
    p = a.page
    d = a.dialog(f"Capsule #{tid}")
    d.get_by_role("button", name=re.compile(r"^Make offer for")).click()
    if expect_terms_prompt:
        a.dialog("Accept the Terms").get_by_role("button", name="Accept Terms").click()
    a.toast(f"Offer made on capsule #{tid}")
    p.keyboard.press("Escape")
    check(True, f"{a.name}: offer made on capsule #{tid} from the marketplace")


def deliver(a, tid, buyer_label="Deliver key", view_key_mode=None):
    a.goto("mint.html#deals")
    p = a.page
    row = p.locator(".row").filter(has=p.locator(f"a[href='#open-{tid}']"))
    row.get_by_role("button", name=buyer_label).click()
    d = a.dialog(f"Deliver the key of capsule #{tid}")
    if view_key_mode:
        d.locator(f"input[name=deliver-vk][value={view_key_mode}]").check(force=True)
    d.get_by_role("button", name="Deliver key").click()
    a.toast(f"Key delivered for capsule #{tid}")
    check(True, f"{a.name}: delivered the key of capsule #{tid}")


def open_check(a, tid):
    a.goto("mint.html#deals")
    p = a.page
    row = p.locator(".row").filter(has=p.locator(f"a[href='#open-{tid}']"))
    row.get_by_role("button", name="Check and buy").click()
    d = a.dialog(f"Check capsule #{tid}")
    d.locator(".reveal-box pre").wait_for(timeout=120000)
    return d


def buy(a, tid, content, w3, seller, amount_wei):
    d = open_check(a, tid)
    shown = d.locator(".reveal-box pre").inner_text()
    check(shown == content, f"{a.name}: the check shows the delivered contents before paying")
    before = w3.eth.get_balance(seller)
    d.get_by_role("button", name=re.compile(r"^Complete purchase for")).click()
    a.toast(f"Capsule #{tid} is yours.")
    check(w3.eth.get_balance(seller) - before == amount_wei, f"{a.name}: seller received the escrow for capsule #{tid}")


def open_own(a, tid, content):
    a.goto(f"mint.html#open-{tid}")
    p = a.page
    p.get_by_role("button", name="Open with your key").click()
    pre = p.locator("article.capsule pre.capsule-plain")
    pre.wait_for()
    check(pre.inner_text() == content, f"{a.name}: opened capsule #{tid} with own key")


def owner_of(w3, contract, tid):
    return contract.functions.ownerOf(tid).call()



# ---------------------------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------------------------
def scenario_v11(b, env):
    print("v1.1: Classic sale, view key, hostile content, replaced delivery, cancel after delivery", flush=True)
    w3 = Web3(Web3.HTTPProvider(env.rpc_url))
    cip = w3.eth.contract(address=env.info["v11"], abi=ART["v11"]["abi"])
    seller = Actor(b, env, "v11", 1, "seller", SHOTS)
    buyer = Actor(b, env, "v11", 2, "buyer", SHOTS)
    stranger = Actor(b, env, "v11", 3, "stranger", SHOTS)
    try:
        setup_classic(seller)
        accept_terms_overview(seller)
        content = "Synthesis route, step 3: add 2.5 mL of reagent B at 4 °C.\nΔG = −12.3 kJ/mol; résumé ✓"
        tid, vk = seal(seller, "Synthesis Route 7", content, view_key=True)
        seller.shot("v11_sealed")
        open_own(seller, tid, content)
        seller.shot("v11_opened")

        # view key in another browser profile, without owning the capsule
        stranger.goto(f"mint.html#open-{tid}")
        stranger.page.fill("#vk-in", vk)
        stranger.page.get_by_role("button", name="Open with view key").click()
        stranger.page.locator("pre.capsule-plain").wait_for()
        check(stranger.page.locator("pre.capsule-plain").inner_text() == content, "stranger: opened the capsule with its view key")

        list_for_sale(seller, tid, "2.5")
        seller.shot("v11_capsules")
        seller.goto("mint.html#keys")
        seller.shot("v11_keys")
        seller.goto("mint.html#overview")
        seller.shot("v11_overview")
        stranger.goto("dashboard.html")
        stranger.shot("v11_home")
        stranger.goto("marketplace.html")
        stranger.shot("v11_marketplace")
        stranger.goto("terms.html")
        stranger.shot("v11_terms")

        setup_classic(buyer)
        make_offer(buyer, tid, expect_terms_prompt=True)
        deliver(seller, tid)
        seller.shot("v11_deals_seller")
        buyer.goto("mint.html#deals")
        buyer.shot("v11_deals_buyer")
        buy(buyer, tid, content, w3, seller.address, int(2.5 * ETH))
        check(owner_of(w3, cip, tid) == buyer.address, "chain: the buyer owns the capsule after the purchase")
        open_own(buyer, tid, content)

        # hostile title and content must render as text
        hostile_title = "<img src=x onerror=alert(1)>"
        hostile = "<script>alert(2)</script><img src=x onerror=alert(3)>"
        tid2, _ = seal(seller, hostile_title, hostile)
        list_for_sale(seller, tid2, "1")
        buyer.goto("marketplace.html")
        title_el = buyer.page.locator(f"article.capsule[data-token='{tid2}'] .capsule-title")
        check(title_el.inner_text() == hostile_title, "hostile title is shown as text in the marketplace")
        open_own(seller, tid2, hostile)
        check(buyer.page.locator("img[src='x']").count() == 0 and seller.page.locator("img[src='x']").count() == 0,
              "no element was created from hostile title or content")

        # the buyer pays only for the delivery it checked
        make_offer(buyer, tid2, expect_terms_prompt=False)
        deliver(seller, tid2)
        d = open_check(buyer, tid2)
        buyer.shot("v11_check_dialog")
        deliver(seller, tid2, buyer_label="Replace delivery")      # seller swaps after the check
        d.get_by_role("button", name=re.compile(r"^Complete purchase for")).click()
        buyer.toast("The delivery changed after you checked it")
        check(owner_of(w3, cip, tid2) == seller.address, "a delivery replaced after the check is not paid for")
        buyer.page.keyboard.press("Escape")

        # cancelling after a delivery warns about the Terms and is recorded
        buyer.goto("mint.html#deals")
        row = buyer.page.locator(".row").filter(has=buyer.page.locator(f"a[href='#open-{tid2}']"))
        row.get_by_role("button", name="Cancel offer").click()
        cd = buyer.dialog("Cancel this offer?")
        check("the Terms you accepted govern payment for a correct delivery" in cd.inner_text(), "cancelling after a delivery shows the Terms note")
        cd.get_by_role("button", name="Cancel anyway").click()
        buyer.toast("Offer cancelled")
        logs = cip.events.OfferWithdrawnAfterDelivery().get_logs(from_block=0)
        check(any(l["args"]["tokenId"] == tid2 for l in logs), "chain: the withdrawal after delivery was recorded")

        # account switch: header and views follow the wallet
        seller.goto("mint.html#capsules")
        seller.page.evaluate("window.__wallet.setAccount(2)")
        short = buyer.address[:6]
        seller.page.locator(".wallet-btn .addr").filter(has_text=short).wait_for()
        seller.page.locator(f"article.capsule[data-token='{tid}']").wait_for()
        check(True, "account switch: header and capsule list follow the new account")
        seller.page.evaluate("window.__wallet.setAccount(1)")
        seller.page.locator(".wallet-btn .addr").filter(has_text=seller.address[:6]).wait_for()

        # wallet menu by keyboard, and a Disconnect that survives a reload
        p = seller.page
        p.locator(".wallet-btn").click()
        p.locator(".menu-pop").wait_for()
        first = p.evaluate("document.activeElement.textContent")
        p.keyboard.press("ArrowDown")
        second = p.evaluate("document.activeElement.textContent")
        check(first == "Copy address" and second == "Encryption keys", f"wallet menu: focus starts on the first item and arrow keys move it ({first} → {second})")
        p.keyboard.press("Escape")
        check(p.locator(".menu-pop").count() == 0 and p.evaluate("document.activeElement.classList.contains('wallet-btn')"),
              "wallet menu: Escape closes it and returns focus to the wallet button")
        p.locator(".wallet-btn").click()
        p.get_by_role("menuitem", name="Disconnect").click()
        p.locator(".wallet-btn .label-full").wait_for()
        seller.goto("mint.html#capsules")
        p.wait_for_timeout(500)
        check(p.locator(".wallet-btn .addr").count() == 0 and p.locator(".wallet-btn .label-full").count() == 1,
              "disconnect: the page stays disconnected after a reload")
        p.evaluate("window.__wallet.setAccount(2)")
        p.wait_for_timeout(400)
        check(p.locator(".wallet-btn .addr").count() == 0, "disconnect: a wallet account switch does not reconnect the page")
        p.evaluate("window.__wallet.setAccount(1)")
        p.locator(".wallet-btn").click()
        p.locator(".wallet-btn .addr").filter(has_text=seller.address[:6]).wait_for()
        p.locator(f"article.capsule[data-token='{tid2}']").wait_for()
        check(True, "connect again after disconnecting: the Vault reloads the account's capsules")

        # wrong network: notice and switch back
        seller.page.evaluate("window.__wallet.setChain('0x1')")
        seller.page.locator(".notice-bar").filter(has_text="Your wallet is on chain 1").wait_for()
        seller.page.get_by_role("button", name=re.compile(r"^Switch to ")).first.click()
        seller.page.locator(".notice-bar").wait_for(state="detached")
        check(True, "wrong network: notice shown, switching back clears it")

        for a in (seller, buyer, stranger):
            check(not a.native_dialogs, f"{a.name}: no native alert/confirm dialogs ({a.native_dialogs[:2]})")
            check(not a.js_errors, f"{a.name}: no uncaught page errors ({a.js_errors[:2]})")
    except Exception:
        for a in (seller, buyer, stranger):
            try: a.shot(f"FAIL_v11_{a.name}")
            except Exception: pass
        raise
    finally:
        for a in (seller, buyer, stranger):
            a.close()


def scenario_pqc(b, env):
    print("v1.1: post-quantum sale", flush=True)
    w3 = Web3(Web3.HTTPProvider(env.rpc_url))
    cip = w3.eth.contract(address=env.info["v11"], abi=ART["v11"]["abi"])
    seller = Actor(b, env, "v11", 4, "pqc-seller", SHOTS)
    buyer = Actor(b, env, "v11", 5, "pqc-buyer", SHOTS)
    try:
        setup_pqc(seller, signed=False)
        content = "Lattice-protected lab notes: sample 14 shows 3.2x binding at pH 6.8."
        tid, _ = seal(seller, "Binding Assay Notes", content, pqc=True, expect_terms_prompt=True)
        list_for_sale(seller, tid, "3")
        setup_pqc(buyer, signed=True)
        # dialogs: focus stays inside, and Escape closes only the topmost one
        buyer.goto(f"marketplace.html#capsule-{tid}")
        d = buyer.dialog(f"Capsule #{tid}")
        d.get_by_role("button", name=re.compile(r"^Make offer for")).wait_for()
        bp = buyer.page
        check(bp.evaluate("document.activeElement.getAttribute('role') === 'dialog'"), "dialog: focus moves to the dialog when it opens")
        for _ in range(12):
            bp.keyboard.press("Tab")
        check(bp.evaluate("!!document.activeElement.closest('[role=dialog]')"), "dialog: Tab keeps focus inside the dialog")
        bp.keyboard.press("Shift+Tab")
        check(bp.evaluate("!!document.activeElement.closest('[role=dialog]')"), "dialog: Shift+Tab keeps focus inside the dialog")
        d.get_by_role("button", name=re.compile(r"^Make offer for")).click()
        buyer.dialog("Accept the Terms")
        bp.keyboard.press("Escape")
        bp.wait_for_timeout(300)
        check(bp.get_by_role("dialog").filter(has_text="Accept the Terms").count() == 0 and bp.get_by_role("dialog").filter(has_text=f"Capsule #{tid}").count() == 1,
              "dialog: Escape closes only the Terms prompt, not the capsule dialog under it")
        check(bp.locator(".toast").filter(has_text="Offer made").count() == 0, "declining the Terms prompt makes no offer")
        bp.keyboard.press("Escape")
        make_offer(buyer, tid, expect_terms_prompt=True)
        deliver(seller, tid)
        buy(buyer, tid, content, w3, seller.address, 3 * ETH)
        check(owner_of(w3, cip, tid) == buyer.address, "chain: the post-quantum capsule changed hands")
        open_own(buyer, tid, content)
        for a in (seller, buyer):
            check(not a.js_errors, f"{a.name}: no uncaught page errors ({a.js_errors[:2]})")
    except Exception:
        for a in (seller, buyer):
            try: a.shot(f"FAIL_pqc_{a.name}")
            except Exception: pass
        raise
    finally:
        seller.close(); buyer.close()


def scenario_v10(b, env):
    print("v1.0 deployment: Classic sale through the legacy interface", flush=True)
    w3 = Web3(Web3.HTTPProvider(env.rpc_url))
    cip = w3.eth.contract(address=env.info["v10"], abi=ART["v10"]["abi"])
    seller = Actor(b, env, "v10", 6, "v10-seller", SHOTS)
    buyer = Actor(b, env, "v10", 7, "v10-buyer", SHOTS)
    try:
        setup_classic(seller)
        content = "v1.0 capsule contents"
        tid, _ = seal(seller, "Legacy Contract Capsule", content, expect_terms_prompt=True)
        list_for_sale(seller, tid, "1.5")
        setup_classic(buyer)
        make_offer(buyer, tid, expect_terms_prompt=False)
        deliver(seller, tid)
        buy(buyer, tid, content, w3, seller.address, int(1.5 * ETH))
        check(owner_of(w3, cip, tid) == buyer.address, "chain: v1.0 capsule changed hands")
        open_own(buyer, tid, content)
        for a in (seller, buyer):
            check(not a.js_errors, f"{a.name}: no uncaught page errors ({a.js_errors[:2]})")
    except Exception:
        for a in (seller, buyer):
            try: a.shot(f"FAIL_v10_{a.name}")
            except Exception: pass
        raise
    finally:
        seller.close(); buyer.close()


def scenario_switch(b, env):
    print("Earlier contracts: switch to v1.0 and open a capsule made there", flush=True)
    w3 = Web3(Web3.HTTPProvider(env.rpc_url))
    v10 = w3.eth.contract(address=env.info["v10"], abi=ART["v10"]["abi"])
    holder = env.accounts[7]          # bought a capsule on v1.0 in scenario_v10
    tid = v10.functions.ownedTokenAt(holder, 0).call()
    a = Actor(b, env, "v11", 7, "switcher", SHOTS, previous=["v10"])
    p = a.page
    short = lambda addr: addr[:6] + "…" + addr[-4:]
    try:
        a.goto("mint.html#capsules")
        check(p.locator(".notice-bar").filter(has_text="earlier CIPNFT contract").count() == 0,
              "current contract in use by default, no earlier-contract notice")
        check(p.locator("#footer-contract").inner_text().strip() == short(env.info["v11"]), "footer shows the current contract")
        p.locator("button.net").click()
        d = a.dialog("Network")
        check(d.get_by_text("v1.0 (first deployment)").count() >= 1, "network dialog lists the earlier contract")
        with p.expect_navigation():
            d.get_by_role("button", name="Use this contract").click()
        p.wait_for_function("window.CIPNFT && window.CIPNFT.state.ready === true")
        a.goto("mint.html#capsules")
        check(p.locator(".notice-bar").filter(has_text="earlier CIPNFT contract").count() == 1, "notice while the earlier contract is in use")
        check(p.locator("#footer-contract").inner_text().strip() == short(env.info["v10"]), "footer shows the earlier contract")
        p.locator(f"article.capsule[data-token='{tid}']").wait_for()
        check(True, "Vault lists the capsule owned on the earlier contract")
        a.goto("mint.html#overview")
        p.get_by_role("button", name="Create key").click()
        dd = a.dialog("Back up your key")
        with p.expect_download():
            dd.get_by_role("button", name="Download backup").click()
        dd.get_by_role("button", name="Done").click()
        p.wait_for_timeout(500)
        check(p.locator(".step[data-done='true']").count() >= 3,
              "the same wallet signature recreates the key registered on the earlier contract")
        open_own(a, tid, "v1.0 capsule contents")
        a.shot("switch_v10_opened")
        with p.expect_navigation():
            p.locator(".notice-bar").get_by_role("button", name="Use the current contract").click()
        p.wait_for_function("window.CIPNFT && window.CIPNFT.state.ready === true")
        p.wait_for_timeout(400)
        check(p.locator(".notice-bar").filter(has_text="earlier CIPNFT contract").count() == 0, "back on the current contract")
        a.goto(f"mint.html?contract={env.info['v10']}#capsules")
        check(p.locator(".notice-bar").filter(has_text="earlier CIPNFT contract").count() == 1, "a ?contract= link selects a listed earlier contract")
        a.goto(f"mint.html?contract={env.accounts[3]}#capsules")
        check(p.locator(".notice-bar").filter(has_text="earlier CIPNFT contract").count() == 1,
              "an unlisted ?contract= value is ignored")
        check(not a.js_errors, f"{a.name}: no uncaught page errors ({a.js_errors[:2]})")
    except Exception:
        try: a.shot("FAIL_switch")
        except Exception: pass
        raise
    finally:
        a.close()


def scenario_admin(b, env):
    print("Contract administration page: deploy v1.1, refund expired offers, withdraw fees, publish Terms", flush=True)
    from eth_utils import keccak
    w3 = Web3(Web3.HTTPProvider(env.rpc_url))
    v10 = w3.eth.contract(address=env.info["v10"], abi=ART["v10"]["abi"])
    admin, seller, buyer = env.accounts[0], env.accounts[2], env.accounts[3]
    tx = lambda fn, sender, value=0: w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender, "value": value, "gas": 3_000_000}))
    # A capsule on v1.0 with a fee, and an offer on it that expires.
    tx(v10.functions.setFees(0, ETH), admin)
    tx(v10.functions.acceptTos(v10.functions.tosVersionCurrent().call()), seller)
    tx(v10.functions.setEncryptionPublicKey(b"\x11" * 32), seller)
    tx(v10.functions.mint("Wind down sample", b"\x22" * 64, b"\x33" * 80, keccak(b"dek"), b"", 0), seller, ETH)
    tid = v10.functions.ownedTokenAt(seller, v10.functions.ownedCount(seller).call() - 1).call()
    tx(v10.functions.setListing(tid, True, ETH), seller)
    tx(v10.functions.setEncryptionPublicKey(b"\x44" * 32), buyer)
    now = w3.eth.get_block("latest")["timestamp"]
    tx(v10.functions.createOffer(tid, now + 3600), buyer, ETH)
    w3.provider.make_request("evm_increaseTime", [hex(2 * 3600)])
    fees_before = v10.functions.accumulatedFees().call()
    check(fees_before >= ETH, "setup: v1.0 holds collected fees")
    buyer_before = w3.eth.get_balance(buyer)

    ctx = b.new_context(viewport={"width": 1360, "height": 900}, accept_downloads=True)
    cfg = env.config_js("v10")
    ctx.route("**/config.js", lambda r: r.fulfill(status=200, content_type="application/javascript", body=cfg))
    ctx.add_init_script(env.shim(current=0))
    ctx.set_default_timeout(60000)
    p = ctx.new_page()
    errors = []
    p.on("pageerror", lambda e: errors.append(str(e)))
    try:
        p.goto(f"{env.base}/deploy/contract/admin.html")
        p.locator("#artifact-facts dd").first.wait_for()
        check("1.1.0" in p.locator("#artifact-facts").inner_text(), "admin page loads the v1.1 artifact and checks its hash")
        p.get_by_role("button", name="Connect wallet").click()
        p.locator("#wallet-status").filter(has_text=admin).wait_for()
        p.get_by_role("button", name="Load current Terms").click()
        p.locator("#terms-info").filter(has_text="keccak256").wait_for()
        terms = p.locator("#terms").input_value()
        check(terms.startswith("CIPNFT TERMS OF SERVICE"), "Terms loaded from the v1.0 contract and checked against their hash")
        p.get_by_role("button", name="Copy fees and offer rules from the contract above").click()
        p.wait_for_function("document.querySelector('#flat-fee').value === '1.0'")
        check(p.locator("#max-days").input_value() == "7", "fees and offer rules copied from v1.0")
        check(p.locator("#deploy").is_disabled(), "Deploy stays disabled until the review box is ticked")
        p.locator("#reviewed").check()
        p.get_by_role("button", name="Deploy contract").click()
        p.locator("#deploy-log li").filter(has_text="Done.").wait_for(timeout=120000)
        log = p.locator("#deploy-log").inner_text()
        check("Deployed code matches the artifact" in log and "Mismatch" not in log, "deployment checked against the artifact and read back")
        snippet = p.locator("#config-snippet").inner_text()
        addr = re.search(r'CONTRACT_ADDRESS: "(0x[0-9a-fA-F]{40})"', snippet).group(1)
        check(env.info["v10"] in snippet and "PREVIOUS_CONTRACTS" in snippet, "config snippet lists the new contract and keeps v1.0 as an earlier one")
        art = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "deploy", "contract", "CryptonftEncryptedListingNFT.json")))
        new = w3.eth.contract(address=addr, abi=art["abi"])
        check("0x" + w3.eth.get_code(addr).hex().removeprefix("0x") == art["deployedBytecode"], "chain: deployed code equals the release artifact")
        check(new.functions.VERSION().call() == "1.1.0" and new.functions.admin().call() == admin, "chain: VERSION 1.1.0, admin is the deploying wallet")
        check(new.functions.flatMintFeeWei().call() == ETH and new.functions.tosHash(1).call() == keccak(terms.encode()), "chain: fees and Terms as entered")
        with p.expect_download() as dl:
            p.get_by_role("button", name="Download deployment record").click()
        rec = json.load(open(dl.value.path()))
        check(rec["address"] == addr and rec["terms"]["keccak256"] == "0x" + keccak(terms.encode()).hex(), "deployment record downloaded")

        # The record switches a config.js written like the site's (deploy/contract/apply_config.py).
        repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
        site_cfg = open(os.path.join(repo, "config.js"), encoding="utf-8").read()
        site_cfg = re.sub(r'CONTRACT_ADDRESS: "0x[0-9a-fA-F]{40}"', f'CONTRACT_ADDRESS: "{env.info["v10"]}"', site_cfg)
        site_cfg = re.sub(r"EXPECTED_CHAIN_ID: \d+", f"EXPECTED_CHAIN_ID: {env.info['chainId']}", site_cfg)
        cfg_path = os.path.join(SHOTS, "config_applied.js")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            fh.write(site_cfg)
        out = subprocess.run([sys.executable, os.path.join(repo, "deploy", "contract", "apply_config.py"), dl.value.path(),
                              "--config", cfg_path], capture_output=True, text=True)
        applied = open(cfg_path, encoding="utf-8").read().lower()
        check(out.returncode == 0 and f'contract_address: "{addr.lower()}"' in applied and 'contract_label: "v1.1"' in applied
              and f'{{ address: "{env.info["v10"].lower()}", label: "v1.0 (first deployment)" }}' in applied
              and f"deployment_block: {rec['block']}" in applied, f"apply_config.py points config.js at the new contract ({out.stderr.strip()[:120]})")

        p.get_by_role("button", name="Scan contract").click()
        p.locator("#wind-offers table").wait_for()
        check("Expired: refundable" in p.locator("#wind-offers").inner_text(), "wind-down lists the expired v1.0 offer")
        p.get_by_role("button", name="Refund expired offers").click()
        p.locator("#wind-offers").filter(has_text="No open offers").wait_for(timeout=120000)
        check(w3.eth.get_balance(buyer) == buyer_before + ETH, "chain: the buyer got the escrow back")
        p.locator("#fees-to").fill(env.accounts[4])
        before4 = w3.eth.get_balance(env.accounts[4])
        p.get_by_role("button", name="Withdraw fees").click()
        p.locator("#wind-log li").filter(has_text="Withdraw").filter(has_text="confirmed").wait_for(timeout=120000)
        check(v10.functions.accumulatedFees().call() == 0 and w3.eth.get_balance(env.accounts[4]) == before4 + fees_before, "chain: fees withdrawn to the chosen address")

        p.locator("#tos-address").fill(addr)
        p.locator("#tos-text").fill("CIPNFT TERMS OF SERVICE, version 2 for testing.")
        p.get_by_role("button", name="Publish Terms version").click()
        p.locator("#tos-log li").filter(has_text="current Terms version is now 2").wait_for(timeout=120000)
        check(new.functions.tosVersionCurrent().call() == 2, "chain: new Terms version published")
        p.screenshot(path=os.path.join(SHOTS, "admin_page.png"), full_page=True)
        check(not errors, f"admin page: no uncaught errors ({errors[:2]})")
    except Exception:
        try: p.screenshot(path=os.path.join(SHOTS, "FAIL_admin.png"), full_page=True)
        except Exception: pass
        raise
    finally:
        ctx.close()


def scenario_old_client(b, env):
    print("Compatibility: capsule and key made by the previous client", flush=True)
    a = Actor(b, env, "v11", 8, "old-client", SHOTS)
    try:
        a.page.goto(f"{env.base}/old/mint.html", wait_until="domcontentloaded")
        a.page.wait_for_function("window.CIPNFT && typeof CIPNFT.mintEncrypted === 'function'")
        res = a.page.evaluate("""async () => {
            await CIPNFT.bootstrap();
            await CIPNFT.connectWallet();
            await CIPNFT.deriveKeyFromSignature();
            await CIPNFT.registerPubKey();
            await CIPNFT.acceptCurrentTos();
            const r = await CIPNFT.mintEncrypted({ title: 'Old client capsule', plaintextUtf8: 'made by the previous client', encMode: 0 });
            return { tokenId: r.tokenId, seed: CIPNFT.state.classicSeedHex };
        }""")
        check(res["tokenId"] > 0, f"old client: minted capsule #{res['tokenId']}")
        open_own(a, res["tokenId"], "made by the previous client")
        seed_new = a.page.evaluate("""async () => { CIPNFT.clearSeed(); await CIPNFT.deriveKeyFromSignature(); return CIPNFT.state.classicSeedHex; }""")
        check(seed_new == res["seed"], "the new client derives the same Classic key from the wallet signature")
    except Exception:
        try: a.shot("FAIL_old_client")
        except Exception: pass
        raise
    finally:
        a.close()


def scenario_phone(b, env):
    print("Phone (390 px): the whole Classic sale on a small screen", flush=True)
    w3 = Web3(Web3.HTTPProvider(env.rpc_url))
    cip = w3.eth.contract(address=env.info["v11"], abi=ART["v11"]["abi"])
    seller = Actor(b, env, "v11", 9, "m-seller", SHOTS, mobile=True)
    buyer = Actor(b, env, "v11", 0, "m-buyer", SHOTS, mobile=True)
    try:
        seller.goto("dashboard.html")
        phone_view(seller, "home")
        seller.page.get_by_role("button", name="Workspace navigation").click()
        seller.page.wait_for_timeout(200)
        phone_view(seller, "home_menu")
        seller.page.keyboard.press("Escape")
        seller.goto("mint.html#overview")
        phone_view(seller, "overview_new")
        setup_classic(seller)
        phone_view(seller, "overview_keys")
        accept_terms_overview(seller)
        seller.goto("mint.html#seal")
        seller.page.fill("#seal-title", "Field Notes 12")
        phone_view(seller, "seal_form")
        content = "Phone-sealed notes: the sample at 37 °C doubled in 40 minutes."
        tid, _ = seal(seller, "Field Notes 12", content, view_key=True)
        phone_view(seller, "sealed")
        list_for_sale(seller, tid, "4")
        phone_view(seller, "capsules")
        seller.goto("mint.html#keys")
        phone_view(seller, "keys")
        seller.goto("terms.html")
        phone_view(seller, "terms")

        setup_classic(buyer)
        buyer.goto("marketplace.html")
        phone_view(buyer, "marketplace")
        buyer.goto(f"marketplace.html#capsule-{tid}")
        buyer.dialog(f"Capsule #{tid}")
        phone_view(buyer, "capsule_dialog")
        make_offer(buyer, tid, expect_terms_prompt=True)
        deliver(seller, tid)
        phone_view(seller, "deals_seller")
        buyer.goto("mint.html#deals")
        phone_view(buyer, "deals_buyer")
        d = open_check(buyer, tid)
        phone_view(buyer, "check_dialog")
        d.get_by_role("button", name=re.compile(r"^Complete purchase for")).click()
        buyer.toast(f"Capsule #{tid} is yours.")
        check(owner_of(w3, cip, tid) == buyer.address, "phone: the buyer owns the capsule after the purchase")
        open_own(buyer, tid, content)
        phone_view(buyer, "opened")
        buyer.page.locator(".wallet-btn").click()
        buyer.page.wait_for_timeout(200)
        phone_view(buyer, "wallet_menu")
        for a in (seller, buyer):
            check(not a.native_dialogs, f"{a.name}: no native alert/confirm dialogs ({a.native_dialogs[:2]})")
            check(not a.js_errors, f"{a.name}: no uncaught page errors ({a.js_errors[:2]})")
    except Exception:
        for a in (seller, buyer):
            try: a.shot(f"FAIL_phone_{a.name}")
            except Exception: pass
        raise
    finally:
        seller.close(); buyer.close()


def scenario_theme(b, env):
    print("Themes: first paint, system default, the switch, persistence and sync; every page in dark", flush=True)
    cfg = env.config_js("v11", previous=["v10"] if env.info.get("v10") else None)

    def context(scheme="light", mobile=False, init=None):
        ctx = b.new_context(viewport={"width": 390, "height": 844} if mobile else {"width": 1360, "height": 900},
                            device_scale_factor=2 if mobile else 1, is_mobile=mobile, has_touch=mobile, color_scheme=scheme)
        ctx.route("**/config.js", lambda r: r.fulfill(status=200, content_type="application/javascript", body=cfg))
        ctx.add_init_script(env.shim(current=6))
        if init:
            ctx.add_init_script(init)
        ctx.set_default_timeout(60000)
        return ctx

    theme = lambda p: p.evaluate("document.documentElement.getAttribute('data-theme')")
    stored = lambda p: p.evaluate("(() => { try { return localStorage.getItem('cipnft-theme'); } catch (_) { return 'denied'; } })()")
    toggle = lambda p: p.locator(".theme-toggle")
    errors = []

    # First paint: theme-init.js alone (theme.js blocked) picks the system theme before styles load.
    ctx = context("dark")
    ctx.route("**/theme.js", lambda r: r.abort())
    p = ctx.new_page()
    p.goto(f"{env.base}/index.html", wait_until="domcontentloaded")
    check(theme(p) == "dark" and p.evaluate("document.querySelector('meta[name=theme-color]').content") == "#0b1424",
          "first paint: a dark system gives the dark theme before theme.js runs")
    check(p.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(10, 20, 36)", "first paint: dark page background")
    ctx.close()

    # The switch on the portal: system default, explicit choice, persistence, sync to other pages.
    ctx = context("light")
    p = ctx.new_page()
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.goto(f"{env.base}/index.html", wait_until="load")
    check(theme(p) == "light" and stored(p) is None, "portal: a light system gives the light theme, nothing stored")
    check(toggle(p).count() == 1 and toggle(p).get_attribute("aria-label") == "Light theme, switch to dark",
          "portal: one theme switch, named after its visible label")
    other = ctx.new_page()
    other.on("pageerror", lambda e: errors.append(str(e)))
    other.goto(f"{env.base}/dashboard.html", wait_until="domcontentloaded")
    other.wait_for_function("window.CIPNFT && window.CIPNFT.state.ready === true && document.querySelector('.site-header .theme-toggle')")
    check(theme(other) == "light" and other.locator(".header-tools .theme-toggle").count() == 1, "workspace: the switch sits in the header tools")
    toggle(p).click()
    check(theme(p) == "dark" and stored(p) == "dark" and toggle(p).get_attribute("aria-label") == "Dark theme, switch to light",
          "portal: the switch selects dark and remembers it")
    other.wait_for_function("document.documentElement.getAttribute('data-theme') === 'dark'")
    check(True, "workspace page open in another tab follows the change")
    p.reload(wait_until="load")
    check(theme(p) == "dark", "portal: the choice survives a reload with a light system")
    p.emulate_media(color_scheme="light")
    p.wait_for_timeout(200)
    check(theme(p) == "dark", "an explicit choice wins over the system setting")
    p.evaluate("window.CIPNFTTheme.reset()")
    check(theme(p) == "light" and stored(p) is None, "reset forgets the choice and follows the system again")
    p.emulate_media(color_scheme="dark")
    p.wait_for_function("document.documentElement.getAttribute('data-theme') === 'dark'")
    check(True, "without a choice, the page follows a system change")
    p.evaluate("localStorage.setItem('cipnft-theme', 'blue')")
    p.reload(wait_until="load")
    check(theme(p) == "dark", "an unknown stored value is ignored")
    toggle(p).focus()
    p.keyboard.press("Enter")
    check(theme(p) == "light" and stored(p) == "light", "the switch works from the keyboard")

    # The wallet header is rebuilt when the account changes; the switch stays, once.
    other.locator(".wallet-btn .addr").first.wait_for()
    other.evaluate("window.__wallet.setAccount(5)")
    other.locator(".wallet-btn .addr").filter(has_text=env.accounts[5][:6]).wait_for()
    other.wait_for_timeout(300)
    check(other.locator(".theme-toggle").count() == 1 and theme(other) == "light", "workspace: the switch survives the header update after an account change")
    ctx.close()

    # Storage denied: the theme still follows the system and the switch still works.
    ctx = context("dark", init="Object.defineProperty(window, 'localStorage', { get() { throw new Error('denied'); } });")
    p = ctx.new_page()
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.goto(f"{env.base}/disclaimer.html", wait_until="load")
    check(theme(p) == "dark", "storage denied: the system theme applies")
    toggle(p).click()
    check(theme(p) == "light", "storage denied: the switch still changes the theme")
    ctx.close()

    # Every page in dark, desktop and phone: screenshots, accessibility, fit.
    for mobile in (False, True):
        a = Actor(b, env, "v11", 6, "dark-phone" if mobile else "dark", SHOTS, mobile=mobile, previous=["v10"] if env.info.get("v10") else None,
                  color_scheme="dark")
        try:
            for path, name in (("index.html", "portal"), ("disclaimer.html", "disclaimer")):
                a.page.goto(f"{env.base}/{path}", wait_until="load")
                a.page.wait_for_timeout(300)
                check(theme(a.page) == "dark", f"{a.name}: {name} in dark")
                (phone_view(a, f"dark_{name}") if mobile else a.shot(f"dark_{name}"))
            for path, name in (("dashboard.html", "dashboard"), ("marketplace.html", "marketplace"), ("mint.html#overview", "vault"),
                               ("mint.html#keys", "keys"), ("terms.html", "terms")):
                a.goto(path)
                (phone_view(a, f"dark_{name}") if mobile else a.shot(f"dark_{name}"))
            if not mobile:
                a.page.locator("button.net").click()
                a.dialog("Network")
                a.page.wait_for_timeout(600)   # let the dialog finish fading in
                a.shot("dark_network_dialog")
                a.page.keyboard.press("Escape")
            check(not a.js_errors, f"{a.name}: no uncaught page errors ({a.js_errors[:2]})")
        except Exception:
            try: a.shot(f"FAIL_{a.name}")
            except Exception: pass
            raise
        finally:
            a.close()
    check(not errors, f"themes: no uncaught page errors ({errors[:2]})")


SCENARIOS = [scenario_v11, scenario_pqc, scenario_v10, scenario_switch, scenario_admin, scenario_old_client, scenario_phone, scenario_theme]


def main():
    global HAVE_OLD
    wanted = sys.argv[1:]
    os.makedirs(SHOTS, exist_ok=True)
    work = workdir()
    t0 = time.time()
    v10, v11 = build_artifacts(work)
    ART["v11"] = json.load(open(v11))["CryptonftEncryptedListingNFT"]
    if v10:
        ART["v10"] = json.load(open(v10))["CryptonftEncryptedListingNFT"]
    site = os.path.join(work, "site")
    HAVE_OLD = build_site(site)
    env = Env(site, v10, v11, work)
    failed, skipped = None, []
    try:
        with browser() as b:
            for sc in SCENARIOS:
                if wanted and sc.__name__ not in wanted:
                    continue
                if sc in (scenario_v10, scenario_switch, scenario_admin) and not v10 or sc is scenario_old_client and not HAVE_OLD:
                    skipped.append(sc.__name__)
                    continue
                try:
                    sc(b, env)
                except Exception:
                    failed = sc.__name__
                    traceback.print_exc()
                    break
    finally:
        env.close()
    note = f"; skipped {', '.join(skipped)} (v1.0 release {os.environ.get('CIPNFT_OLD_REF') or 'commit'} not in git)" if skipped else ""
    print(f"\n{len(PASSED)} checks passed in {time.time() - t0:.0f}s{note}" + (f"; FAILED in {failed}" if failed else ""))
    print(f"Screenshots: {SHOTS}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
