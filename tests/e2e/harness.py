"""Browser test harness for the CIPNFT dApp.

A local chain (eth-tester behind rpc_server.py), a static server for a copy of the site, Chrome
driven by Playwright, and an injected EIP-1193 test wallet whose account and chain the tests can
switch. Python only; the dApp itself runs unmodified in the browser.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

from eth_utils import int_to_big_endian

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SOLC_VERSION = "0.8.26"

# The deployed v1.0 release (main before v1.1): its contract and client are used for the v1.0
# and compatibility scenarios. Override with CIPNFT_OLD_REF.
OLD_REF = os.environ.get("CIPNFT_OLD_REF", "7e13a0cc4e6daaffcc190f4960ea148ab0f13a57")

PASSED = []


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    PASSED.append(msg)
    print("  ok  " + msg, flush=True)


# ---------------------------------------------------------------------------------------------
# Contracts and site
# ---------------------------------------------------------------------------------------------
def _compile(source_path):
    import solcx

    if SOLC_VERSION not in [str(v) for v in solcx.get_installed_solc_versions()]:
        solcx.install_solc(SOLC_VERSION)
    out = solcx.compile_files([source_path], output_values=["abi", "bin"], solc_version=SOLC_VERSION,
                              optimize=True, optimize_runs=200, evm_version="paris")
    return {key.split(":")[-1]: {"abi": v["abi"], "bin": v["bin"]} for key, v in out.items()}


def git_show(ref, path):
    try:
        return subprocess.run(["git", "-C", ROOT, "show", f"{ref}:{path}"], check=True,
                              capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None


def build_artifacts(workdir):
    """Write v1.1 (and, when the v1.0 source is reachable in git, v1.0) artifacts.

    Prebuilt artifacts can be given with CIPNFT_ARTIFACT (v1.1, as for the contract tests) and
    CIPNFT_V10_ARTIFACT. Returns (v10_path or None, v11_path)."""
    v11 = os.environ.get("CIPNFT_ARTIFACT")
    if not v11:
        v11 = os.path.join(workdir, "v11.json")
        json.dump(_compile(os.path.join(ROOT, "cipnft.sol")), open(v11, "w"))
    v10 = os.environ.get("CIPNFT_V10_ARTIFACT")
    if not v10:
        src = git_show(OLD_REF, "cipnft.sol")
        if src:
            path = os.path.join(workdir, "cipnft_v1_0.sol")
            open(path, "w").write(src)
            v10 = os.path.join(workdir, "v10.json")
            json.dump(_compile(path), open(v10, "w"))
    return v10, v11


def build_site(site):
    """Copy the dApp to `site`, and the v1.0 client to `site/old` when git can provide it."""
    shutil.copytree(ROOT, site, ignore=shutil.ignore_patterns(".git", "tests", "whitepaper", "*.pdf", "__pycache__"))
    try:
        os.makedirs(os.path.join(site, "old"))
        archive = subprocess.run(["git", "-C", ROOT, "archive", OLD_REF], check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", os.path.join(site, "old")], input=archive, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


SAMPLE_TERMS = (
    "CIPNFT TERMS OF SERVICE IMPORTANT: THESE TERMS LIMIT LIABILITY. BY USING CIPNFT YOU AGREE TO THESE TERMS. "
    "1) DEFINITIONS “CIPNFT” means the protocol and its interfaces. “User” means anyone using it. "
    "2) SALES A buyer who receives a correct delivery agrees to complete the purchase: "
    "(a) the buyer checks the delivery; (b) the buyer pays the escrowed amount. "
    "3) NO WARRANTY THE PROTOCOL IS PROVIDED AS IS."
)


# ---------------------------------------------------------------------------------------------
# Local chain and static server
# ---------------------------------------------------------------------------------------------
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=90):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} did not open")


class Env:
    """A running local chain and a static server for `site_root`."""

    def __init__(self, site_root, v10_artifact, v11_artifact, workdir):
        self.site_root = site_root
        self.rpc_port = free_port()
        self.http_port = free_port()
        self.addr_file = os.path.join(workdir, f"addresses_{self.rpc_port}.json")
        terms = os.path.join(workdir, "terms.txt")
        open(terms, "w").write(SAMPLE_TERMS)
        self.rpc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "rpc_server.py"), v10_artifact or "-", v11_artifact, self.addr_file, str(self.rpc_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, env=dict(os.environ, CIPNFT_TOS_FILE=terms))
        self.http = subprocess.Popen(
            [sys.executable, "-m", "http.server", str(self.http_port), "--bind", "127.0.0.1", "--directory", site_root],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_port(self.rpc_port)
        wait_port(self.http_port)
        for _ in range(200):
            if os.path.exists(self.addr_file) and os.path.getsize(self.addr_file) > 0:
                break
            time.sleep(0.1)
        self.info = json.load(open(self.addr_file))
        self.accounts = self.info["accounts"]
        # eth-tester's default accounts have private keys 1, 2, 3, ...
        self.keys = ["0x" + int_to_big_endian(i + 1).rjust(32, b"\x00").hex() for i in range(len(self.accounts))]
        self.rpc_url = f"http://127.0.0.1:{self.rpc_port}"
        self.base = f"http://127.0.0.1:{self.http_port}"

    def config_js(self, version="v11", previous=None):
        cfg = {"CONTRACT_ADDRESS": self.info[version], "DEPLOYMENT_BLOCK": 0,
               "EXPECTED_CHAIN_ID": self.info["chainId"], "NATIVE_SYMBOL": "L1", "RPC_URL": self.rpc_url}
        if previous:
            cfg["CONTRACT_LABEL"] = "v1.1"
            cfg["PREVIOUS_CONTRACTS"] = [{"address": self.info[p], "label": "v1.0 (first deployment)"} for p in previous]
        return "window.CIPNFT_CONFIG = " + json.dumps(cfg) + ";"

    def shim(self, current=0):
        cfg = {"rpc": self.rpc_url, "chainHex": hex(self.info["chainId"]), "accounts": self.accounts,
               "keys": self.keys, "current": current}
        return WALLET_SHIM.replace("__CFG__", json.dumps(cfg))

    def close(self):
        for p in (self.rpc, self.http):
            p.terminate()
        for p in (self.rpc, self.http):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


# An EIP-1193 wallet for tests: signs with the account's key (ethers in the page), sends
# transactions through the local node, and can switch account or chain like a real wallet.
WALLET_SHIM = r"""
(() => {
  const CFG = __CFG__;
  let current = CFG.current;
  let chainHex = CFG.chainHex;
  const listeners = {};
  let rid = 1;
  async function rpc(method, params) {
    const r = await fetch(CFG.rpc, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: rid++, method, params }) });
    const j = await r.json();
    if (j.error) { const e = new Error(j.error.message); e.code = j.error.code; e.data = j.error.data; throw e; }
    return j.result;
  }
  const emit = (ev, arg) => (listeners[ev] || []).forEach(f => { try { f(arg); } catch (_) {} });
  const provider = {
    isMetaMask: true,
    async request({ method, params }) {
      params = params || [];
      switch (method) {
        case 'eth_requestAccounts': case 'eth_accounts': return [CFG.accounts[current]];
        case 'eth_chainId': return chainHex;
        case 'net_version': return String(parseInt(chainHex, 16));
        case 'wallet_switchEthereumChain': {
          const want = params[0] && params[0].chainId;
          if (want && want.toLowerCase() !== chainHex.toLowerCase()) { chainHex = want; emit('chainChanged', chainHex); }
          return null;
        }
        case 'wallet_addEthereumChain': return null;
        case 'personal_sign': return await new ethers.Wallet(CFG.keys[current]).signMessage(ethers.getBytes(params[0]));
        case 'eth_sendTransaction': {
          const tx = Object.assign({}, params[0]);
          tx.from = CFG.accounts[current];
          if (!tx.gas) tx.gas = '0x7A1200';
          delete tx.gasLimit;
          return await rpc('eth_sendTransaction', [tx]);
        }
        default: return await rpc(method, params);
      }
    },
    on(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); return provider; },
    removeListener(ev, fn) { listeners[ev] = (listeners[ev] || []).filter(f => f !== fn); return provider; },
  };
  window.ethereum = provider;
  window.__wallet = {
    setAccount(i) { current = i; emit('accountsChanged', [CFG.accounts[i]]); },
    setChain(hex) { chainHex = hex; emit('chainChanged', hex); },
  };
})();
"""


@contextmanager
def browser():
    """Chrome via Playwright: the browser in CHROME if set, else Playwright's own Chromium."""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        kw = {"headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
        if os.environ.get("CHROME"):
            kw["executable_path"] = os.environ["CHROME"]
        b = p.chromium.launch(**kw)
        try:
            yield b
        finally:
            b.close()


# ---------------------------------------------------------------------------------------------
# A user in a browser
# ---------------------------------------------------------------------------------------------
class Actor:
    """One user: a browser context with its own wallet account and local storage."""

    def __init__(self, b, env, version, account, name, shots, mobile=False, previous=None, color_scheme="light"):
        self.env, self.name, self.version, self.shots = env, name, version, shots
        self.ctx = b.new_context(
            viewport={"width": 390, "height": 844} if mobile else {"width": 1360, "height": 900},
            device_scale_factor=2 if mobile else 1, is_mobile=mobile, has_touch=mobile, accept_downloads=True,
            color_scheme=color_scheme)
        cfg = env.config_js(version, previous)
        self.ctx.route("**/config.js", lambda r: r.fulfill(status=200, content_type="application/javascript", body=cfg))
        self.ctx.add_init_script(env.shim(current=account))
        self.ctx.set_default_timeout(60000)
        self.page = self.ctx.new_page()
        self.native_dialogs, self.js_errors = [], []
        self.page.on("dialog", self._on_dialog)
        self.page.on("pageerror", lambda e: self.js_errors.append(str(e)))
        self.address = env.accounts[account]

    def _on_dialog(self, d):
        self.native_dialogs.append(f"{d.type}: {d.message}")
        if d.type == "beforeunload":
            d.accept()
        else:
            d.dismiss()

    def goto(self, path):
        p = self.page
        p.goto(f"{self.env.base}/{path}", wait_until="domcontentloaded")
        p.wait_for_function("window.CIPNFT && window.CIPNFT.state.ready === true && document.querySelector('.site-header')")
        p.wait_for_timeout(400)
        self.clear_toasts()

    def dialog(self, text):
        d = self.page.get_by_role("dialog").filter(has_text=text).last
        d.wait_for()
        return d

    def clear_toasts(self):
        self.page.evaluate("document.querySelectorAll('.toast').forEach(t => t.remove())")

    def toast(self, text, timeout=90000):
        self.page.locator(".toast").filter(has_text=text).first.wait_for(timeout=timeout)

    def shot(self, name):
        self.page.screenshot(path=os.path.join(self.shots, f"{name}.png"), full_page=True)
        if not name.startswith("FAIL"):
            axe_check(self, name)

    def close(self):
        self.ctx.close()


# ---------------------------------------------------------------------------------------------
# Layout and accessibility checks
# ---------------------------------------------------------------------------------------------
OVERFLOW_JS = """(vw) => {
  const out = [];
  if (document.scrollingElement.scrollWidth > vw) out.push('page ' + (document.scrollingElement.scrollWidth - vw) + 'px');
  for (const el of document.querySelectorAll('body *')) {
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || el.closest('.toasts')) continue;
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility()) continue;   // e.g. inside a closed <details>
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height || (r.width <= 1 && r.height <= 1)) continue;   // empty or visually hidden
    if (r.right > vw + 0.5 || r.left < -0.5) {
      let p = el.parentElement, clipped = false;
      while (p && p !== document.body) {
        if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(p).overflowX)) { clipped = true; break; }
        p = p.parentElement;
      }
      if (!clipped) out.push(el.tagName.toLowerCase() + (typeof el.className === 'string' && el.className ? '.' + el.className.split(' ')[0] : '')
        + ' ' + Math.round(r.left) + '..' + Math.round(r.right));
    }
    if (out.length > 8) break;
  }
  return out;
}"""

# axe-core is optional: set AXE_JS to a local copy of axe.min.js (github.com/dequelabs/axe-core).
AXE_JS = os.environ.get("AXE_JS")
AXE_RUN = """async () => {
  const r = await axe.run(document, { resultTypes: ['violations'],
    runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } });
  return r.violations.map(v => ({ id: v.id, impact: v.impact, help: v.help,
    nodes: v.nodes.slice(0, 4).map(n => n.target.join(' ') + ' :: ' + (n.failureSummary || '').replace(/\\s+/g, ' ').slice(0, 200)) }));
}"""


def axe_check(a, name):
    if not AXE_JS:
        return
    if not a.page.evaluate("typeof window.axe === 'object'"):
        a.page.add_script_tag(path=AXE_JS)
    found = a.page.evaluate(AXE_RUN)
    detail = "; ".join(f"{v['id']}: {v['nodes'][:2]}" for v in found)
    check(not found, f"{a.name}: {name} has no accessibility violations {detail}")


def phone_view(a, name):
    """Screenshot a phone view; fail on content wider than the 390 px screen."""
    a.page.wait_for_timeout(250)
    a.shot(f"phone_{name}")
    bad = a.page.evaluate(OVERFLOW_JS, 390)
    check(not bad, f"{a.name}: {name} fits a 390 px screen {bad[:4]}")


def workdir():
    return tempfile.mkdtemp(prefix="cipnft-e2e-")
