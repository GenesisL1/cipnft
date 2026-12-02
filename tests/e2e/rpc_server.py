"""JSON-RPC server over eth-tester (py-evm) for the browser tests.

Deploys the v1.0 and v1.1 contracts from compiled artifacts, writes their addresses and the
test accounts to a JSON file, then serves JSON-RPC over HTTP (with CORS) on 127.0.0.1.

Usage: python3 rpc_server.py <v10_artifact.json|-> <v11_artifact.json> <out_addresses.json> [port]
Set CIPNFT_TOS_FILE to deploy with a Terms text read from a file.
"""
import ast
import json
import os
import re
import sys
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, HTTPServer

from eth_tester import EthereumTester, PyEVMBackend
from hexbytes import HexBytes
from web3 import EthereumTesterProvider, Web3

v10_path, v11_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
port = int(sys.argv[4]) if len(sys.argv) > 4 else 8545

tester = EthereumTester(PyEVMBackend())
provider = EthereumTesterProvider(tester)
w3 = Web3(provider)
admin = w3.eth.accounts[0]
TOS = open(os.environ["CIPNFT_TOS_FILE"]).read().strip() if os.environ.get("CIPNFT_TOS_FILE") else "Terms v1"


def deploy(path):
    art = json.load(open(path))["CryptonftEncryptedListingNFT"]
    c = w3.eth.contract(abi=art["abi"], bytecode=art["bin"])
    rc = w3.eth.wait_for_transaction_receipt(
        c.constructor("CIPNFT", "CIPNFT", TOS).transact({"from": admin, "gas": 15_000_000}))
    assert rc.status == 1
    return rc.contractAddress


addresses = {"v10": deploy(v10_path) if v10_path != "-" else None, "v11": deploy(v11_path),
             "chainId": w3.eth.chain_id, "accounts": w3.eth.accounts[:10]}
json.dump(addresses, open(out_path, "w"))

def _increase_time(params):
    """evm_increaseTime: move the chain clock forward by params[0] seconds and mine a block."""
    secs = int(params[0], 16) if isinstance(params[0], str) else int(params[0])
    t = tester.get_block_by_number("latest")["timestamp"] + secs
    tester.time_travel(t)
    return hex(t)


EXTRA = {
    "eth_maxPriorityFeePerGas": lambda params: hex(1_000_000_000),
    "evm_increaseTime": _increase_time,
}


def to_wire(v):
    """Python values from web3's pipeline -> JSON-RPC wire format (hex quantities and data)."""
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, int):
        return hex(v)
    if isinstance(v, (bytes, bytearray, HexBytes)):
        return "0x" + bytes(v).hex()
    if isinstance(v, Mapping):
        out = {k: to_wire(x) for k, x in dict(v).items()}
        if "to" in out and out["to"] in ("", "0x"):
            out["to"] = None   # contract creation: nodes report "to" as null
        return out
    if isinstance(v, (list, tuple)):
        return [to_wire(x) for x in v]
    return v


def handle(req):
    method, params = req.get("method"), req.get("params") or []
    rid = req.get("id")
    try:
        if method in EXTRA:
            return {"jsonrpc": "2.0", "id": rid, "result": EXTRA[method](params)}
        result = w3.manager.request_blocking(method, params)
        return {"jsonrpc": "2.0", "id": rid, "result": to_wire(result)}
    except Exception as exc:
        data = getattr(exc, "data", None)
        msg = str(exc)
        if isinstance(data, (bytes, bytearray)):
            data = "0x" + bytes(data).hex()
        if not (isinstance(data, str) and data.startswith("0x")):
            m = re.search(r"execution reverted: (b'[^']*'|b\"[^\"]*\")", msg)
            data = ("0x" + ast.literal_eval(m.group(1)).hex()) if m else None
        if data is not None or "revert" in msg.lower():
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": 3, "message": "execution reverted", "data": data or "0x"}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": msg[:300]}}


class Handler(BaseHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "content-type")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        out = [handle(r) for r in body] if isinstance(body, list) else handle(body)
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


print("listening", port, addresses, flush=True)
HTTPServer(("127.0.0.1", port), Handler).serve_forever()
