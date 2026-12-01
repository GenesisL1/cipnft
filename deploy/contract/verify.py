#!/usr/bin/env python3
"""Publish the source of a deployed CIPNFT contract on the block explorer.

    pip install -r deploy/requirements.txt
    python3 deploy/contract/verify.py RECORD.json            # v1.1, with the admin page's deployment record
    python3 deploy/contract/verify.py --address 0x...        # v1.1 at that address
    python3 deploy/contract/verify.py --v1.0 --address 0x05e4F1929947bE93a853F2de155fc1d6137f8446

The explorer (GL1X by default) recompiles the source with the exact compiler input and compares
the result with the code on the chain:

    v1.1  standard-input.json: an exact match, because this release was deployed from it.
    v1.0  v1.0-standard-input.json: the source of the first deployment. It produces the deployed
          code except the trailing metadata hash, which the explorer records as a partial match.

Before submitting a v1.1 verification the script reads the contract's code over JSON-RPC and
stops unless it equals the release artifact. The constructor arguments come from the deployment
record, or else from the contract's creation transaction on the explorer.

--explorer URL       Blockscout-compatible explorer (default https://gl1x.com)
--rpc URL            JSON-RPC endpoint for the code check (default https://rpc.genesisl1.org)
--constructor-args   ABI-encoded constructor arguments (hex), if you have them
--dry-run            check everything and show the request without sending it
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARTIFACT = HERE / "CryptonftEncryptedListingNFT.json"
INPUTS = {"1.1": HERE / "standard-input.json", "1.0": HERE / "v1.0-standard-input.json"}
CONTRACT = "CryptonftEncryptedListingNFT"
COMPILER = "v0.8.26+commit.8a97fa7a"


def request(url, data=None, headers=None, timeout=60):
    req = urllib.request.Request(url, data=data, headers=dict({"Accept": "application/json"}, **(headers or {})))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{url}: HTTP {e.code}: {e.read()[:400].decode('utf-8', 'replace')}")
    except urllib.error.URLError as e:
        raise SystemExit(f"{url}: {e.reason}")
    return json.loads(body) if body.strip() else {}


def rpc_code(rpc, address):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [address, "latest"]}).encode()
    res = request(rpc, body, {"Content-Type": "application/json"})
    if "result" not in res:
        raise SystemExit(f"eth_getCode failed: {res.get('error')}")
    return res["result"].lower()


def creation_input(explorer, address):
    """The contract's creation calldata (code and constructor arguments), from the explorer."""
    info = request(f"{explorer}/api/v2/smart-contracts/{address}")
    if isinstance(info.get("creation_bytecode"), str) and len(info["creation_bytecode"]) > 2:
        return info["creation_bytecode"]
    addr = request(f"{explorer}/api/v2/addresses/{address}")
    tx = addr.get("creation_transaction_hash") or addr.get("creation_tx_hash")
    if not tx:
        raise SystemExit("The explorer does not know the creation transaction; pass --constructor-args.")
    raw = request(f"{explorer}/api/v2/transactions/{tx}").get("raw_input")
    if not raw:
        raise SystemExit("The explorer did not return the creation input; pass --constructor-args.")
    return raw


def constructor_args_from(creation_hex):
    """The ABI-encoded (string name, string symbol, string terms) at the end of the creation input."""
    from eth_abi import decode, encode
    data = bytes.fromhex(creation_hex[2:] if creation_hex.startswith("0x") else creation_hex)
    head = (0x60).to_bytes(32, "big")             # the first string starts after three offsets
    k = data.rfind(head)
    while k > 0:
        tail = data[k:]
        try:
            values = decode(["string", "string", "string"], tail)
            if encode(["string", "string", "string"], list(values)) == tail:
                return "0x" + tail.hex(), values
        except Exception:
            pass
        k = data.rfind(head, 0, k)
    raise SystemExit("Could not find the constructor arguments in the creation input; pass --constructor-args.")


def multipart(fields, files):
    boundary = uuid.uuid4().hex
    out = bytearray()
    for name, value in fields.items():
        out += f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
    for name, (filename, content, ctype) in files.items():
        out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                f'Content-Type: {ctype}\r\n\r\n').encode() + content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Publish the source of a deployed CIPNFT contract on the explorer.")
    ap.add_argument("record", nargs="?", type=Path, help="deployment record downloaded from the admin page")
    ap.add_argument("--address")
    ap.add_argument("--v1.0", dest="v10", action="store_true", help="verify the v1.0 deployment")
    ap.add_argument("--constructor-args")
    ap.add_argument("--explorer", default="https://gl1x.com")
    ap.add_argument("--rpc", default="https://rpc.genesisl1.org")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    explorer = args.explorer.rstrip("/")

    record = json.loads(args.record.read_text()) if args.record else {}
    address = args.address or record.get("address")
    if not address or not address.startswith("0x") or len(address) != 42:
        raise SystemExit("Give the deployment record or --address 0x...")
    version = "1.0" if args.v10 else "1.1"
    std_input = INPUTS[version].read_bytes()

    if version == "1.1":
        art = json.loads(ARTIFACT.read_text())
        code = rpc_code(args.rpc, address)
        if code != art["deployedBytecode"].lower():
            raise SystemExit(f"The code at {address} is not the v1.1 release artifact; nothing was submitted.")
        print(f"Code at {address} equals the v1.1 release artifact ({art['deployedBytecodeKeccak']}).")

    ctor = args.constructor_args or record.get("constructorArgs")
    if not ctor:
        ctor, values = constructor_args_from(creation_input(explorer, address))
        print(f"Constructor arguments from the creation transaction: name {values[0]!r}, symbol {values[1]!r}, "
              f"Terms {len(values[2].encode())} bytes.")
    ctor = ctor[2:] if ctor.startswith("0x") else ctor

    fields = {"compiler_version": COMPILER, "contract_name": CONTRACT, "license_type": "mit",
              "autodetect_constructor_args": "false", "constructor_args": ctor}
    url = f"{explorer}/api/v2/smart-contracts/{address}/verification/via/standard-input"
    if args.dry_run:
        print(f"Dry run. Would POST {url}")
        print(json.dumps(dict(fields, constructor_args=f"{ctor[:16]}... ({len(ctor) // 2} bytes)"), indent=1))
        print(f"with files[0] = {INPUTS[version].name} ({len(std_input)} bytes)")
        return
    body, ctype = multipart(fields, {"files[0]": (INPUTS[version].name, std_input, "application/json")})
    res = request(url, body, {"Content-Type": ctype}, timeout=180)
    print(f"Submitted: {res.get('message') or res}")

    for _ in range(40):
        info = request(f"{explorer}/api/v2/smart-contracts/{address}")
        if info.get("is_verified") or info.get("is_fully_verified") or info.get("is_partially_verified"):
            kind = "partial match" if info.get("is_partially_verified") and not info.get("is_fully_verified") else "verified"
            print(f"{explorer}/address/{address}: source {kind}.")
            return
        time.sleep(3)
    raise SystemExit("The explorer has not reported the contract as verified yet; check its page in a few minutes.")


if __name__ == "__main__":
    main()
