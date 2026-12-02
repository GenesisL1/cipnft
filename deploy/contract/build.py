#!/usr/bin/env python3
"""Rebuild the CIPNFT v1.1 release artifact and check it against the copy in this folder.

    pip install -r deploy/requirements.txt
    python3 deploy/contract/build.py            # compile and compare; exit status 1 on any difference
    python3 deploy/contract/build.py --write    # regenerate the artifact and standard-input.json

Compiles cipnft.sol from the repository root with solc 0.8.26 (downloaded by py-solc-x), optimizer
on with 200 runs, EVM version paris, source name "cipnft.sol". standard-input.json is the exact
compiler input: submit it to the explorer to verify the deployed contract's source.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "cipnft.sol"
ARTIFACT = HERE / "CryptonftEncryptedListingNFT.json"
STANDARD_INPUT = HERE / "standard-input.json"

SOLC_VERSION = "0.8.26"
SOLC_LONG_VERSION = "0.8.26+commit.8a97fa7a"
CONTRACT = "CryptonftEncryptedListingNFT"
SETTINGS = {"optimizer": {"enabled": True, "runs": 200}, "evmVersion": "paris"}
OUTPUTS = ["abi", "evm.bytecode.object", "evm.deployedBytecode.object", "metadata"]


def keccak_hex(data: bytes) -> str:
    from eth_utils import keccak
    return "0x" + keccak(data).hex()


def standard_input(source_text: str) -> dict:
    return {"language": "Solidity", "sources": {"cipnft.sol": {"content": source_text}},
            "settings": dict(SETTINGS, outputSelection={"*": {"*": OUTPUTS}})}


def compile_with_solc(std_input: dict) -> dict:
    import solcx
    if SOLC_VERSION not in [str(v) for v in solcx.get_installed_solc_versions()]:
        solcx.install_solc(SOLC_VERSION)
    return solcx.compile_standard(std_input, solc_version=SOLC_VERSION)


def artifact_from(output: dict, source_bytes: bytes, version: str) -> dict:
    c = output["contracts"]["cipnft.sol"][CONTRACT]
    deployed = "0x" + c["evm"]["deployedBytecode"]["object"]
    return {
        "contractName": CONTRACT,
        "version": version,
        "sourceName": "cipnft.sol",
        "sourceSha256": hashlib.sha256(source_bytes).hexdigest(),
        "compiler": {"version": SOLC_LONG_VERSION, "settings": SETTINGS},
        "constructor": "constructor(string name_, string symbol_, string initialTosText_)",
        "runtimeBytes": (len(deployed) - 2) // 2,
        "deployedBytecodeKeccak": keccak_hex(bytes.fromhex(deployed[2:])),
        "abi": c["abi"],
        "bytecode": "0x" + c["evm"]["bytecode"]["object"],
        "deployedBytecode": deployed,
        "metadata": c["metadata"],
    }


def contract_version(source_text: str) -> str:
    for line in source_text.splitlines():
        if "string public constant VERSION" in line:
            return line.split('"')[1]
    raise SystemExit("VERSION constant not found in cipnft.sol")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--write", action="store_true", help="regenerate the artifact and standard-input.json")
    args = ap.parse_args(argv)

    source_bytes = SOURCE.read_bytes()
    source_text = source_bytes.decode("utf-8")
    std = standard_input(source_text)
    out = compile_with_solc(std)
    for e in out.get("errors", []):
        if e.get("severity") == "error":
            print(e.get("formattedMessage", e), file=sys.stderr)
            return 1
    fresh = artifact_from(out, source_bytes, contract_version(source_text))
    print(f"compiled {CONTRACT} {fresh['version']}: {fresh['runtimeBytes']} runtime bytes, code keccak256 {fresh['deployedBytecodeKeccak']}")

    if args.write:
        ARTIFACT.write_text(json.dumps(fresh, indent=1))
        STANDARD_INPUT.write_text(json.dumps(std, indent=1))
        print(f"wrote {ARTIFACT.name} and {STANDARD_INPUT.name}")
        return 0

    shipped = json.loads(ARTIFACT.read_text())
    problems = [k for k in ("sourceSha256", "bytecode", "deployedBytecode", "abi", "metadata", "compiler", "version")
                if shipped.get(k) != fresh.get(k)]
    shipped_input = json.loads(STANDARD_INPUT.read_text())
    if shipped_input != std:
        problems.append("standard-input.json")
    if problems:
        print("DIFFERENT from the shipped artifact: " + ", ".join(problems), file=sys.stderr)
        print("If cipnft.sol changed on purpose, run with --write and commit the result.", file=sys.stderr)
        return 1
    print("identical to the shipped artifact and standard-input.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
