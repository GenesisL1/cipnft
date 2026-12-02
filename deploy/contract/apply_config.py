#!/usr/bin/env python3
"""Point config.js at a newly deployed contract, using the deployment record from admin.html.

    python3 deploy/contract/apply_config.py ~/Downloads/cipnft-deployment-29-0x….json --dry-run
    python3 deploy/contract/apply_config.py ~/Downloads/cipnft-deployment-29-0x….json

Sets CONTRACT_ADDRESS, CONTRACT_LABEL, PREVIOUS_CONTRACTS and DEPLOYMENT_BLOCK to the values the
administration page shows under "Site configuration", and leaves every other line alone. Before
writing, it checks the record against config.js: the chain ID must match, and the record must
have been made while the site used the contract that config.js names now. --dry-run shows the
change without writing it. Needs only Python 3.
"""
import argparse
import difflib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")


def fail(msg):
    raise SystemExit(f"apply_config: {msg}")


def one(pattern, text, what):
    found = list(re.finditer(pattern, text, re.M))
    if len(found) != 1:
        fail(f"expected one {what} in config.js, found {len(found)}")
    return found[0]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Point config.js at a newly deployed CIPNFT contract.")
    ap.add_argument("record", type=Path, help="deployment record downloaded from deploy/contract/admin.html")
    ap.add_argument("--config", type=Path, default=ROOT / "config.js", help="config.js to update (default: the repository's)")
    ap.add_argument("--dry-run", action="store_true", help="show the change without writing it")
    args = ap.parse_args(argv)

    rec = json.loads(args.record.read_text(encoding="utf-8"))
    address, block, chain = rec.get("address", ""), rec.get("block"), rec.get("chainId")
    version, previous = str(rec.get("version", "")), rec.get("previousContracts")
    if not ADDRESS.match(address):
        fail(f"the record has no valid contract address ({address!r})")
    if not isinstance(block, int) or block <= 0:
        fail(f"the record has no valid deployment block ({block!r})")
    if not version.startswith("1."):
        fail(f"unexpected contract version in the record ({version!r})")
    if not isinstance(previous, list) or not previous or not all(
            isinstance(p, dict) and ADDRESS.match(str(p.get("address", ""))) and str(p.get("label", "")).strip()
            for p in previous):
        fail("the record lists no earlier contract; was it made with deploy/contract/admin.html?")

    text = args.config.read_text(encoding="utf-8")
    current = one(r'^(?P<indent>[ \t]*)CONTRACT_ADDRESS:[ \t]*"(?P<addr>0x[0-9a-fA-F]{40})",[ \t]*$', text, "CONTRACT_ADDRESS line")
    expected_chain = one(r"^[ \t]*EXPECTED_CHAIN_ID:[ \t]*(\d+),?[ \t]*$", text, "EXPECTED_CHAIN_ID line")
    one(r"^[ \t]*DEPLOYMENT_BLOCK:[ \t]*\d+,?[ \t]*$", text, "DEPLOYMENT_BLOCK line")

    if current["addr"].lower() == address.lower():
        print(f"config.js already uses {address}; nothing to change.")
        return
    if int(expected_chain.group(1)) != chain:
        fail(f"the record is for chain {chain}, config.js expects chain {expected_chain.group(1)}")
    if previous[0]["address"].lower() != current["addr"].lower():
        fail(f"the record was made while the site used {previous[0]['address']}, but config.js names "
             f"{current['addr']}; use the record from the deployment you intend to switch to")

    ind = current["indent"]
    label = "v" + re.sub(r"\.0$", "", version)
    entries = ",\n".join(f'{ind}  {{ address: "{p["address"]}", label: {json.dumps(p["label"])} }}' for p in previous)
    block_lines = (f'{ind}CONTRACT_ADDRESS: "{address}",\n'
                   f'{ind}CONTRACT_LABEL: "{label}",\n\n'
                   f"{ind}// Earlier contracts: reachable from the network panel and with ?contract=0x...\n"
                   f"{ind}PREVIOUS_CONTRACTS: [\n{entries}\n{ind}],")

    # Drop an existing label and list of earlier contracts (with its comment), then replace the address.
    new = re.sub(r'^[ \t]*CONTRACT_LABEL:[^\n]*\n', "", text, flags=re.M)
    new = re.sub(r'\n?^[ \t]*// Earlier contracts[^\n]*\n(?=[ \t]*PREVIOUS_CONTRACTS:)', "\n", new, flags=re.M)
    new = re.sub(r'^[ \t]*PREVIOUS_CONTRACTS:[ \t]*\[.*?\],[ \t]*\n\n?', "", new, flags=re.M | re.S)
    new = re.sub(r'^[ \t]*CONTRACT_ADDRESS:[ \t]*"0x[0-9a-fA-F]{40}",[ \t]*$', lambda m: block_lines, new, count=1, flags=re.M)
    new = re.sub(r"^([ \t]*DEPLOYMENT_BLOCK:[ \t]*)\d+", lambda m: f"{m.group(1)}{block}", new, count=1, flags=re.M)

    diff = "".join(difflib.unified_diff(text.splitlines(True), new.splitlines(True), "config.js", "config.js"))
    sys.stdout.write(diff)
    if args.dry_run:
        print("Dry run: config.js was not changed.")
        return
    args.config.write_text(new, encoding="utf-8")
    print(f"config.js now uses {address} ({label}); the earlier contract stays listed. Review with git diff, then commit.")


if __name__ == "__main__":
    main()
