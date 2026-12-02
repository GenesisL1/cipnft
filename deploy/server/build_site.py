#!/usr/bin/env python3
"""Assemble the public CIPNFT website into one folder for a static web server.

    python3 deploy/server/build_site.py OUT_DIR [--config FILE] [--with-admin]

Copies only what the site serves (pages, scripts, styles, fonts, artwork, libraries and papers),
optionally replaces config.js, checks that every local link and asset reference resolves, and
writes SHA256SUMS. Nothing is compiled or minified: the files are the repository's own.

--config FILE   use FILE as config.js (for example after deploying a new contract)
--with-admin    also include the contract administration page (deploy/contract/admin.html)
"""
import argparse
import hashlib
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]

PAGES = ["index.html", "dashboard.html", "marketplace.html", "mint.html", "terms.html", "disclaimer.html", "verify.html"]
SCRIPTS = ["cipnft.js", "ui.js", "vault.js", "market.js", "dashboard.js", "front.js", "terms-page.js", "theme-init.js", "theme.js",
           "config.js"]
STYLES = ["style.css", "platform.css", "studio.css", "readability.css", "contrast.css", "front.css", "theme.css"]
FILES = ["favicon.ico", "CIPNFT_on_GenesisL1_Whitepaper.pdf", "cipnft-pqc-paper.pdf", "LICENSE.txt"]
DIRS = ["assets", "og", "vendor"]
GLOBS = ["whitepaper/*_v[0-9]*.pdf"]   # earlier editions of the papers; the current ones are at the root
ADMIN = ["deploy/contract/admin.html", "deploy/contract/admin.js", "deploy/contract/CryptonftEncryptedListingNFT.json"]

REF_HTML = re.compile(r'(?:href|src)="([^"]+)"')
REF_CSS = re.compile(r'url\(\s*["\']?([^"\')]+)["\']?\s*\)')
REF_JS = re.compile(r'["\'`](\./[A-Za-z0-9_./-]+\.(?:html|pdf|js|css|json|svg|png|ico|woff2))["\'`]')


def copy(rel, out):
    src, dst = ROOT / rel, out / rel
    if not src.exists():
        raise SystemExit(f"missing in the repository: {rel}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst)
    else:
        shutil.copy2(src, dst)


def local_refs(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".html":
        refs = REF_HTML.findall(text)
    elif path.suffix == ".css":
        refs = REF_CSS.findall(text)
    elif path.suffix == ".js" and path.parent.name != "vendor":
        refs = REF_JS.findall(text)
    else:
        return []
    out = []
    for r in refs:
        u = urlsplit(r)
        if u.scheme or u.netloc or r.startswith(("#", "data:", "mailto:", "javascript:")) or not u.path:
            continue
        out.append(u.path)
    return out


def check_refs(out):
    missing = []
    for f in sorted(out.rglob("*")):
        if not f.is_file():
            continue
        # Each script sits beside the pages that load it, so its links resolve from its own folder.
        for ref in local_refs(f):
            target = (f.parent / ref).resolve() if not ref.startswith("/") else (out / ref.lstrip("/")).resolve()
            if not str(target).startswith(str(out.resolve())) or not target.exists():
                missing.append(f"{f.relative_to(out)} -> {ref}")
    return missing


def main(argv=None):
    ap = argparse.ArgumentParser(description="Assemble the public CIPNFT website for a static server.")
    ap.add_argument("out", type=Path)
    ap.add_argument("--config", type=Path, help="file to use as config.js")
    ap.add_argument("--with-admin", action="store_true", help="include the contract administration page")
    args = ap.parse_args(argv)

    # A new page, script or stylesheet at the repository root must be added to the lists above.
    unlisted = sorted(p.name for p in ROOT.iterdir()
                      if p.suffix in (".html", ".js", ".css") and p.name not in PAGES + SCRIPTS + STYLES)
    if unlisted:
        raise SystemExit(f"Not in the site lists of build_site.py: {', '.join(unlisted)}")

    out = args.out.resolve()
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty; give a new or empty folder")
    out.mkdir(parents=True, exist_ok=True)

    for rel in PAGES + SCRIPTS + STYLES + FILES + DIRS:
        copy(rel, out)
    for pattern in GLOBS:
        for p in sorted(ROOT.glob(pattern)):
            copy(str(p.relative_to(ROOT)), out)
    if args.with_admin:
        for rel in ADMIN:
            copy(rel, out)
    if args.config:
        text = args.config.read_text(encoding="utf-8")
        if "CIPNFT_CONFIG" not in text or "CONTRACT_ADDRESS" not in text:
            raise SystemExit(f"{args.config} does not look like a CIPNFT config.js")
        (out / "config.js").write_text(text, encoding="utf-8")

    missing = check_refs(out)
    if missing:
        print("Unresolved local references:", *missing, sep="\n  ", file=sys.stderr)
        raise SystemExit(1)

    files = sorted(p for p in out.rglob("*") if p.is_file())
    with open(out / "SHA256SUMS", "w") as fh:
        for p in files:
            fh.write(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n")
    size = sum(p.stat().st_size for p in files)
    cfg = (out / "config.js").read_text(encoding="utf-8")
    contract = re.search(r'CONTRACT_ADDRESS:\s*"([^"]+)"', cfg)
    print(f"{len(files)} files, {size / 1e6:.1f} MB in {out}")
    print(f"contract: {contract.group(1) if contract else '(not found)'}; all local references resolve; SHA256SUMS written")


if __name__ == "__main__":
    main()
