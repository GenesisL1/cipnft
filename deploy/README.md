# Deploying CIPNFT

CIPNFT has two parts, and each is deployed separately:

- **The website**: static files, with no build step and no server code.
  - cipnft.com is served by your own web server. The kit in [`server/`](./server) assembles the site's files and publishes them there.
  - GitHub Pages also publishes `main` as a copy at <https://genesisl1.github.io/cipnft/>.
- **The contract**: v1.1 is deployed once, from the administration page in [`contract/`](./contract), with the wallet that should administer it. The website then points to it through `config.js`.

Publishing the website never deploys or changes a contract. A new contract changes nothing on the website until `config.js` names it.

## Release order for v1.1

1. **Merge the pull request** with *Create a merge commit*. Squash and rebase merges would replace the reviewed commits that [SECURITY-REVIEW.md](../SECURITY-REVIEW.md) cites.
   - The GitHub Pages copy shows the new interface, still on v1.0. The new interface supports v1.0.
   - cipnft.com does not change.
2. **Deploy v1.1** from the administration page, served from an up-to-date checkout of `main` ([Deploy](#deploy)).
3. **Publish its source** on GL1X with `contract/verify.py` ([Publish the source on GL1X](#publish-the-source-on-gl1x)).
4. **Point `config.js` to v1.1** with `contract/apply_config.py`, then commit and push. The GitHub Pages copy then opens on v1.1 ([Point the website to v1.1](#point-the-website-to-v11)).
5. **Publish the website to cipnft.com** with `server/publish.sh`: back up, dry run, then publish ([Your server](#your-server-cipnftcom)).
6. **Check** the published site ([Checks after publishing](#checks-after-publishing)).
7. **Wind down v1.0**: refund its expired offers and withdraw its fees ([Wind down v1.0](#wind-down-v10)).
8. **GL1X**: set `GL1X_CIPNFT_CONTRACT` to the new address, so the explorer's CIPNFT pages list v1.1.

In this order, every step can be checked before the next one, and cipnft.com changes only once, already on v1.1.

## The contract

| | |
| --- | --- |
| Contract | `CryptonftEncryptedListingNFT`, `VERSION()` = `"1.1.0"` |
| Source | `cipnft.sol` (SHA-256 `3514001724ad26fa3c2c400f4c40b951cdafb495d7b917e1acdd57839909ce8a`) |
| Compiler | solc `0.8.26+commit.8a97fa7a`, optimizer on with 200 runs, EVM version `paris` |
| Runtime code | 23,199 bytes, keccak256 `0x7cb19d3f1b6082cc0f1ed2841157d9f75cd94b24336044da294eea42929e2b63` |
| Constructor | collection name, symbol, and the initial Terms text (Terms version 1) |
| Defaults | no fees; offers last at most 7 days; the smallest offer is 1 L1 |
| Cost | about 12.7 million gas with the current 10,269-byte Terms: roughly 0.64 L1 at a 50 gwei base fee. Setting the fees takes one more transaction of about 70,000 gas |

Files in [`contract/`](./contract):

| File | Contents |
| --- | --- |
| `admin.html`, `admin.js` | The administration page: deploy, wind down an earlier contract, publish Terms versions |
| `CryptonftEncryptedListingNFT.json` | The release artifact: ABI, creation and runtime code, compiler settings, metadata |
| `standard-input.json` | The exact compiler input of the artifact, for source verification |
| `v1.0-standard-input.json` | The compiler input of the v1.0 deployment |
| `terms-v2.txt` | The Terms text in force on v1.0 today (version 2), byte for byte |
| `build.py` | Recompiles `cipnft.sol` and checks that the artifact matches |
| `verify.py` | Publishes the source of a deployed contract on the explorer |
| `apply_config.py` | Points `config.js` at a new deployment, using the deployment record |

`build.py` and `verify.py` need Python 3.10 or later and `pip install -r deploy/requirements.txt`. `apply_config.py` needs only Python 3.

### Check the artifact (optional)

```sh
python3 deploy/contract/build.py
```

It downloads solc 0.8.26, compiles `cipnft.sol` and compares the bytecode, ABI, metadata and compiler input with the files above. Any difference makes it exit with status 1.

### Deploy

You need the wallet that should administer the contract, holding at least 1 L1. Decide the Terms text first. It becomes version 1 of the new contract and cannot be edited. A later version can be added with *Publish a new Terms version*, and every user then accepts it once more.

Open the administration page in a browser that has your wallet:

- **On your computer** (recommended): from the repository root, run `python3 -m http.server 8000 --bind 127.0.0.1` and open <http://localhost:8000/deploy/contract/admin.html>. Wallet extensions work on `localhost`.
- **On GitHub Pages**, after the merge: <https://genesisl1.github.io/cipnft/deploy/contract/admin.html>.

A server published with `publish.sh` includes the page only with `--with-admin`. Every action is a transaction that you approve in the wallet. The page never sees a private key.

1. **Connect wallet**, using the account that should administer the contract. The page asks the wallet to switch to GenesisL1 (chain ID 29). The admin can be changed later with `transferAdmin`.
2. **Terms**: *Load current Terms* reads the Terms of the contract that the website uses today, and checks them against their on-chain hash. That is version 2 on v1.0, the same text as `terms-v2.txt`. The line under the text shows:

   ```
   10,269 bytes, keccak256 0x28d9d6887dea7b080c397369ebbb0980ed5b4b7cb79ce58b301e09f19277395b (version 2 of 0x05e4F1929947bE93a853F2de155fc1d6137f8446)
   ```

   *Load from file* loads a different text instead.
3. **Fees and offer rules**: *Copy fees and offer rules from the contract above* takes v1.0's values: 10 L1 per capsule plus 0.001 L1 per content byte, offers of at most 7 days, and a smallest offer of 1 L1. You can also enter your own.
4. Tick the review box, then **Deploy contract**. The wallet asks twice:
   - first for the deployment;
   - then for *Set fees*.

   The offer rules equal the defaults, so they need no transaction. The page checks the deployed code against the artifact byte for byte and reads every value back. With v1.0's values, the log ends like this:

   ```
   Deployed at 0x… in block …
   Deployed code matches the artifact (keccak256 0x7cb19d3f1b6082cc0f1ed2841157d9f75cd94b24336044da294eea42929e2b63).
   Set fees: confirmed in block …
   Checked: VERSION() is 1.1.0
   Checked: admin() is 0x… (your wallet)
   Checked: Terms version 1 has hash 0x28d9d6887dea7b080c397369ebbb0980ed5b4b7cb79ce58b301e09f19277395b
   Checked: Fees: 10.0 L1 flat, 0.001 L1 per content byte
   Checked: Offers: up to 7 days, at least 1.0 L1
   Done. Download the deployment record, then verify the source on the explorer (deploy/README.md).
   ```

   Do not use the contract if any line says *Mismatch* or *differs*.
5. **Download deployment record**. The file is `cipnft-deployment-29-0x….json`. Keep it: the next two steps use it.

### Publish the source on GL1X

```sh
python3 deploy/contract/verify.py ~/Downloads/cipnft-deployment-29-0x….json
```

The script reads the contract's code over JSON-RPC and stops unless it equals the release artifact (`Code at 0x… equals the v1.1 release artifact`). It then submits `standard-input.json` and the constructor arguments to GL1X's Blockscout-compatible API. It waits until the explorer reports `source verified`. `--dry-run` shows the request without sending it.

The v1.0 contract has no published source yet. Its source reproduces the deployed code except the trailing metadata hash, which GL1X records as a partial match. This step is optional:

```sh
python3 deploy/contract/verify.py --v1.0 --address 0x05e4F1929947bE93a853F2de155fc1d6137f8446
```

### Point the website to v1.1

```sh
git checkout main && git pull --ff-only
python3 deploy/contract/apply_config.py ~/Downloads/cipnft-deployment-29-0x….json --dry-run
python3 deploy/contract/apply_config.py ~/Downloads/cipnft-deployment-29-0x….json
mkdir -p deploy/contract/deployments
cp ~/Downloads/cipnft-deployment-29-0x….json deploy/contract/deployments/
git diff                                         # only config.js changes
git add config.js deploy/contract/deployments/
git commit -m "Website: use contract v1.1"
git push origin main
```

`apply_config.py` sets the four contract lines of `config.js` and leaves every other line alone. It refuses a record for another chain, or one made while the website used a different contract. The change looks like this:

```diff
-  CONTRACT_ADDRESS: "0x05e4F1929947bE93a853F2de155fc1d6137f8446",
+  CONTRACT_ADDRESS: "0x…",
+  CONTRACT_LABEL: "v1.1",
+
+  // Earlier contracts: reachable from the network panel and with ?contract=0x...
+  PREVIOUS_CONTRACTS: [
+    { address: "0x05e4F1929947bE93a853F2de155fc1d6137f8446", label: "v1.0 (first deployment)" }
+  ],
…
-  DEPLOYMENT_BLOCK: 0
+  DEPLOYMENT_BLOCK: …
```

You can also copy the lines shown under *Site configuration* on the administration page into `config.js` by hand.

Once `config.js` names v1.1, the website opens on v1.1. Each contract has its own keys, Terms acceptance and capsules, so every user registers a key and accepts the Terms once on v1.1. A key that was created from a wallet signature is created again from a new signature, because the signed message names the contract. Capsules sealed on v1.0 stay readable in three ways:

- The network panel switches to v1.0.
- While v1.0 is in use, a notice offers the way back.
- A link with `?contract=0x05e4F1929947bE93a853F2de155fc1d6137f8446` opens the website on v1.0 directly.

### Wind down v1.0

On the administration page, *Wind down an earlier contract* lists every open offer on a contract. Enter `0x05e4F1929947bE93a853F2de155fc1d6137f8446` and click **Scan contract**.

- **Refund expired offers** returns each expired escrow to its buyer, one transaction per offer. Anyone may do this.
- **Withdraw fees** sends the collected fees to the address you enter. Only the admin can do this.

On 2 December 2026, v1.0 held 206.878 L1: six expired offers worth 105 L1 (on capsules 2, 3 and 9) and 101.878 L1 of collected fees. v1.0 has no pause. Capsules, listings and offers there keep working for anyone who uses that contract directly.

## The website

The website lives at one origin. Browsers keep users' keys per origin, so moving the website to another domain hides those keys until users import their backups. Keep `cipnft.com`.

### Your server (cipnft.com)

Files in [`server/`](./server):

| File | Purpose |
| --- | --- |
| `build_site.py` | Assembles only the website's files into a folder, checks that every local link and asset exists, and writes `SHA256SUMS` |
| `publish.sh` | Builds into a temporary folder and copies the result to the server with rsync. New files appear only after all of them have arrived. Files that no longer belong to the site are removed after that. Hidden files and folders at the top of the server's folder, such as `.well-known/` and `.htaccess`, are left alone, and so is every path given with `--keep` |
| `nginx-cipnft.conf` | HTTPS site for a new server: HTTP and `www` redirect to `https://cipnft.com`, pages and scripts revalidate on every visit, fonts and papers are cached for a week, hidden files and unknown paths are 404 |
| `cipnft-headers.conf` | Security headers for every response: HSTS, `nosniff`, referrer policy, permissions policy, no framing |

`publish.sh` needs `python3` and `rsync` on your computer, `rsync` on the server, and SSH access with write permission to the site's folder. In the commands below, `you@server` is your SSH login and `/var/www/cipnft` is the folder that serves cipnft.com. Replace both with your own.

**Before the first publish**, check four things:

```sh
# 1. Which folder serves cipnft.com (nginx; for Apache, look for DocumentRoot)
ssh -t you@server "sudo nginx -T 2>/dev/null | grep -E '^\s*(server_name|root)\s'"

# 2. rsync is installed on the server
ssh you@server 'rsync --version | head -1'

# 3. Browsers revalidate pages, scripts and styles
curl -sI https://cipnft.com/style.css | grep -i -E '^(cache-control|expires):'

# 4. Hidden files are not served: this must not print "ref: refs/heads/..."
curl -s https://cipnft.com/.git/HEAD | head -c 200; echo
```

Check 3 matters because file names carry no version, so a browser that keeps an old copy would mix old styles or scripts with the new pages. `Cache-Control: no-cache`, or `max-age` of a few minutes at most, is fine. A longer `max-age`, an `Expires` date in the future, or no `Cache-Control` header at all needs a change before you publish. In nginx:

1. Add `expires -1;` to the cipnft.com `server` block. This sends `Cache-Control: no-cache`.
2. Remove any longer `expires` or `Cache-Control` rule for `.html`, `.js`, `.css` or `.json` files.
3. Run `sudo nginx -t && sudo systemctl reload nginx`, then repeat check 3.

Other web servers have an equivalent setting.

If check 4 prints `ref: refs/heads/…`, the server is serving the `.git` folder inside the site's folder, and with it the folder's history. Add this line to the cipnft.com `server` block (nginx), before its other `location` blocks that use patterns:

```nginx
location ~ /\.(?!well-known(?:/|$)) { return 404; }
```

Then reload nginx and repeat check 4.

**Publish**:

```sh
# back up what the server holds now
ssh you@server 'tar -czf ~/cipnft-site-backup-$(date +%Y%m%d).tar.gz -C /var/www/cipnft .'

# list every change; nothing is copied or deleted
deploy/server/publish.sh you@server:/var/www/cipnft --dry-run

# copy the site
deploy/server/publish.sh you@server:/var/www/cipnft

# every published file arrived intact (prints nothing)
ssh you@server 'cd /var/www/cipnft && sha256sum -c --quiet SHA256SUMS'
```

In the dry run, lines that start with `*deleting` are files the publish would remove. If the server holds the current website from `main`, the list is exactly the files the new website no longer uses:

```
README.md  app.js  cipnft.sol  console.js  effects.js  index.js  marketplace.js
mint.js  mint_console.js  terms.js  verify.js  web/config.js  web/
```

All other addresses keep working, including `mint.html`, `verify.html` and both paper PDFs. The dry run may list other files to delete:

- A file that must stay on the site, such as `robots.txt` or a site verification file: add `--keep robots.txt` (one `--keep` per file or folder) to both the dry run and the publish.
- Anything else is left over from earlier uploads and can go.

If the site's folder is a git clone that you updated with `git pull`, publish with `publish.sh` from now on. It leaves the `.git` folder alone, but a later `git pull` there would find the files changed.

**To undo** a publish, restore the backup:

```sh
ssh you@server 'cd /var/www/cipnft && tar -xzf ~/cipnft-site-backup-YYYYMMDD.tar.gz'
```

This puts back every file the backup holds. Files that are new in this release stay but are no longer linked.

`--config FILE` publishes `FILE` as `config.js` without changing the repository. `--with-admin` adds the administration page. `--keep PATH` leaves a file or folder on the server that is not part of the site.

### A new server

These steps set up a new server (Ubuntu or Debian), with the domain's A and AAAA records already pointing to it:

```sh
# on the server
sudo apt install nginx certbot rsync
sudo mkdir -p /var/www/cipnft && sudo chown "$USER" /var/www/cipnft

# from the repository on your computer
deploy/server/publish.sh you@server:/var/www/cipnft

# on the server, with the two files from deploy/server/
sudo systemctl stop nginx
sudo certbot certonly --standalone -d cipnft.com -d www.cipnft.com
sudo cp cipnft-headers.conf /etc/nginx/snippets/cipnft-headers.conf
sudo cp nginx-cipnft.conf /etc/nginx/sites-available/cipnft
sudo ln -s /etc/nginx/sites-available/cipnft /etc/nginx/sites-enabled/cipnft
sudo nginx -t && sudo systemctl start nginx

# from now on, renew through the running site
sudo certbot certonly --webroot -w /var/www/cipnft -d cipnft.com -d www.cipnft.com --force-renewal
sudo certbot renew --dry-run
```

### GitHub Pages

GitHub Pages publishes the repository root of `main` (**Settings → Pages → Deploy from a branch → main → /(root)**) at <https://genesisl1.github.io/cipnft/>, with no custom domain. Every push to `main` updates it. Everything in the repository is public there, including the administration page and the paper sources. Keys that users create on that copy belong to its origin, not to cipnft.com.

### Checks after publishing

Open <https://cipnft.com/> in a private window, so that nothing comes from the browser's cache, and check that:

- The portal opens in the light or dark theme that your system uses. The header switch changes between the blue light and navy dark themes, and the choice survives a reload.
- The workspace footer shows *GenesisL1, contract v1.1.0* and the new address. The network panel lists v1.0 as an earlier contract.
- The whitepaper, the post-quantum paper, the Terms and the disclaimer open from the portal.
- A capsule from v1.0 opens after switching to v1.0 in the network panel.

From your computer, check the headers:

```sh
curl -sI https://cipnft.com/ | grep -i -E 'strict-transport|content-security'    # with the included nginx files
curl -sI https://cipnft.com/ui.js | grep -i cache-control                         # no-cache
```
