# Deploying CIPNFT

CIPNFT has two parts that are deployed separately:

- **The website**: static files with no build step and no server code. It is published by GitHub Pages from this repository, as today, or by your own web server with the kit in [`server/`](./server).
- **The contract**: v1.1 is deployed once, from the administration page in [`contract/`](./contract), with the wallet that should administer it. The website then points to it through `config.js`.

Publishing the website never deploys or changes a contract, and deploying a contract does not change the website until `config.js` names it.

## Release order for v1.1

1. **Publish the website** from this branch. It keeps using the live v1.0 contract (`0x05e4F1929947bE93a853F2de155fc1d6137f8446`). Visitors get the new interface and nothing else changes.
2. **Deploy v1.1** from the administration page (see [The contract](#the-contract)).
3. **Publish its source** on GL1X with `contract/verify.py`.
4. **Point the website to v1.1**: put the configuration lines the administration page shows into `config.js`, then publish the website again.
5. **Wind down v1.0**: refund its expired offers and withdraw its fees. Its capsules stay where they are, and the website keeps them reachable as an earlier contract.
6. **GL1X**: set `GL1X_CIPNFT_CONTRACT` to the new address so the explorer's CIPNFT pages list v1.1.

## The contract

| | |
| --- | --- |
| Contract | `CryptonftEncryptedListingNFT`, `VERSION()` = `"1.1.0"` |
| Source | `cipnft.sol` (SHA-256 `3514001724ad26fa3c2c400f4c40b951cdafb495d7b917e1acdd57839909ce8a`) |
| Compiler | solc `0.8.26+commit.8a97fa7a`, optimizer on with 200 runs, EVM version `paris` |
| Runtime code | 23,199 bytes, keccak256 `0x7cb19d3f1b6082cc0f1ed2841157d9f75cd94b24336044da294eea42929e2b63` |
| Constructor | collection name, symbol, and the initial Terms text (Terms version 1) |
| Defaults | no fees; offers last at most 7 days; the smallest offer is 1 L1 |
| Cost | about 12.7 million gas with the current 10,269-byte Terms: roughly 0.64 L1 at a 50 gwei base fee |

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

The tools need Python 3.10 or later: `pip install -r deploy/requirements.txt`.

### Check the artifact (optional)

```sh
python3 deploy/contract/build.py
```

It downloads solc 0.8.26, compiles `cipnft.sol` and compares the bytecode, ABI, metadata and compiler input with the files above. Any difference makes it exit with status 1.

### Deploy

Open the administration page in a browser that has your wallet:

- **On your computer**: run `python3 -m http.server 8000` in the repository root and open <http://localhost:8000/deploy/contract/admin.html>. Wallet extensions work on `localhost`.
- **On the published website**: GitHub Pages publishes the whole repository, so the page is also at `https://cipnft.com/deploy/contract/admin.html`. A server published with `publish.sh` includes it only with `--with-admin`.

Every action is a transaction you approve in the wallet. The page never sees a private key.

1. **Connect wallet**, using the account that should administer the contract. The page asks the wallet to switch to GenesisL1 (chain ID 29). The admin can be changed later with `transferAdmin`.
2. **Terms**: *Load current Terms* reads the Terms of the contract the website uses today and checks them against their on-chain hash. That is v1.0's version 2, the same text as `terms-v2.txt`. *Load from file* loads a new text instead. The text becomes version 1 of the new contract and cannot be edited later. Newer versions are added from *Publish a new Terms version*.
3. **Fees and offer rules**: *Copy fees and offer rules from the contract above* takes v1.0's values: 10 L1 per capsule plus 0.001 L1 per content byte, offers of at most 7 days, and a smallest offer of 1 L1. Or enter your own.
4. Tick the review box, then **Deploy contract**. The page deploys the artifact and checks the deployed code against it byte for byte. It then sets the fees and offer rules where they differ from the defaults, one transaction each, and reads every value back.
5. **Download deployment record** and keep it with your records. Copy the configuration lines shown under *Site configuration*.

### Publish the source on GL1X

```sh
python3 deploy/contract/verify.py cipnft-deployment-29-0x….json
```

The script reads the contract's code over JSON-RPC and stops unless it equals the release artifact. It then submits `standard-input.json` and the constructor arguments to GL1X's Blockscout-compatible API and waits until the explorer reports the source as verified. `--dry-run` shows the request without sending it.

The v1.0 contract has no published source yet. Its source reproduces the deployed code except the trailing metadata hash, which GL1X records as a partial match:

```sh
python3 deploy/contract/verify.py --v1.0 --address 0x05e4F1929947bE93a853F2de155fc1d6137f8446
```

### Point the website to v1.1

Replace the contract lines of `config.js` with the lines from the administration page:

```js
  CONTRACT_ADDRESS: "0x…",                 // the new contract
  CONTRACT_LABEL: "v1.1",
  PREVIOUS_CONTRACTS: [
    { address: "0x05e4F1929947bE93a853F2de155fc1d6137f8446", label: "v1.0 (first deployment)" }
  ],
  DEPLOYMENT_BLOCK: 0,                     // the block number shown on the page
```

Commit and publish. The website then opens on v1.1. Each contract has its own keys, Terms acceptance and capsules, so every user registers a key and accepts the Terms once on v1.1. A key that was created with a wallet signature is created again from a new signature, because the signed message names the contract. Capsules sealed on v1.0 stay readable: the network panel switches to v1.0, a notice offers the way back, and a link with `?contract=0x05e4F1929947bE93a853F2de155fc1d6137f8446` opens the website on v1.0 directly.

### Wind down v1.0

On the administration page, *Wind down an earlier contract* lists every open offer on a contract:

- **Refund expired offers** returns each expired escrow to its buyer, one transaction per offer. Anyone may do this.
- **Withdraw fees** sends the collected fees to the address you enter. Only the admin can do this.

On 1 December 2026, v1.0 held 206.878 L1: six expired offers worth 105 L1 (on capsules 2, 3 and 9) and 101.878 L1 of collected fees. v1.0 has no pause. Capsules, listings and offers there keep working for anyone who uses that contract directly.

## The website

### GitHub Pages

Merging into `main` publishes the repository root (**Settings → Pages → Deploy from a branch → main → /(root)**). Keep the existing custom domain. Everything in the repository is public there, including the administration page and the paper sources. Only `config.js` changes when the contract changes.

### Your own server

Files in [`server/`](./server):

| File | Purpose |
| --- | --- |
| `build_site.py` | Assembles only the website's files into a folder, checks that every local link and asset exists, and writes `SHA256SUMS` |
| `publish.sh` | Builds into a temporary folder and copies it to the server with rsync. Files that no longer belong to the site are removed, and new files appear only after all of them have arrived. The server's `.well-known/` folder is left alone |
| `nginx-cipnft.conf` | HTTPS site: HTTP and `www` redirect to `https://cipnft.com`, pages revalidate on every visit, fonts and papers are cached for a week, unknown paths are 404 |
| `cipnft-headers.conf` | Security headers for every response: HSTS, `nosniff`, referrer policy, permissions policy, no framing |

The website lives at one origin. Browsers keep users' keys per origin, so moving the website to another domain hides those keys until users import their backups. Keep `cipnft.com`.

**First setup** (Ubuntu or Debian; the domain's A and AAAA records already point to the server):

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

If cipnft.com is still set as the custom domain of the repository's GitHub Pages, remove it there after the DNS change.

**Updates**:

```sh
deploy/server/publish.sh you@server:/var/www/cipnft --dry-run    # list what would change
deploy/server/publish.sh you@server:/var/www/cipnft
deploy/server/publish.sh you@server:/var/www/cipnft --config ~/cipnft-config.js   # another config.js
```

`--config FILE` publishes `FILE` as `config.js` without changing the repository. `--with-admin` adds the administration page.

### Checks after publishing

- The footer of the workspace pages shows *GenesisL1, contract v1.1.0* and the new address. The network panel lists v1.0 as an earlier contract.
- `ssh you@server 'cd /var/www/cipnft && sha256sum -c --quiet SHA256SUMS'` prints nothing.
- `curl -sI https://cipnft.com/ | grep -i -E 'strict-transport|content-security'` shows both headers.
- The light and dark themes both work, and the whitepaper, the post-quantum paper and the Terms open from the portal.
