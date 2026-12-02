# Deploy CIPNFT Portal v7

cipnft.com is served by its own web server, and `deploy/server/publish.sh` publishes the website there. GitHub Pages publishes `main` as a public copy at <https://genesisl1.github.io/cipnft/>. [deploy/README.md](./deploy/README.md) gives the release order for v1.1, the contract deployment and the server publishing. This page covers the GitHub Pages copy and the checks after publication.

## GitHub Pages: existing GenesisL1/cipnft repository

1. Merge the changes into `main` with **Create a merge commit**.
2. In **Settings → Pages**, select **Deploy from a branch**, branch **main**, folder **/(root)**, then save. If those settings are already selected, every push to `main` updates the copy.
3. Leave the custom domain empty. cipnft.com is served by your own server, and this release adds no CNAME file and changes no DNS.
4. Open <https://genesisl1.github.io/cipnft/> and follow the checks below.

The website files sit directly at the repository root. Do not select `/docs`, publish a nested `dist` directory, or run a framework build. There is no npm installation, server process, secret or API key to configure. Keep the included `.nojekyll`, `assets/`, `og/`, `vendor/`, HTML, JavaScript, CSS, icon and PDF files together, including `theme-init.js` beside `theme.js` and `theme.css`.

## Other static hosting

Upload the files that `deploy/server/build_site.py` assembles to the document root of an HTTPS static host, or use `deploy/server/publish.sh`. Serve `.js` as JavaScript and `.woff2` as `font/woff2`. File names carry no version, so serve `.html`, `.js`, `.css` and `.json` with `Cache-Control: no-cache`. Do not enable a single-page-app fallback: each application page is a real HTML file.

## Verify after publication

- `/` opens the wide product portal with the research capsule illustration and self-hosted fonts.
- The header switch changes between the blue light and navy dark themes, and the choice survives a reload.
- **Dashboard** opens `dashboard.html`; public listings load or provide a retry state if the RPC is unavailable.
- **Create a capsule**, **Explore marketplace** and **Open your vault** reach their matching pages.
- `mint.html#keys`, `mint.html#seal`, `disclaimer.html` and earlier `verify.html?tokenId=1` links resolve.
- The workspace footer shows the network, the contract version and the contract address.
- The whitepaper and the post-quantum paper open from the portal and the dashboard.
- The site works on a phone and application navigation remains on the published base path.
- `config.js` holds the intended contract, chain ID `29` and HTTPS RPC endpoint.

Use the existing domain when possible. Keys stored by a browser on `cipnft.com`, `genesisl1.github.io`, a preview domain or localhost are isolated from one another; on a new origin, users import their key backups.
