# Deploy CIPNFT Portal v7

## GitHub Pages: existing GenesisL1/cipnft repository

1. Merge the Portal v7 changes into `main`.
2. In **Settings → Pages**, select **Deploy from a branch**, branch **main**, folder **/(root)**, then save. If those settings are already selected, committing to `main` triggers the existing deployment.
3. Keep the existing custom-domain setting for `cipnft.com`, if configured, and enable **Enforce HTTPS** when available. This release does not add a CNAME file or change DNS.
4. Open the published site and follow the checks below.

The website files sit directly at the repository root. Do not select `/docs`, publish a nested `dist` directory, or run a framework build. There is no npm installation, server process, secret or API key to configure. Keep the included `.nojekyll`, `assets/`, `og/`, `vendor/`, HTML, JavaScript, CSS, icon and PDF files together.

## Other static hosting

Upload the repository root to the document root of an HTTPS static host. Preserve any existing host configuration and domain settings. Serve `.js` as JavaScript and `.woff2` as font/woff2. Do not enable a single-page-app fallback: each application page is a real HTML file.

## Verify after publication

- `/` opens the wide product portal with the research capsule illustration and self-hosted fonts.
- **Dashboard** opens `dashboard.html`; public listings load or provide a retry state if the RPC is unavailable.
- **Create a capsule**, **Explore marketplace** and **Open your vault** reach their matching pages.
- `mint.html#keys`, `mint.html#seal` and earlier `verify.html?tokenId=1` links resolve.
- The site works on a phone and application navigation remains on the published base path.
- `config.js` retains the intended contract, chain ID `29` and HTTPS RPC endpoint.
- Connect a wallet if needed to inspect setup; actual minting and exchanges require deliberate wallet approvals.

Use the existing domain when possible. Keys stored by a browser on `cipnft.com`, `genesisl1.github.io`, a preview domain, or localhost are isolated from one another. Import the correct backup on a new origin.

## Included source and validation

This is the v7 portal design: a wide front page with navigation rail, four direct platform entries and higher-contrast typography across the application. Deployment adaptation flattens the complete static website to the existing repository root, includes `.nojekyll` and the protocol documentation/tests, and updates browser-test entry points to `dashboard.html`.

The Solidity source and cryptographic client are included unchanged from the preceding v5 source. The configured live contract remains v1.0; deployment of this website sends no on-chain transaction and does not activate the bundled v1.1 contract.

Release checks cover application JavaScript syntax, unique HTML IDs, local HTML/CSS/JavaScript asset references, root and `/cipnft/` asset paths, and an exact comparison between the downloadable website and the published v7 source. Wallet signing, live payments and the full local-EVM regression suite are not part of this packaging check.

## Blue light and dark themes

The header switch changes between light and dark themes. It remembers an explicit preference for this origin; otherwise it follows the operating system. `theme-init.js` runs before styles so the correct palette is applied on the first paint. Keep it beside `theme.js` and `theme.css` when uploading. The disclaimer is available as a static page at `disclaimer.html` and is separate from the on-chain Terms.
