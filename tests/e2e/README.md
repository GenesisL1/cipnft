# Browser tests

These tests run the dApp, unmodified, in Chrome against a local chain. Each scenario
uses fresh accounts, signs in through an injected test wallet, and checks both what
the page shows and what ends up on-chain.

| Scenario | What it covers |
| --- | --- |
| `scenario_v11` | Classic sale on v1.1; a view key opening a capsule in another browser; hostile titles and contents rendered as text; a delivery replaced after the buyer checked it is not paid for; cancelling after a delivery (Terms warning, on-chain record); account switch; wallet menu by keyboard; Disconnect that survives a reload; wrong network and switching back |
| `scenario_pqc` | Post-quantum (ML-KEM-768) sale; dialog focus and Escape with stacked dialogs |
| `scenario_v10` | A sale on the v1.0 contract through the new interface |
| `scenario_switch` | With v1.0 listed as an earlier contract: the network dialog switches to it, the notice and footer show it, a capsule bought there opens with a key re-created from the same signature, and `?contract=` links select only listed contracts |
| `scenario_admin` | The contract administration page: loads the Terms from v1.0 and checks their hash, copies its fees and offer rules, deploys v1.1 and checks the code on the chain against the release artifact, downloads the deployment record and applies it to a copy of `config.js` with `apply_config.py`, refunds an expired v1.0 offer, withdraws v1.0's fees and publishes a new Terms version |
| `scenario_old_client` | A capsule and key made by the v1.0 client open in the new one, and the new client derives the same key |
| `scenario_phone` | The whole Classic sale on a 390 px screen; every view checked for content wider than the screen |
| `scenario_theme` | Light and dark themes: the system theme on first paint (before `theme.js` runs), the switch on the portal and in the workspace header, a choice that survives reloads and wins over the system, sync between open tabs, reset, an unknown stored value, keyboard use, blocked storage; then every page in dark on desktop and phone, with accessibility and fit checks |

## Run

From the repository root:

``` bash
pip install -r tests/e2e/requirements.txt
python3 -m playwright install chromium
python3 tests/e2e/run_e2e.py                 # all scenarios
python3 tests/e2e/run_e2e.py scenario_phone  # one scenario
```

A full run takes about three minutes. Screenshots of every checked view are written
to `tests/e2e/out/` (ignored by git).

## Options

| Variable | Effect |
| --- | --- |
| `CHROME` | Path of a Chrome or Chromium to use instead of Playwright's |
| `CIPNFT_ARTIFACT`, `CIPNFT_V10_ARTIFACT` | Prebuilt contract artifacts (same format as the contract tests); otherwise both contracts are compiled with py-solc-x |
| `CIPNFT_OLD_REF` | Git revision of the v1.0 release (default: the commit deployed as v1.0). Its contract and client are taken from git; without it the v1.0 scenarios are skipped |
| `AXE_JS` | Path of `axe.min.js` from [axe-core](https://github.com/dequelabs/axe-core). Every screenshot is then also checked against WCAG 2.2 AA and axe best practices |
| `CIPNFT_E2E_OUT` | Folder for screenshots |

The local chain is `rpc_server.py`: eth-tester behind a small JSON-RPC server. The test
wallet signs with eth-tester's default keys, so nothing here touches a real network.
