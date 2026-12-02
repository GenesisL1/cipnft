// CIPNFT site configuration. Edit this file directly (no build step).

window.CIPNFT_CONFIG = {
  // The CryptonftEncryptedListingNFT contract. The site works with v1.0 and v1.1 deployments.
  CONTRACT_ADDRESS: "0x2A74FE4B0621cBc9914F090d2Ca6F39bc90358Ac",
  CONTRACT_LABEL: "v1.1",

  // Earlier contracts: reachable from the network panel and with ?contract=0x...
  PREVIOUS_CONTRACTS: [
    { address: "0x05e4F1929947bE93a853F2de155fc1d6137f8446", label: "v1.0 (first deployment)" }
  ],

  // Network
  CHAIN_NAME: "GenesisL1",
  EXPECTED_CHAIN_ID: 29,
  NATIVE_SYMBOL: "L1",

  // Public RPC for reads (HTTPS, must allow browser CORS). Also offered to wallets that do not
  // know the network yet, unless WALLET_RPC_URL is set.
  RPC_URL: "https://rpc.genesisl1.org",

  // Block explorer, for transaction and address links. Leave empty to show no links.
  EXPLORER_URL: "https://gl1x.com",

  // Kept for older configurations; the site reads listings and offers from contract state.
  DEPLOYMENT_BLOCK: 14140508
};
