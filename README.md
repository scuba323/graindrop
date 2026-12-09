# Scruple Faucet (`scruple-faucet`)

A zero-dependency Node.js faucet for Scruple (`XSL` / `℈`) with strict Bech32m (`xsl1p...` / `txsl1p...` / `dxsl1p...` and `v2` multisig `...1z...`) validation, browser-solved SHA-256 Hashcash PoW anti-spam, per-address/per-IP cooldowns, and serialized `scruple send --fast-fluff` broadcasting.

## Setup

1. Copy `.env.example` to `.env` and configure your network, data directory, and faucet wallet:
   ```bash
   cp .env.example .env
   ```
2. Ensure your Scruple node is running (`scruple node --network testnet ...`) and your faucet wallet (`SCRUPLE_WALLET`) is funded.
3. Start the faucet:
   ```bash
   npm start
   ```
   Or test the UI and API without a running node using dry-run mode:
   ```bash
   npm run dry-run
   ```

## Features

- **Bech32m & Legacy Validation:** Full BIP-350 checksum verification and network HRP enforcement (`xsl` / `txsl` / `dxsl`) on both client and server.
- **Anti-Spam PoW:** Short-lived HMAC-signed SHA-256 Hashcash challenges (`POW_DIFFICULTY=16` by default, solved in ~50ms in the browser).
- **Serialized UTXO Mutex:** Outgoing `scruple send` calls are queued sequentially so concurrent claims never contend on wallet locks or UTXOs.
- **Persistent Cooldowns:** Address/IP cooldowns and recent drips persist in `faucet-state.json`.
