# Astrolabe Browser Verifier Example

A minimal, zero-dependency browser application demonstrating client-side BN254 Groth16 validation, `acf/1.0` encoding, and Soroban Testnet invocation formatting using [`astrolabe-ts`](../../packages/astrolabe-ts).

## Features

- Supports **snarkjs / Circom**, **gnark**, **Noir**, and **Succinct SP1** artifacts.
- Runs full canonical range checks (`< p`, `< r`), curve checks, and `G2` order-`r` subgroup checks in the browser using pure `bigint` arithmetic.
- Formats a ready-to-run `stellar contract invoke` command for Stellar Testnet (defaults to the reference `Multiplier2` verifier `CBWJBCNFY2ZKBSQIS3BFJ4LGRQO2QTKQ7VOWEUNETTOGKUP4OXZ54TF4`).

## Run Locally

1. Build `astrolabe-ts` from the repository root:

   ```bash
   pnpm -r build
   ```

2. Serve the repository root over HTTP (required for ES modules and fetching example fixtures):

   ```bash
   python3 -m http.server 8080
   ```

3. Open `http://localhost:8080/examples/browser-verifier/` in your browser and click **Load Circom Multiplier Example**, then **Validate & Format for Soroban**.
