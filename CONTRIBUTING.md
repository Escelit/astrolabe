# Contributing to Astrolabe

Thank you for your interest in contributing to **Astrolabe**, the canonical format (`acf/1.0`), SDKs, and Soroban verifier toolkit for zero-knowledge proofs on Stellar.

Before making changes, please familiarize yourself with:
- [`spec/spec.md`](spec/spec.md) — The authoritative Astrolabe Canonical Format (ACF) specification.
- [`AGENTS.md`](AGENTS.md) — Engineering, cryptographic, and testing invariants.
- [`docs/roadmap.md`](docs/roadmap.md) — Completed milestones and future explorations.

---

## Development Setup

### Prerequisites

- **Rust** (pinned via [`rust-toolchain.toml`](rust-toolchain.toml)) with the Soroban WASM target:
  ```bash
  rustup target add wasm32v1-none
  ```
- **Node.js** (`24.x` recommended, `18+`) and **`pnpm`** (`10.x` / `9+`)
- **`snarkjs@0.7.6`** (for running the 3-way differential suite):
  ```bash
  npm install -g snarkjs@0.7.6
  ```

### Installing Dependencies

```bash
pnpm install --frozen-lockfile
```

---

## Verification Commands

All pull requests must pass the full CI suite. You can run every check locally via [`Makefile`](Makefile):

```bash
# 1. Check formatting (Rust)
make fmt-check

# 2. Strict linting (Clippy with -D warnings + TypeScript typecheck)
make lint

# 3. Run all Rust workspace tests and TypeScript tests
make test

# 4. Verify #![no_std] WASM compilation for astrolabe-core
make build-wasm

# 5. Run cross-implementation conformance test vectors (Rust + TypeScript)
make vectors-check

# 6. Run 3-way differential cross-checks (Rust == TypeScript == snarkjs == ark-groth16)
make differential

# 7. Run deterministic fuzz regression suites
make fuzz
```

---

## Engineering & Security Standards

Astrolabe handles security-critical cryptographic validation. Please adhere to the following rules:

1. **Spec is the source of truth:** Code implements [`spec/spec.md`](spec/spec.md). Do not modify `spec/spec.md` unless explicitly discussed and approved in an issue first.
2. **`#![no_std]` & zero-panic in Rust:** `astrolabe-core` is `#![no_std]` and `#![forbid(unsafe_code)]`. Never use `unwrap()`, `expect()`, `panic!()`, or unchecked indexing in library code—return `Result<T, AcfError>`.
3. **Strict TypeScript:** No `any` or implicit `any`. Use `bigint` (never `number`) for field elements and scalars. Keep `packages/astrolabe-ts/src/` browser-safe with zero runtime dependencies.
4. **No silent reduction or weakened checks:** Scalars `>= r` and field elements `>= p` must always be rejected, never silently reduced modulo `r` or `p`. Never weaken curve, subgroup, infinity, or length checks.
5. **Vector-first testing:** Changes to parsing, encoding, or validation rules should include corresponding conformance test vectors in `spec/vectors/` and pass in both Rust and TypeScript.
6. **Minimal dependencies:** Do not add new crate or npm dependencies without justifying why they are needed, their WASM size impact, and `no_std` compatibility.

---

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Keep pull requests focused and small—one feature, fix, or vector set per PR.
3. Run `make fmt-check`, `make lint`, `make test`, `make build-wasm`, `make vectors-check`, and `make differential` locally.
4. Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md).
5. Security-sensitive changes (point negation, `Fp2` ordering, `G2` subgroup checks, canonical range checks, or multi-pairing inputs) will receive line-by-line maintainer review.

---

## License

By contributing, you agree that your code contributions will be dual-licensed under **MIT OR Apache-2.0** (see [`LICENSE`](LICENSE)), and documentation/specification contributions under **CC-BY-4.0**.
