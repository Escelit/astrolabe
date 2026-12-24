## Summary

<!-- Briefly describe what this PR changes and why. -->

Fixes #

---

## Checklist

- [ ] Code conforms to [`spec/spec.md`](spec/spec.md) and [`AGENTS.md`](AGENTS.md)
- [ ] `make fmt-check` passes
- [ ] `make lint` passes (`cargo clippy --all-targets --all-features -- -D warnings` & `pnpm -r lint`)
- [ ] `make test` passes (Rust workspace & TypeScript)
- [ ] `make build-wasm` passes (`astrolabe-core` `#![no_std]` `wasm32v1-none`)
- [ ] `make vectors-check` passes (if touching codecs, adapters, or validation)
- [ ] `make differential` passes (if touching codecs, adapters, or validation)
- [ ] No new dependencies added without justification (WASM size + `no_std` compatibility)

## Security-Sensitive Areas Touched

<!-- Check any that apply so reviewers can inspect them line-by-line: -->
- [ ] Point negation (`A -> -A`) or infinity checks
- [ ] `G2` curve / subgroup membership checks
- [ ] Canonical range checks (`Fp < p`, `Fr < r`)
- [ ] Public-input count or `Fp2` component ordering
- [ ] Multi-pairing input construction or Soroban entrypoint deserialization
