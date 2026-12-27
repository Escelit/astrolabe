# Phase 12 Findings: Soroban BLS12-381 Host Ground Truth

Empirically verified against `soroban-sdk 29.0.1`, `soroban-env-host 29.0.1`, and `ark-bls12-381 0.5.0` using [`scripts/phase12-bls12-probe`](../scripts/phase12-bls12-probe/src/lib.rs).

---

## Summary Table

| Item | BN254 (Phase 1) | BLS12-381 (Phase 12) | Notes |
| ---- | --------------- | -------------------- | ----- |
| **SDK types** | `Bn254G1Affine` (64B), `Bn254G2Affine` (128B), `Bn254Fr` | `Bls12381G1Affine` (96B), `Bls12381G2Affine` (192B), `Bls12381Fr` | Unprefixed aliases are deprecated in `soroban-sdk 29.0.1`. |
| **`G2` `Fp2` wire order** | `be32(c1) \|\| be32(c0)` | `be48(c1) \|\| be48(c0)` | `c1 \|\| c0` returns `Ok(true)`; `c0 \|\| c1` traps with `Error(Crypto, InvalidInput): "bls12-381 G2: point not on curve"`. |
| **Infinity encoding** | All-zero (`[0u8; 64]`, `[0u8; 128]`) | **`0x40` flag bit** (`byte[0] = 0x40`, rest zero) | **Critical difference:** all-zero traps with `point not on curve`. Both `g1_add(G, -G)` and `g2_add(G, -G)` emit `byte[0] = 0x40`. |
| **Infinity in `pairing_check`** | Accepted without trapping | Accepted without trapping (`Ok(true)`) | On-chain Groth16 verifiers **must** explicitly reject infinity (`0x40` bit) for proof elements `A`, `B`, and `C`. |
| **Scalar reduction (`g1_mul`)** | Silently reduces `>= r` mod `r` | Silently reduces `>= r` mod `r` | `g1_mul(G1, r)` returns infinity (`0x40`); `g1_mul(G1, r + 1) == G1`. On-chain verifiers **must** reject scalars `>= r` before constructing `Bls12381Fr`. |
| **Off-curve `G1` / `G2`** | Traps with `Error(Crypto, InvalidInput)` | Traps with `Error(Crypto, InvalidInput)` | Host rejects off-curve `G1` (`"bls12-381 G1: point not on curve"`) and `G2` (`"bls12-381 G2: point not on curve"`). |

---

## Implications for `acf/1.1` Specification (Commit 12.2)

1. `BLS12-381` uncompressed wire format uses ZCash/EIP-2537-style **infinity flag `0x40`** in byte 0, **not** all-zero bytes.
2. `G1` is 96 bytes (`be48(x) || be48(y)`); `G2` is 192 bytes (`be48(x.c1) || be48(x.c0) || be48(y.c1) || be48(y.c0)`).
3. `Proof` for BLS12-381 Groth16 is `96 + 192 + 96 = 384` bytes (`A || B || C`).
4. `VerificationKey` header is `96 + 3 * 192 + 4 = 676` bytes, followed by `96 * n_ic` bytes.
5. `PublicInputs` are 32-byte big-endian `Fr` scalars `< r_bls12_381` (same 32-byte width as BN254).
6. Envelope `curve` byte uses reserved `0x02` (`CurveId::Bls12_381`).

---

## Probe Output

```text
test tests::probe_bls12_381_fp2_order ... ok
  pairing_check(c1||c0): Ok(true)
  pairing_check(c0||c1): Err(Any { .. })  // "bls12-381 G2: point not on curve"

test tests::probe_bls12_381_infinity_encoding ... ok
  pairing_check(all-zero infinity): Err(Any { .. })  // "bls12-381 G1: point not on curve"
  pairing_check(0x40-flag infinity): Ok(true)
  g1_add(G, -G) byte[0] = 0x40, all_zero = false
  g2_add(G, -G) byte[0] = 0x40, all_zero = false

test tests::probe_bls12_381_scalar_reduction ... ok
  g1_mul(G1, r): Ok(64)
  g1_mul(G1, r+1) == G1: true

test tests::probe_bls12_381_subgroup_and_curve_checks ... ok
  pairing_check(off-curve G1): is_err=true
  pairing_check(off-curve G2): is_err=true
```
