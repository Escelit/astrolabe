//! On-chain BLS12-381 Groth16 verifier helpers for Soroban contracts
//! (ACF Specification Section 18, `acf/1.1`, `curve = 0x02`).
//!
//! Empirically verified against `soroban-sdk 29.0.1` and `soroban-env-host 29.0.1`
//! (`docs/phase12-bls12-findings.md`):
//! - Rejects `0x40`-flagged infinity points for `A`, `B`, `C` (`ERR_INVALID_PROOF`).
//! - Rejects all-zero points and unset-flag violations (`ERR_NOT_ON_CURVE` / `ERR_NON_CANONICAL_FIELD`).
//! - Rejects public input scalars `>= r` **before** constructing `Bls12381Fr`
//!   (`ERR_NON_CANONICAL_FIELD`), preventing silent modular reduction aliasing.

use crate::VerifierError;
use soroban_sdk::{
    crypto::bls12_381::{Bls12381Fr, Bls12381G1Affine, Bls12381G2Affine},
    vec, Bytes, BytesN, Env, Vec, U256,
};

/// BLS12-381 base field modulus `p` (48-byte big-endian; ACF Spec Section 18).
pub const BLS12_381_P_BE: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// BLS12-381 scalar field modulus `r` (32-byte big-endian; ACF Spec Section 18).
pub const BLS12_381_R_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// BLS12-381 uncompressed infinity flag bit in byte 0 (ACF Spec Section 18).
pub const BLS12_381_INFINITY_FLAG: u8 = 0x40;

fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}

fn is_bls_infinity(buf: &[u8]) -> bool {
    buf.first() == Some(&BLS12_381_INFINITY_FLAG) && buf[1..].iter().all(|&b| b == 0)
}

fn has_canonical_bls_g1(arr: &[u8; 96]) -> bool {
    if (arr[0] & 0xe0) != 0 {
        return false;
    }
    let mut x = [0u8; 48];
    let mut y = [0u8; 48];
    x.copy_from_slice(&arr[0..48]);
    y.copy_from_slice(&arr[48..96]);
    x < BLS12_381_P_BE && y < BLS12_381_P_BE
}

fn has_canonical_bls_g2(arr: &[u8; 192]) -> bool {
    if (arr[0] & 0xe0) != 0 {
        return false;
    }
    let mut limb = [0u8; 48];
    let mut offset = 0usize;
    while offset < 192 {
        limb.copy_from_slice(&arr[offset..offset + 48]);
        if limb >= BLS12_381_P_BE {
            return false;
        }
        offset += 48;
    }
    true
}

fn slice_array_96(bytes: &Bytes, start: u32) -> [u8; 96] {
    let mut out = [0u8; 96];
    bytes.slice(start..start + 96).copy_into_slice(&mut out);
    out
}

fn slice_array_192(bytes: &Bytes, start: u32) -> [u8; 192] {
    let mut out = [0u8; 192];
    bytes.slice(start..start + 192).copy_into_slice(&mut out);
    out
}

/// Strictly verifies a BLS12-381 Groth16 proof (384 bytes) against raw ACF verification key
/// bytes (`676 + 96 * n_ic` bytes) using Soroban's `bls12_381` host functions.
pub fn verify_bls12_381_groth16_bytes(
    env: &Env,
    vk_bytes: &Bytes,
    proof_bytes: &BytesN<384>,
    public_inputs: &Vec<BytesN<32>>,
) -> Result<bool, VerifierError> {
    let vk_len = vk_bytes.len();
    if vk_len < 676 || !(vk_len - 676).is_multiple_of(96) {
        return Err(VerifierError::BadLength);
    }

    let mut n_ic_buf = [0u8; 4];
    vk_bytes.slice(672..676).copy_into_slice(&mut n_ic_buf);
    let n_ic = u32::from_be_bytes(n_ic_buf);
    if n_ic == 0 {
        return Err(VerifierError::PublicInputCount);
    }
    let expected_vk_len = 676u32
        .checked_add(n_ic.checked_mul(96).ok_or(VerifierError::BadLength)?)
        .ok_or(VerifierError::BadLength)?;
    if vk_len != expected_vk_len {
        return Err(VerifierError::BadLength);
    }
    if public_inputs.len().checked_add(1) != Some(n_ic) {
        return Err(VerifierError::PublicInputCount);
    }

    let proof_arr = proof_bytes.to_array();
    let mut a_arr = [0u8; 96];
    let mut b_arr = [0u8; 192];
    let mut c_arr = [0u8; 96];
    a_arr.copy_from_slice(&proof_arr[0..96]);
    b_arr.copy_from_slice(&proof_arr[96..288]);
    c_arr.copy_from_slice(&proof_arr[288..384]);

    // Reject BLS12-381 0x40-flagged infinity proof elements.
    if is_bls_infinity(&a_arr) || is_bls_infinity(&b_arr) || is_bls_infinity(&c_arr) {
        return Err(VerifierError::InvalidProof);
    }
    // Reject all-zero (not valid infinity on BLS12-381).
    if is_all_zero(&a_arr) || is_all_zero(&b_arr) || is_all_zero(&c_arr) {
        return Err(VerifierError::NotOnCurve);
    }
    if !has_canonical_bls_g1(&a_arr)
        || !has_canonical_bls_g2(&b_arr)
        || !has_canonical_bls_g1(&c_arr)
    {
        return Err(VerifierError::NonCanonicalField);
    }

    let bls = env.crypto().bls12_381();
    let a_g1 = Bls12381G1Affine::from_array(env, &a_arr);
    let b_g2 = Bls12381G2Affine::from_array(env, &b_arr);
    let c_g1 = Bls12381G1Affine::from_array(env, &c_arr);

    let alpha = Bls12381G1Affine::from_array(env, &slice_array_96(vk_bytes, 0));
    let beta = Bls12381G2Affine::from_array(env, &slice_array_192(vk_bytes, 96));
    let gamma = Bls12381G2Affine::from_array(env, &slice_array_192(vk_bytes, 288));
    let delta = Bls12381G2Affine::from_array(env, &slice_array_192(vk_bytes, 480));

    let mut vk_x = Bls12381G1Affine::from_array(env, &slice_array_96(vk_bytes, 676));
    let n_public = public_inputs.len();
    let mut i = 0u32;
    while i < n_public {
        let sig = public_inputs
            .get(i)
            .ok_or(VerifierError::PublicInputCount)?;
        // Reject scalars >= r before Bls12381Fr conversion (host silently reduces mod r).
        if sig.to_array() >= BLS12_381_R_BE {
            return Err(VerifierError::NonCanonicalField);
        }
        let fr = Bls12381Fr::from_u256(U256::from_be_bytes(env, &sig.into()));
        let ic_offset = 676u32
            .checked_add((i + 1).checked_mul(96).ok_or(VerifierError::BadLength)?)
            .ok_or(VerifierError::BadLength)?;
        let ic_pt = Bls12381G1Affine::from_array(env, &slice_array_96(vk_bytes, ic_offset));
        let term = bls.g1_mul(&ic_pt, &fr);
        vk_x = bls.g1_add(&vk_x, &term);
        i += 1;
    }

    let neg_a = -a_g1;
    let vp1 = vec![env, neg_a, alpha, vk_x, c_g1];
    let vp2 = vec![env, b_g2, beta, gamma, delta];

    if bls.pairing_check(vp1, vp2) {
        Ok(true)
    } else {
        Err(VerifierError::InvalidProof)
    }
}
