//! BLS12-381 canonical wire constants, validators, and Groth16 codecs
//! (ACF Specification Section 18, `acf/1.1`, `curve = 0x02`).
//!
//! Empirically verified against `soroban-sdk 29.0.1`, `soroban-env-host 29.0.1`,
//! and `ark-bls12-381 0.5.0` (`docs/phase12-bls12-findings.md`).

extern crate alloc;

use alloc::vec::Vec;

use crate::AcfError;

/// Reserved curve ID assigned to BLS12-381 (ACF Spec Section 5 & 18).
pub const BLS12_381_CURVE_ID: u8 = 0x02;

/// Uncompressed BLS12-381 `Fp` element length in bytes.
pub const BLS12_381_FP_BYTE_LEN: usize = 48;

/// Uncompressed BLS12-381 `Fr` scalar length in bytes.
pub const BLS12_381_FR_BYTE_LEN: usize = 32;

/// Uncompressed BLS12-381 `G1` point length in bytes (`be48(x) ‖ be48(y)`).
pub const BLS12_381_G1_BYTE_LEN: usize = 96;

/// Uncompressed BLS12-381 `G2` point length in bytes
/// (`be48(x.c1) ‖ be48(x.c0) ‖ be48(y.c1) ‖ be48(y.c0)`).
pub const BLS12_381_G2_BYTE_LEN: usize = 192;

/// Uncompressed BLS12-381 Groth16 proof length in bytes (`A ‖ B ‖ C`).
pub const BLS12_381_PROOF_BYTE_LEN: usize = 384;

/// Fixed header length of a BLS12-381 Groth16 verification key (`96 + 3*192 + 4`).
pub const BLS12_381_VK_HEADER_BYTE_LEN: usize = 676;

/// EIP-2537 / ZCash / Soroban host infinity flag bit in byte 0 (ACF Spec Section 18).
///
/// On BLS12-381, all-zero bytes are NOT infinity and trap in `soroban-env-host 29.0.1`.
pub const BLS12_381_INFINITY_FLAG: u8 = 0x40;

/// Mask of the top 3 serialization flag bits that must be unset on finite points.
pub const BLS12_381_FLAG_MASK: u8 = 0xe0;

/// BLS12-381 base field modulus `p` (48-byte big-endian; verified against `ark-bls12-381 0.5.0`).
pub const BLS12_381_P_BE: [u8; BLS12_381_FP_BYTE_LEN] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// BLS12-381 scalar field modulus `r` (32-byte big-endian; verified against `ark-bls12-381 0.5.0`).
pub const BLS12_381_R_BE: [u8; BLS12_381_FR_BYTE_LEN] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Returns `true` iff `bytes` is the canonical BLS12-381 infinity encoding
/// (`0x40` followed by all-zero bytes; ACF Spec Section 18).
#[must_use]
pub fn is_bls12_381_infinity(bytes: &[u8]) -> bool {
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    first == BLS12_381_INFINITY_FLAG && rest.iter().all(|&b| b == 0)
}

/// Compares two equal-length big-endian unsigned byte slices lexicographically.
fn is_be_lt(a: &[u8], b: &[u8]) -> bool {
    for (x, y) in a.iter().zip(b.iter()) {
        if x != y {
            return x < y;
        }
    }
    false
}

/// Validates a 48-byte big-endian BLS12-381 `Fp` element (`< p`).
pub fn validate_bls12_381_fp(bytes: &[u8]) -> Result<[u8; BLS12_381_FP_BYTE_LEN], AcfError> {
    let arr: &[u8; BLS12_381_FP_BYTE_LEN] = bytes.try_into().map_err(|_| AcfError::BadLength)?;
    if !is_be_lt(arr, &BLS12_381_P_BE) {
        return Err(AcfError::NonCanonicalField);
    }
    Ok(*arr)
}

/// Validates a 32-byte big-endian BLS12-381 `Fr` scalar (`< r`).
pub fn validate_bls12_381_fr(bytes: &[u8]) -> Result<[u8; BLS12_381_FR_BYTE_LEN], AcfError> {
    let arr: &[u8; BLS12_381_FR_BYTE_LEN] = bytes.try_into().map_err(|_| AcfError::BadLength)?;
    if !is_be_lt(arr, &BLS12_381_R_BE) {
        return Err(AcfError::NonCanonicalField);
    }
    Ok(*arr)
}

/// Validates a 96-byte uncompressed BLS12-381 `G1` point encoding (length, infinity flag,
/// unset flag bits on finite points, canonical `< p` coordinates, and rejects all-zero).
pub fn validate_bls12_381_g1(bytes: &[u8]) -> Result<[u8; BLS12_381_G1_BYTE_LEN], AcfError> {
    let arr: &[u8; BLS12_381_G1_BYTE_LEN] = bytes.try_into().map_err(|_| AcfError::BadLength)?;
    if is_bls12_381_infinity(arr) {
        return Ok(*arr);
    }
    if (arr[0] & BLS12_381_FLAG_MASK) != 0 {
        return Err(AcfError::NonCanonicalField);
    }
    let x = arr.get(0..48).ok_or(AcfError::BadLength)?;
    let y = arr.get(48..96).ok_or(AcfError::BadLength)?;
    if !is_be_lt(x, &BLS12_381_P_BE) || !is_be_lt(y, &BLS12_381_P_BE) {
        return Err(AcfError::NonCanonicalField);
    }
    // All-zero is NOT infinity on BLS12-381 and is not on y^2 = x^3 + 4.
    if arr.iter().all(|&b| b == 0) {
        return Err(AcfError::NotOnCurve);
    }
    Ok(*arr)
}

/// Validates a 192-byte uncompressed BLS12-381 `G2` point encoding in `c1 ‖ c0` order
/// (length, infinity flag, unset flag bits on finite points, canonical `< p` components,
/// and rejects all-zero).
pub fn validate_bls12_381_g2(bytes: &[u8]) -> Result<[u8; BLS12_381_G2_BYTE_LEN], AcfError> {
    let arr: &[u8; BLS12_381_G2_BYTE_LEN] = bytes.try_into().map_err(|_| AcfError::BadLength)?;
    if is_bls12_381_infinity(arr) {
        return Ok(*arr);
    }
    if (arr[0] & BLS12_381_FLAG_MASK) != 0 {
        return Err(AcfError::NonCanonicalField);
    }
    for offset in [0usize, 48, 96, 144] {
        let limb = arr.get(offset..offset + 48).ok_or(AcfError::BadLength)?;
        if !is_be_lt(limb, &BLS12_381_P_BE) {
            return Err(AcfError::NonCanonicalField);
        }
    }
    if arr.iter().all(|&b| b == 0) {
        return Err(AcfError::NotOnCurve);
    }
    Ok(*arr)
}

/// Validated 384-byte BLS12-381 Groth16 proof (`A ‖ B ‖ C`, ACF Spec Section 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bls12381Proof {
    /// Proof point `A` in `G1` (96 bytes, non-infinity).
    pub a: [u8; BLS12_381_G1_BYTE_LEN],
    /// Proof point `B` in `G2` (192 bytes, `c1 ‖ c0`, non-infinity).
    pub b: [u8; BLS12_381_G2_BYTE_LEN],
    /// Proof point `C` in `G1` (96 bytes, non-infinity).
    pub c: [u8; BLS12_381_G1_BYTE_LEN],
}

/// Decodes and validates a 384-byte BLS12-381 Groth16 proof payload (ACF Spec Section 18).
pub fn decode_bls12_381_proof(bytes: &[u8]) -> Result<Bls12381Proof, AcfError> {
    if bytes.len() != BLS12_381_PROOF_BYTE_LEN {
        return Err(AcfError::BadLength);
    }
    let a = validate_bls12_381_g1(bytes.get(0..96).ok_or(AcfError::BadLength)?)?;
    let b = validate_bls12_381_g2(bytes.get(96..288).ok_or(AcfError::BadLength)?)?;
    let c = validate_bls12_381_g1(bytes.get(288..384).ok_or(AcfError::BadLength)?)?;

    if is_bls12_381_infinity(&a) || is_bls12_381_infinity(&b) || is_bls12_381_infinity(&c) {
        return Err(AcfError::InvalidProof);
    }
    Ok(Bls12381Proof { a, b, c })
}

/// Encodes a [`Bls12381Proof`] into its 384-byte canonical representation.
#[must_use]
pub fn encode_bls12_381_proof(proof: &Bls12381Proof) -> [u8; BLS12_381_PROOF_BYTE_LEN] {
    let mut out = [0u8; BLS12_381_PROOF_BYTE_LEN];
    if let Some(s) = out.get_mut(0..96) {
        s.copy_from_slice(&proof.a);
    }
    if let Some(s) = out.get_mut(96..288) {
        s.copy_from_slice(&proof.b);
    }
    if let Some(s) = out.get_mut(288..384) {
        s.copy_from_slice(&proof.c);
    }
    out
}

/// Validated BLS12-381 Groth16 verification key (ACF Spec Section 18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bls12381VerificationKey {
    /// `alpha` in `G1` (96 bytes).
    pub alpha_g1: [u8; BLS12_381_G1_BYTE_LEN],
    /// `beta` in `G2` (192 bytes, `c1 ‖ c0`).
    pub beta_g2: [u8; BLS12_381_G2_BYTE_LEN],
    /// `gamma` in `G2` (192 bytes, `c1 ‖ c0`).
    pub gamma_g2: [u8; BLS12_381_G2_BYTE_LEN],
    /// `delta` in `G2` (192 bytes, `c1 ‖ c0`).
    pub delta_g2: [u8; BLS12_381_G2_BYTE_LEN],
    /// `IC[0..n_ic-1]` points in `G1` (96 bytes each).
    pub ic: Vec<[u8; BLS12_381_G1_BYTE_LEN]>,
}

/// Decodes and validates a BLS12-381 Groth16 verification key payload (`676 + 96 * n_ic` bytes).
pub fn decode_bls12_381_vk(bytes: &[u8]) -> Result<Bls12381VerificationKey, AcfError> {
    if bytes.len() < BLS12_381_VK_HEADER_BYTE_LEN {
        return Err(AcfError::BadLength);
    }
    let n_ic_slice = bytes.get(672..676).ok_or(AcfError::BadLength)?;
    let mut n_ic_arr = [0u8; 4];
    n_ic_arr.copy_from_slice(n_ic_slice);
    let n_ic_u32 = u32::from_be_bytes(n_ic_arr);
    if n_ic_u32 == 0 {
        return Err(AcfError::PublicInputCount);
    }
    let n_ic = usize::try_from(n_ic_u32).map_err(|_| AcfError::BadLength)?;
    let ic_bytes_len = n_ic
        .checked_mul(BLS12_381_G1_BYTE_LEN)
        .ok_or(AcfError::BadLength)?;
    let expected_len = BLS12_381_VK_HEADER_BYTE_LEN
        .checked_add(ic_bytes_len)
        .ok_or(AcfError::BadLength)?;
    if bytes.len() != expected_len {
        return Err(AcfError::BadLength);
    }

    let alpha_g1 = validate_bls12_381_g1(bytes.get(0..96).ok_or(AcfError::BadLength)?)?;
    let beta_g2 = validate_bls12_381_g2(bytes.get(96..288).ok_or(AcfError::BadLength)?)?;
    let gamma_g2 = validate_bls12_381_g2(bytes.get(288..480).ok_or(AcfError::BadLength)?)?;
    let delta_g2 = validate_bls12_381_g2(bytes.get(480..672).ok_or(AcfError::BadLength)?)?;

    let mut ic = Vec::with_capacity(n_ic);
    for i in 0..n_ic {
        let start = BLS12_381_VK_HEADER_BYTE_LEN
            .checked_add(
                i.checked_mul(BLS12_381_G1_BYTE_LEN)
                    .ok_or(AcfError::BadLength)?,
            )
            .ok_or(AcfError::BadLength)?;
        let end = start
            .checked_add(BLS12_381_G1_BYTE_LEN)
            .ok_or(AcfError::BadLength)?;
        ic.push(validate_bls12_381_g1(
            bytes.get(start..end).ok_or(AcfError::BadLength)?,
        )?);
    }

    Ok(Bls12381VerificationKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        ic,
    })
}

/// Encodes a [`Bls12381VerificationKey`] into its canonical byte representation.
#[must_use]
pub fn encode_bls12_381_vk(vk: &Bls12381VerificationKey) -> Vec<u8> {
    let total = BLS12_381_VK_HEADER_BYTE_LEN
        .saturating_add(vk.ic.len().saturating_mul(BLS12_381_G1_BYTE_LEN));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&vk.alpha_g1);
    out.extend_from_slice(&vk.beta_g2);
    out.extend_from_slice(&vk.gamma_g2);
    out.extend_from_slice(&vk.delta_g2);
    let n_ic_u32 = u32::try_from(vk.ic.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n_ic_u32.to_be_bytes());
    for pt in &vk.ic {
        out.extend_from_slice(pt);
    }
    out
}

/// Decodes and validates a BLS12-381 public inputs payload (`32 * n` bytes, each `< r`).
pub fn decode_bls12_381_public_inputs(
    bytes: &[u8],
) -> Result<Vec<[u8; BLS12_381_FR_BYTE_LEN]>, AcfError> {
    if !bytes.len().is_multiple_of(BLS12_381_FR_BYTE_LEN) {
        return Err(AcfError::BadLength);
    }
    let count = bytes.len() / BLS12_381_FR_BYTE_LEN;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let start = i
            .checked_mul(BLS12_381_FR_BYTE_LEN)
            .ok_or(AcfError::BadLength)?;
        let end = start
            .checked_add(BLS12_381_FR_BYTE_LEN)
            .ok_or(AcfError::BadLength)?;
        out.push(validate_bls12_381_fr(
            bytes.get(start..end).ok_or(AcfError::BadLength)?,
        )?);
    }
    Ok(out)
}
