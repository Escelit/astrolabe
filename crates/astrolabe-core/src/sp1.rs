//! Succinct SP1 Groth16 adapter (`acf/1.0`).
//!
//! Parses and converts SP1 Groth16 receipts (`proof_bytes`, `vkey`, `public_values`)
//! into canonical ACF [`Proof`] and [`PublicInputs`] objects.
//!
//! Matches `SP1VerifierGroth16`:
//! - Proof is 256-byte uncompressed BN254 Groth16 `A ‖ B ‖ C` (or 260 bytes with a
//!   4-byte SP1 verifier selector prefix).
//! - Public inputs are `[vkey, sha256(public_values) & ((1 << 253) - 1)]`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::envelope::{Envelope, EnvelopePayload};
use crate::field::decode_fr;
use crate::groth16::{decode_proof, Proof, PublicInputs};
use crate::risc0::{parse_digest_bytes, sha256};
use crate::snarkjs::{parse_json, JsonValue};
use crate::AcfError;

/// Parsed and validated Succinct SP1 Groth16 receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sp1Receipt {
    /// Canonical 256-byte Groth16 proof.
    pub proof: Proof,
    /// Derived canonical public inputs `[vkey, committed_values_digest]`.
    pub public_inputs: PublicInputs,
    /// 32-byte SP1 program verification key hash (`bytes32`, `< r`).
    pub vkey: [u8; 32],
    /// 32-byte masked SHA-256 digest of `public_values` (`sha256(pv) & ((1 << 253) - 1)`).
    pub committed_values_digest: [u8; 32],
}

/// Computes `sha256(public_values) & ((1 << 253) - 1)` matching `SP1VerifierGroth16.hashPublicValues`.
#[must_use]
pub fn hash_sp1_public_values(public_values: &[u8]) -> [u8; 32] {
    let mut digest = sha256(public_values);
    // Clear top 3 bits so the 253-bit integer is guaranteed < BN254 r.
    digest[0] &= 0x1f;
    digest
}

/// Maps an SP1 Groth16 proof byte slice into a canonical [`Proof`].
///
/// Accepts either:
/// - 256 bytes: raw `A ‖ B ‖ C` Groth16 proof.
/// - 260 bytes: 4-byte SP1 verifier selector prefix followed by 256-byte proof.
pub fn map_sp1_proof(proof_bytes: &[u8]) -> Result<Proof, AcfError> {
    let raw_slice = match proof_bytes.len() {
        256 => proof_bytes,
        260 => proof_bytes.get(4..260).ok_or(AcfError::BadLength)?,
        _ => return Err(AcfError::BadLength),
    };
    decode_proof(raw_slice)
}

/// Maps SP1 `vkey` and raw `public_values` bytes into canonical [`PublicInputs`].
pub fn map_sp1_public_inputs(
    vkey: &[u8; 32],
    public_values: &[u8],
) -> Result<PublicInputs, AcfError> {
    let digest = hash_sp1_public_values(public_values);
    let inputs = vec![decode_fr(vkey)?, decode_fr(&digest)?];
    Ok(PublicInputs { inputs })
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, AcfError> {
    let clean = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !clean.len().is_multiple_of(2) {
        return Err(AcfError::MalformedInput);
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let pair = clean.get(i..i + 2).ok_or(AcfError::MalformedInput)?;
        let byte = u8::from_str_radix(pair, 16).map_err(|_| AcfError::MalformedInput)?;
        out.push(byte);
    }
    Ok(out)
}

fn parse_variable_bytes(val: &JsonValue<'_>) -> Result<Vec<u8>, AcfError> {
    match val {
        JsonValue::String(s) => decode_hex_bytes(s),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let b = item.as_u32()?;
                if b > 255 {
                    return Err(AcfError::MalformedInput);
                }
                out.push(b as u8);
            }
            Ok(out)
        }
        _ => Err(AcfError::MalformedInput),
    }
}

/// Parses an SP1 Groth16 receipt JSON artifact into an [`Sp1Receipt`].
///
/// Expected JSON fields:
/// - `proof_bytes` (or `proof` / `seal`): 256-byte or 260-byte hex string / byte array.
/// - `vkey` (or `vkey_hash`): 32-byte hex string / byte array (`< r`).
/// - `public_values` (or `publicValues`): hex string / byte array of committed guest bytes
///   (or `committed_values_digest` if pre-hashed).
pub fn parse_sp1_receipt_json(input: &str) -> Result<Sp1Receipt, AcfError> {
    let root = parse_json(input)?;

    let proof_val = root
        .get_field("proof_bytes")
        .or_else(|_| root.get_field("proof"))
        .or_else(|_| root.get_field("seal"))?;
    let proof_raw = parse_variable_bytes(proof_val)?;
    let proof = map_sp1_proof(&proof_raw)?;

    let vkey_val = root
        .get_field("vkey")
        .or_else(|_| root.get_field("vkey_hash"))?;
    let vkey = parse_digest_bytes(vkey_val)?;

    let (committed_values_digest, public_inputs) = if let Ok(pv_val) = root
        .get_field("public_values")
        .or_else(|_| root.get_field("publicValues"))
    {
        let pv = parse_variable_bytes(pv_val)?;
        let digest = hash_sp1_public_values(&pv);
        let pi = PublicInputs {
            inputs: vec![decode_fr(&vkey)?, decode_fr(&digest)?],
        };
        (digest, pi)
    } else if let Ok(digest_val) = root.get_field("committed_values_digest") {
        let digest = parse_digest_bytes(digest_val)?;
        let pi = PublicInputs {
            inputs: vec![decode_fr(&vkey)?, decode_fr(&digest)?],
        };
        (digest, pi)
    } else {
        return Err(AcfError::MalformedInput);
    };

    Ok(Sp1Receipt {
        proof,
        public_inputs,
        vkey,
        committed_values_digest,
    })
}

/// Parses an SP1 Groth16 receipt JSON and wraps its proof in an ACF [`Envelope`].
pub fn parse_sp1_proof_envelope(input: &str) -> Result<Envelope, AcfError> {
    let receipt = parse_sp1_receipt_json(input)?;
    Ok(Envelope::new(EnvelopePayload::Proof(receipt.proof)))
}

/// Parses an SP1 Groth16 receipt JSON and wraps its public inputs in an ACF [`Envelope`].
pub fn parse_sp1_public_inputs_envelope(input: &str) -> Result<Envelope, AcfError> {
    let receipt = parse_sp1_receipt_json(input)?;
    Ok(Envelope::new(EnvelopePayload::PublicInputs(
        receipt.public_inputs,
    )))
}
