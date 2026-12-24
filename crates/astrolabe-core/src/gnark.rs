//! gnark BN254 Groth16 adapter (`acf/1.0`).
//!
//! Parses and converts `gnark` BN254 Groth16 JSON artifacts (`Ar`, `Bs`, `Krs` proofs;
//! `G1.Alpha`, `G2.Beta`, `G2.Gamma`, `G2.Delta`, `G1.K` verification keys; public inputs)
//! into canonical ACF types ([`Proof`], [`VerificationKey`], [`PublicInputs`]).

extern crate alloc;

use alloc::vec::Vec;

use crate::curve::{G1, G2};
use crate::envelope::{Envelope, EnvelopePayload};
use crate::field::{Fp, Fp2, Fr};
use crate::groth16::{Proof, PublicInputs, VerificationKey};
use crate::snarkjs::{parse_json, parse_num_fp, parse_num_fr, JsonValue};
use crate::AcfError;

fn parse_gnark_fp(val: &JsonValue<'_>) -> Result<Fp, AcfError> {
    match val {
        JsonValue::String(s) | JsonValue::Number(s) => parse_num_fp(s),
        _ => Err(AcfError::MalformedInput),
    }
}

fn parse_gnark_fr(val: &JsonValue<'_>) -> Result<Fr, AcfError> {
    match val {
        JsonValue::String(s) | JsonValue::Number(s) => parse_num_fr(s),
        _ => Err(AcfError::MalformedInput),
    }
}

fn parse_gnark_g1(val: &JsonValue<'_>) -> Result<G1, AcfError> {
    let x_val = val.get_field("X").or_else(|_| val.get_field("x"))?;
    let y_val = val.get_field("Y").or_else(|_| val.get_field("y"))?;
    let x = parse_gnark_fp(x_val)?;
    let y = parse_gnark_fp(y_val)?;
    G1::from_coordinates(x, y)
}

fn parse_gnark_fp2(val: &JsonValue<'_>) -> Result<Fp2, AcfError> {
    // gnark `fptower.E2` serializes as `{ "A0": <real>, "A1": <imag> }`.
    let c0_val = val.get_field("A0").or_else(|_| val.get_field("a0"))?;
    let c1_val = val.get_field("A1").or_else(|_| val.get_field("a1"))?;
    let c0 = parse_gnark_fp(c0_val)?;
    let c1 = parse_gnark_fp(c1_val)?;
    Ok(Fp2::new(c0, c1))
}

fn parse_gnark_g2(val: &JsonValue<'_>) -> Result<G2, AcfError> {
    let x_val = val.get_field("X").or_else(|_| val.get_field("x"))?;
    let y_val = val.get_field("Y").or_else(|_| val.get_field("y"))?;
    let x = parse_gnark_fp2(x_val)?;
    let y = parse_gnark_fp2(y_val)?;
    G2::from_coordinates(x, y)
}

/// Parses and validates a `gnark` BN254 Groth16 proof JSON (`Ar`, `Bs`, `Krs`)
/// into a canonical [`Proof`].
///
/// Rejects degenerate infinity points (`ERR_INVALID_PROOF`) and enforces all
/// curve and subgroup checks per ACF Spec Section 9.
pub fn parse_gnark_proof(input: &str) -> Result<Proof, AcfError> {
    let root = parse_json(input)?;
    let ar_val = root.get_field("Ar").or_else(|_| root.get_field("ar"))?;
    let bs_val = root.get_field("Bs").or_else(|_| root.get_field("bs"))?;
    let krs_val = root.get_field("Krs").or_else(|_| root.get_field("krs"))?;

    let a = parse_gnark_g1(ar_val)?;
    let b = parse_gnark_g2(bs_val)?;
    let c = parse_gnark_g1(krs_val)?;

    if a.is_infinity() || b.is_infinity() || c.is_infinity() {
        return Err(AcfError::InvalidProof);
    }

    Ok(Proof { a, b, c })
}

/// Parses and validates a `gnark` BN254 Groth16 verification key JSON into a
/// canonical [`VerificationKey`].
///
/// Supports both `gnark`'s nested `G1` (`Alpha`, `K`) / `G2` (`Beta`, `Gamma`, `Delta`)
/// struct layout and flat top-level fields.
pub fn parse_gnark_vk(input: &str) -> Result<VerificationKey, AcfError> {
    let root = parse_json(input)?;

    let (alpha_val, k_val) = if let Ok(g1) = root.get_field("G1") {
        (
            g1.get_field("Alpha").or_else(|_| g1.get_field("alpha"))?,
            g1.get_field("K").or_else(|_| g1.get_field("k"))?,
        )
    } else {
        (
            root.get_field("Alpha")
                .or_else(|_| root.get_field("alpha"))?,
            root.get_field("K").or_else(|_| root.get_field("k"))?,
        )
    };

    let (beta_val, gamma_val, delta_val) = if let Ok(g2) = root.get_field("G2") {
        (
            g2.get_field("Beta").or_else(|_| g2.get_field("beta"))?,
            g2.get_field("Gamma").or_else(|_| g2.get_field("gamma"))?,
            g2.get_field("Delta").or_else(|_| g2.get_field("delta"))?,
        )
    } else {
        (
            root.get_field("Beta").or_else(|_| root.get_field("beta"))?,
            root.get_field("Gamma")
                .or_else(|_| root.get_field("gamma"))?,
            root.get_field("Delta")
                .or_else(|_| root.get_field("delta"))?,
        )
    };

    let alpha_g1 = parse_gnark_g1(alpha_val)?;
    let beta_g2 = parse_gnark_g2(beta_val)?;
    let gamma_g2 = parse_gnark_g2(gamma_val)?;
    let delta_g2 = parse_gnark_g2(delta_val)?;

    let k_items = k_val.as_array()?;
    if k_items.is_empty() {
        return Err(AcfError::PublicInputCount);
    }

    let mut ic = Vec::with_capacity(k_items.len());
    for item in k_items {
        ic.push(parse_gnark_g1(item)?);
    }

    Ok(VerificationKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        ic,
    })
}

/// Parses and validates `gnark` public inputs JSON (array of scalars or object
/// containing `"Public"` / `"public"` / `"public_inputs"`) into [`PublicInputs`].
pub fn parse_gnark_public_inputs(input: &str) -> Result<PublicInputs, AcfError> {
    let root = parse_json(input)?;
    let arr = match root {
        JsonValue::Array(_) => root.as_array()?,
        JsonValue::Object(_) => {
            let field = root
                .get_field("Public")
                .or_else(|_| root.get_field("public"))
                .or_else(|_| root.get_field("public_inputs"))?;
            field.as_array()?
        }
        _ => return Err(AcfError::MalformedInput),
    };

    let mut inputs = Vec::with_capacity(arr.len());
    for item in arr {
        inputs.push(parse_gnark_fr(item)?);
    }
    Ok(PublicInputs { inputs })
}

/// Converts a `gnark` proof JSON into an ACF [`Envelope`].
pub fn parse_gnark_proof_envelope(input: &str) -> Result<Envelope, AcfError> {
    let proof = parse_gnark_proof(input)?;
    Ok(Envelope::new(EnvelopePayload::Proof(proof)))
}

/// Converts a `gnark` verification key JSON into an ACF [`Envelope`].
pub fn parse_gnark_vk_envelope(input: &str) -> Result<Envelope, AcfError> {
    let vk = parse_gnark_vk(input)?;
    Ok(Envelope::new(EnvelopePayload::VerificationKey(vk)))
}

/// Converts a `gnark` public inputs JSON into an ACF [`Envelope`].
pub fn parse_gnark_public_inputs_envelope(input: &str) -> Result<Envelope, AcfError> {
    let pub_inputs = parse_gnark_public_inputs(input)?;
    Ok(Envelope::new(EnvelopePayload::PublicInputs(pub_inputs)))
}
