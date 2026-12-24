use astrolabe_core::gnark::{
    parse_gnark_proof, parse_gnark_proof_envelope, parse_gnark_public_inputs,
    parse_gnark_public_inputs_envelope, parse_gnark_vk, parse_gnark_vk_envelope,
};
use astrolabe_core::snarkjs::{parse_snarkjs_proof, parse_snarkjs_public_inputs, parse_snarkjs_vk};
use astrolabe_core::{
    encode_proof, encode_public_inputs, encode_vk, AcfError, ArtifactKind, BN254_P_BE, BN254_R_BE,
};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn snarkjs_multiplier2_to_gnark_json() -> (String, String, String, Vec<u8>, Vec<u8>, Vec<u8>) {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/fixtures/snarkjs/multiplier2"
    );
    let proof_raw = std::fs::read_to_string(format!("{base}/proof.json")).unwrap();
    let vk_raw = std::fs::read_to_string(format!("{base}/verification_key.json")).unwrap();
    let pub_raw = std::fs::read_to_string(format!("{base}/public.json")).unwrap();

    let snark_proof: serde_json::Value = serde_json::from_str(&proof_raw).unwrap();
    let snark_vk: serde_json::Value = serde_json::from_str(&vk_raw).unwrap();
    let snark_pub: serde_json::Value = serde_json::from_str(&pub_raw).unwrap();

    let g1_obj = |arr: &serde_json::Value| {
        serde_json::json!({
            "X": arr[0],
            "Y": arr[1],
        })
    };
    let g2_obj = |arr: &serde_json::Value| {
        serde_json::json!({
            "X": { "A0": arr[0][0], "A1": arr[0][1] },
            "Y": { "A0": arr[1][0], "A1": arr[1][1] },
        })
    };

    let gnark_proof_json = serde_json::json!({
        "Ar": g1_obj(&snark_proof["pi_a"]),
        "Bs": g2_obj(&snark_proof["pi_b"]),
        "Krs": g1_obj(&snark_proof["pi_c"]),
    })
    .to_string();

    let k_arr: Vec<serde_json::Value> = snark_vk["IC"]
        .as_array()
        .unwrap()
        .iter()
        .map(g1_obj)
        .collect();
    let gnark_vk_json = serde_json::json!({
        "G1": {
            "Alpha": g1_obj(&snark_vk["vk_alpha_1"]),
            "K": k_arr,
        },
        "G2": {
            "Beta": g2_obj(&snark_vk["vk_beta_2"]),
            "Gamma": g2_obj(&snark_vk["vk_gamma_2"]),
            "Delta": g2_obj(&snark_vk["vk_delta_2"]),
        }
    })
    .to_string();

    let gnark_pub_json = serde_json::json!({
        "Public": snark_pub,
    })
    .to_string();

    let expected_proof = encode_proof(&parse_snarkjs_proof(&proof_raw).unwrap()).to_vec();
    let expected_vk = encode_vk(&parse_snarkjs_vk(&vk_raw).unwrap());
    let expected_pub = encode_public_inputs(&parse_snarkjs_public_inputs(&pub_raw).unwrap());

    (
        gnark_proof_json,
        gnark_vk_json,
        gnark_pub_json,
        expected_proof,
        expected_vk,
        expected_pub,
    )
}

#[test]
fn test_gnark_multiplier2_byte_parity_with_snarkjs() {
    let (proof_json, vk_json, pub_json, exp_proof, exp_vk, exp_pub) =
        snarkjs_multiplier2_to_gnark_json();

    let proof = parse_gnark_proof(&proof_json).unwrap();
    assert_eq!(encode_proof(&proof).to_vec(), exp_proof);

    let vk = parse_gnark_vk(&vk_json).unwrap();
    assert_eq!(encode_vk(&vk), exp_vk);

    let pub_inputs = parse_gnark_public_inputs(&pub_json).unwrap();
    assert_eq!(encode_public_inputs(&pub_inputs), exp_pub);
    assert!(vk.validate_public_inputs(&pub_inputs).is_ok());

    let p_env = parse_gnark_proof_envelope(&proof_json).unwrap();
    assert_eq!(p_env.kind, ArtifactKind::Proof);
    let vk_env = parse_gnark_vk_envelope(&vk_json).unwrap();
    assert_eq!(vk_env.kind, ArtifactKind::VerificationKey);
    let pi_env = parse_gnark_public_inputs_envelope(&pub_json).unwrap();
    assert_eq!(pi_env.kind, ArtifactKind::PublicInputs);
}

#[test]
fn test_gnark_rejects_invalid_inputs() {
    // 1. Infinity Ar rejected with InvalidProof
    let (proof_json, _, _, _, _, _) = snarkjs_multiplier2_to_gnark_json();
    let mut inf_proof: serde_json::Value = serde_json::from_str(&proof_json).unwrap();
    inf_proof["Ar"] = serde_json::json!({ "X": "0", "Y": "0" });
    assert_eq!(
        parse_gnark_proof(&inf_proof.to_string()),
        Err(AcfError::InvalidProof)
    );

    // 2. Non-canonical Fp (>= p) rejected
    let p_hex = format!("0x{}", to_hex(&BN254_P_BE));
    let mut bad_fp: serde_json::Value = serde_json::from_str(&proof_json).unwrap();
    bad_fp["Ar"]["X"] = serde_json::Value::String(p_hex);
    assert_eq!(
        parse_gnark_proof(&bad_fp.to_string()),
        Err(AcfError::NonCanonicalField)
    );

    // 3. Non-canonical Fr (>= r) in public inputs rejected
    let r_hex = format!("0x{}", to_hex(&BN254_R_BE));
    assert_eq!(
        parse_gnark_public_inputs(&format!("[\"{r_hex}\"]")),
        Err(AcfError::NonCanonicalField)
    );

    // 4. Empty K array in VK rejected with PublicInputCount
    let empty_k_vk = r#"{
        "G1": { "Alpha": {"X":"1","Y":"2"}, "K": [] },
        "G2": {
            "Beta": {"X":{"A0":"0","A1":"0"},"Y":{"A0":"0","A1":"0"}},
            "Gamma": {"X":{"A0":"0","A1":"0"},"Y":{"A0":"0","A1":"0"}},
            "Delta": {"X":{"A0":"0","A1":"0"},"Y":{"A0":"0","A1":"0"}}
        }
    }"#;
    assert_eq!(parse_gnark_vk(empty_k_vk), Err(AcfError::PublicInputCount));
}
