use astrolabe_core::snarkjs::parse_snarkjs_proof;
use astrolabe_core::sp1::{
    hash_sp1_public_values, map_sp1_proof, map_sp1_public_inputs, parse_sp1_proof_envelope,
    parse_sp1_public_inputs_envelope, parse_sp1_receipt_json,
};
use astrolabe_core::{encode_proof, AcfError, ArtifactKind, BN254_R_BE};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn load_multiplier2_proof_bytes() -> [u8; 256] {
    let proof_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/fixtures/snarkjs/multiplier2/proof.json"
    );
    let raw = std::fs::read_to_string(proof_path).unwrap();
    encode_proof(&parse_snarkjs_proof(&raw).unwrap())
}

#[test]
fn test_sp1_hash_and_receipt_parsing() {
    let proof_bytes = load_multiplier2_proof_bytes();

    // 260-byte SP1 seal (4-byte selector + 256-byte proof)
    let mut prefixed = vec![0xaa, 0xbb, 0xcc, 0xdd];
    prefixed.extend_from_slice(&proof_bytes);

    let vkey = [0x01u8; 32];
    let public_values = b"hello sp1";
    let expected_digest = hash_sp1_public_values(public_values);
    // Top 3 bits must be zero (< 2^253 < r)
    assert_eq!(expected_digest[0] & 0xe0, 0);

    let receipt_json = serde_json::json!({
        "proof_bytes": format!("0x{}", to_hex(&prefixed)),
        "vkey": format!("0x{}", to_hex(&vkey)),
        "public_values": format!("0x{}", to_hex(public_values)),
    })
    .to_string();

    let receipt = parse_sp1_receipt_json(&receipt_json).unwrap();
    assert_eq!(encode_proof(&receipt.proof), proof_bytes);
    assert_eq!(receipt.vkey, vkey);
    assert_eq!(receipt.committed_values_digest, expected_digest);
    assert_eq!(receipt.public_inputs.len(), 2);

    let direct_pi = map_sp1_public_inputs(&vkey, public_values).unwrap();
    assert_eq!(receipt.public_inputs, direct_pi);

    assert_eq!(
        parse_sp1_proof_envelope(&receipt_json).unwrap().kind,
        ArtifactKind::Proof
    );
    assert_eq!(
        parse_sp1_public_inputs_envelope(&receipt_json)
            .unwrap()
            .kind,
        ArtifactKind::PublicInputs
    );
}

#[test]
fn test_sp1_rejections() {
    let proof_bytes = load_multiplier2_proof_bytes();

    // Bad proof length
    assert_eq!(map_sp1_proof(&[0u8; 255]), Err(AcfError::BadLength));
    assert_eq!(map_sp1_proof(&[0u8; 261]), Err(AcfError::BadLength));

    // Non-canonical vkey (>= r)
    assert_eq!(
        map_sp1_public_inputs(&BN254_R_BE, b"test"),
        Err(AcfError::NonCanonicalField)
    );

    // Infinity proof rejected
    assert_eq!(map_sp1_proof(&[0u8; 256]), Err(AcfError::InvalidProof));

    // Missing public_values and committed_values_digest
    let bad_json = serde_json::json!({
        "proof_bytes": format!("0x{}", to_hex(&proof_bytes)),
        "vkey": format!("0x{}", to_hex(&[0x01u8; 32])),
    })
    .to_string();
    assert_eq!(
        parse_sp1_receipt_json(&bad_json),
        Err(AcfError::MalformedInput)
    );
}
