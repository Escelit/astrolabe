use astrolabe_core::bls12_381::{
    decode_bls12_381_proof, decode_bls12_381_public_inputs, decode_bls12_381_vk,
    encode_bls12_381_proof, encode_bls12_381_vk, is_bls12_381_infinity, validate_bls12_381_fp,
    validate_bls12_381_fr, validate_bls12_381_g1, validate_bls12_381_g2, BLS12_381_INFINITY_FLAG,
    BLS12_381_P_BE, BLS12_381_R_BE,
};
use astrolabe_core::AcfError;

#[test]
fn test_bls12_381_infinity_and_range_checks() {
    let mut g1_inf = [0u8; 96];
    g1_inf[0] = BLS12_381_INFINITY_FLAG;
    assert!(is_bls12_381_infinity(&g1_inf));
    assert_eq!(validate_bls12_381_g1(&g1_inf), Ok(g1_inf));

    let mut g2_inf = [0u8; 192];
    g2_inf[0] = BLS12_381_INFINITY_FLAG;
    assert!(is_bls12_381_infinity(&g2_inf));
    assert_eq!(validate_bls12_381_g2(&g2_inf), Ok(g2_inf));

    // All-zero is NOT infinity on BLS12-381
    assert!(!is_bls12_381_infinity(&[0u8; 96]));
    assert_eq!(validate_bls12_381_g1(&[0u8; 96]), Err(AcfError::NotOnCurve));
    assert_eq!(
        validate_bls12_381_g2(&[0u8; 192]),
        Err(AcfError::NotOnCurve)
    );

    // Non-canonical moduli rejected
    assert_eq!(
        validate_bls12_381_fp(&BLS12_381_P_BE),
        Err(AcfError::NonCanonicalField)
    );
    assert_eq!(
        validate_bls12_381_fr(&BLS12_381_R_BE),
        Err(AcfError::NonCanonicalField)
    );

    // Proof with infinity rejected
    let mut inf_proof = [0u8; 384];
    inf_proof[0] = BLS12_381_INFINITY_FLAG;
    inf_proof[96] = BLS12_381_INFINITY_FLAG;
    inf_proof[288] = BLS12_381_INFINITY_FLAG;
    assert_eq!(
        decode_bls12_381_proof(&inf_proof),
        Err(AcfError::InvalidProof)
    );
    assert_eq!(
        decode_bls12_381_proof(&[0u8; 383]),
        Err(AcfError::BadLength)
    );

    // VK round-trip with valid infinity placeholders
    let mut vk_bytes = Vec::with_capacity(676 + 96);
    vk_bytes.extend_from_slice(&g1_inf);
    vk_bytes.extend_from_slice(&g2_inf);
    vk_bytes.extend_from_slice(&g2_inf);
    vk_bytes.extend_from_slice(&g2_inf);
    vk_bytes.extend_from_slice(&1u32.to_be_bytes());
    vk_bytes.extend_from_slice(&g1_inf);
    let vk = decode_bls12_381_vk(&vk_bytes).unwrap();
    assert_eq!(encode_bls12_381_vk(&vk), vk_bytes);

    // n_ic == 0 rejected
    let mut bad_vk = vec![0u8; 676];
    bad_vk[0] = BLS12_381_INFINITY_FLAG;
    assert_eq!(
        decode_bls12_381_vk(&bad_vk),
        Err(AcfError::PublicInputCount)
    );

    // Finite point round-trip
    let mut fin_g1 = [0u8; 96];
    fin_g1[47] = 1;
    fin_g1[95] = 2;
    let mut fin_g2 = [0u8; 192];
    fin_g2[47] = 1;
    let mut proof_bytes = Vec::with_capacity(384);
    proof_bytes.extend_from_slice(&fin_g1);
    proof_bytes.extend_from_slice(&fin_g2);
    proof_bytes.extend_from_slice(&fin_g1);
    let proof = decode_bls12_381_proof(&proof_bytes).unwrap();
    assert_eq!(encode_bls12_381_proof(&proof).to_vec(), proof_bytes);

    // Public inputs
    let mut scalar = [0u8; 32];
    scalar[31] = 42;
    assert_eq!(decode_bls12_381_public_inputs(&scalar), Ok(vec![scalar]));
    assert_eq!(
        decode_bls12_381_public_inputs(&BLS12_381_R_BE),
        Err(AcfError::NonCanonicalField)
    );
}
