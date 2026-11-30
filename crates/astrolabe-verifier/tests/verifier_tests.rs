use astrolabe_core::snarkjs::{parse_snarkjs_proof, parse_snarkjs_public_inputs, parse_snarkjs_vk};
use astrolabe_core::{encode_proof, encode_public_inputs, encode_vk, G1, G2};
use astrolabe_verifier::{
    parse_proof, parse_vk, should_use_msm, verify_groth16_bytes,
    verify_groth16_bytes_with_strategy, verify_groth16_slice, verify_groth16_slice_with_strategy,
    verify_groth16_struct, IcStrategy, StoredVkVerifierContract, StoredVkVerifierContractClient,
    VerifierError, BN254_P_BE, BN254_R_BE, G1_MSM_THRESHOLD,
};
use soroban_sdk::{
    crypto::bn254::{Bn254Fr, Bn254G1Affine},
    testutils::Address as _,
    Address, Bytes, BytesN, Env, Vec,
};

fn load_circuit(circuit: &str) -> (std::vec::Vec<u8>, [u8; 256], std::vec::Vec<[u8; 32]>) {
    let base = format!(
        "{}/../../spec/fixtures/snarkjs/{}",
        env!("CARGO_MANIFEST_DIR"),
        circuit
    );
    let proof_json = std::fs::read_to_string(format!("{base}/proof.json")).unwrap();
    let vk_json = std::fs::read_to_string(format!("{base}/verification_key.json")).unwrap();
    let pub_json = std::fs::read_to_string(format!("{base}/public.json")).unwrap();

    let proof = parse_snarkjs_proof(&proof_json).unwrap();
    let vk = parse_snarkjs_vk(&vk_json).unwrap();
    let pub_inputs = parse_snarkjs_public_inputs(&pub_json).unwrap();

    let proof_bytes = encode_proof(&proof);
    let vk_bytes = encode_vk(&vk);
    let pub_bytes = encode_public_inputs(&pub_inputs);

    assert_eq!(pub_bytes.len() % 32, 0);
    let mut signals = std::vec::Vec::new();
    for chunk in pub_bytes.chunks_exact(32) {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(chunk);
        signals.push(arr);
    }

    (vk_bytes, proof_bytes, signals)
}

#[test]
fn test_verify_all_circuits_via_direct_function() {
    let env = Env::default();

    for circuit in ["multiplier2", "square", "linear3"] {
        let (vk_raw, proof_raw, signals_raw) = load_circuit(circuit);

        let vk_bytes = Bytes::from_slice(&env, &vk_raw);
        let proof_bytes = BytesN::from_array(&env, &proof_raw);

        let mut pub_vec = Vec::new(&env);
        for sig in &signals_raw {
            pub_vec.push_back(BytesN::from_array(&env, sig));
        }

        let res = verify_groth16_bytes(&env, &vk_bytes, &proof_bytes, &pub_vec);
        assert_eq!(res, Ok(true), "Circuit {circuit} verification failed");

        // Also test verify_groth16_slice (baked-in VK path)
        let slice_res = verify_groth16_slice(&env, &vk_raw, &proof_bytes, &pub_vec);
        assert_eq!(
            slice_res,
            Ok(true),
            "Circuit {circuit} slice verification failed"
        );
    }
}

#[test]
fn test_stored_vk_verifier_contract_lifecycle() {
    let env = Env::default();
    let contract_id = env.register(StoredVkVerifierContract, ());
    let client = StoredVkVerifierContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let (vk_raw, proof_raw, signals_raw) = load_circuit("multiplier2");

    let vk_bytes = Bytes::from_slice(&env, &vk_raw);
    let proof_bytes = BytesN::from_array(&env, &proof_raw);

    let mut pub_vec = Vec::new(&env);
    for sig in &signals_raw {
        pub_vec.push_back(BytesN::from_array(&env, sig));
    }

    // 1. Initialize contract
    client.initialize(&admin, &vk_bytes);

    // 2. Initializing again fails with Unsupported
    let re_init = client.try_initialize(&admin, &vk_bytes);
    assert_eq!(re_init, Err(Ok(VerifierError::Unsupported)));

    // 3. Verify returns Ok(true)
    let verified = client.verify(&proof_bytes, &pub_vec);
    assert!(verified);

    // 4. verify_with_vk directly
    let direct_verified = client.verify_with_vk(&vk_bytes, &proof_bytes, &pub_vec);
    assert!(direct_verified);

    // 5. get_vk returns the stored VK
    let stored_vk = client.get_vk();
    assert_eq!(stored_vk, vk_bytes);

    // 6. Negative control: corrupted public signal returns InvalidProof
    let mut corrupted_pub = pub_vec.clone();
    let mut wrong_sig = signals_raw[0];
    wrong_sig[31] ^= 0x01; // flip last byte
    corrupted_pub.set(0, BytesN::from_array(&env, &wrong_sig));
    let corrupted_res = client.try_verify(&proof_bytes, &corrupted_pub);
    assert_eq!(corrupted_res, Err(Ok(VerifierError::InvalidProof)));

    // 7. Security control: uncanonical scalar >= r returns NonCanonicalField
    let mut uncanonical_pub = pub_vec.clone();
    uncanonical_pub.set(0, BytesN::from_array(&env, &BN254_R_BE));
    let uncanonical_res = client.try_verify(&proof_bytes, &uncanonical_pub);
    assert_eq!(uncanonical_res, Err(Ok(VerifierError::NonCanonicalField)));

    // 8. Degenerate proof point: all-zero A returns InvalidProof
    let mut degenerate_proof = proof_raw;
    degenerate_proof[0..64].fill(0);
    let degenerate_proof_bytes = BytesN::from_array(&env, &degenerate_proof);
    let degen_res = client.try_verify(&degenerate_proof_bytes, &pub_vec);
    assert_eq!(degen_res, Err(Ok(VerifierError::InvalidProof)));

    // 9. Public input count mismatch returns PublicInputCount
    let mut truncated_pub = pub_vec.clone();
    truncated_pub.pop_back();
    let count_mismatch_res = client.try_verify(&proof_bytes, &truncated_pub);
    assert_eq!(count_mismatch_res, Err(Ok(VerifierError::PublicInputCount)));

    // 10. Admin query, unauthorized rejection, and admin transfer
    env.mock_all_auths();
    assert_eq!(client.get_admin(), admin);
    let stranger = Address::generate(&env);
    assert_eq!(
        client.try_set_vk(&stranger, &vk_bytes),
        Err(Ok(VerifierError::Unsupported))
    );
    let new_admin = Address::generate(&env);
    client.transfer_admin(&admin, &new_admin);
    assert_eq!(client.get_admin(), new_admin);
    // Old admin is now rejected; new admin can rotate VK
    assert_eq!(
        client.try_set_vk(&admin, &vk_bytes),
        Err(Ok(VerifierError::Unsupported))
    );
    client.set_vk(&new_admin, &vk_bytes);
}

#[test]
fn test_parse_vk_and_proof() {
    let env = Env::default();
    let (vk_raw, proof_raw, _) = load_circuit("square");

    let vk_bytes = Bytes::from_slice(&env, &vk_raw);
    let parsed_vk = parse_vk(&env, &vk_bytes).expect("parse_vk should succeed");
    assert_eq!(parsed_vk.ic.len(), 2); // 1 public input + 1 = 2 IC points

    let proof_bytes = BytesN::from_array(&env, &proof_raw);
    let parsed_proof = parse_proof(&env, &proof_bytes).expect("parse_proof should succeed");
    assert_eq!(parsed_proof.a.to_array(), proof_raw[0..64]);
    assert_eq!(parsed_proof.b.to_array(), proof_raw[64..192]);
    assert_eq!(parsed_proof.c.to_array(), proof_raw[192..256]);

    // Zero IC count in verification key MUST be rejected with PublicInputCount
    let mut zero_ic_vk_raw = vk_raw[0..452].to_vec();
    zero_ic_vk_raw[448..452].fill(0); // n_ic = 0
    let zero_ic_vk_bytes = Bytes::from_slice(&env, &zero_ic_vk_raw);
    assert_eq!(
        parse_vk(&env, &zero_ic_vk_bytes),
        Err(VerifierError::PublicInputCount)
    );
    let empty_pub = Vec::new(&env);
    assert_eq!(
        verify_groth16_bytes(&env, &zero_ic_vk_bytes, &proof_bytes, &empty_pub),
        Err(VerifierError::PublicInputCount)
    );
}

fn build_valid_n_input_vk_and_proof(
    env: &Env,
    n_public: usize,
) -> (Bytes, BytesN<256>, Vec<BytesN<32>>) {
    let g1_bytes = G1::GENERATOR.encode();
    let g2_bytes = G2::GENERATOR.encode();

    let n_ic = n_public + 1;
    let mut vk_raw = std::vec::Vec::with_capacity(452 + n_ic * 64);
    vk_raw.extend_from_slice(&g1_bytes); // alpha_g1
    vk_raw.extend_from_slice(&g2_bytes); // beta_g2
    vk_raw.extend_from_slice(&g2_bytes); // gamma_g2
    vk_raw.extend_from_slice(&g2_bytes); // delta_g2
    vk_raw.extend_from_slice(&(n_ic as u32).to_be_bytes());
    for _ in 0..n_ic {
        vk_raw.extend_from_slice(&g1_bytes);
    }

    let bn254 = env.crypto().bn254();
    let g1 = Bn254G1Affine::from_array(env, &g1_bytes);
    let mut vk_x = g1.clone();
    let mut pub_vec = Vec::new(env);

    for i in 0..n_public {
        let mut sig = [0u8; 32];
        sig[31] = (i as u8).wrapping_add(1);
        let sig_bn = BytesN::from_array(env, &sig);
        pub_vec.push_back(sig_bn.clone());

        let fr = Bn254Fr::from_bytes(sig_bn);
        let term = bn254.g1_mul(&g1, &fr);
        vk_x = bn254.g1_add(&vk_x, &term);
    }

    // A = alpha + vk_x + C = G1 + vk_x + G1
    let alpha_plus_vk_x = bn254.g1_add(&g1, &vk_x);
    let a_pt = bn254.g1_add(&alpha_plus_vk_x, &g1);
    let a_bytes = a_pt.to_array();

    let mut proof_raw = [0u8; 256];
    proof_raw[0..64].copy_from_slice(&a_bytes);
    proof_raw[64..192].copy_from_slice(&g2_bytes);
    proof_raw[192..256].copy_from_slice(&g1_bytes);

    (
        Bytes::from_slice(env, &vk_raw),
        BytesN::from_array(env, &proof_raw),
        pub_vec,
    )
}

#[test]
fn test_ic_strategy_equivalence_and_zero_public_inputs() {
    for n_public in [0usize, 1, 2, 3, 4, 8, 16] {
        let env = Env::default();
        let (vk_bytes, proof_bytes, pub_vec) = build_valid_n_input_vk_and_proof(&env, n_public);

        assert_eq!(
            verify_groth16_bytes_with_strategy(
                &env,
                &vk_bytes,
                &proof_bytes,
                &pub_vec,
                IcStrategy::Iterative,
            ),
            Ok(true),
            "Iterative failed for n_public={n_public}"
        );
        assert_eq!(
            verify_groth16_bytes_with_strategy(
                &env,
                &vk_bytes,
                &proof_bytes,
                &pub_vec,
                IcStrategy::Msm,
            ),
            Ok(true),
            "Msm failed for n_public={n_public}"
        );
        assert_eq!(
            verify_groth16_bytes(&env, &vk_bytes, &proof_bytes, &pub_vec),
            Ok(true),
            "Auto failed for n_public={n_public}"
        );

        let parsed_vk = parse_vk(&env, &vk_bytes).unwrap();
        let parsed_proof = parse_proof(&env, &proof_bytes).unwrap();
        assert_eq!(
            verify_groth16_struct(&env, &parsed_vk, &parsed_proof, &pub_vec),
            Ok(true),
            "Struct verification failed for n_public={n_public}"
        );
    }
}

#[test]
fn test_msm_cpu_crossover_and_non_canonical_scalar_rejection() {
    for n_public in [1usize, 2, 3, 4, 6, 8, 12, 16] {
        let env_iter = Env::default();
        let (vk_iter, proof_iter, pub_iter) = build_valid_n_input_vk_and_proof(&env_iter, n_public);
        let c0 = env_iter.cost_estimate().budget().cpu_instruction_cost();
        assert_eq!(
            verify_groth16_bytes_with_strategy(
                &env_iter,
                &vk_iter,
                &proof_iter,
                &pub_iter,
                IcStrategy::Iterative,
            ),
            Ok(true)
        );
        let iter_cpu = env_iter.cost_estimate().budget().cpu_instruction_cost() - c0;

        let env_msm = Env::default();
        let (vk_msm, proof_msm, pub_msm) = build_valid_n_input_vk_and_proof(&env_msm, n_public);
        let m0 = env_msm.cost_estimate().budget().cpu_instruction_cost();
        assert_eq!(
            verify_groth16_bytes_with_strategy(
                &env_msm,
                &vk_msm,
                &proof_msm,
                &pub_msm,
                IcStrategy::Msm,
            ),
            Ok(true)
        );
        let msm_cpu = env_msm.cost_estimate().budget().cpu_instruction_cost() - m0;

        println!(
            "n_public={n_public:>2}: iterative_cpu={iter_cpu:>10}, msm_cpu={msm_cpu:>10}, delta={}",
            iter_cpu as i64 - msm_cpu as i64
        );

        if n_public as u32 >= G1_MSM_THRESHOLD {
            assert!(
                msm_cpu < iter_cpu,
                "Expected Msm ({msm_cpu}) < Iterative ({iter_cpu}) at n_public={n_public} (threshold={G1_MSM_THRESHOLD})"
            );
        }
    }

    assert!(!should_use_msm(G1_MSM_THRESHOLD - 1));
    assert!(should_use_msm(G1_MSM_THRESHOLD));

    // Non-canonical scalar >= r must be rejected in BOTH Iterative and Msm modes
    let env = Env::default();
    let (vk_raw, proof_raw, signals_raw) = load_circuit("multiplier2");
    let vk_bytes = Bytes::from_slice(&env, &vk_raw);
    let proof_bytes = BytesN::from_array(&env, &proof_raw);
    let mut bad_pub = Vec::new(&env);
    bad_pub.push_back(BytesN::from_array(&env, &BN254_R_BE));
    bad_pub.push_back(BytesN::from_array(&env, &signals_raw[1]));

    for strategy in [IcStrategy::Iterative, IcStrategy::Msm, IcStrategy::Auto] {
        assert_eq!(
            verify_groth16_bytes_with_strategy(&env, &vk_bytes, &proof_bytes, &bad_pub, strategy),
            Err(VerifierError::NonCanonicalField)
        );
    }
}

#[test]
fn test_pre_host_g1_canonical_and_on_curve_validation() {
    let env = Env::default();
    let (vk_raw, proof_raw, signals_raw) = load_circuit("multiplier2");
    let vk_bytes = Bytes::from_slice(&env, &vk_raw);
    let mut pub_vec = Vec::new(&env);
    for sig in &signals_raw {
        pub_vec.push_back(BytesN::from_array(&env, sig));
    }

    // 1. Non-canonical C coordinate >= p -> NonCanonicalField
    let mut bad_c_proof = proof_raw;
    bad_c_proof[192..224].copy_from_slice(&BN254_P_BE);
    let bad_c_bn = BytesN::from_array(&env, &bad_c_proof);
    assert_eq!(
        verify_groth16_bytes(&env, &vk_bytes, &bad_c_bn, &pub_vec),
        Err(VerifierError::NonCanonicalField)
    );
    assert_eq!(
        parse_proof(&env, &bad_c_bn),
        Err(VerifierError::NonCanonicalField)
    );

    // 2. Canonical (< p) but off-curve A (1, 1) -> NotOnCurve (no host trap)
    let mut off_curve_a = proof_raw;
    off_curve_a[0..64].fill(0);
    off_curve_a[31] = 1;
    off_curve_a[63] = 1;
    assert_eq!(
        verify_groth16_bytes(
            &env,
            &vk_bytes,
            &BytesN::from_array(&env, &off_curve_a),
            &pub_vec
        ),
        Err(VerifierError::NotOnCurve)
    );

    // 3. Canonical (< p) but off-curve C (1, 1) -> NotOnCurve (no host trap)
    let mut off_curve_c = proof_raw;
    off_curve_c[192..256].fill(0);
    off_curve_c[223] = 1;
    off_curve_c[255] = 1;
    assert_eq!(
        verify_groth16_bytes(
            &env,
            &vk_bytes,
            &BytesN::from_array(&env, &off_curve_c),
            &pub_vec
        ),
        Err(VerifierError::NotOnCurve)
    );
}

#[test]
fn test_verify_groth16_struct_all_circuits_and_negative_controls() {
    let env = Env::default();
    for circuit in ["multiplier2", "square", "linear3"] {
        let (vk_raw, proof_raw, signals_raw) = load_circuit(circuit);
        let vk = parse_vk(&env, &Bytes::from_slice(&env, &vk_raw)).unwrap();
        let proof = parse_proof(&env, &BytesN::from_array(&env, &proof_raw)).unwrap();
        let mut pub_vec = Vec::new(&env);
        for sig in &signals_raw {
            pub_vec.push_back(BytesN::from_array(&env, sig));
        }

        assert_eq!(verify_groth16_struct(&env, &vk, &proof, &pub_vec), Ok(true));

        // Negative control: wrong public input count
        let mut short_pub = pub_vec.clone();
        short_pub.pop_back();
        assert_eq!(
            verify_groth16_struct(&env, &vk, &proof, &short_pub),
            Err(VerifierError::PublicInputCount)
        );
    }
}

#[test]
fn test_pre_host_g2_and_vk_canonical_validation() {
    let env = Env::default();
    let (vk_raw, proof_raw, signals_raw) = load_circuit("multiplier2");
    let vk_bytes = Bytes::from_slice(&env, &vk_raw);
    let mut pub_vec = Vec::new(&env);
    for sig in &signals_raw {
        pub_vec.push_back(BytesN::from_array(&env, sig));
    }

    // 1. Non-canonical B limb (>= p) -> NonCanonicalField in verify & parse_proof
    for limb_offset in [64usize, 96, 128, 160] {
        let mut bad_b = proof_raw;
        bad_b[limb_offset..limb_offset + 32].copy_from_slice(&BN254_P_BE);
        let bad_b_bn = BytesN::from_array(&env, &bad_b);
        assert_eq!(
            verify_groth16_bytes(&env, &vk_bytes, &bad_b_bn, &pub_vec),
            Err(VerifierError::NonCanonicalField)
        );
        assert_eq!(
            parse_proof(&env, &bad_b_bn),
            Err(VerifierError::NonCanonicalField)
        );
    }

    // 2. CAP-0074 flag bit 0x80 set on B byte 0 -> NonCanonicalField (no host trap)
    let mut flagged_b = proof_raw;
    flagged_b[64] |= 0x80;
    let flagged_b_bn = BytesN::from_array(&env, &flagged_b);
    assert_eq!(
        verify_groth16_bytes(&env, &vk_bytes, &flagged_b_bn, &pub_vec),
        Err(VerifierError::NonCanonicalField)
    );
    assert_eq!(
        parse_proof(&env, &flagged_b_bn),
        Err(VerifierError::NonCanonicalField)
    );

    // 3. parse_vk rejects non-canonical alpha, beta, gamma, delta, and IC[i]
    for vk_offset in [0usize, 64, 192, 320, 452] {
        let mut bad_vk = vk_raw.clone();
        bad_vk[vk_offset..vk_offset + 32].copy_from_slice(&BN254_P_BE);
        assert_eq!(
            parse_vk(&env, &Bytes::from_slice(&env, &bad_vk)),
            Err(VerifierError::NonCanonicalField)
        );
    }

    // 4. parse_vk allows all-zero infinity IC[i] per Spec Section 9 Rule 6
    let mut inf_ic_vk = vk_raw.clone();
    inf_ic_vk[452..516].fill(0);
    assert!(parse_vk(&env, &Bytes::from_slice(&env, &inf_ic_vk)).is_ok());

    // 5. verify_groth16_slice_with_strategy works for Iterative and Msm
    let proof_bn = BytesN::from_array(&env, &proof_raw);
    assert_eq!(
        verify_groth16_slice_with_strategy(
            &env,
            &vk_raw,
            &proof_bn,
            &pub_vec,
            IcStrategy::Iterative
        ),
        Ok(true)
    );
    assert_eq!(
        verify_groth16_slice_with_strategy(&env, &vk_raw, &proof_bn, &pub_vec, IcStrategy::Msm),
        Ok(true)
    );
}
