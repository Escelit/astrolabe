use astrolabe_core::snarkjs::{parse_snarkjs_proof, parse_snarkjs_vk};
use astrolabe_core::{encode_proof, encode_vk, G1, G2};
use astrolabe_verifier::{
    MerkleMembershipContract, MerkleMembershipContractClient, NullifierClaimContract,
    NullifierClaimContractClient, PrivateVoteContract, PrivateVoteContractClient,
    SemaphoreContract, SemaphoreContractClient, ShieldedPoolContract, ShieldedPoolContractClient,
    VerifierError, BN254_R_BE,
};
use soroban_sdk::{
    crypto::bn254::{Bn254Fr, Bn254G1Affine},
    testutils::Address as _,
    Address, Bytes, BytesN, Env,
};
use std::fs;

fn load_circuit(circuit: &str) -> (std::vec::Vec<u8>, [u8; 256]) {
    let base = format!(
        "{}/../../spec/fixtures/snarkjs/{}",
        env!("CARGO_MANIFEST_DIR"),
        circuit
    );
    let proof_json = fs::read_to_string(format!("{base}/proof.json")).unwrap();
    let vk_json = fs::read_to_string(format!("{base}/verification_key.json")).unwrap();

    let proof = parse_snarkjs_proof(&proof_json).unwrap();
    let vk = parse_snarkjs_vk(&vk_json).unwrap();

    (encode_vk(&vk), encode_proof(&proof))
}

/// Constructs a valid 4-input BN254 Groth16 verification key and proof for the given
/// 4 canonical public scalars (`s_0..s_3`), satisfying:
/// `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1`
/// where `alpha = IC[0..=4] = C = G1`, `beta = gamma = delta = B = G2`,
/// and `A = alpha + vk_x + C`.
fn build_valid_4_input_vk_and_proof(env: &Env, signals: &[[u8; 32]; 4]) -> (Bytes, BytesN<256>) {
    let g1_bytes = G1::GENERATOR.encode();
    let g2_bytes = G2::GENERATOR.encode();

    // Build VK with n_ic = 5 (4 public inputs)
    let mut vk_raw = std::vec::Vec::with_capacity(452 + 5 * 64);
    vk_raw.extend_from_slice(&g1_bytes); // alpha_g1
    vk_raw.extend_from_slice(&g2_bytes); // beta_g2
    vk_raw.extend_from_slice(&g2_bytes); // gamma_g2
    vk_raw.extend_from_slice(&g2_bytes); // delta_g2
    vk_raw.extend_from_slice(&5u32.to_be_bytes()); // n_ic = 5
    for _ in 0..5 {
        vk_raw.extend_from_slice(&g1_bytes); // IC[0..5] = G1
    }

    let bn254 = env.crypto().bn254();
    let g1 = Bn254G1Affine::from_array(env, &g1_bytes);
    let mut vk_x = g1.clone();
    for sig in signals {
        let fr = Bn254Fr::from_bytes(BytesN::from_array(env, sig));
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
    )
}

#[test]
fn test_merkle_membership_contract_lifecycle() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let contract_id = env.register(MerkleMembershipContract, ());
    let client = MerkleMembershipContractClient::new(&env, &contract_id);

    // square circuit has 1 public input (signal = 144)
    let (vk_raw, proof_raw) = load_circuit("square");
    let vk_bytes = Bytes::from_slice(&env, &vk_raw);
    let proof_bytes = BytesN::from_array(&env, &proof_raw);

    let mut root_arr = [0u8; 32];
    root_arr[31] = 144; // public signal 144 (12 * 12)
    let root = BytesN::from_array(&env, &root_arr);

    // 1. Initialize
    client.initialize(&admin, &vk_bytes, &root);
    assert_eq!(client.get_root(), root);
    assert_eq!(client.get_vk(), vk_bytes);

    // 2. Verify valid membership
    let verified = client.verify_membership(&proof_bytes, &root);
    assert!(verified);

    // 3. Verify mismatching root rejects
    let mut wrong_root_arr = [0u8; 32];
    wrong_root_arr[31] = 99;
    let wrong_root = BytesN::from_array(&env, &wrong_root_arr);
    let rejected = client.verify_membership(&proof_bytes, &wrong_root);
    assert!(!rejected);

    // 4. Update root and VK as admin
    client.set_root(&admin, &wrong_root);
    assert_eq!(client.get_root(), wrong_root);
    client.set_vk(&admin, &vk_bytes);
    assert_eq!(client.get_vk(), vk_bytes);

    // 5. Admin query, unauthorized rejection, and admin transfer
    assert_eq!(client.get_admin(), admin);
    let stranger = Address::generate(&env);
    assert_eq!(
        client.try_set_root(&stranger, &root),
        Err(Ok(VerifierError::Unsupported))
    );
    let new_admin = Address::generate(&env);
    client.transfer_admin(&admin, &new_admin);
    assert_eq!(client.get_admin(), new_admin);
    assert_eq!(
        client.try_set_vk(&admin, &vk_bytes),
        Err(Ok(VerifierError::Unsupported))
    );
    client.set_vk(&new_admin, &vk_bytes);
}

#[test]
fn test_private_vote_nullifier_replay_protection() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let contract_id = env.register(PrivateVoteContract, ());
    let client = PrivateVoteContractClient::new(&env, &contract_id);

    let voter_root_arr = [0x01u8; 32];
    let nullifier_arr = [0x02u8; 32];
    let proposal_arr = [0x03u8; 32];
    let option: u32 = 1;
    let mut option_arr = [0u8; 32];
    option_arr[28..32].copy_from_slice(&option.to_be_bytes());

    let (vk_bytes, proof_bytes) = build_valid_4_input_vk_and_proof(
        &env,
        &[voter_root_arr, nullifier_arr, proposal_arr, option_arr],
    );

    let voter_root = BytesN::from_array(&env, &voter_root_arr);
    let proposal_id = BytesN::from_array(&env, &proposal_arr);
    let nullifier = BytesN::from_array(&env, &nullifier_arr);

    client.initialize(&admin, &vk_bytes, &voter_root, &proposal_id);
    assert_eq!(client.get_voter_root(), voter_root);
    assert_eq!(client.get_proposal_id(), proposal_id);
    assert_eq!(client.get_vk(), vk_bytes);

    assert!(!client.has_voted(&nullifier));
    assert_eq!(client.get_tally(&option), 0);

    // 1. Negative control: tampered option (option = 2) fails pairing check
    let tampered_res = client.try_cast_vote(&proof_bytes, &nullifier, &2);
    assert_eq!(tampered_res, Err(Ok(VerifierError::InvalidProof)));
    assert!(!client.has_voted(&nullifier));
    assert_eq!(client.get_tally(&1), 0);

    // 2. Positive control: valid vote succeeds, marks nullifier spent, increments tally
    let new_tally = client.cast_vote(&proof_bytes, &nullifier, &option);
    assert_eq!(new_tally, 1);
    assert!(client.has_voted(&nullifier));
    assert_eq!(client.get_tally(&option), 1);

    // 3. Replay control: re-submitting the exact same valid proof & nullifier is rejected
    let replay_res = client.try_cast_vote(&proof_bytes, &nullifier, &option);
    assert_eq!(replay_res, Err(Ok(VerifierError::InvalidProof)));
    assert_eq!(client.get_tally(&option), 1);

    // 4. Admin can rotate voter_root, rotate VK, and transfer admin
    let next_root = BytesN::from_array(&env, &[0x09u8; 32]);
    client.set_voter_root(&admin, &next_root);
    assert_eq!(client.get_voter_root(), next_root);
    client.set_vk(&admin, &vk_bytes);
    assert_eq!(client.get_vk(), vk_bytes);
    assert_eq!(client.get_admin(), admin);
    let new_admin = Address::generate(&env);
    client.transfer_admin(&admin, &new_admin);
    assert_eq!(client.get_admin(), new_admin);
    assert_eq!(
        client.try_set_vk(&admin, &vk_bytes),
        Err(Ok(VerifierError::Unsupported))
    );
    client.set_vk(&new_admin, &vk_bytes);
}

#[test]
fn test_nullifier_claim_contract_lifecycle() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let contract_id = env.register(NullifierClaimContract, ());
    let client = NullifierClaimContractClient::new(&env, &contract_id);

    let claim_root_arr = [0x05u8; 32];
    let nullifier_arr = [0x06u8; 32];
    let recipient_arr = [0x07u8; 32];
    let amount: u64 = 5_000_000;
    let mut amount_arr = [0u8; 32];
    amount_arr[24..32].copy_from_slice(&amount.to_be_bytes());

    let (vk_bytes, proof_bytes) = build_valid_4_input_vk_and_proof(
        &env,
        &[claim_root_arr, nullifier_arr, recipient_arr, amount_arr],
    );

    let claim_root = BytesN::from_array(&env, &claim_root_arr);
    let nullifier = BytesN::from_array(&env, &nullifier_arr);
    let recipient = BytesN::from_array(&env, &recipient_arr);

    client.initialize(&admin, &vk_bytes, &claim_root);
    assert_eq!(client.get_claim_root(), claim_root);
    assert_eq!(client.get_vk(), vk_bytes);
    assert!(!client.is_claimed(&nullifier));

    // 1. Negative control: wrong amount fails pairing check
    let wrong_amt = client.try_claim(&proof_bytes, &nullifier, &recipient, &(amount + 1));
    assert_eq!(wrong_amt, Err(Ok(VerifierError::InvalidProof)));
    assert!(!client.is_claimed(&nullifier));

    // 2. Positive control: valid claim succeeds and records nullifier
    let claimed = client.claim(&proof_bytes, &nullifier, &recipient, &amount);
    assert!(claimed);
    assert!(client.is_claimed(&nullifier));

    // 3. Replay control: double-claim with the same valid proof & nullifier is rejected
    let replay_res = client.try_claim(&proof_bytes, &nullifier, &recipient, &amount);
    assert_eq!(replay_res, Err(Ok(VerifierError::InvalidProof)));

    // 4. Admin can update claim_root, rotate VK, and transfer admin
    let new_root = BytesN::from_array(&env, &[0x0au8; 32]);
    client.set_claim_root(&admin, &new_root);
    assert_eq!(client.get_claim_root(), new_root);
    client.set_vk(&admin, &vk_bytes);
    assert_eq!(client.get_vk(), vk_bytes);
    assert_eq!(client.get_admin(), admin);
    let new_admin = Address::generate(&env);
    client.transfer_admin(&admin, &new_admin);
    assert_eq!(client.get_admin(), new_admin);
    assert_eq!(
        client.try_set_claim_root(&admin, &claim_root),
        Err(Ok(VerifierError::Unsupported))
    );
    client.set_claim_root(&new_admin, &claim_root);
}

#[test]
fn test_templates_reject_wrong_ic_count_and_non_canonical_roots() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let (vk_1_pub_raw, _) = load_circuit("square"); // n_ic = 2 (1 public input)
    let (vk_2_pub_raw, _) = load_circuit("multiplier2"); // n_ic = 3 (2 public inputs)
    let vk_1_pub = Bytes::from_slice(&env, &vk_1_pub_raw);
    let vk_2_pub = Bytes::from_slice(&env, &vk_2_pub_raw);

    let (vk_4_pub, _) = build_valid_4_input_vk_and_proof(&env, &[[0x01; 32]; 4]);
    let canonical_root = BytesN::from_array(&env, &[0x01u8; 32]);
    let non_canonical_scalar = BytesN::from_array(&env, &BN254_R_BE);

    // 1. MerkleMembershipContract expects n_ic == 2
    let merkle_id = env.register(MerkleMembershipContract, ());
    let merkle = MerkleMembershipContractClient::new(&env, &merkle_id);
    assert_eq!(
        merkle.try_initialize(&admin, &vk_2_pub, &canonical_root),
        Err(Ok(VerifierError::PublicInputCount))
    );
    assert_eq!(
        merkle.try_initialize(&admin, &vk_1_pub, &non_canonical_scalar),
        Err(Ok(VerifierError::NonCanonicalField))
    );
    merkle.initialize(&admin, &vk_1_pub, &canonical_root);
    assert_eq!(
        merkle.try_set_vk(&admin, &vk_2_pub),
        Err(Ok(VerifierError::PublicInputCount))
    );
    assert_eq!(
        merkle.try_set_root(&admin, &non_canonical_scalar),
        Err(Ok(VerifierError::NonCanonicalField))
    );

    // 2. PrivateVoteContract expects n_ic == 5
    let vote_id = env.register(PrivateVoteContract, ());
    let vote = PrivateVoteContractClient::new(&env, &vote_id);
    assert_eq!(
        vote.try_initialize(&admin, &vk_1_pub, &canonical_root, &canonical_root),
        Err(Ok(VerifierError::PublicInputCount))
    );
    assert_eq!(
        vote.try_initialize(&admin, &vk_4_pub, &non_canonical_scalar, &canonical_root),
        Err(Ok(VerifierError::NonCanonicalField))
    );
    assert_eq!(
        vote.try_initialize(&admin, &vk_4_pub, &canonical_root, &non_canonical_scalar),
        Err(Ok(VerifierError::NonCanonicalField))
    );
    vote.initialize(&admin, &vk_4_pub, &canonical_root, &canonical_root);
    assert_eq!(
        vote.try_set_vk(&admin, &vk_1_pub),
        Err(Ok(VerifierError::PublicInputCount))
    );
    assert_eq!(
        vote.try_set_voter_root(&admin, &non_canonical_scalar),
        Err(Ok(VerifierError::NonCanonicalField))
    );

    // 3. NullifierClaimContract expects n_ic == 5
    let claim_id = env.register(NullifierClaimContract, ());
    let claim = NullifierClaimContractClient::new(&env, &claim_id);
    assert_eq!(
        claim.try_initialize(&admin, &vk_1_pub, &canonical_root),
        Err(Ok(VerifierError::PublicInputCount))
    );
    assert_eq!(
        claim.try_initialize(&admin, &vk_4_pub, &non_canonical_scalar),
        Err(Ok(VerifierError::NonCanonicalField))
    );
    claim.initialize(&admin, &vk_4_pub, &canonical_root);
    assert_eq!(
        claim.try_set_vk(&admin, &vk_1_pub),
        Err(Ok(VerifierError::PublicInputCount))
    );
    assert_eq!(
        claim.try_set_claim_root(&admin, &non_canonical_scalar),
        Err(Ok(VerifierError::NonCanonicalField))
    );
}

#[test]
fn test_shielded_pool_contract_lifecycle() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let contract_id = env.register(ShieldedPoolContract, ());
    let client = ShieldedPoolContractClient::new(&env, &contract_id);

    let root_arr = [0x11u8; 32];
    let nullifier_arr = [0x12u8; 32];
    let commitment_arr = [0x13u8; 32];
    let new_root_arr = [0x14u8; 32];

    let (vk_bytes, proof_bytes) = build_valid_4_input_vk_and_proof(
        &env,
        &[root_arr, nullifier_arr, commitment_arr, new_root_arr],
    );

    let root = BytesN::from_array(&env, &root_arr);
    let nullifier = BytesN::from_array(&env, &nullifier_arr);
    let commitment = BytesN::from_array(&env, &commitment_arr);
    let new_root = BytesN::from_array(&env, &new_root_arr);

    client.initialize(&admin, &vk_bytes, &root);
    assert_eq!(client.get_root(), root);
    assert_eq!(client.get_vk(), vk_bytes);
    assert!(!client.is_nullifier_spent(&nullifier));
    assert!(!client.has_commitment(&commitment));

    // Negative control: wrong new_root fails pairing check and leaves state unchanged
    let bad_root = BytesN::from_array(&env, &[0x29u8; 32]);
    assert_eq!(
        client.try_transact(&proof_bytes, &nullifier, &commitment, &bad_root),
        Err(Ok(VerifierError::InvalidProof))
    );
    assert_eq!(client.get_root(), root);
    assert!(!client.is_nullifier_spent(&nullifier));

    // Non-canonical scalar rejected
    let non_canonical = BytesN::from_array(&env, &BN254_R_BE);
    assert_eq!(
        client.try_transact(&proof_bytes, &non_canonical, &commitment, &new_root),
        Err(Ok(VerifierError::NonCanonicalField))
    );

    // Positive control: valid transaction succeeds and advances root
    assert!(client.transact(&proof_bytes, &nullifier, &commitment, &new_root));
    assert_eq!(client.get_root(), new_root);
    assert!(client.is_nullifier_spent(&nullifier));
    assert!(client.has_commitment(&commitment));

    // Replay control: double-spend rejected
    assert_eq!(
        client.try_transact(&proof_bytes, &nullifier, &commitment, &new_root),
        Err(Ok(VerifierError::InvalidProof))
    );

    // Admin controls: rotate root, VK, and transfer admin
    let rotated_root = BytesN::from_array(&env, &[0x22u8; 32]);
    client.set_root(&admin, &rotated_root);
    assert_eq!(client.get_root(), rotated_root);
    let new_admin = Address::generate(&env);
    client.transfer_admin(&admin, &new_admin);
    assert_eq!(client.get_admin(), new_admin);
    assert_eq!(
        client.try_set_vk(&admin, &vk_bytes),
        Err(Ok(VerifierError::Unsupported))
    );
    client.set_vk(&new_admin, &vk_bytes);
}

#[test]
fn test_semaphore_contract_lifecycle() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let contract_id = env.register(SemaphoreContract, ());
    let client = SemaphoreContractClient::new(&env, &contract_id);

    let group_root_arr = [0x15u8; 32];
    let nullifier_arr = [0x16u8; 32];
    let signal_arr = [0x17u8; 32];
    let ext_nullifier_arr = [0x18u8; 32];

    let (vk_bytes, proof_bytes) = build_valid_4_input_vk_and_proof(
        &env,
        &[group_root_arr, nullifier_arr, signal_arr, ext_nullifier_arr],
    );

    let group_root = BytesN::from_array(&env, &group_root_arr);
    let nullifier = BytesN::from_array(&env, &nullifier_arr);
    let signal = BytesN::from_array(&env, &signal_arr);
    let ext_nullifier = BytesN::from_array(&env, &ext_nullifier_arr);

    client.initialize(&admin, &vk_bytes, &group_root);
    assert_eq!(client.get_group_root(), group_root);
    assert_eq!(client.get_vk(), vk_bytes);
    assert!(!client.is_nullifier_used(&nullifier));

    // Negative control: tampered signal rejected
    let bad_signal = BytesN::from_array(&env, &[0x29u8; 32]);
    assert_eq!(
        client.try_verify_signal(&proof_bytes, &nullifier, &bad_signal, &ext_nullifier),
        Err(Ok(VerifierError::InvalidProof))
    );
    assert!(!client.is_nullifier_used(&nullifier));

    // Non-canonical scalar rejected
    let non_canonical = BytesN::from_array(&env, &BN254_R_BE);
    assert_eq!(
        client.try_verify_signal(&proof_bytes, &nullifier, &non_canonical, &ext_nullifier),
        Err(Ok(VerifierError::NonCanonicalField))
    );

    // Positive control: valid signal succeeds and records nullifier
    assert!(client.verify_signal(&proof_bytes, &nullifier, &signal, &ext_nullifier));
    assert!(client.is_nullifier_used(&nullifier));

    // Replay control: reusing same nullifier hash rejected
    assert_eq!(
        client.try_verify_signal(&proof_bytes, &nullifier, &signal, &ext_nullifier),
        Err(Ok(VerifierError::InvalidProof))
    );

    // Admin controls: rotate group root, VK, and transfer admin
    let next_root = BytesN::from_array(&env, &[0x24u8; 32]);
    client.set_group_root(&admin, &next_root);
    assert_eq!(client.get_group_root(), next_root);
    let new_admin = Address::generate(&env);
    client.transfer_admin(&admin, &new_admin);
    assert_eq!(client.get_admin(), new_admin);
    assert_eq!(
        client.try_set_group_root(&admin, &group_root),
        Err(Ok(VerifierError::Unsupported))
    );
    client.set_vk(&new_admin, &vk_bytes);
}
