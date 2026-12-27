use std::path::PathBuf;
use std::process::Command;

fn get_cli_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_astrolabe"))
}

fn get_fixture_path(subpath: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/fixtures/snarkjs")
        .join(subpath)
}

#[test]
fn test_cli_export_acf_hex() {
    let proof_path = get_fixture_path("multiplier2/proof.json");
    let vk_path = get_fixture_path("multiplier2/verification_key.json");
    let pub_path = get_fixture_path("multiplier2/public.json");

    let output = get_cli_bin()
        .args([
            "export",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--format",
            "acf-hex",
        ])
        .output()
        .expect("Failed to execute export");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // proof is 256 bytes = 512 hex chars; vk is 644 bytes = 1288 hex chars; public is 64 bytes = 128 hex chars
    assert!(stdout.contains("04096acfdf56605a9073e3ae082184ce")); // Proof prefix from multiplier2 fixture
    assert!(stdout.contains("0c728c8c242d4b792f7b625c3173ae4f")); // VK prefix from multiplier2 fixture
    assert!(stdout.contains("0000000000000000000000000000000000000000000000000000000000000021"));
    // 33
}

#[test]
fn test_cli_export_canonical_json() {
    let proof_path = get_fixture_path("square/proof.json");

    let output = get_cli_bin()
        .args([
            "export",
            "--proof",
            proof_path.to_str().unwrap(),
            "--format",
            "canonical-json",
        ])
        .output()
        .expect("Failed to execute export");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"acf\": \"0.1\""));
    assert!(stdout.contains("\"kind\": \"proof\""));
    assert!(stdout.contains("\"curve\": \"bn254\""));
    assert!(stdout.contains("\"system\": \"groth16\""));
}

#[test]
fn test_cli_export_soroban_args() {
    let proof_path = get_fixture_path("multiplier2/proof.json");
    let pub_path = get_fixture_path("multiplier2/public.json");

    let output = get_cli_bin()
        .args([
            "export",
            "--proof",
            proof_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--format",
            "soroban-args",
        ])
        .output()
        .expect("Failed to execute export");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--proof 04096acfdf56605a9073e3ae082184ce"));
    assert!(stdout.contains("--public-inputs '[\"0000000000000000000000000000000000000000000000000000000000000021\", \"0000000000000000000000000000000000000000000000000000000000000003\"]'"));
}

#[test]
fn test_cli_export_out_dir() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_export_out_dir");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let proof_path = get_fixture_path("linear3/proof.json");
    let vk_path = get_fixture_path("linear3/verification_key.json");
    let pub_path = get_fixture_path("linear3/public.json");

    let output = get_cli_bin()
        .args([
            "export",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--format",
            "envelope",
            "--out-dir",
            temp_dir.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute export");

    assert!(output.status.success());
    assert!(temp_dir.join("proof.astr").exists());
    assert!(temp_dir.join("vk.astr").exists());
    assert!(temp_dir.join("public.astr").exists());

    let proof_astr = std::fs::read(temp_dir.join("proof.astr")).unwrap();
    assert_eq!(&proof_astr[0..4], b"ASTR");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_gen_verifier_baked_and_stored() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_gen_verifier");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let vk_path = get_fixture_path("multiplier2/verification_key.json");

    // 1. Baked mode package
    let baked_dir = temp_dir.join("baked_pkg");
    let output = get_cli_bin()
        .args([
            "gen-verifier",
            "--vk",
            vk_path.to_str().unwrap(),
            "--mode",
            "baked",
            "--name",
            "MultiplierVerifier",
            "--out",
            baked_dir.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute gen-verifier");

    assert!(output.status.success());
    assert!(baked_dir.join("Cargo.toml").exists());
    assert!(baked_dir.join("src/lib.rs").exists());
    let lib_rs = std::fs::read_to_string(baked_dir.join("src/lib.rs")).unwrap();
    assert!(lib_rs.contains("pub const VK_BYTES: [u8; 644] = ["));
    assert!(lib_rs.contains("pub struct MultiplierVerifier;"));

    // 2. Stored mode single .rs file
    let stored_file = temp_dir.join("stored_verifier.rs");
    let output2 = get_cli_bin()
        .args([
            "gen-verifier",
            "--vk",
            vk_path.to_str().unwrap(),
            "--mode",
            "stored",
            "--name",
            "CustomStoredVerifier",
            "--out",
            stored_file.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute gen-verifier");

    assert!(output2.status.success());
    assert!(stored_file.exists());
    let stored_rs = std::fs::read_to_string(&stored_file).unwrap();
    assert!(stored_rs
        .contains("pub use astrolabe_verifier::StoredVkVerifierContract as CustomStoredVerifier;"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_verify_local() {
    for circuit in ["multiplier2", "square", "linear3"] {
        let proof_path = get_fixture_path(&format!("{circuit}/proof.json"));
        let vk_path = get_fixture_path(&format!("{circuit}/verification_key.json"));
        let pub_path = get_fixture_path(&format!("{circuit}/public.json"));

        let output = get_cli_bin()
            .args([
                "verify",
                "--proof",
                proof_path.to_str().unwrap(),
                "--vk",
                vk_path.to_str().unwrap(),
                "--public",
                pub_path.to_str().unwrap(),
            ])
            .output()
            .expect("Failed to execute verify");

        assert!(
            output.status.success(),
            "Failed verifying circuit {circuit}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Proof verification SUCCEEDED!"));
    }
}

#[test]
fn test_cli_verify_negative_control() {
    // Pass multiplier2 proof with square public input -> public input count mismatch
    let proof_path = get_fixture_path("multiplier2/proof.json");
    let vk_path = get_fixture_path("multiplier2/verification_key.json");
    let wrong_pub_path = get_fixture_path("square/public.json");

    let output = get_cli_bin()
        .args([
            "verify",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            wrong_pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute verify");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ERR_PUBLIC_INPUT_COUNT"));
}

#[test]
fn test_cli_doctor() {
    let output = get_cli_bin()
        .args(["doctor", "--offline"])
        .output()
        .expect("Failed to execute doctor");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "doctor --offline failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("Astrolabe Environment Diagnostics"));
    assert!(stdout.contains("[✓] rustc"));
    assert!(stdout.contains("[✓] wasm32v1-none target"));
    assert!(stdout.contains("[✓] cargo"));
    assert!(stdout.contains("stellar:"));
    assert!(stdout.contains("SATISFIED"));
}

#[test]
fn test_example_circom_multiplier_artifacts() {
    let example_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/circom-multiplier/artifacts");
    let proof_json = example_dir.join("proof.json");
    let vk_json = example_dir.join("verification_key.json");
    let pub_json = example_dir.join("public.json");
    let proof_hex = example_dir.join("proof.hex");
    let vk_hex = example_dir.join("vk.hex");
    let pub_hex = example_dir.join("public.hex");

    // Verify from snarkjs JSON artifacts
    let out_json = get_cli_bin()
        .args([
            "verify",
            "--proof",
            proof_json.to_str().unwrap(),
            "--vk",
            vk_json.to_str().unwrap(),
            "--public",
            pub_json.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute verify on example JSON artifacts");
    assert!(out_json.status.success());
    assert!(String::from_utf8_lossy(&out_json.stdout).contains("Proof verification SUCCEEDED!"));

    // Verify from exported ACF hex artifacts
    let out_hex = get_cli_bin()
        .args([
            "verify",
            "--proof",
            proof_hex.to_str().unwrap(),
            "--vk",
            vk_hex.to_str().unwrap(),
            "--public",
            pub_hex.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute verify on example hex artifacts");
    assert!(out_hex.status.success());
    assert!(String::from_utf8_lossy(&out_hex.stdout).contains("Proof verification SUCCEEDED!"));
}

#[test]
fn test_cli_export_noir_artifacts() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_noir_artifacts");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let bundle_path = temp_dir.join("noir_bundle.json");

    let proof_raw = std::fs::read_to_string(get_fixture_path("multiplier2/proof.json")).unwrap();
    let vk_raw =
        std::fs::read_to_string(get_fixture_path("multiplier2/verification_key.json")).unwrap();

    let noir_json = format!(
        r#"{{
            "noir_version": "0.33.0",
            "backend": "sunspot-groth16",
            "circuit": "multiplier_noir",
            "proof": {proof_raw},
            "verification_key": {vk_raw},
            "public_inputs": ["0x21", "0x0b"]
        }}"#
    );
    std::fs::write(&bundle_path, noir_json).unwrap();

    let output = get_cli_bin()
        .args([
            "export",
            "--source",
            "noir",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--format",
            "acf-hex",
        ])
        .output()
        .expect("Failed to execute export for Noir");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Noir provenance metadata"));
    assert!(stdout.contains("04096acfdf56605a9073e3ae082184ce"));
    assert!(stdout.contains("0c728c8c242d4b792f7b625c3173ae4f"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_export_risc0_artifacts() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_risc0_artifacts");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let receipt_path = temp_dir.join("risc0_receipt.json");

    let proof_raw = std::fs::read_to_string(get_fixture_path("multiplier2/proof.json")).unwrap();
    let original_proof = astrolabe_core::parse_snarkjs_proof(&proof_raw).unwrap();
    let seal_hex = hex::encode(original_proof.encode());

    let image_id_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let journal_hex = "2222222222222222222222222222222222222222222222222222222222222222";

    let receipt_json = format!(
        r#"{{
            "seal": "0x{seal_hex}",
            "image_id": "0x{image_id_hex}",
            "journal": "0x{journal_hex}"
        }}"#
    );
    std::fs::write(&receipt_path, receipt_json).unwrap();

    let output = get_cli_bin()
        .args([
            "export",
            "--source",
            "risc0",
            "--bundle",
            receipt_path.to_str().unwrap(),
            "--risc0-mapping",
            "limb16",
            "--format",
            "acf-hex",
        ])
        .output()
        .expect("Failed to execute export for RISC Zero");

    if !output.status.success() {
        eprintln!("STDOUT: {}", String::from_utf8_lossy(&output.stdout));
        eprintln!("STDERR: {}", String::from_utf8_lossy(&output.stderr));
    }
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(&seal_hex[0..32]));
    // In limb16, length of public inputs is 4 scalars = 128 bytes = 256 hex chars
    assert!(stdout.contains("0000000000000000000000000000000011111111111111111111111111111111"));

    // Also test --risc0-mapping direct (2 scalars = 64 bytes = 128 hex chars)
    let output_direct = get_cli_bin()
        .args([
            "export",
            "--source",
            "risc0",
            "--public",
            receipt_path.to_str().unwrap(),
            "--risc0-mapping",
            "direct",
            "--format",
            "acf-hex",
        ])
        .output()
        .expect("Failed to execute export for RISC Zero direct mode");
    assert!(output_direct.status.success());
    let stdout_direct = String::from_utf8_lossy(&output_direct.stdout);
    assert_eq!(stdout_direct.trim(), format!("{image_id_hex}{journal_hex}"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_profile_human_and_json() {
    let proof_path = get_fixture_path("multiplier2/proof.json");
    let vk_path = get_fixture_path("multiplier2/verification_key.json");
    let pub_path = get_fixture_path("multiplier2/public.json");

    // 1. Human-readable profile
    let output = get_cli_bin()
        .args([
            "profile",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute profile");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Astrolabe Cost Profiler"));
    assert!(stdout.contains("CPU Instructions"));
    assert!(stdout.contains("RAM Memory Bytes"));
    assert!(stdout.contains("Overall Status: ✓ PASSED ALL SOROBAN CONSTRAINTS"));

    // 2. JSON structured profile
    let output_json = get_cli_bin()
        .args([
            "profile",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("Failed to execute profile with --json");

    assert!(output_json.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&output_json.stdout).expect("Failed to parse profile JSON");
    assert_eq!(report["proof_valid"], true);
    assert_eq!(report["n_public_inputs"], 2);
    assert_eq!(report["n_ic_points"], 3);
    assert!(report["cpu_instructions"].as_u64().unwrap() > 0);
    assert!(report["memory_bytes"].as_u64().unwrap() > 0);
    assert_eq!(report["cpu_limit"], 100_000_000);
    assert_eq!(report["memory_limit"], 41_943_040);
}

#[test]
fn test_cli_gen_verifier_templates() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_templates");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let vk_path = get_fixture_path("square/verification_key.json");

    for (template, expected_content) in [
        ("merkle-membership", "MerkleMembershipContract"),
        ("private-vote", "PrivateVoteContract"),
        ("nullifier-claim", "NullifierClaimContract"),
    ] {
        let out_file = temp_dir.join(format!("{template}.rs"));
        let output = get_cli_bin()
            .args([
                "gen-verifier",
                "--vk",
                vk_path.to_str().unwrap(),
                "--template",
                template,
                "--out",
                out_file.to_str().unwrap(),
            ])
            .output()
            .expect("Failed to execute gen-verifier with template");

        assert!(output.status.success());
        assert!(out_file.exists());
        let content = std::fs::read_to_string(&out_file).unwrap();
        assert!(content.contains(expected_content));
    }

    // Verify package generation for a stateful template enables `stored-contract` feature
    let pkg_dir = temp_dir.join("merkle_pkg");
    let pkg_out = get_cli_bin()
        .args([
            "gen-verifier",
            "--vk",
            vk_path.to_str().unwrap(),
            "--template",
            "merkle-membership",
            "--name",
            "MerkleVerifier",
            "--out",
            pkg_dir.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute gen-verifier package with template");
    assert!(pkg_out.status.success());
    let cargo_toml = std::fs::read_to_string(pkg_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml
        .contains(r#"astrolabe-verifier = { version = "1.0.0", features = ["stored-contract"] }"#));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_profile_compare_msm_human_and_json() {
    let proof_path = get_fixture_path("multiplier2/proof.json");
    let vk_path = get_fixture_path("multiplier2/verification_key.json");
    let pub_path = get_fixture_path("multiplier2/public.json");

    let output = get_cli_bin()
        .args([
            "profile",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--compare-msm",
        ])
        .output()
        .expect("Failed to execute profile --compare-msm");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("IC Accumulation Strategy  : g1_msm"));
    assert!(stdout.contains("MSM Strategy Comparison:"));
    assert!(stdout.contains("CPU Savings (MSM)"));

    let output_json = get_cli_bin()
        .args([
            "profile",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--compare-msm",
            "--json",
        ])
        .output()
        .expect("Failed to execute profile --compare-msm --json");
    assert!(output_json.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&output_json.stdout).expect("Failed to parse profile JSON");
    assert_eq!(report["ic_strategy"], "g1_msm");
    assert_eq!(report["g1_msm_used"], true);
    let cmp = &report["msm_comparison"];
    assert_eq!(cmp["recommended_strategy"], "g1_msm");
    assert!(cmp["cpu_delta"].as_i64().unwrap() > 0);
    assert!(
        cmp["msm_cpu_instructions"].as_u64().unwrap()
            < cmp["iterative_cpu_instructions"].as_u64().unwrap()
    );
}

#[test]
fn test_cli_verify_and_profile_noir_bundle() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_noir_verify_profile");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let bundle_path = temp_dir.join("noir_bundle.json");

    let proof_raw = std::fs::read_to_string(get_fixture_path("multiplier2/proof.json")).unwrap();
    let vk_raw =
        std::fs::read_to_string(get_fixture_path("multiplier2/verification_key.json")).unwrap();
    let pub_raw = std::fs::read_to_string(get_fixture_path("multiplier2/public.json")).unwrap();

    let noir_json = format!(
        r#"{{
            "noir_version": "0.33.0",
            "backend": "sunspot-groth16",
            "circuit": "multiplier2",
            "proof": {proof_raw},
            "verification_key": {vk_raw},
            "public_inputs": {pub_raw}
        }}"#
    );
    std::fs::write(&bundle_path, noir_json).unwrap();

    let verify_out = get_cli_bin()
        .args([
            "verify",
            "--toolchain",
            "noir",
            "--bundle",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute verify on Noir bundle");
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("Proof verification SUCCEEDED!"));

    let profile_out = get_cli_bin()
        .args([
            "profile",
            "--source",
            "noir",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("Failed to execute profile on Noir bundle");
    assert!(profile_out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&profile_out.stdout).unwrap();
    assert_eq!(report["proof_valid"], true);
    assert_eq!(report["n_public_inputs"], 2);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_verify_and_profile_zero_public_inputs() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_zero_public_inputs");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let g1_bytes = astrolabe_core::G1::GENERATOR.encode();
    let g2_bytes = astrolabe_core::G2::GENERATOR.encode();

    // Build 0-public-input VK (n_ic = 1, IC[0] = G1)
    let mut vk_raw = Vec::with_capacity(452 + 64);
    vk_raw.extend_from_slice(&g1_bytes);
    vk_raw.extend_from_slice(&g2_bytes);
    vk_raw.extend_from_slice(&g2_bytes);
    vk_raw.extend_from_slice(&g2_bytes);
    vk_raw.extend_from_slice(&1u32.to_be_bytes());
    vk_raw.extend_from_slice(&g1_bytes);

    // Proof with A = 3*G1 = alpha + IC[0] + C, B = G2, C = G1
    let env = soroban_sdk::Env::default();
    let g1 = soroban_sdk::crypto::bn254::Bn254G1Affine::from_array(&env, &g1_bytes);
    let two_g1 = env.crypto().bn254().g1_add(&g1, &g1);
    let three_g1 = env.crypto().bn254().g1_add(&two_g1, &g1);

    let mut proof_raw = [0u8; 256];
    proof_raw[0..64].copy_from_slice(&three_g1.to_array());
    proof_raw[64..192].copy_from_slice(&g2_bytes);
    proof_raw[192..256].copy_from_slice(&g1_bytes);

    let vk_path = temp_dir.join("vk.bin");
    let proof_path = temp_dir.join("proof.bin");
    let pub_path = temp_dir.join("public.json");
    std::fs::write(&vk_path, &vk_raw).unwrap();
    std::fs::write(&proof_path, proof_raw).unwrap();
    std::fs::write(&pub_path, "[]").unwrap();

    let verify_out = get_cli_bin()
        .args([
            "verify",
            "--vk",
            vk_path.to_str().unwrap(),
            "--proof",
            proof_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute verify for 0 public inputs");
    assert!(
        verify_out.status.success(),
        "verify 0-public failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("Proof verification SUCCEEDED!"));

    let profile_out = get_cli_bin()
        .args([
            "profile",
            "--vk",
            vk_path.to_str().unwrap(),
            "--proof",
            proof_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("Failed to execute profile for 0 public inputs");
    assert!(profile_out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&profile_out.stdout).unwrap();
    assert_eq!(report["proof_valid"], true);
    assert_eq!(report["n_public_inputs"], 0);
    assert_eq!(report["ic_strategy"], "iterative");
    assert_eq!(report["g1_msm_used"], false);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_export_validation_and_soroban_args_vk() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_export_validation");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let proof_path = get_fixture_path("multiplier2/proof.json");
    let vk_path = get_fixture_path("multiplier2/verification_key.json");
    let pub_path = get_fixture_path("multiplier2/public.json");
    let wrong_pub_path = get_fixture_path("square/public.json");

    // 1. --out with multiple artifacts fails cleanly
    let out_file = temp_dir.join("out.hex");
    let multi_out = get_cli_bin()
        .args([
            "export",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--out",
            out_file.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to execute export");
    assert!(!multi_out.status.success());
    assert!(String::from_utf8_lossy(&multi_out.stderr).contains("--out-dir"));

    // 2. soroban-args with --vk includes --vk and verify_with_vk
    let soroban_vk = get_cli_bin()
        .args([
            "export",
            "--vk",
            vk_path.to_str().unwrap(),
            "--proof",
            proof_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--format",
            "soroban-args",
        ])
        .output()
        .expect("Failed to execute export soroban-args with vk");
    assert!(soroban_vk.status.success());
    let stdout = String::from_utf8_lossy(&soroban_vk.stdout);
    assert!(stdout.contains("--vk 0c728c8c242d4b792f7b625c3173ae4f"));
    assert!(stdout.contains("verify_with_vk \\"));

    // 3. soroban-args with mismatched vk and public inputs fails with ERR_PUBLIC_INPUT_COUNT
    let mismatch_out = get_cli_bin()
        .args([
            "export",
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            wrong_pub_path.to_str().unwrap(),
            "--format",
            "soroban-args",
        ])
        .output()
        .expect("Failed to execute export soroban-args mismatch");
    assert!(!mismatch_out.status.success());
    assert!(String::from_utf8_lossy(&mismatch_out.stderr).contains("ERR_PUBLIC_INPUT_COUNT"));

    // 4. Rejects invalid canonical JSON (bad acf version / uppercase hex)
    let bad_cjson_path = temp_dir.join("bad_canonical.json");
    std::fs::write(
        &bad_cjson_path,
        r#"{"acf":"0.1","kind":"proof","curve":"bn254","system":"groth16","hex":"AA"}"#,
    )
    .unwrap();
    let bad_cjson_out = get_cli_bin()
        .args(["export", "--proof", bad_cjson_path.to_str().unwrap()])
        .output()
        .expect("Failed to execute export bad canonical json");
    assert!(!bad_cjson_out.status.success());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_gen_verifier_rejects_invalid_ident() {
    let vk_path = get_fixture_path("square/verification_key.json");
    let temp_dir = std::env::temp_dir().join("astrolabe_test_invalid_ident");
    let _ = std::fs::remove_dir_all(&temp_dir);

    for bad_name in ["123-bad", "struct", "_"] {
        let out_file = temp_dir.join("out.rs");
        let output = get_cli_bin()
            .args([
                "gen-verifier",
                "--vk",
                vk_path.to_str().unwrap(),
                "--name",
                bad_name,
                "--out",
                out_file.to_str().unwrap(),
            ])
            .output()
            .expect("Failed to execute gen-verifier");
        assert!(
            !output.status.success(),
            "Expected gen-verifier to reject '{bad_name}'"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Invalid Rust contract identifier")
        );
    }
}

#[test]
fn test_cli_verify_json_output() {
    let proof_path = get_fixture_path("multiplier2/proof.json");
    let vk_path = get_fixture_path("multiplier2/verification_key.json");
    let pub_path = get_fixture_path("multiplier2/public.json");
    let wrong_pub_path = get_fixture_path("square/public.json");

    // 1. Valid proof -> JSON with valid=true
    let ok_out = get_cli_bin()
        .args([
            "verify",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("Failed to execute verify --json");
    assert!(ok_out.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("Failed to parse verify --json stdout");
    assert_eq!(report["valid"], true);
    assert_eq!(report["mode"], "local");
    assert_eq!(report["n_public_inputs"], 2);
    assert_eq!(report["ic_strategy"], "g1_msm");

    // 2. Public input count mismatch -> exit failure + JSON with error_code
    let err_out = get_cli_bin()
        .args([
            "verify",
            "--proof",
            proof_path.to_str().unwrap(),
            "--vk",
            vk_path.to_str().unwrap(),
            "--public",
            wrong_pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("Failed to execute verify --json mismatch");
    assert!(!err_out.status.success());
    let err_report: serde_json::Value =
        serde_json::from_slice(&err_out.stdout).expect("Failed to parse verify --json error");
    assert_eq!(err_report["valid"], false);
    assert_eq!(err_report["error_code"], "ERR_PUBLIC_INPUT_COUNT");
}

#[test]
fn test_cli_gen_verifier_template_package_readme() {
    let vk_path = get_fixture_path("square/verification_key.json");
    let temp_dir = std::env::temp_dir().join("astrolabe_test_gen_template_pkg");
    let _ = std::fs::remove_dir_all(&temp_dir);

    let output = get_cli_bin()
        .args([
            "gen-verifier",
            "--vk",
            vk_path.to_str().unwrap(),
            "--template",
            "merkle-membership",
            "--name",
            "MembershipVerifier",
            "--out",
            temp_dir.to_str().unwrap(),
            "--force",
        ])
        .output()
        .expect("Failed to execute gen-verifier");

    assert!(output.status.success());
    let cargo_toml =
        std::fs::read_to_string(temp_dir.join("Cargo.toml")).expect("Missing Cargo.toml");
    assert!(cargo_toml.contains("stored-contract"));

    let readme = std::fs::read_to_string(temp_dir.join("README.md")).expect("Missing README.md");
    assert!(readme.contains("MerkleMembership"));
    assert!(!readme.contains("Baked mode"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_export_and_verify_gnark_and_sp1() {
    let temp_dir = std::env::temp_dir().join("astrolabe_test_gnark_sp1_cli");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let snark_proof: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(get_fixture_path("multiplier2/proof.json")).unwrap(),
    )
    .unwrap();
    let snark_vk: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(get_fixture_path("multiplier2/verification_key.json")).unwrap(),
    )
    .unwrap();
    let snark_pub: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(get_fixture_path("multiplier2/public.json")).unwrap(),
    )
    .unwrap();

    let g1_obj = |arr: &serde_json::Value| serde_json::json!({ "X": arr[0], "Y": arr[1] });
    let g2_obj = |arr: &serde_json::Value| {
        serde_json::json!({
            "X": { "A0": arr[0][0], "A1": arr[0][1] },
            "Y": { "A0": arr[1][0], "A1": arr[1][1] },
        })
    };

    let gnark_proof_path = temp_dir.join("gnark_proof.json");
    let gnark_vk_path = temp_dir.join("gnark_vk.json");
    let gnark_pub_path = temp_dir.join("gnark_pub.json");

    std::fs::write(
        &gnark_proof_path,
        serde_json::json!({
            "Ar": g1_obj(&snark_proof["pi_a"]),
            "Bs": g2_obj(&snark_proof["pi_b"]),
            "Krs": g1_obj(&snark_proof["pi_c"]),
        })
        .to_string(),
    )
    .unwrap();
    let k_arr: Vec<serde_json::Value> = snark_vk["IC"]
        .as_array()
        .unwrap()
        .iter()
        .map(g1_obj)
        .collect();
    std::fs::write(
        &gnark_vk_path,
        serde_json::json!({
            "G1": { "Alpha": g1_obj(&snark_vk["vk_alpha_1"]), "K": k_arr },
            "G2": {
                "Beta": g2_obj(&snark_vk["vk_beta_2"]),
                "Gamma": g2_obj(&snark_vk["vk_gamma_2"]),
                "Delta": g2_obj(&snark_vk["vk_delta_2"]),
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &gnark_pub_path,
        serde_json::json!({ "Public": snark_pub }).to_string(),
    )
    .unwrap();

    // Verify gnark artifacts locally via Soroban host simulation
    let verify_out = get_cli_bin()
        .args([
            "verify",
            "--toolchain",
            "gnark",
            "--proof",
            gnark_proof_path.to_str().unwrap(),
            "--vk",
            gnark_vk_path.to_str().unwrap(),
            "--public",
            gnark_pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("Failed to execute verify --toolchain gnark");
    assert!(verify_out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(report["valid"], true);

    // Export SP1 receipt bundle
    let proof_raw = std::fs::read_to_string(get_fixture_path("multiplier2/proof.json")).unwrap();
    let proof_bytes = astrolabe_core::encode_proof(
        &astrolabe_core::snarkjs::parse_snarkjs_proof(&proof_raw).unwrap(),
    );
    let sp1_path = temp_dir.join("sp1_receipt.json");
    std::fs::write(
        &sp1_path,
        serde_json::json!({
            "proof_bytes": format!("0x{}", hex::encode(proof_bytes)),
            "vkey": format!("0x{}", hex::encode([0x02u8; 32])),
            "public_values": "0xdeadbeef",
        })
        .to_string(),
    )
    .unwrap();

    let sp1_export = get_cli_bin()
        .args([
            "export",
            "--source",
            "sp1",
            "--bundle",
            sp1_path.to_str().unwrap(),
            "--format",
            "acf-hex",
        ])
        .output()
        .expect("Failed to execute export --source sp1");
    assert!(sp1_export.status.success());
    let sp1_stdout = String::from_utf8_lossy(&sp1_export.stdout);
    assert!(sp1_stdout.contains(&hex::encode(proof_bytes)));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_gen_verifier_phase11_templates() {
    let vk_path = get_fixture_path("square/verification_key.json");
    let temp_dir = std::env::temp_dir().join("astrolabe_test_gen_phase11_templates");
    let _ = std::fs::remove_dir_all(&temp_dir);

    for (template, expected_type, expected_doc) in [
        ("shielded-pool", "ShieldedPoolContract", "ShieldedPool"),
        ("semaphore", "SemaphoreContract", "Semaphore"),
    ] {
        let out_dir = temp_dir.join(template);
        let output = get_cli_bin()
            .args([
                "gen-verifier",
                "--vk",
                vk_path.to_str().unwrap(),
                "--template",
                template,
                "--name",
                "MyVerifier",
                "--out",
                out_dir.to_str().unwrap(),
                "--force",
            ])
            .output()
            .expect("Failed to execute gen-verifier");

        assert!(output.status.success(), "template {template} failed");
        let lib_rs = std::fs::read_to_string(out_dir.join("src/lib.rs")).expect("Missing lib.rs");
        assert!(lib_rs.contains(expected_type));
        let readme = std::fs::read_to_string(out_dir.join("README.md")).expect("Missing README.md");
        assert!(readme.contains(expected_doc));
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}
