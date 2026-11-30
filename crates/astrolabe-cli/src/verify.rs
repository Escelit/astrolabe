//! Implementation of `astrolabe verify` command.

use crate::error::CliError;
use crate::export::{
    expand_bundle_paths, load_artifact_with_options, ArtifactSource, LoadedArtifact, Risc0Mapping,
};
use astrolabe_core::ArtifactKind;
use astrolabe_verifier::{should_use_msm, verify_groth16_bytes};
use serde::Serialize;
use soroban_sdk::{Bytes, BytesN, Env, Vec};
use std::path::PathBuf;
use std::process::Command;

/// Arguments for `astrolabe verify`.
#[derive(Debug, clap::Args)]
pub struct VerifyArgs {
    /// Source proving toolchain (auto, snarkjs, noir, risc0).
    #[arg(long, value_enum, default_value = "auto")]
    pub toolchain: ArtifactSource,

    /// Path to unified bundle or receipt JSON (Noir bundle or RISC Zero receipt).
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// RISC Zero public input mapping mode (limb16 or direct).
    #[arg(long, value_enum, default_value = "limb16")]
    pub risc0_mapping: Risc0Mapping,

    /// Path to proof artifact (snarkjs proof.json or ACF binary/hex).
    #[arg(long)]
    pub proof: Option<PathBuf>,

    /// Path to public inputs artifact (snarkjs public.json or ACF binary/hex).
    #[arg(long)]
    pub public: Option<PathBuf>,

    /// Path to verification key (snarkjs verification_key.json or ACF binary/hex) for local verification.
    #[arg(long)]
    pub vk: Option<PathBuf>,

    /// Deployed contract ID for on-chain verification.
    #[arg(long)]
    pub contract_id: Option<String>,

    /// Network name for on-chain verification (e.g. testnet, futurenet, standalone).
    #[arg(long, default_value = "testnet")]
    pub network: String,

    /// Stellar identity or secret key used as the source account for on-chain invocation.
    #[arg(long)]
    pub source: Option<String>,

    /// Custom Stellar RPC URL.
    #[arg(long)]
    pub rpc_url: Option<String>,

    /// Emit verification result as structured JSON for automation and CI checks.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct VerifyReport {
    valid: bool,
    mode: &'static str,
    n_public_inputs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    ic_strategy: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    contract_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

pub fn run_verify(mut args: VerifyArgs) -> Result<(), CliError> {
    expand_bundle_paths(
        args.bundle.as_deref(),
        &mut args.proof,
        Some(&mut args.vk),
        &mut args.public,
    )?;

    let proof_path = args.proof.as_ref().ok_or_else(|| {
        CliError::MissingArgument(
            "A proof artifact must be provided via --proof or --bundle".to_string(),
        )
    })?;
    let public_path = args.public.as_ref().ok_or_else(|| {
        CliError::MissingArgument(
            "Public inputs must be provided via --public or --bundle".to_string(),
        )
    })?;

    let risc0_mode = args.risc0_mapping.into();

    let proof_artifact = load_artifact_with_options(
        proof_path,
        Some(ArtifactKind::Proof),
        args.toolchain,
        risc0_mode,
    )?;
    let proof_bytes = match proof_artifact {
        LoadedArtifact::Proof(_, b) => b,
        _ => return Err(CliError::Other("Invalid proof artifact".to_string())),
    };
    if proof_bytes.len() != 256 {
        return Err(CliError::Other(format!(
            "Proof length must be exactly 256 bytes, got {}",
            proof_bytes.len()
        )));
    }

    let public_artifact = load_artifact_with_options(
        public_path,
        Some(ArtifactKind::PublicInputs),
        args.toolchain,
        risc0_mode,
    )?;
    let public_bytes = match public_artifact {
        LoadedArtifact::PublicInputs(_, b) => b,
        _ => {
            return Err(CliError::Other(
                "Invalid public inputs artifact".to_string(),
            ))
        }
    };
    if !public_bytes.len().is_multiple_of(32) {
        return Err(CliError::Other(format!(
            "Public inputs length must be a multiple of 32 bytes, got {}",
            public_bytes.len()
        )));
    }

    // Branch 1: On-chain verification
    if let Some(ref contract_id) = args.contract_id {
        return run_onchain_verify(
            contract_id,
            &args.network,
            args.source.as_deref(),
            args.rpc_url.as_deref(),
            &proof_bytes,
            &public_bytes,
            args.json,
        );
    }

    // Branch 2: Local verification via verification key
    if let Some(ref vk_path) = args.vk {
        let vk_artifact = load_artifact_with_options(
            vk_path,
            Some(ArtifactKind::VerificationKey),
            args.toolchain,
            risc0_mode,
        )?;
        let vk_bytes = match vk_artifact {
            LoadedArtifact::Vk(_, b) => b,
            _ => {
                return Err(CliError::Other(
                    "Invalid verification key artifact".to_string(),
                ))
            }
        };
        return run_local_verify(&vk_bytes, &proof_bytes, &public_bytes, args.json);
    }

    Err(CliError::MissingArgument(
        "Either --vk (for local verification) or --contract-id (for on-chain verification) must be provided".to_string(),
    ))
}

fn print_verify_json(report: &VerifyReport) -> Result<(), CliError> {
    let json_str =
        serde_json::to_string_pretty(report).map_err(|e| CliError::Other(e.to_string()))?;
    println!("{}", json_str);
    Ok(())
}

fn run_local_verify(
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_bytes: &[u8],
    json: bool,
) -> Result<(), CliError> {
    if !json {
        println!("=== Astrolabe Local Verifier (Soroban Host Simulation) ===");
    }

    let env = Env::default();
    let vk = Bytes::from_slice(&env, vk_bytes);

    let mut proof_arr = [0u8; 256];
    proof_arr.copy_from_slice(proof_bytes);
    let proof = BytesN::from_array(&env, &proof_arr);

    let mut pub_vec = Vec::new(&env);
    let mut num_signals = 0usize;
    for chunk in public_bytes.chunks_exact(32) {
        let mut sig_arr = [0u8; 32];
        sig_arr.copy_from_slice(chunk);
        pub_vec.push_back(BytesN::from_array(&env, &sig_arr));
        num_signals += 1;
    }

    let ic_strategy = if should_use_msm(num_signals as u32) {
        "g1_msm"
    } else {
        "iterative"
    };

    match verify_groth16_bytes(&env, &vk, &proof, &pub_vec) {
        Ok(true) => {
            if json {
                print_verify_json(&VerifyReport {
                    valid: true,
                    mode: "local",
                    n_public_inputs: num_signals,
                    ic_strategy: Some(ic_strategy),
                    contract_id: None,
                    network: None,
                    error_code: None,
                    message: None,
                })?;
            } else {
                println!("✓ Proof verification SUCCEEDED!");
                println!("  Public inputs count: {}", num_signals);
                println!("  Pairing check: VALID (product in GT is identity)");
            }
            Ok(())
        }
        Ok(false) => {
            if json {
                print_verify_json(&VerifyReport {
                    valid: false,
                    mode: "local",
                    n_public_inputs: num_signals,
                    ic_strategy: Some(ic_strategy),
                    contract_id: None,
                    network: None,
                    error_code: Some("ERR_INVALID_PROOF"),
                    message: Some("Pairing check evaluated to false.".to_string()),
                })?;
            } else {
                println!("✗ Proof verification FAILED!");
                println!("  Pairing check evaluated to false.");
            }
            Err(CliError::Other("Proof pairing check failed".to_string()))
        }
        Err(err) => {
            let reason = match err {
                astrolabe_verifier::VerifierError::BadLength => {
                    "Payload size does not match expected length."
                }
                astrolabe_verifier::VerifierError::NonCanonicalField => {
                    "Point coordinate or public scalar is >= field modulus (p or r)."
                }
                astrolabe_verifier::VerifierError::NotOnCurve => {
                    "Point does not satisfy the BN254 curve equation."
                }
                astrolabe_verifier::VerifierError::NotInSubgroup => {
                    "G2 point is not in the order-r subgroup."
                }
                astrolabe_verifier::VerifierError::PublicInputCount => {
                    "Public inputs count does not match verification key (n_public + 1 != n_ic)."
                }
                astrolabe_verifier::VerifierError::InvalidProof => {
                    "Proof contains degenerate (infinity) point or pairing equation failed."
                }
                _ => "Verification rejected by contract rule.",
            };
            if json {
                print_verify_json(&VerifyReport {
                    valid: false,
                    mode: "local",
                    n_public_inputs: num_signals,
                    ic_strategy: Some(ic_strategy),
                    contract_id: None,
                    network: None,
                    error_code: Some(err.code()),
                    message: Some(reason.to_string()),
                })?;
            } else {
                println!("✗ Proof verification REJECTED with [{}]", err.code());
                println!("  Spec Section 11 code: {}", err.code());
                println!("  Reason: {}", reason);
            }
            Err(CliError::Other(format!(
                "Verification failed with {}",
                err.code()
            )))
        }
    }
}

fn run_onchain_verify(
    contract_id: &str,
    network: &str,
    source: Option<&str>,
    rpc_url: Option<&str>,
    proof_bytes: &[u8],
    public_bytes: &[u8],
    json: bool,
) -> Result<(), CliError> {
    let n_public_inputs = public_bytes.len() / 32;
    if !json {
        println!("=== Astrolabe On-Chain Verifier ===");
        println!("Target contract: {}", contract_id);
        println!("Network: {}", network);
    }

    let proof_hex = hex::encode(proof_bytes);
    let mut pub_signals_json_items = std::vec::Vec::new();
    for chunk in public_bytes.chunks_exact(32) {
        pub_signals_json_items.push(format!("\"{}\"", hex::encode(chunk)));
    }
    let pub_signals_arg = format!("[{}]", pub_signals_json_items.join(", "));

    let mut cmd = Command::new("stellar");
    cmd.arg("contract").arg("invoke");
    cmd.arg("--id").arg(contract_id);
    cmd.arg("--network").arg(network);

    if let Some(src) = source {
        cmd.arg("--source").arg(src);
    } else {
        // Read-only simulation mode
        cmd.arg("--send").arg("false");
    }

    if let Some(rpc) = rpc_url {
        cmd.arg("--rpc-url").arg(rpc);
    }

    cmd.arg("--");
    cmd.arg("verify");
    cmd.arg("--proof").arg(&proof_hex);
    cmd.arg("--public-inputs").arg(&pub_signals_arg);

    if !json {
        println!(
            "Executing: stellar contract invoke --id {} ...",
            contract_id
        );
    }
    let output = cmd.output().map_err(|e| {
        CliError::CommandFailed("stellar contract invoke".to_string(), e.to_string())
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        if json {
            print_verify_json(&VerifyReport {
                valid: false,
                mode: "onchain",
                n_public_inputs,
                ic_strategy: None,
                contract_id: Some(contract_id.to_string()),
                network: Some(network.to_string()),
                error_code: None,
                message: Some(stderr.trim().to_string()),
            })?;
        } else {
            eprintln!("{}", stderr);
        }
        return Err(CliError::CommandFailed(
            "stellar contract invoke".to_string(),
            format!(
                "Exit code {}: {}",
                output.status.code().unwrap_or(-1),
                stderr
            ),
        ));
    }

    if json {
        print_verify_json(&VerifyReport {
            valid: stdout.contains("true"),
            mode: "onchain",
            n_public_inputs,
            ic_strategy: None,
            contract_id: Some(contract_id.to_string()),
            network: Some(network.to_string()),
            error_code: None,
            message: Some(stdout.trim().to_string()),
        })?;
    } else {
        println!("{}", stdout);
        if stdout.contains("true") {
            println!("✓ On-chain proof verification confirmed TRUE!");
        }
    }

    Ok(())
}
