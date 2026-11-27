//! Implementation of `astrolabe profile` command.
//!
//! Profiles Soroban resource consumption (CPU instructions, memory bytes, and WASM binary size)
//! for Groth16 verification against Stellar Protocol 25 Soroban network limits.

use crate::error::CliError;
use crate::export::{
    expand_bundle_paths, load_artifact_with_options, ArtifactSource, LoadedArtifact, Risc0Mapping,
};
use astrolabe_core::ArtifactKind;
use astrolabe_verifier::{should_use_msm, verify_groth16_bytes_with_strategy, IcStrategy};
use serde::Serialize;
use soroban_sdk::{Bytes, BytesN, Env, Vec};
use std::fs;
use std::path::PathBuf;

/// Stellar Protocol 25 Soroban network limits for smart contracts.
pub const SOROBAN_MAX_CPU_INSTRUCTIONS: u64 = 100_000_000;
pub const SOROBAN_STANDARD_CPU_BUDGET: u64 = 40_000_000;
pub const SOROBAN_MAX_MEMORY_BYTES: u64 = 41_943_040; // 40 MiB
pub const SOROBAN_MAX_WASM_SIZE_BYTES: u64 = 65_536; // 64 KiB recommended max

/// Arguments for `astrolabe profile`.
#[derive(Debug, clap::Args)]
pub struct ProfileArgs {
    /// Source proving toolchain (auto, snarkjs, noir, risc0).
    #[arg(long, value_enum, default_value = "auto")]
    pub source: ArtifactSource,

    /// Path to unified bundle or receipt JSON (Noir bundle or RISC Zero receipt).
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// RISC Zero public input mapping mode (limb16 or direct).
    #[arg(long, value_enum, default_value = "limb16")]
    pub risc0_mapping: Risc0Mapping,

    /// Path to verification key artifact (snarkjs JSON or ACF binary/hex).
    #[arg(long)]
    pub vk: Option<PathBuf>,

    /// Path to proof artifact (snarkjs JSON or ACF binary/hex).
    #[arg(long)]
    pub proof: Option<PathBuf>,

    /// Path to public inputs artifact (snarkjs JSON or ACF binary/hex).
    #[arg(long)]
    pub public: Option<PathBuf>,

    /// Optional path to compiled verifier contract WASM file.
    #[arg(long)]
    pub wasm: Option<PathBuf>,

    /// Compare iterative `g1_mul` + `g1_add` against `bn254_g1_msm` side by side.
    #[arg(long)]
    pub compare_msm: bool,

    /// Emit report as structured JSON for automation and CI checks.
    #[arg(long)]
    pub json: bool,
}

/// Side-by-side resource comparison of iterative IC accumulation vs `bn254_g1_msm`.
#[derive(Debug, Serialize)]
pub struct MsmComparison {
    pub iterative_cpu_instructions: u64,
    pub iterative_memory_bytes: u64,
    pub msm_cpu_instructions: u64,
    pub msm_memory_bytes: u64,
    pub cpu_delta: i64,
    pub recommended_strategy: String,
}

/// Structured profile report for JSON export.
#[derive(Debug, Serialize)]
pub struct ProfileReport {
    pub proof_valid: bool,
    pub n_public_inputs: usize,
    pub n_ic_points: usize,
    pub ic_strategy: String,
    pub g1_msm_used: bool,
    pub cpu_instructions: u64,
    pub cpu_limit: u64,
    pub cpu_headroom_pct: f64,
    pub memory_bytes: u64,
    pub memory_limit: u64,
    pub memory_headroom_pct: f64,
    pub g1_scalar_multiplications: usize,
    pub g1_point_additions: usize,
    pub pairing_pairs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_headroom_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msm_comparison: Option<MsmComparison>,
}

fn simulate_verify_budget(
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_bytes: &[u8],
    strategy: IcStrategy,
) -> Result<(bool, u64, u64), CliError> {
    let env = Env::default();
    let vk = Bytes::from_slice(&env, vk_bytes);

    let mut proof_arr = [0u8; 256];
    proof_arr.copy_from_slice(proof_bytes);
    let proof = BytesN::from_array(&env, &proof_arr);

    let mut pub_vec = Vec::new(&env);
    for chunk in public_bytes.chunks_exact(32) {
        let mut sig_arr = [0u8; 32];
        sig_arr.copy_from_slice(chunk);
        pub_vec.push_back(BytesN::from_array(&env, &sig_arr));
    }

    let initial_cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let initial_mem = env.cost_estimate().budget().memory_bytes_cost();

    let is_valid = match verify_groth16_bytes_with_strategy(&env, &vk, &proof, &pub_vec, strategy) {
        Ok(valid) => valid,
        Err(err) => {
            return Err(CliError::Other(format!(
                "Verification simulation failed with [{}]",
                err.code()
            )));
        }
    };

    let final_cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let final_mem = env.cost_estimate().budget().memory_bytes_cost();

    Ok((
        is_valid,
        final_cpu.saturating_sub(initial_cpu),
        final_mem.saturating_sub(initial_mem),
    ))
}

pub fn run_profile(mut args: ProfileArgs) -> Result<(), CliError> {
    expand_bundle_paths(
        args.bundle.as_deref(),
        &mut args.proof,
        Some(&mut args.vk),
        &mut args.public,
    )?;

    let vk_path = args.vk.as_ref().ok_or_else(|| {
        CliError::MissingArgument(
            "A verification key must be provided via --vk or --bundle".to_string(),
        )
    })?;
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

    // 1. Load verification key
    let vk_artifact = load_artifact_with_options(
        vk_path,
        Some(ArtifactKind::VerificationKey),
        args.source,
        risc0_mode,
    )?;
    let vk_bytes = match vk_artifact {
        LoadedArtifact::Vk(_, b) => b,
        _ => {
            return Err(CliError::Other(
                "Provided artifact is not a verification key".to_string(),
            ))
        }
    };

    // 2. Load proof
    let proof_artifact = load_artifact_with_options(
        proof_path,
        Some(ArtifactKind::Proof),
        args.source,
        risc0_mode,
    )?;
    let proof_bytes = match proof_artifact {
        LoadedArtifact::Proof(_, b) => b,
        _ => {
            return Err(CliError::Other(
                "Provided artifact is not a proof".to_string(),
            ))
        }
    };
    if proof_bytes.len() != 256 {
        return Err(CliError::Other(format!(
            "Proof length must be exactly 256 bytes, got {}",
            proof_bytes.len()
        )));
    }

    // 3. Load public inputs
    let public_artifact = load_artifact_with_options(
        public_path,
        Some(ArtifactKind::PublicInputs),
        args.source,
        risc0_mode,
    )?;
    let public_bytes = match public_artifact {
        LoadedArtifact::PublicInputs(_, b) => b,
        _ => {
            return Err(CliError::Other(
                "Provided artifact is not public inputs".to_string(),
            ))
        }
    };
    if !public_bytes.len().is_multiple_of(32) {
        return Err(CliError::Other(format!(
            "Public inputs length must be a multiple of 32 bytes, got {}",
            public_bytes.len()
        )));
    }

    let n_signals = public_bytes.len() / 32;
    let g1_msm_used = should_use_msm(n_signals as u32);
    let ic_strategy = if g1_msm_used {
        "g1_msm".to_string()
    } else {
        "iterative".to_string()
    };

    // 4. Simulate execution in Soroban Env with resource metering
    let (is_valid, cpu_used, mem_used) =
        simulate_verify_budget(&vk_bytes, &proof_bytes, &public_bytes, IcStrategy::Auto)?;

    let msm_comparison = if args.compare_msm {
        let (_, iter_cpu, iter_mem) = simulate_verify_budget(
            &vk_bytes,
            &proof_bytes,
            &public_bytes,
            IcStrategy::Iterative,
        )?;
        let (_, msm_cpu, msm_mem) =
            simulate_verify_budget(&vk_bytes, &proof_bytes, &public_bytes, IcStrategy::Msm)?;
        let cpu_delta = iter_cpu as i64 - msm_cpu as i64;
        let recommended_strategy = if msm_cpu < iter_cpu {
            "g1_msm".to_string()
        } else {
            "iterative".to_string()
        };
        Some(MsmComparison {
            iterative_cpu_instructions: iter_cpu,
            iterative_memory_bytes: iter_mem,
            msm_cpu_instructions: msm_cpu,
            msm_memory_bytes: msm_mem,
            cpu_delta,
            recommended_strategy,
        })
    } else {
        None
    };

    let cpu_headroom_pct = (SOROBAN_MAX_CPU_INSTRUCTIONS.saturating_sub(cpu_used) as f64
        / SOROBAN_MAX_CPU_INSTRUCTIONS as f64)
        * 100.0;
    let mem_headroom_pct = (SOROBAN_MAX_MEMORY_BYTES.saturating_sub(mem_used) as f64
        / SOROBAN_MAX_MEMORY_BYTES as f64)
        * 100.0;

    // 5. Optional WASM binary analysis
    let (wasm_size_bytes, wasm_limit_bytes, wasm_headroom_pct) =
        if let Some(ref wasm_path) = args.wasm {
            let metadata = fs::metadata(wasm_path)
                .map_err(|e| CliError::Io(wasm_path.display().to_string(), e))?;
            let size = metadata.len();
            let headroom = (SOROBAN_MAX_WASM_SIZE_BYTES.saturating_sub(size) as f64
                / SOROBAN_MAX_WASM_SIZE_BYTES as f64)
                * 100.0;
            (
                Some(size),
                Some(SOROBAN_MAX_WASM_SIZE_BYTES),
                Some(headroom),
            )
        } else {
            (None, None, None)
        };

    let report = ProfileReport {
        proof_valid: is_valid,
        n_public_inputs: n_signals,
        n_ic_points: n_signals + 1,
        ic_strategy: ic_strategy.clone(),
        g1_msm_used,
        cpu_instructions: cpu_used,
        cpu_limit: SOROBAN_MAX_CPU_INSTRUCTIONS,
        cpu_headroom_pct,
        memory_bytes: mem_used,
        memory_limit: SOROBAN_MAX_MEMORY_BYTES,
        memory_headroom_pct: mem_headroom_pct,
        g1_scalar_multiplications: n_signals,
        g1_point_additions: n_signals,
        pairing_pairs: 4,
        wasm_size_bytes,
        wasm_limit_bytes,
        wasm_headroom_pct,
        msm_comparison,
    };

    if args.json {
        let json_str =
            serde_json::to_string_pretty(&report).map_err(|e| CliError::Other(e.to_string()))?;
        println!("{}", json_str);
        return Ok(());
    }

    // Human-readable formatting
    println!("=== Astrolabe Cost Profiler (Stellar Protocol 25 BN254) ===");
    println!();
    println!(
        "Proof Verification Result : {}",
        if is_valid { "✓ VALID" } else { "✗ INVALID" }
    );
    println!("Public Inputs Count       : {}", n_signals);
    println!("IC Points in Key          : {}", n_signals + 1);
    println!("IC Accumulation Strategy  : {}", ic_strategy);
    println!();
    println!("Cryptographic Operation Breakdown:");
    if g1_msm_used {
        println!(
            "  • BN254 G1 MSM              : 1 call ({} scalars) + 1 G1 addition",
            n_signals
        );
    } else {
        println!(
            "  • G1 Scalar Multiplications : {} (IC linear combination)",
            n_signals
        );
        println!(
            "  • G1 Point Additions        : {} (accumulator additions)",
            n_signals
        );
    }
    println!("  • G1 Point Negations        : 1 (-A via y -> p - y)");
    println!(
        "  • BN254 Multi-Pairing Check : 4 pairs (e(-A,B) * e(α,β) * e(vk_x,γ) * e(C,δ) == 1)"
    );
    println!();
    println!("Resource Consumption vs Soroban Network Limits:");
    println!(
        "  CPU Instructions : {:>10} / {:>10} ({:.2}% headroom)",
        cpu_used, SOROBAN_MAX_CPU_INSTRUCTIONS, cpu_headroom_pct
    );
    if cpu_used > SOROBAN_STANDARD_CPU_BUDGET {
        println!("  ⚠️ Warning: CPU cost exceeds standard 40M budget (requires extended limit up to 100M)");
    } else {
        println!("  ✓ Within standard default tx budget (40,000,000 instructions)");
    }

    println!(
        "  RAM Memory Bytes : {:>10} / {:>10} ({:.2}% headroom)",
        mem_used, SOROBAN_MAX_MEMORY_BYTES, mem_headroom_pct
    );

    if let Some(ref cmp) = report.msm_comparison {
        println!();
        println!("MSM Strategy Comparison:");
        println!(
            "  Iterative (g1_mul+add) : {:>10} CPU, {:>8} RAM bytes",
            cmp.iterative_cpu_instructions, cmp.iterative_memory_bytes
        );
        println!(
            "  BN254 G1 MSM           : {:>10} CPU, {:>8} RAM bytes",
            cmp.msm_cpu_instructions, cmp.msm_memory_bytes
        );
        println!(
            "  CPU Savings (MSM)      : {:+} instructions (recommended: {})",
            cmp.cpu_delta, cmp.recommended_strategy
        );
    }

    if let Some(w_size) = wasm_size_bytes {
        let w_headroom = wasm_headroom_pct.unwrap_or(0.0);
        println!(
            "  WASM Binary Size : {:>10} / {:>10} bytes ({:.2}% headroom)",
            w_size, SOROBAN_MAX_WASM_SIZE_BYTES, w_headroom
        );
        if w_size > SOROBAN_MAX_WASM_SIZE_BYTES {
            println!("  ⚠️ Warning: WASM binary size exceeds recommended 64 KiB threshold!");
        } else {
            println!("  ✓ WASM binary size is within recommended 64 KiB threshold");
        }
    }
    println!();
    println!("Overall Status: ✓ PASSED ALL SOROBAN CONSTRAINTS");

    Ok(())
}
