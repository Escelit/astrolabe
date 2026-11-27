import { bytesToHex } from "./bytes.js";
import { BN254_P } from "./constants.js";
import { G1 } from "./curve.js";
import { encodeFr } from "./field.js";
import {
  encodeProof,
  encodeVerificationKey,
  type Proof,
  type PublicInputs,
  type VerificationKey,
} from "./groth16.js";

/**
 * Formatted Soroban `stellar contract invoke` arguments for ACF Groth16 artifacts
 * (ACF Specification Sections 4 and 7).
 */
export interface SorobanInvokeArgs {
  readonly proof: string;
  readonly vk?: string;
  readonly publicInputs: readonly string[];
  readonly cliFlags: string;
}

/**
 * Formats a Groth16 proof as a 512-character lowercase hex string for Soroban `BytesN<256>`
 * (ACF Spec Section 4.1 and Section 7).
 */
export function formatSorobanProofArg(proof: Proof): string {
  return bytesToHex(encodeProof(proof));
}

/**
 * Formats a Groth16 verification key as a lowercase hex string for Soroban `Bytes`
 * (ACF Spec Section 4.2 and Section 7).
 */
export function formatSorobanVkArg(vk: VerificationKey): string {
  return bytesToHex(encodeVerificationKey(vk));
}

/**
 * Formats Groth16 public inputs as an array of 64-character lowercase hex strings
 * for Soroban `Vec<BytesN<32>>` (ACF Spec Section 4.3 and Section 7).
 */
export function formatSorobanPublicInputsArg(
  publicInputs: PublicInputs,
): string[] {
  return publicInputs.inputs.map((fr) => bytesToHex(encodeFr(fr)));
}

/**
 * Formats proof, optional verification key, and public inputs into Soroban-ready
 * hex arguments and a `stellar contract invoke` CLI flag string matching
 * `astrolabe export --format soroban-args`.
 *
 * When `vk` is provided, enforces `vk.validatePublicInputs(publicInputs)`
 * (`ERR_PUBLIC_INPUT_COUNT`, ACF Spec Section 9 Rule 5).
 */
export function formatSorobanInvokeArgs(artifacts: {
  proof: Proof;
  vk?: VerificationKey;
  publicInputs: PublicInputs;
}): SorobanInvokeArgs {
  if (artifacts.vk !== undefined) {
    artifacts.vk.validatePublicInputs(artifacts.publicInputs);
  }

  const proofHex = formatSorobanProofArg(artifacts.proof);
  const publicInputsHex = formatSorobanPublicInputsArg(artifacts.publicInputs);
  const publicInputsJson = JSON.stringify(publicInputsHex);

  if (artifacts.vk !== undefined) {
    const vkHex = formatSorobanVkArg(artifacts.vk);
    return {
      proof: proofHex,
      vk: vkHex,
      publicInputs: publicInputsHex,
      cliFlags: `--vk ${vkHex} --proof ${proofHex} --public-inputs '${publicInputsJson}'`,
    };
  }

  return {
    proof: proofHex,
    publicInputs: publicInputsHex,
    cliFlags: `--proof ${proofHex} --public-inputs '${publicInputsJson}'`,
  };
}

/**
 * Computes the elliptic curve negation `-P = (x, p - y)` of a `G1` point
 * (ACF Spec Section 8 Step 3). Returns `P` unchanged when `P` is infinity or `y == 0`.
 */
export function negateG1(point: G1): G1 {
  if (point.coordinates === null) {
    return G1.INFINITY;
  }
  const { x, y } = point.coordinates;
  if (y === 0n) {
    return point;
  }
  return G1.fromCoordinates(x, BN254_P - y);
}
