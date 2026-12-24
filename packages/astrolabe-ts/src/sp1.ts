/**
 * Succinct SP1 Groth16 adapter (`acf/1.0`).
 *
 * Parses and converts SP1 Groth16 receipts (`proof_bytes`, `vkey`, `public_values`)
 * into canonical ACF `Proof` and `PublicInputs` objects.
 */

import { hexToBytes } from "./bytes.js";
import { ArtifactKind, Envelope } from "./envelope.js";
import { AcfError } from "./errors.js";
import { decodeFr } from "./field.js";
import { decodeProof, Proof, PublicInputs } from "./groth16.js";
import { sha256 } from "./risc0.js";

export interface Sp1Receipt {
  readonly proof: Proof;
  readonly publicInputs: PublicInputs;
  readonly vkey: Uint8Array;
  readonly committedValuesDigest: Uint8Array;
}

/**
 * Computes `sha256(publicValues) & ((1 << 253) - 1)` matching `SP1VerifierGroth16.hashPublicValues`.
 */
export function hashSp1PublicValues(publicValues: Uint8Array): Uint8Array {
  const digest = sha256(publicValues);
  digest[0] = (digest[0] ?? 0) & 0x1f;
  return digest;
}

/**
 * Maps an SP1 Groth16 proof byte slice (256 bytes raw, or 260 bytes with 4-byte selector)
 * into a canonical `Proof`.
 */
export function mapSp1Proof(proofBytes: Uint8Array): Proof {
  let raw: Uint8Array;
  if (proofBytes.length === 256) {
    raw = proofBytes;
  } else if (proofBytes.length === 260) {
    raw = proofBytes.subarray(4, 260);
  } else {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  return decodeProof(raw);
}

/**
 * Maps SP1 `vkey` (32 bytes, `< r`) and raw `publicValues` into canonical `PublicInputs`.
 */
export function mapSp1PublicInputs(
  vkey: Uint8Array,
  publicValues: Uint8Array,
): PublicInputs {
  if (vkey.length !== 32) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  const digest = hashSp1PublicValues(publicValues);
  return new PublicInputs([decodeFr(vkey), decodeFr(digest)]);
}

function parseVariableBytes(val: unknown): Uint8Array {
  if (typeof val === "string") {
    const clean =
      val.startsWith("0x") || val.startsWith("0X") ? val.slice(2) : val;
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new AcfError("ERR_MALFORMED_INPUT");
    }
    return hexToBytes(clean);
  }
  if (Array.isArray(val)) {
    const out = new Uint8Array(val.length);
    for (let i = 0; i < val.length; i++) {
      const b = val[i];
      if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255) {
        throw new AcfError("ERR_MALFORMED_INPUT");
      }
      out[i] = b;
    }
    return out;
  }
  throw new AcfError("ERR_MALFORMED_INPUT");
}

function parseDigest32(val: unknown): Uint8Array {
  const bytes = parseVariableBytes(val);
  if (bytes.length !== 32) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  return bytes;
}

/**
 * Parses an SP1 Groth16 receipt JSON artifact into an `Sp1Receipt`.
 */
export function parseSp1ReceiptJson(
  input: string | Record<string, unknown>,
): Sp1Receipt {
  let obj: Record<string, unknown>;
  if (typeof input === "string") {
    try {
      const parsed = JSON.parse(input) as unknown;
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new AcfError("ERR_MALFORMED_INPUT");
      }
      obj = parsed as Record<string, unknown>;
    } catch (e) {
      if (e instanceof AcfError) throw e;
      throw new AcfError("ERR_MALFORMED_INPUT");
    }
  } else {
    obj = input;
  }

  const proofVal = obj.proof_bytes ?? obj.proof ?? obj.seal;
  if (proofVal === undefined) {
    throw new AcfError("ERR_MALFORMED_INPUT");
  }
  const proof = mapSp1Proof(parseVariableBytes(proofVal));

  const vkeyVal = obj.vkey ?? obj.vkey_hash;
  if (vkeyVal === undefined) {
    throw new AcfError("ERR_MALFORMED_INPUT");
  }
  const vkey = parseDigest32(vkeyVal);

  const pvVal = obj.public_values ?? obj.publicValues;
  let committedValuesDigest: Uint8Array;
  if (pvVal !== undefined) {
    committedValuesDigest = hashSp1PublicValues(parseVariableBytes(pvVal));
  } else if (obj.committed_values_digest !== undefined) {
    committedValuesDigest = parseDigest32(obj.committed_values_digest);
  } else {
    throw new AcfError("ERR_MALFORMED_INPUT");
  }

  const publicInputs = new PublicInputs([
    decodeFr(vkey),
    decodeFr(committedValuesDigest),
  ]);

  return {
    proof,
    publicInputs,
    vkey,
    committedValuesDigest,
  };
}

export function parseSp1ProofEnvelope(
  input: string | Record<string, unknown>,
): Envelope {
  const receipt = parseSp1ReceiptJson(input);
  return new Envelope({
    kind: ArtifactKind.Proof,
    data: receipt.proof,
  });
}

export function parseSp1PublicInputsEnvelope(
  input: string | Record<string, unknown>,
): Envelope {
  const receipt = parseSp1ReceiptJson(input);
  return new Envelope({
    kind: ArtifactKind.PublicInputs,
    data: receipt.publicInputs,
  });
}
