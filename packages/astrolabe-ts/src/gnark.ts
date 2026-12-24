/**
 * gnark BN254 Groth16 adapter (`acf/1.0`).
 *
 * Parses and converts `gnark` BN254 Groth16 JSON artifacts (`Ar`, `Bs`, `Krs` proofs;
 * `G1.Alpha`, `G2.Beta`, `G2.Gamma`, `G2.Delta`, `G1.K` verification keys; public inputs)
 * into canonical ACF types (`Proof`, `VerificationKey`, `PublicInputs`).
 */

import { G1, G2 } from "./curve.js";
import { ArtifactKind, Envelope } from "./envelope.js";
import { AcfError } from "./errors.js";
import type { Fp2 } from "./field.js";
import { Proof, PublicInputs, VerificationKey } from "./groth16.js";
import { parseNumFp, parseNumFr } from "./snarkjs.js";

function parseJsonObject(input: string | unknown): unknown {
  if (typeof input === "string") {
    try {
      return JSON.parse(input);
    } catch {
      throw new AcfError("ERR_MALFORMED_INPUT");
    }
  }
  return input;
}

function asRecord(val: unknown): Record<string, unknown> {
  if (typeof val !== "object" || val === null || Array.isArray(val)) {
    throw new AcfError("ERR_MALFORMED_INPUT");
  }
  return val as Record<string, unknown>;
}

function getField(
  obj: Record<string, unknown>,
  primary: string,
  fallback?: string,
): unknown {
  if (primary in obj) {
    return obj[primary];
  }
  if (fallback !== undefined && fallback in obj) {
    return obj[fallback];
  }
  throw new AcfError("ERR_MALFORMED_INPUT");
}

function parseGnarkFp(val: unknown): bigint {
  if (typeof val === "string") {
    return parseNumFp(val);
  }
  if (typeof val === "number" && Number.isInteger(val) && val >= 0) {
    return parseNumFp(String(val));
  }
  throw new AcfError("ERR_MALFORMED_INPUT");
}

function parseGnarkFr(val: unknown): bigint {
  if (typeof val === "string") {
    return parseNumFr(val);
  }
  if (typeof val === "number" && Number.isInteger(val) && val >= 0) {
    return parseNumFr(String(val));
  }
  throw new AcfError("ERR_MALFORMED_INPUT");
}

function parseGnarkG1(val: unknown): G1 {
  const obj = asRecord(val);
  const x = parseGnarkFp(getField(obj, "X", "x"));
  const y = parseGnarkFp(getField(obj, "Y", "y"));
  return G1.fromCoordinates(x, y);
}

function parseGnarkFp2(val: unknown): Fp2 {
  const obj = asRecord(val);
  const c0 = parseGnarkFp(getField(obj, "A0", "a0"));
  const c1 = parseGnarkFp(getField(obj, "A1", "a1"));
  return { c0, c1 };
}

function parseGnarkG2(val: unknown): G2 {
  const obj = asRecord(val);
  const x = parseGnarkFp2(getField(obj, "X", "x"));
  const y = parseGnarkFp2(getField(obj, "Y", "y"));
  return G2.fromCoordinates(x, y);
}

/**
 * Parses and validates a `gnark` BN254 Groth16 proof JSON (`Ar`, `Bs`, `Krs`).
 */
export function parseGnarkProof(input: string | Record<string, unknown>): Proof {
  const obj = asRecord(parseJsonObject(input));
  const a = parseGnarkG1(getField(obj, "Ar", "ar"));
  const b = parseGnarkG2(getField(obj, "Bs", "bs"));
  const c = parseGnarkG1(getField(obj, "Krs", "krs"));

  if (a.isInfinity() || b.isInfinity() || c.isInfinity()) {
    throw new AcfError("ERR_INVALID_PROOF");
  }

  return new Proof(a, b, c);
}

/**
 * Parses and validates a `gnark` BN254 Groth16 verification key JSON.
 */
export function parseGnarkVerificationKey(
  input: string | Record<string, unknown>,
): VerificationKey {
  const obj = asRecord(parseJsonObject(input));

  const g1Obj = "G1" in obj ? asRecord(obj.G1) : obj;
  const g2Obj = "G2" in obj ? asRecord(obj.G2) : obj;

  const alphaG1 = parseGnarkG1(getField(g1Obj, "Alpha", "alpha"));
  const betaG2 = parseGnarkG2(getField(g2Obj, "Beta", "beta"));
  const gammaG2 = parseGnarkG2(getField(g2Obj, "Gamma", "gamma"));
  const deltaG2 = parseGnarkG2(getField(g2Obj, "Delta", "delta"));

  const kRaw = getField(g1Obj, "K", "k");
  if (!Array.isArray(kRaw)) {
    throw new AcfError("ERR_MALFORMED_INPUT");
  }
  if (kRaw.length === 0) {
    throw new AcfError("ERR_PUBLIC_INPUT_COUNT");
  }

  const ic = kRaw.map(parseGnarkG1);
  return new VerificationKey(alphaG1, betaG2, gammaG2, deltaG2, ic);
}

/**
 * Parses and validates `gnark` public inputs JSON.
 */
export function parseGnarkPublicInputs(
  input: string | Record<string, unknown> | unknown[],
): PublicInputs {
  const parsed = parseJsonObject(input);
  let items: unknown;
  if (Array.isArray(parsed)) {
    items = parsed;
  } else {
    const obj = asRecord(parsed);
    if ("Public" in obj) {
      items = obj.Public;
    } else if ("public" in obj) {
      items = obj.public;
    } else if ("public_inputs" in obj) {
      items = obj.public_inputs;
    } else {
      throw new AcfError("ERR_MALFORMED_INPUT");
    }
  }

  if (!Array.isArray(items)) {
    throw new AcfError("ERR_MALFORMED_INPUT");
  }
  return new PublicInputs(items.map(parseGnarkFr));
}

export function parseGnarkProofEnvelope(
  input: string | Record<string, unknown>,
): Envelope {
  return new Envelope({
    kind: ArtifactKind.Proof,
    data: parseGnarkProof(input),
  });
}

export function parseGnarkVerificationKeyEnvelope(
  input: string | Record<string, unknown>,
): Envelope {
  return new Envelope({
    kind: ArtifactKind.VerificationKey,
    data: parseGnarkVerificationKey(input),
  });
}

export function parseGnarkPublicInputsEnvelope(
  input: string | Record<string, unknown> | unknown[],
): Envelope {
  return new Envelope({
    kind: ArtifactKind.PublicInputs,
    data: parseGnarkPublicInputs(input),
  });
}
