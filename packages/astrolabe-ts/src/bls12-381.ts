/**
 * BLS12-381 canonical wire constants, validators, and Groth16 codecs
 * (ACF Specification Section 18, `acf/1.1`, `curve = 0x02`).
 *
 * Empirically verified against `soroban-sdk 29.0.1`, `soroban-env-host 29.0.1`,
 * and `ark-bls12-381 0.5.0` (`docs/phase12-bls12-findings.md`).
 */

import { concatBytes } from "./bytes.js";
import { AcfError } from "./errors.js";

export const BLS12_381_CURVE_ID = 0x02;
export const BLS12_381_FP_BYTE_LEN = 48;
export const BLS12_381_FR_BYTE_LEN = 32;
export const BLS12_381_G1_BYTE_LEN = 96;
export const BLS12_381_G2_BYTE_LEN = 192;
export const BLS12_381_PROOF_BYTE_LEN = 384;
export const BLS12_381_VK_HEADER_BYTE_LEN = 676;
export const BLS12_381_INFINITY_FLAG = 0x40;
export const BLS12_381_FLAG_MASK = 0xe0;

export const BLS12_381_P =
  0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
export const BLS12_381_R =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (const b of bytes) {
    acc = (acc << 8n) | BigInt(b);
  }
  return acc;
}

export function isBls12381Infinity(bytes: Uint8Array): boolean {
  if (bytes.length === 0 || bytes[0] !== BLS12_381_INFINITY_FLAG) {
    return false;
  }
  for (let i = 1; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      return false;
    }
  }
  return true;
}

function isAllZero(bytes: Uint8Array): boolean {
  for (const b of bytes) {
    if (b !== 0) return false;
  }
  return true;
}

export function validateBls12381Fp(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== BLS12_381_FP_BYTE_LEN) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  if (bytesToBigIntBE(bytes) >= BLS12_381_P) {
    throw new AcfError("ERR_NON_CANONICAL_FIELD");
  }
  return bytes;
}

export function validateBls12381Fr(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== BLS12_381_FR_BYTE_LEN) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  if (bytesToBigIntBE(bytes) >= BLS12_381_R) {
    throw new AcfError("ERR_NON_CANONICAL_FIELD");
  }
  return bytes;
}

export function validateBls12381G1(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== BLS12_381_G1_BYTE_LEN) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  if (isBls12381Infinity(bytes)) {
    return bytes;
  }
  if (((bytes[0] ?? 0) & BLS12_381_FLAG_MASK) !== 0) {
    throw new AcfError("ERR_NON_CANONICAL_FIELD");
  }
  validateBls12381Fp(bytes.subarray(0, 48));
  validateBls12381Fp(bytes.subarray(48, 96));
  if (isAllZero(bytes)) {
    throw new AcfError("ERR_NOT_ON_CURVE");
  }
  return bytes;
}

export function validateBls12381G2(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== BLS12_381_G2_BYTE_LEN) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  if (isBls12381Infinity(bytes)) {
    return bytes;
  }
  if (((bytes[0] ?? 0) & BLS12_381_FLAG_MASK) !== 0) {
    throw new AcfError("ERR_NON_CANONICAL_FIELD");
  }
  for (const offset of [0, 48, 96, 144]) {
    validateBls12381Fp(bytes.subarray(offset, offset + 48));
  }
  if (isAllZero(bytes)) {
    throw new AcfError("ERR_NOT_ON_CURVE");
  }
  return bytes;
}

export interface Bls12381Proof {
  readonly a: Uint8Array;
  readonly b: Uint8Array;
  readonly c: Uint8Array;
}

export function decodeBls12381Proof(bytes: Uint8Array): Bls12381Proof {
  if (bytes.length !== BLS12_381_PROOF_BYTE_LEN) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  const a = validateBls12381G1(bytes.subarray(0, 96));
  const b = validateBls12381G2(bytes.subarray(96, 288));
  const c = validateBls12381G1(bytes.subarray(288, 384));
  if (
    isBls12381Infinity(a) ||
    isBls12381Infinity(b) ||
    isBls12381Infinity(c)
  ) {
    throw new AcfError("ERR_INVALID_PROOF");
  }
  return { a, b, c };
}

export function encodeBls12381Proof(proof: Bls12381Proof): Uint8Array {
  return concatBytes(proof.a, proof.b, proof.c);
}

export interface Bls12381VerificationKey {
  readonly alphaG1: Uint8Array;
  readonly betaG2: Uint8Array;
  readonly gammaG2: Uint8Array;
  readonly deltaG2: Uint8Array;
  readonly ic: readonly Uint8Array[];
}

export function decodeBls12381VerificationKey(
  bytes: Uint8Array,
): Bls12381VerificationKey {
  if (bytes.length < BLS12_381_VK_HEADER_BYTE_LEN) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const nIc = view.getUint32(672, false);
  if (nIc === 0) {
    throw new AcfError("ERR_PUBLIC_INPUT_COUNT");
  }
  const expectedLen = BLS12_381_VK_HEADER_BYTE_LEN + nIc * BLS12_381_G1_BYTE_LEN;
  if (bytes.length !== expectedLen) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  const alphaG1 = validateBls12381G1(bytes.subarray(0, 96));
  const betaG2 = validateBls12381G2(bytes.subarray(96, 288));
  const gammaG2 = validateBls12381G2(bytes.subarray(288, 480));
  const deltaG2 = validateBls12381G2(bytes.subarray(480, 672));
  const ic: Uint8Array[] = [];
  for (let i = 0; i < nIc; i++) {
    const start = BLS12_381_VK_HEADER_BYTE_LEN + i * BLS12_381_G1_BYTE_LEN;
    ic.push(validateBls12381G1(bytes.subarray(start, start + 96)));
  }
  return { alphaG1, betaG2, gammaG2, deltaG2, ic };
}

export function decodeBls12381PublicInputs(bytes: Uint8Array): Uint8Array[] {
  if (bytes.length % BLS12_381_FR_BYTE_LEN !== 0) {
    throw new AcfError("ERR_BAD_LENGTH");
  }
  const count = bytes.length / BLS12_381_FR_BYTE_LEN;
  const out: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const start = i * BLS12_381_FR_BYTE_LEN;
    out.push(validateBls12381Fr(bytes.subarray(start, start + 32)));
  }
  return out;
}
