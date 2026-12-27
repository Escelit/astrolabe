import { describe, expect, it } from "vitest";
import {
  AcfError,
  BLS12_381_INFINITY_FLAG,
  BLS12_381_P,
  BLS12_381_R,
  decodeBls12381Proof,
  decodeBls12381PublicInputs,
  decodeBls12381VerificationKey,
  encodeBls12381Proof,
  isBls12381Infinity,
  validateBls12381Fp,
  validateBls12381Fr,
  validateBls12381G1,
  validateBls12381G2,
} from "../src/index.js";

function bigIntToBytes(val: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let cur = val;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

describe("BLS12-381 codecs and validation (acf/1.1)", () => {
  it("handles 0x40 infinity flag and rejects all-zero", () => {
    const g1Inf = new Uint8Array(96);
    g1Inf[0] = BLS12_381_INFINITY_FLAG;
    expect(isBls12381Infinity(g1Inf)).toBe(true);
    expect(validateBls12381G1(g1Inf)).toEqual(g1Inf);

    const g2Inf = new Uint8Array(192);
    g2Inf[0] = BLS12_381_INFINITY_FLAG;
    expect(isBls12381Infinity(g2Inf)).toBe(true);
    expect(validateBls12381G2(g2Inf)).toEqual(g2Inf);

    expect(() => validateBls12381G1(new Uint8Array(96))).toThrowError(
      new AcfError("ERR_NOT_ON_CURVE"),
    );
    expect(() => validateBls12381G2(new Uint8Array(192))).toThrowError(
      new AcfError("ERR_NOT_ON_CURVE"),
    );
  });

  it("rejects non-canonical moduli, infinity proofs, and n_ic == 0", () => {
    expect(() => validateBls12381Fp(bigIntToBytes(BLS12_381_P, 48))).toThrowError(
      new AcfError("ERR_NON_CANONICAL_FIELD"),
    );
    expect(() => validateBls12381Fr(bigIntToBytes(BLS12_381_R, 32))).toThrowError(
      new AcfError("ERR_NON_CANONICAL_FIELD"),
    );

    const infProof = new Uint8Array(384);
    infProof[0] = BLS12_381_INFINITY_FLAG;
    infProof[96] = BLS12_381_INFINITY_FLAG;
    infProof[288] = BLS12_381_INFINITY_FLAG;
    expect(() => decodeBls12381Proof(infProof)).toThrowError(
      new AcfError("ERR_INVALID_PROOF"),
    );

    const badVk = new Uint8Array(676);
    badVk[0] = BLS12_381_INFINITY_FLAG;
    expect(() => decodeBls12381VerificationKey(badVk)).toThrowError(
      new AcfError("ERR_PUBLIC_INPUT_COUNT"),
    );

    const finG1 = new Uint8Array(96);
    finG1[47] = 1;
    finG1[95] = 2;
    const finG2 = new Uint8Array(192);
    finG2[47] = 1;
    const proofBytes = new Uint8Array(384);
    proofBytes.set(finG1, 0);
    proofBytes.set(finG2, 96);
    proofBytes.set(finG1, 288);
    expect(encodeBls12381Proof(decodeBls12381Proof(proofBytes))).toEqual(
      proofBytes,
    );

    const scalar = new Uint8Array(32);
    scalar[31] = 42;
    expect(decodeBls12381PublicInputs(scalar)).toEqual([scalar]);
  });
});
