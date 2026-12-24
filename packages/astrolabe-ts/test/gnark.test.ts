import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AcfError,
  ArtifactKind,
  BN254_P,
  BN254_R,
  encodeProof,
  encodePublicInputs,
  encodeVerificationKey,
  parseGnarkProof,
  parseGnarkProofEnvelope,
  parseGnarkPublicInputs,
  parseGnarkPublicInputsEnvelope,
  parseGnarkVerificationKey,
  parseGnarkVerificationKeyEnvelope,
  parseSnarkjsProof,
  parseSnarkjsPublicInputs,
  parseSnarkjsVerificationKey,
} from "../src/index.js";

const fixtureDir = resolve(
  __dirname,
  "../../../spec/fixtures/snarkjs/multiplier2",
);

function buildGnarkFixtures() {
  const snarkProofRaw = readFileSync(resolve(fixtureDir, "proof.json"), "utf8");
  const snarkVkRaw = readFileSync(
    resolve(fixtureDir, "verification_key.json"),
    "utf8",
  );
  const snarkPubRaw = readFileSync(resolve(fixtureDir, "public.json"), "utf8");

  const snarkProof = JSON.parse(snarkProofRaw);
  const snarkVk = JSON.parse(snarkVkRaw);
  const snarkPub = JSON.parse(snarkPubRaw);

  const g1Obj = (arr: string[]) => ({ X: arr[0], Y: arr[1] });
  const g2Obj = (arr: string[][]) => ({
    X: { A0: arr[0]?.[0], A1: arr[0]?.[1] },
    Y: { A0: arr[1]?.[0], A1: arr[1]?.[1] },
  });

  const gnarkProof = {
    Ar: g1Obj(snarkProof.pi_a),
    Bs: g2Obj(snarkProof.pi_b),
    Krs: g1Obj(snarkProof.pi_c),
  };

  const gnarkVk = {
    G1: {
      Alpha: g1Obj(snarkVk.vk_alpha_1),
      K: (snarkVk.IC as string[][]).map(g1Obj),
    },
    G2: {
      Beta: g2Obj(snarkVk.vk_beta_2),
      Gamma: g2Obj(snarkVk.vk_gamma_2),
      Delta: g2Obj(snarkVk.vk_delta_2),
    },
  };

  const gnarkPub = { Public: snarkPub };

  return {
    gnarkProof,
    gnarkVk,
    gnarkPub,
    expectedProofBytes: encodeProof(parseSnarkjsProof(snarkProofRaw)),
    expectedVkBytes: encodeVerificationKey(parseSnarkjsVerificationKey(snarkVkRaw)),
    expectedPubBytes: encodePublicInputs(parseSnarkjsPublicInputs(snarkPubRaw)),
  };
}

describe("gnark BN254 Groth16 adapter", () => {
  it("matches snarkjs byte-for-byte on multiplier2", () => {
    const f = buildGnarkFixtures();
    const proof = parseGnarkProof(JSON.stringify(f.gnarkProof));
    const vk = parseGnarkVerificationKey(JSON.stringify(f.gnarkVk));
    const pub = parseGnarkPublicInputs(JSON.stringify(f.gnarkPub));

    expect(encodeProof(proof)).toEqual(f.expectedProofBytes);
    expect(encodeVerificationKey(vk)).toEqual(f.expectedVkBytes);
    expect(encodePublicInputs(pub)).toEqual(f.expectedPubBytes);
    expect(() => vk.validatePublicInputs(pub)).not.toThrow();

    expect(parseGnarkProofEnvelope(f.gnarkProof).kind).toBe(ArtifactKind.Proof);
    expect(parseGnarkVerificationKeyEnvelope(f.gnarkVk).kind).toBe(
      ArtifactKind.VerificationKey,
    );
    expect(parseGnarkPublicInputsEnvelope(f.gnarkPub).kind).toBe(
      ArtifactKind.PublicInputs,
    );
  });

  it("rejects infinity, non-canonical fields, and empty K", () => {
    const f = buildGnarkFixtures();
    const infProof = { ...f.gnarkProof, Ar: { X: "0", Y: "0" } };
    expect(() => parseGnarkProof(infProof)).toThrowError(
      new AcfError("ERR_INVALID_PROOF"),
    );

    const badFp = { ...f.gnarkProof, Ar: { X: BN254_P.toString(), Y: "2" } };
    expect(() => parseGnarkProof(badFp)).toThrowError(
      new AcfError("ERR_NON_CANONICAL_FIELD"),
    );

    expect(() => parseGnarkPublicInputs([BN254_R.toString()])).toThrowError(
      new AcfError("ERR_NON_CANONICAL_FIELD"),
    );

    const emptyK = {
      ...f.gnarkVk,
      G1: { ...f.gnarkVk.G1, K: [] },
    };
    expect(() => parseGnarkVerificationKey(emptyK)).toThrowError(
      new AcfError("ERR_PUBLIC_INPUT_COUNT"),
    );
  });
});
