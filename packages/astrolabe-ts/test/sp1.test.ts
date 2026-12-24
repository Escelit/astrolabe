import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AcfError,
  ArtifactKind,
  bytesToHex,
  encodeProof,
  hashSp1PublicValues,
  mapSp1Proof,
  mapSp1PublicInputs,
  parseSnarkjsProof,
  parseSp1ProofEnvelope,
  parseSp1PublicInputsEnvelope,
  parseSp1ReceiptJson,
} from "../src/index.js";

const proofRaw = readFileSync(
  resolve(__dirname, "../../../spec/fixtures/snarkjs/multiplier2/proof.json"),
  "utf8",
);
const validProofBytes = encodeProof(parseSnarkjsProof(proofRaw));

describe("SP1 Groth16 adapter", () => {
  it("parses 260-byte prefixed proof, vkey, and hashes public_values", () => {
    const prefixed = new Uint8Array(260);
    prefixed.set([0xaa, 0xbb, 0xcc, 0xdd], 0);
    prefixed.set(validProofBytes, 4);

    const vkey = new Uint8Array(32).fill(0x01);
    const pv = new TextEncoder().encode("hello sp1");
    const expectedDigest = hashSp1PublicValues(pv);
    expect((expectedDigest[0] ?? 0xff) & 0xe0).toBe(0);

    const receiptJson = JSON.stringify({
      proof_bytes: `0x${bytesToHex(prefixed)}`,
      vkey: `0x${bytesToHex(vkey)}`,
      public_values: `0x${bytesToHex(pv)}`,
    });

    const receipt = parseSp1ReceiptJson(receiptJson);
    expect(encodeProof(receipt.proof)).toEqual(validProofBytes);
    expect(receipt.vkey).toEqual(vkey);
    expect(receipt.committedValuesDigest).toEqual(expectedDigest);
    expect(receipt.publicInputs.inputs.length).toBe(2);

    const directPi = mapSp1PublicInputs(vkey, pv);
    expect(directPi.inputs).toEqual(receipt.publicInputs.inputs);

    expect(parseSp1ProofEnvelope(receiptJson).kind).toBe(ArtifactKind.Proof);
    expect(parseSp1PublicInputsEnvelope(receiptJson).kind).toBe(
      ArtifactKind.PublicInputs,
    );
  });

  it("rejects invalid lengths, infinity proofs, and missing fields", () => {
    expect(() => mapSp1Proof(new Uint8Array(255))).toThrowError(
      new AcfError("ERR_BAD_LENGTH"),
    );
    expect(() => mapSp1Proof(new Uint8Array(256))).toThrowError(
      new AcfError("ERR_INVALID_PROOF"),
    );
    expect(() =>
      parseSp1ReceiptJson({
        proof_bytes: `0x${bytesToHex(validProofBytes)}`,
        vkey: `0x${bytesToHex(new Uint8Array(32).fill(1))}`,
      }),
    ).toThrowError(new AcfError("ERR_MALFORMED_INPUT"));
  });
});
