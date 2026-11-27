import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AcfError,
  BN254_P,
  formatSorobanInvokeArgs,
  formatSorobanProofArg,
  formatSorobanPublicInputsArg,
  formatSorobanVkArg,
  G1,
  negateG1,
  parseSnarkjsProof,
  parseSnarkjsPublicInputs,
  parseSnarkjsVk,
  PublicInputs,
} from "../src/index.js";

function loadMultiplier2Fixture() {
  const base = resolve(
    import.meta.dirname,
    "../../../spec/fixtures/snarkjs/multiplier2",
  );
  const proof = parseSnarkjsProof(
    readFileSync(resolve(base, "proof.json"), "utf8"),
  );
  const vk = parseSnarkjsVk(
    readFileSync(resolve(base, "verification_key.json"), "utf8"),
  );
  const publicInputs = parseSnarkjsPublicInputs(
    readFileSync(resolve(base, "public.json"), "utf8"),
  );
  return { proof, vk, publicInputs };
}

describe("Soroban invoke argument formatters & G1 negation", () => {
  it("formats multiplier2 proof, vk, and public inputs matching CLI soroban-args", () => {
    const { proof, vk, publicInputs } = loadMultiplier2Fixture();

    const proofHex = formatSorobanProofArg(proof);
    expect(proofHex.length).toBe(512);
    expect(proofHex.startsWith("04096acfdf56605a9073e3ae082184ce")).toBe(true);

    const vkHex = formatSorobanVkArg(vk);
    expect(vkHex.length).toBe(1288);
    expect(vkHex.startsWith("0c728c8c242d4b792f7b625c3173ae4f")).toBe(true);

    const pubHexes = formatSorobanPublicInputsArg(publicInputs);
    expect(pubHexes).toEqual([
      "0000000000000000000000000000000000000000000000000000000000000021",
      "0000000000000000000000000000000000000000000000000000000000000003",
    ]);

    const invokeNoVk = formatSorobanInvokeArgs({ proof, publicInputs });
    expect(invokeNoVk.vk).toBeUndefined();
    expect(invokeNoVk.cliFlags).toBe(
      `--proof ${proofHex} --public-inputs '["0000000000000000000000000000000000000000000000000000000000000021","0000000000000000000000000000000000000000000000000000000000000003"]'`,
    );

    const invokeWithVk = formatSorobanInvokeArgs({ proof, vk, publicInputs });
    expect(invokeWithVk.vk).toBe(vkHex);
    expect(invokeWithVk.cliFlags.startsWith(`--vk ${vkHex} --proof `)).toBe(
      true,
    );
  });

  it("throws ERR_PUBLIC_INPUT_COUNT when vk and publicInputs mismatch", () => {
    const { proof, vk } = loadMultiplier2Fixture();
    const emptyInputs = new PublicInputs([]);

    expect(() =>
      formatSorobanInvokeArgs({ proof, vk, publicInputs: emptyInputs }),
    ).toThrowError(AcfError);

    try {
      formatSorobanInvokeArgs({ proof, vk, publicInputs: emptyInputs });
    } catch (err) {
      expect(err).toBeInstanceOf(AcfError);
      expect((err as AcfError).code).toBe("ERR_PUBLIC_INPUT_COUNT");
    }
  });

  it("formats 0 public inputs as an empty array", () => {
    expect(formatSorobanPublicInputsArg(new PublicInputs([]))).toEqual([]);
  });

  it("negates G1 points and handles infinity cleanly", () => {
    const negGen = negateG1(G1.GENERATOR);
    expect(negGen.coordinates).toEqual({ x: 1n, y: BN254_P - 2n });
    expect(negateG1(negGen).coordinates).toEqual(G1.GENERATOR.coordinates);
    expect(negateG1(G1.INFINITY).isInfinity()).toBe(true);
  });
});
