import {
  AcfError,
  encodeProof,
  encodePublicInputs,
  encodeVerificationKey,
  formatSorobanInvokeArgs,
  parseGnarkProof,
  parseGnarkPublicInputs,
  parseGnarkVerificationKey,
  parseNoirProof,
  parseNoirPublicInputs,
  parseNoirVerificationKey,
  parseSnarkjsProof,
  parseSnarkjsPublicInputs,
  parseSnarkjsVerificationKey,
  parseSp1ReceiptJson,
} from "../../packages/astrolabe-ts/dist/index.js";

const toolchainEl = document.getElementById("toolchain");
const contractIdEl = document.getElementById("contract-id");
const proofEl = document.getElementById("proof-input");
const vkEl = document.getElementById("vk-input");
const publicEl = document.getElementById("public-input");
const loadBtn = document.getElementById("load-example");
const validateBtn = document.getElementById("validate-btn");
const copyBtn = document.getElementById("copy-btn");
const outputSection = document.getElementById("output-section");
const statusEl = document.getElementById("status");
const invokeOut = document.getElementById("invoke-output");
const summaryOut = document.getElementById("summary-output");

let lastCommand = "";

function setStatus(ok, message) {
  outputSection.classList.remove("hidden");
  statusEl.textContent = message;
  statusEl.className = ok ? "status ok" : "status err";
}

loadBtn.addEventListener("click", async () => {
  try {
    const base = "../circom-multiplier/artifacts";
    const [proofRes, vkRes, pubRes] = await Promise.all([
      fetch(`${base}/proof.json`),
      fetch(`${base}/verification_key.json`),
      fetch(`${base}/public.json`),
    ]);
    if (!proofRes.ok || !vkRes.ok || !pubRes.ok) {
      throw new Error("Could not fetch example artifacts (serve from repo root).");
    }
    toolchainEl.value = "snarkjs";
    proofEl.value = await proofRes.text();
    vkEl.value = await vkRes.text();
    publicEl.value = await pubRes.text();
    setStatus(true, "Loaded Circom Multiplier2 example artifacts.");
  } catch (err) {
    setStatus(false, err instanceof Error ? err.message : String(err));
  }
});

validateBtn.addEventListener("click", () => {
  try {
    const toolchain = toolchainEl.value;
    const proofText = proofEl.value.trim();
    const vkText = vkEl.value.trim();
    const pubText = publicEl.value.trim();
    const contractId = contractIdEl.value.trim();

    if (!proofText) {
      throw new Error("Proof / receipt JSON is required.");
    }

    let proof;
    let vk;
    let publicInputs;

    if (toolchain === "snarkjs") {
      proof = parseSnarkjsProof(proofText);
      if (vkText) vk = parseSnarkjsVerificationKey(vkText);
      publicInputs = parseSnarkjsPublicInputs(pubText);
    } else if (toolchain === "gnark") {
      proof = parseGnarkProof(proofText);
      if (vkText) vk = parseGnarkVerificationKey(vkText);
      publicInputs = parseGnarkPublicInputs(pubText);
    } else if (toolchain === "noir") {
      proof = parseNoirProof(proofText);
      if (vkText) vk = parseNoirVerificationKey(vkText);
      publicInputs = parseNoirPublicInputs(pubText || proofText);
    } else if (toolchain === "sp1") {
      const receipt = parseSp1ReceiptJson(proofText);
      proof = receipt.proof;
      publicInputs = receipt.publicInputs;
    } else {
      throw new Error(`Unsupported toolchain: ${toolchain}`);
    }

    const formatted = formatSorobanInvokeArgs({
      proof,
      vk,
      publicInputs,
    });

    const invokeCmd =
      `stellar contract invoke \\\n` +
      `  --id ${contractId || "<CONTRACT_ID>"} \\\n` +
      `  --network testnet \\\n` +
      `  -- verify \\\n` +
      `  --proof ${formatted.proof} \\\n` +
      `  --public-inputs '${JSON.stringify(formatted.publicInputs)}'`;

    lastCommand = invokeCmd;
    copyBtn.disabled = false;
    invokeOut.textContent = invokeCmd;

    const proofBytes = encodeProof(proof);
    const pubBytes = encodePublicInputs(publicInputs);
    const vkBytes = vk ? encodeVerificationKey(vk) : null;

    summaryOut.textContent = JSON.stringify(
      {
        acf: "1.0",
        toolchain,
        proofBytes: proofBytes.length,
        publicInputCount: publicInputs.inputs.length,
        publicInputsBytes: pubBytes.length,
        vkBytes: vkBytes ? vkBytes.length : null,
        nIc: vk ? vk.nIc : null,
      },
      null,
      2,
    );

    setStatus(
      true,
      `Valid ACF proof (${proofBytes.length} bytes, ${publicInputs.inputs.length} public inputs).`,
    );
  } catch (err) {
    copyBtn.disabled = true;
    invokeOut.textContent = "";
    summaryOut.textContent = "";
    if (err instanceof AcfError) {
      setStatus(false, `Validation failed: [${err.code}] ${err.message}`);
    } else {
      setStatus(false, err instanceof Error ? err.message : String(err));
    }
  }
});

copyBtn.addEventListener("click", async () => {
  if (!lastCommand) return;
  try {
    await navigator.clipboard.writeText(lastCommand);
    setStatus(true, "Copied stellar contract invoke command to clipboard.");
  } catch {
    setStatus(false, "Clipboard write failed; copy the command manually.");
  }
});
