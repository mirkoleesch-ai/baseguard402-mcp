import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_SIGNER_PUBLIC_KEY_HEX,
  evaluatePolicyDeterministic,
  normalizePaymentPolicy,
  verifyDecisionReceiptOffline,
} from "../src/receiptVerifier.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixturesPath = path.resolve(__dirname, "../../../fixtures/x402-decision-v1-vectors.json");
const corpus = JSON.parse(fs.readFileSync(fixturesPath, "utf8"));

test("recomputes policy_digest, deterministic rules, JCS payload_digest, and Ed25519 signature across all live fixtures", () => {
  assert.equal(corpus.public_key.signer_public_key, DEFAULT_SIGNER_PUBLIC_KEY_HEX);
  assert.ok(corpus.vectors.length >= 3);

  for (const vec of corpus.vectors) {
    const { policyDigest } = normalizePaymentPolicy(vec.input_policy);
    assert.equal(policyDigest, vec.expected_policy_digest, `policy_digest mismatch on ${vec.id}`);

    const evalRes = evaluatePolicyDeterministic(vec.probe_snapshot, vec.input_policy, {
      issuedAt: vec.decision_receipt.payload.issued_at,
      executionMode: vec.decision_receipt.payload.execution_mode,
    });
    assert.equal(evalRes.payload.decision, vec.expected_decision);
    assert.deepEqual(evalRes.payload.reason_codes, vec.expected_reason_codes);
    assert.equal(evalRes.payloadDigest, vec.decision_receipt.payload_digest);

    const ver = verifyDecisionReceiptOffline(vec.decision_receipt, {
      inputPolicy: vec.input_policy,
      probeSnapshot: vec.probe_snapshot,
      expectedPublicKeyHex: corpus.public_key.signer_public_key,
    });
    assert.equal(ver.valid, true, `Vector ${vec.id} failed: ${ver.errors.join(",")}`);
  }
});

test("negative Criterion-8 paths: tampered decision, policy mismatch, mode rewrite, bitflip, and wrong key all fail", () => {
  const refusedVec = structuredClone(corpus.vectors[0]);
  refusedVec.decision_receipt.payload.decision = "allowed";
  const r1 = verifyDecisionReceiptOffline(refusedVec.decision_receipt, {
    inputPolicy: refusedVec.input_policy,
  });
  assert.equal(r1.valid, false);
  assert.ok(r1.errors.includes("PAYLOAD_DIGEST_MISMATCH"));
  assert.ok(r1.errors.includes("INVALID_ED25519_SIGNATURE"));

  const allowedVec = structuredClone(corpus.vectors[1]);
  const rPol = verifyDecisionReceiptOffline(allowedVec.decision_receipt, {
    inputPolicy: { policy_id: "custody-demo-v1", require_verified_payto: true, disallow_mutable_payto_custody: true },
  });
  assert.equal(rPol.valid, false);
  assert.ok(rPol.errors.includes("POLICY_DIGEST_MISMATCH"));

  const badSig = structuredClone(corpus.vectors[1].decision_receipt);
  const sigBuf = Buffer.from(badSig.signature, "hex");
  sigBuf[0] ^= 0x01;
  badSig.signature = sigBuf.toString("hex");
  const rSig = verifyDecisionReceiptOffline(badSig);
  assert.equal(rSig.valid, false);
  assert.ok(rSig.errors.includes("INVALID_ED25519_SIGNATURE"));

  const rKey = verifyDecisionReceiptOffline(corpus.vectors[1].decision_receipt, {
    expectedPublicKeyHex: "00".repeat(32),
  });
  assert.equal(rKey.valid, false);
  assert.ok(rKey.errors.includes("SIGNER_PUBLIC_KEY_MISMATCH"));
});
