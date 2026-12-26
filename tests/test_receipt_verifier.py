#!/usr/bin/env python3
"""Offline conformance & negative-vector tests for `baseguard402_mcp.receipt_verifier`."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from baseguard402_mcp import receipt_verifier

FIXTURES_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "x402-decision-v1-vectors.json"


class ReceiptVerifierConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
        cls.pub_hex = cls.corpus["public_key"]["signer_public_key"]

    def test_all_live_captured_vectors_recompute_deterministically_and_verify_ed25519(self) -> None:
        self.assertEqual(self.pub_hex, receipt_verifier.DEFAULT_SIGNER_PUBLIC_KEY_HEX)
        self.assertGreaterEqual(len(self.corpus["vectors"]), 3)
        for vec in self.corpus["vectors"]:
            with self.subTest(vector=vec["id"]):
                res = receipt_verifier.verify_decision_receipt_offline(
                    vec["decision_receipt"],
                    input_policy=vec["input_policy"],
                    probe_snapshot=vec["probe_snapshot"],
                    expected_public_key_hex=self.pub_hex,
                )
                self.assertTrue(res["valid"], f"Vector {vec['id']} failed: {res['errors']}")
                self.assertEqual(res["decision"], vec["expected_decision"])
                self.assertEqual(res["recomputed_policy_digest"], vec["expected_policy_digest"])
                self.assertEqual(
                    vec["decision_receipt"]["payload"]["reason_codes"],
                    vec["expected_reason_codes"],
                )

    def test_negative_tampered_decision_or_execution_mode_fails_verification(self) -> None:
        base_vec = copy.deepcopy(self.corpus["vectors"][0])

        # 1. Flipping "refused" -> "allowed" breaks payload_digest and Ed25519 signature
        tampered_decision = copy.deepcopy(base_vec["decision_receipt"])
        tampered_decision["payload"]["decision"] = "allowed"
        res1 = receipt_verifier.verify_decision_receipt_offline(
            tampered_decision,
            input_policy=base_vec["input_policy"],
        )
        self.assertFalse(res1["valid"])
        self.assertIn("PAYLOAD_DIGEST_MISMATCH", res1["errors"])
        self.assertIn("INVALID_ED25519_SIGNATURE", res1["errors"])

        # 2. Rewriting execution_mode ("trial_cached_sample" -> "paid_live") and recomputing digest still fails Ed25519
        tampered_mode = copy.deepcopy(base_vec["decision_receipt"])
        tampered_mode["payload"]["execution_mode"] = "paid_live"
        res2 = receipt_verifier.verify_decision_receipt_offline(tampered_mode)
        self.assertFalse(res2["valid"])
        self.assertIn("INVALID_ED25519_SIGNATURE", res2["errors"])

    def test_negative_policy_mismatch_and_signature_bitflip_and_wrong_key_fail(self) -> None:
        allowed_vec = copy.deepcopy(self.corpus["vectors"][1])

        # 3. Supplying a different input_policy fails policy_digest binding even on a valid receipt
        wrong_policy = {"policy_id": "custody-demo-v1", "require_verified_payto": True, "disallow_mutable_payto_custody": True}
        res_pol = receipt_verifier.verify_decision_receipt_offline(
            allowed_vec["decision_receipt"],
            input_policy=wrong_policy,
        )
        self.assertFalse(res_pol["valid"])
        self.assertIn("POLICY_DIGEST_MISMATCH", res_pol["errors"])

        # 4. Single-bit flip in Ed25519 signature fails
        bad_sig_receipt = copy.deepcopy(allowed_vec["decision_receipt"])
        sig_bytes = bytearray.fromhex(bad_sig_receipt["signature"])
        sig_bytes[0] ^= 0x01
        bad_sig_receipt["signature"] = sig_bytes.hex()
        res_sig = receipt_verifier.verify_decision_receipt_offline(bad_sig_receipt)
        self.assertFalse(res_sig["valid"])
        self.assertIn("INVALID_ED25519_SIGNATURE", res_sig["errors"])

        # 5. Wrong expected signer public key fails key pinning
        res_key = receipt_verifier.verify_decision_receipt_offline(
            allowed_vec["decision_receipt"],
            expected_public_key_hex="00" * 32,
        )
        self.assertFalse(res_key["valid"])
        self.assertIn("SIGNER_PUBLIC_KEY_MISMATCH", res_key["errors"])


if __name__ == "__main__":
    unittest.main()
