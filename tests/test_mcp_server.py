#!/usr/bin/env python3
"""Unit tests for baseguard402_mcp.server."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from baseguard402_mcp import server


class BaseGuard402McpTests(unittest.TestCase):
    def test_initialize_and_tools_list(self) -> None:
        init_res = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(init_res)
        assert init_res is not None
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "baseguard402-mcp")

        list_res = server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_res is not None
        names = [t["name"] for t in list_res["result"]["tools"]]
        self.assertEqual(
            names,
            [
                "baseguard402_discover",
                "baseguard402_free_trial",
                "baseguard402_url_clean",
                "baseguard402_token_audit",
                "baseguard402_nft_alpha",
                "baseguard402_nft_valuation",
                "baseguard402_deep_research",
                "baseguard402_smart_money",
                "baseguard402_prediction_edge",
                "baseguard402_qa_audit",
                "baseguard402_ad_copy",
                "baseguard402_x402_verify",
                "baseguard402_wallet_score",
                "baseguard402_kyb_check",
                "baseguard402_domain_intel",
                "baseguard402_pdf_clean",
                "baseguard402_defi_yield_radar",
            ],
        )

    def test_402_quote_and_paid_retry_pass_through(self) -> None:
        with patch.object(
            server,
            "_http_call",
            return_value=(402, {"payment-required": "eyJ4NDAyVmVyc2lvbiI6Mn0="}, {"status": 402, "x402Version": 2}),
        ) as mock_call:
            res = server.invoke_tool(
                "baseguard402_token_audit",
                {"token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
            )
        self.assertEqual(res["http_status"], 402)
        self.assertTrue(res["x402_payment_required"])
        self.assertIn("payment_required_header", res)
        self.assertTrue(mock_call.called)

        with patch.object(
            server,
            "_http_call",
            return_value=(200, {}, {"network": "base", "count": 2}),
        ) as mock_defi:
            defi_res = server.invoke_tool("baseguard402_defi_yield_radar", {"min_apy_pct": 5.0, "limit": 5})
        self.assertEqual(defi_res["http_status"], 200)
        self.assertIn("/api/v1/defi-yield-radar?min_apy_pct=5.0&limit=5", mock_defi.call_args[0][0])

        with patch.object(
            server,
            "_http_call",
            return_value=(200, {}, {"x402Version": 2, "endpoints": 15}),
        ):
            rpc_reply = server.handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "baseguard402_discover", "arguments": {}},
                }
            )
        assert rpc_reply is not None
        self.assertFalse(rpc_reply["result"]["isError"])
        parsed_text = json.loads(rpc_reply["result"]["content"][0]["text"])
        self.assertEqual(parsed_text["http_status"], 200)

        with patch.object(
            server,
            "_http_call",
            return_value=(200, {}, {"trial_mode": True}),
        ) as mock_trial:
            tr_res = server.invoke_tool("baseguard402_free_trial", {"tool": "domain_intel", "target": "base.org"})
        self.assertEqual(tr_res["http_status"], 200)
        self.assertIn("/api/v1/trial", mock_trial.call_args[0][0])

        with patch.object(
            server,
            "_http_call",
            return_value=(200, {}, {"edges": []}),
        ) as mock_pred:
            pr_res = server.invoke_tool("baseguard402_prediction_edge", {"min_edge_pct": 20.0, "side": "YES", "limit": 8})
        self.assertEqual(pr_res["http_status"], 200)
        self.assertIn("min_edge_pct=20.0", mock_pred.call_args[0][0])
        self.assertIn("side=YES", mock_pred.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
