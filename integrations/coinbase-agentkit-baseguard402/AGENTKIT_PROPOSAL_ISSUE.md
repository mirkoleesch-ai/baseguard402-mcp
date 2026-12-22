# Proposal: `BaseGuard402ActionProvider` (Pre-Payment x402 Payee Verification, Base Token Audits & Wallet/Domain Risk Scoring)

> **Ready-to-open Issue / PR template for [`coinbase/agentkit`](https://github.com/coinbase/agentkit/issues/new)**

---

### Summary

Proposing a community `BaseGuard402ActionProvider` for `coinbase/agentkit` (TypeScript) that gives AgentKit wallets deterministic pre-flight safety checks on **Base Mainnet (`eip155:8453`)** before signing x402 payments or token swaps — with zero API keys required (`$0.00` free trial mode + `$0.002–$0.005 USDC` x402 v2 pay-per-call).

### Motivation

Autonomous AgentKit wallets interacting with open x402 endpoints and Base tokens face three common failure modes:
1. **Unverified x402 payees / lookalike domains:** Signing an EIP-3009 payment authorization to a freshly registered phishing domain (< 14d RDAP age) or mismatched `payTo` recipient.
2. **Malicious ERC-20 contracts:** Swapping into honeypot bytecode or zero-liquidity pools on Base.
3. **Fresh burner / unverified splitter counterparties:** Sending funds without knowing whether `payTo` is an established EOA or a 0-nonce contract.

### Actions Included (`BaseGuard402ActionProvider`)

| Action | Route | Price (Base USDC) | Purpose |
|---|---|---|---|
| `baseguard402_free_trial` | `POST /api/v1/trial` | **`$0.00` (Free)** | Zero-auth trial preview across all 14 BaseGuard402 tools |
| `baseguard402_verify_x402_payee` | `POST /api/v1/x402-verify` | `$0.002` | Probes HTTP 402 `PAYMENT-REQUIRED`, checks `x402payto1` (`/.well-known/x402-payto.json`), and emits **RFC 8785 JCS** `requirement_hash: { scheme: "jcs-rfc8785", digest }` |
| `baseguard402_check_domain_intel` | `POST /api/v1/domain-intel` | `$0.002` | Deterministic 0–100 trust score via live TLSv1.3, DNS/MX, SPF/DMARC & RDAP domain age |
| `baseguard402_score_base_wallet` | `POST /api/v1/wallet-score` | `$0.005` | Base (8453) 0–100 wallet reputation (`eth_getCode` EOA vs. contract, outbound nonce, ETH/WETH/USDC balances) |
| `baseguard402_audit_base_token` | `POST /api/v1/token-audit` | `$0.005` | Base ERC-20 bytecode honeypot selector scan & Uniswap V3 liquidity check |

### Reference Implementation & Live Endpoints

- **TypeScript `ActionProvider` source:** [`mirkoleesch-ai/baseguard402-mcp/integrations/coinbase-agentkit-baseguard402`](https://github.com/mirkoleesch-ai/baseguard402-mcp/tree/main/integrations/coinbase-agentkit-baseguard402)
- **Discovery & Seller Payout Proof (`x402payto1`):**
  - `https://x402.baseguard402.xyz/.well-known/x402.json`
  - `https://x402.baseguard402.xyz/.well-known/x402-payto.json`
  - `https://x402.baseguard402.xyz/openapi.json`
- **Zero-key smoke test:**
  ```bash
  curl -s -X POST https://x402.baseguard402.xyz/api/v1/trial \
    -H "Content-Type: application/json" \
    -d '{"tool":"x402_verify"}'
  ```

Happy to open a clean PR under `typescript/agentkit/src/action-providers/baseguard402` with unit tests (`jest`) matching AgentKit's provider conventions if maintainers are open to it!
