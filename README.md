# BaseGuard402 — x402 v2 Base Mainnet API Suite & MCP Server

[![x402 v2](https://img.shields.io/badge/x402-v2%20Base%20USDC-0052FF)](https://x402.baseguard402.xyz/.well-known/x402.json)
[![Remote MCP](https://img.shields.io/badge/MCP-Remote%20HTTP%20%2B%20stdio-10B981)](https://x402.baseguard402.xyz/mcp)
[![Glama MCP](https://glama.ai/mcp/servers/mirkoleesch-ai/baseguard402-mcp/badge)](https://glama.ai/mcp/servers/@mirkoleesch-ai/baseguard402-mcp)
[![Zero Dependencies](https://img.shields.io/badge/Python-Zero%20Deps-3776AB)](https://github.com/mirkoleesch-ai/baseguard402-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**BaseGuard402** (`https://x402.baseguard402.xyz`) is a live, pay-per-call **x402 v2** microservice suite on **Base Mainnet (`eip155:8453`)** settled in **USDC** via the official Coinbase CDP Facilitator — **no API keys, no signup, no subscriptions**.

### 🔎 Glama MCP Directory & Online Inspector

You can inspect and test **BaseGuard402** on Glama before installing locally:
- **Glama MCP Server Listing:** [https://glama.ai/mcp/servers/@mirkoleesch-ai/baseguard402-mcp](https://glama.ai/mcp/servers/@mirkoleesch-ai/baseguard402-mcp) ([Connector](https://glama.ai/mcp/connectors/xyz.baseguard402.x402/baseguard402)) — browse all 16 tools, input/output schemas, and server quality score.
- **Test Online:** Try the zero-cost `free_trial_preview` and deterministic `x402-decision-v1` Ed25519 receipts directly in [Glama MCP Inspector](https://glama.ai/mcp/inspector).

### ⚡ Zero-Install Remote MCP Server (Streamable HTTP)

Connect any MCP client (Claude, Cursor, Antigravity, x402 agent wallets) directly to all **15 live BaseGuard402 tools** with **zero local install**:

```json
{
  "mcpServers": {
    "baseguard402": {
      "url": "https://x402.baseguard402.xyz/mcp"
    }
  }
}
```

### 💳 6-Line Auto-Pay TypeScript Client (`@x402/fetch`)

```ts
import { wrapFetchWithPayment } from "@x402/fetch";
import { privateKeyToAccount } from "viem/accounts";

const fetchPaid = wrapFetchWithPayment(fetch, privateKeyToAccount(process.env.PRIVATE_KEY as `0x${string}`));
const res = await fetchPaid("https://x402.baseguard402.xyz/api/v1/pdf-clean", {
  method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: "https://arxiv.org/pdf/1706.03762.pdf", max_pages: 5 }),
});
console.log(await res.json());
```

Prefer local **stdio MCP**? This repository also provides a **zero-dependency Python MCP server** (`Python >= 3.10` standard library only).

---

## Live Discovery & Endpoints

- **Base URL:** `https://x402.baseguard402.xyz`
- **Remote Streamable HTTP MCP:** `https://x402.baseguard402.xyz/mcp` (Protocol `2025-06-18`, x402 v2 `PAYMENT-SIGNATURE`)
- **x402 Discovery Manifest:** [`/.well-known/x402`](https://x402.baseguard402.xyz/.well-known/x402) · [`/.well-known/x402.json`](https://x402.baseguard402.xyz/.well-known/x402.json)
- **LLM Guide (`llms.txt`):** [`/llms.txt`](https://x402.baseguard402.xyz/llms.txt)
- **OpenAPI Spec:** [`/openapi.json`](https://x402.baseguard402.xyz/openapi.json)
- **A2A Agent Card:** [`/.well-known/agent-card.json`](https://x402.baseguard402.xyz/.well-known/agent-card.json)
- **Health Check:** [`/health`](https://x402.baseguard402.xyz/health)

| Endpoint | Method | Price (Base USDC) | MCP Tool | What It Does |
| :--- | :---: | :---: | :--- | :--- |
| `/api/v1/domain-intel` | `POST` | **`$0.002`** | `baseguard402_domain_intel` | SSRF-safe domain trust score (`0-100`), live TLS cert expiry, DNS/MX, SPF & DMARC email auth, and RDAP age/registrar phishing check. |
| `/api/v1/url-clean` | `POST` | **`$0.002`** | `baseguard402_url_clean` | Strips HTML, ads, scripts & cookie banners into clean Markdown with token-savings metrics. |
| `/api/v1/x402-verify` | `POST` | **`$0.002`** | `baseguard402_x402_verify` | Verifies any public x402 endpoint before paying (HTTP 402 headers, Base USDC payTo, OpenAPI & discovery). |
| `/api/v1/pdf-clean` | `POST` | **`$0.005`** | `baseguard402_pdf_clean` | SSRF-safe public PDF-to-Markdown & metadata extractor (whitepapers, invoices, docs, up to 4 MB). |
| `/api/v1/token-audit` | `POST` | **`$0.005`** | `baseguard402_token_audit` | Inspects live Base ERC-20 bytecode + Uniswap V3 liquidity for honeypots, mint traps & blacklist selectors (`0-100` risk score). |
| `/api/v1/wallet-score` | `POST` | **`$0.005`** | `baseguard402_wallet_score` | Base Mainnet on-chain wallet reputation & anti-Sybil score (`0-100`, ETH/WETH/USDC balances, nonce, EOA vs. contract). |
| `/api/v1/kyb-check` | `POST` | **`$0.005`** | `baseguard402_kyb_check` | Live EU-VAT (VIES) verification + deterministic FATF/OFAC/EU jurisdiction screening & company legal-form check. |
| `/api/v1/nft-valuation` | `POST` | **`$0.005`** | `baseguard402_nft_valuation` | Deterministic Base NFT fair-minimum valuation & real WETH bid-liquidity depth oracle. |
| `/api/v1/nft-alpha` | `GET` | **`$0.008`** | `baseguard402_nft_alpha` | Live Base NFT arbitrage spreads (OpenSea, Blur, Magic Eden) & undervalued rare-trait listings. |
| `/api/v1/smart-money` | `GET` | **`$0.008`** | `baseguard402_smart_money` | Verified Base 3-wallet smart-money consensus signals. |
| `/api/v1/prediction-edge` | `GET` | **`$0.008`** | `baseguard402_prediction_edge` | Verified Limitless Base prediction-market probability edges. |
| `/api/v1/defi-yield-radar` | `GET` | **`$0.008`** | `baseguard402_defi_yield_radar` | Live Base Aave V3 + Morpho Blue lending/vault APYs & Hyperliquid perpetual funding-rate carry spreads. |
| `/api/v1/deep-research` | `POST` | **`$0.01`** | `baseguard402_deep_research` | Real-time fact-checked technical/DeFi research synthesis with primary source citations. |
| `/api/v1/qa-audit` | `POST` | **`$0.01`** | `baseguard402_qa_audit` | SSRF-safe automated website & JSON-API QA audit (HTTP, TLS, security headers, SEO/a11y, broken links). |
| `/api/v1/ad-copy` | `POST` | **`$0.01`** | `baseguard402_ad_copy` | Compliant launch & advertising copy package (3 A/B ad variants, X/Farcaster thread, Discord & newsletter pitch). |
| `/api/v1/trial` | `POST` | **FREE** | `baseguard402_free_trial` | 0-USDC live trial preview (up to 2 custom targets/day across `domain_intel`, `wallet_score`, `kyb_check`, `x402_verify`, `token_audit`). |
| `/.well-known/x402.json` | `GET` | **FREE** | `baseguard402_discover` | Machine-readable x402 v2 catalog, pricing, and JSON schemas. |

> **Payment Details:** Network `eip155:8453` (Base Mainnet) · Asset `USDC` (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) · Scheme `exact` (EIP-3009) · Facilitator `https://api.cdp.coinbase.com/platform/v2/x402` · 60-minute cache & strict replay protection · Failed requests are never settled.

---

## Quick Start: MCP Server Setup (Claude Desktop / Cursor / Antigravity)

No third-party Python packages required (`Python >= 3.10` standard library only).

```bash
git clone https://github.com/mirkoleesch-ai/baseguard402-mcp.git
cd baseguard402-mcp
pip install -e .
```

Add to your MCP config (`claude_desktop_config.json`, Cursor MCP, or Antigravity MCP):

```json
{
  "mcpServers": {
    "baseguard402": {
      "command": "python3",
      "args": ["-m", "baseguard402_mcp.server"],
      "env": {
        "BASEGUARD402_BASE_URL": "https://x402.baseguard402.xyz"
      }
    }
  }
}
```

Or run directly with `uvx` once installed:
```bash
python3 -m baseguard402_mcp.server --list-tools
```

---

## Direct HTTP / `curl` Usage (x402 v2)

### 1. Probe Any Endpoint for an HTTP 402 Payment Quote (Free)
```bash
curl -i -X POST https://x402.baseguard402.xyz/api/v1/token-audit \
  -H "Content-Type: application/json" \
  -d '{"token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}'
```

The server responds with `HTTP/2 402 Payment Required` plus the `PAYMENT-REQUIRED` header containing the exact Base USDC EIP-3009 payment requirements and Bazaar schema.

### 2. Retry with a Signed `PAYMENT-SIGNATURE` Header
```bash
curl -s -X POST https://x402.baseguard402.xyz/api/v1/token-audit \
  -H "Content-Type: application/json" \
  -H "PAYMENT-SIGNATURE: <base64-x402-v2-payment-payload>" \
  -d '{"token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}'
```

---

## Offline Deterministic Policy & Ed25519 Receipt Verification (`x402-decision-v1`)

Every `/api/v1/x402-verify` (and `$0.00` `/api/v1/trial` `x402_verify`) response emits an offline-verifiable `decision_receipt` (`canonical_scheme: "jcs-rfc8785"`, `signature_scheme: "ed25519-rfc8032"`). Both the Python package (`baseguard402_mcp.receipt_verifier`) and the Coinbase AgentKit TypeScript provider (`integrations/coinbase-agentkit-baseguard402/src/receiptVerifier.ts`) bundle **zero-dependency offline verifiers** and fixed replay vectors (`fixtures/x402-decision-v1-vectors.json`) so third parties can independently recompute `policy -> policy_digest -> decision_receipt.payload -> Ed25519 signature` without trusting the service.

- **Pinned Production Ed25519 Public Key (`/.well-known/x402-decision-key.json`):**
  - Raw 32-byte hex: `b26ba3d2a5c14b6f5cf2ab25e3fe6212f32eb25e0bda946a48182accda7a8374`
  - SPKI DER Base64: `MCowBQYDK2VwAyEAsmuj0qXBS29c8qsl4/5iEvMusl4L2pRqSBgqzNp6g3Q=`
- **Canonical Serialization & Hashing Domain:**
  - `policy_digest = sha256(JCS(NormalizedPaymentPolicy))` (RFC 8785 UTF-16 code-unit key sort, no whitespace, canonical 18-field normalized policy schema).
  - `payload_digest = sha256(JCS(decision_receipt.payload))` over `version` (`"x402-decision-v1"`), `issued_at`, `execution_mode` (`"paid_live" | "trial_live" | "trial_cached_sample" | "offline_eval"`), `url`, `decision` (`"allowed" | "refused" | "escalate"`), `effective_policy_action`, `reason_codes`, `requirement_digest`, `policy_digest`, `policy_id`, `mandate_id`, `intent_hash`, `checked_pay_to`, `pay_to_custody`, `amount_usdc`, and `network`.
  - `signature = Ed25519_Sign(seed, utf8_bytes(JCS(decision_receipt.payload)))` (pure RFC 8032 Ed25519 over the exact UTF-8 JCS bytes).

### One-Command Offline Replay & Negative-Vector Verification

```bash
# Python >= 3.10 (zero third-party dependencies)
python3 -m baseguard402_mcp.receipt_verifier
python3 -m unittest discover -s tests -v

# Node.js >= 22.6 (zero npm install required, uses built-in node:crypto)
node --experimental-strip-types --test integrations/coinbase-agentkit-baseguard402/test/receiptVerifier.test.mjs
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
