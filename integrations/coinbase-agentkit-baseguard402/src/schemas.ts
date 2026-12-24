import { z } from "zod";

export const PaymentPolicySchema = z
  .object({
    policy_id: z
      .string()
      .max(128)
      .optional()
      .describe("Optional human/operator policy identifier (auto-populated from Prokura VC mandateId when omitted)."),
    mandate_id: z
      .string()
      .max(128)
      .optional()
      .describe("Optional mandate identifier (e.g. Prokura ULID '01M8C99TD64W7PVCKF0X97TESV'; auto-extracted from human_signature.id)."),
    intent_hash: z
      .string()
      .max(160)
      .optional()
      .describe("Optional caller intent hash (e.g. Prokura nachweis/v1 'sha256:...') bound directly into decision_receipt.payload."),
    allowed_payees: z
      .array(z.string())
      .optional()
      .describe("Optional deterministic allowlist of permitted payTo wallet/contract addresses."),
    blocked_payees: z
      .array(z.string())
      .optional()
      .describe("Optional deterministic blocklist of forbidden payTo addresses."),
    allowed_hosts: z
      .array(z.string())
      .optional()
      .describe("Optional allowlist of seller hostnames or '*.domain.tld' wildcards."),
    allowed_networks: z
      .array(z.string())
      .optional()
      .describe("Optional allowlist of CAIP-2 network identifiers (e.g. ['eip155:8453'])."),
    allowed_rails: z
      .array(z.string())
      .optional()
      .describe("Optional payment rail allowlist (e.g. ['x402']); auto-extracted from Prokura VC scope.rails."),
    max_amount_usdc: z
      .number()
      .nonnegative()
      .optional()
      .describe("Optional maximum permitted per-transaction payment amount in USDC (auto-extracted from Prokura VC scope.capPerTx)."),
    four_eyes_above_usdc: z
      .number()
      .nonnegative()
      .optional()
      .describe("Optional 4-eyes step-up threshold in USDC (auto-extracted from Prokura VC scope.fourEyesAbove; escalates unless step_up_approved is true)."),
    step_up_approved: z
      .boolean()
      .optional()
      .describe("Whether a human step-up approval has been granted for amounts above four_eyes_above_usdc."),
    valid_from: z
      .string()
      .optional()
      .describe("Optional ISO-8601 mandate activation timestamp (auto-extracted from W3C VC validFrom)."),
    valid_until: z
      .string()
      .optional()
      .describe("Optional ISO-8601 mandate expiry timestamp (auto-extracted from W3C VC validUntil)."),
    require_verified_payto: z
      .boolean()
      .optional()
      .describe("When true, requires a verified _x402-payto DNS TXT or /.well-known/x402-payto.json seller proof."),
    disallow_mutable_payto_custody: z
      .boolean()
      .optional()
      .describe("When true, refuses mutable on-chain payTo custody (EIP-7702 delegated EOAs or upgradeable EIP-1967/EIP-1822 proxies) unless the delegate/implementation is pinned in allowed_custody_targets."),
    allowed_custody_targets: z
      .array(z.string())
      .optional()
      .describe("Optional deterministic allowlist of permitted on-chain delegate or proxy implementation addresses for payTo chain-of-custody pinning."),
    max_dns_label_distance: z
      .number()
      .int()
      .nonnegative()
      .optional()
      .describe("Optional maximum DNS parent-fallback label distance (0 requires exact host _x402-payto match)."),
    human_signature: z
      .union([z.string(), z.record(z.unknown())])
      .optional()
      .describe("Optional human-signed mandate VC (e.g. Prokura W3C AgentAuthorityCredential with eddsa-rdfc-2022 proof) auto-mapped & bound into policy_digest."),
  })
  .strip();

export const VerifyX402PayeeSchema = z
  .object({
    url: z
      .string()
      .url()
      .describe("Public HTTP(S) x402 endpoint URL to probe before authorizing a wallet payment."),
    method: z
      .enum(["GET", "POST"])
      .default("GET")
      .describe("HTTP method used by the target x402 resource."),
    policy: PaymentPolicySchema.optional().describe(
      "Optional deterministic payment policy evaluated into a signed RFC 8032 Ed25519 decision_receipt."
    ),
  })
  .strip();

export const AuditBaseTokenSchema = z
  .object({
    tokenAddress: z
      .string()
      .regex(/^0x[a-fA-F0-9]{40}$/, "Must be a 40-hex-character Base EVM address")
      .describe("Base Mainnet (eip155:8453) ERC-20 token contract address to audit."),
  })
  .strip();

export const ScoreBaseWalletSchema = z
  .object({
    walletAddress: z
      .string()
      .regex(/^0x[a-fA-F0-9]{40}$/, "Must be a 40-hex-character Base EVM address")
      .describe("Base Mainnet (eip155:8453) 0x address to score for on-chain reputation and anti-Sybil posture."),
  })
  .strip();

export const CheckDomainIntelSchema = z
  .object({
    domain: z
      .string()
      .min(3)
      .describe("Hostname or domain (e.g. 'x402.baseguard402.xyz' or 'base.org') for TLS, DNS, SPF/DMARC & RDAP age checks."),
  })
  .strip();

export const FreeTrialPreviewSchema = z
  .object({
    tool: z
      .enum([
        "x402_verify",
        "domain_intel",
        "wallet_score",
        "token_audit",
        "kyb_check",
        "url_clean",
        "pdf_clean",
        "nft_alpha",
        "nft_valuation",
        "smart_money",
        "prediction_edge",
        "defi_yield_radar",
        "qa_audit",
        "ad_copy",
      ])
      .describe("BaseGuard402 tool to run in zero-cost trial mode ($0.00 USDC, no API key)."),
    target: z
      .string()
      .optional()
      .describe("Optional custom URL, domain, 0x address, or EU VAT ID (omit for instant cached live showcase)."),
    policy: PaymentPolicySchema.optional().describe(
      "Optional deterministic payment policy evaluated into a signed Ed25519 decision_receipt (stamped with execution_mode 'trial_live' or 'trial_cached_sample')."
    ),
  })
  .strip();
