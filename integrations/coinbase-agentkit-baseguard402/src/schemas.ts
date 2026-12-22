import { z } from "zod";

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
  })
  .strip();
