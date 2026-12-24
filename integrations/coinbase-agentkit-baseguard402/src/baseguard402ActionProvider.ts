import { ActionProvider, CreateAction, type Network, type WalletProvider } from "@coinbase/agentkit";
import { z } from "zod";
import {
  AuditBaseTokenSchema,
  CheckDomainIntelSchema,
  FreeTrialPreviewSchema,
  PaymentPolicySchema,
  ScoreBaseWalletSchema,
  VerifyX402PayeeSchema,
} from "./schemas";

export interface BaseGuard402ActionProviderConfig {
  /** BaseGuard402 gateway origin (default: https://x402.baseguard402.xyz) */
  baseUrl?: string;
  /**
   * Optional x402-enabled fetch implementation (e.g. wrapped with `@x402/fetch`
   * so HTTP 402 challenges are automatically settled in Base USDC).
   * When omitted, paid routes return structured 402 payment instructions that
   * AgentKit's built-in `x402ActionProvider` can execute, while `free_trial_preview`
   * works immediately at $0.00 USDC with standard `fetch`.
   */
  fetchFn?: typeof fetch;
  /** Request timeout in milliseconds (default: 15000) */
  timeoutMs?: number;
  /**
   * Optional default operator/human-signed payment policy (e.g. Prokura mandate:
   * allowed_payees, allowed_hosts, max_amount_usdc, require_verified_payto, human_signature)
   * evaluated deterministically and bound into every signed Ed25519 `decision_receipt`.
   */
  defaultPolicy?: z.infer<typeof PaymentPolicySchema>;
}

const DEFAULT_BASE_URL = "https://x402.baseguard402.xyz";

/**
 * BaseGuard402ActionProvider — Pre-payment x402 payee verification, Base ERC-20 honeypot
 * auditing, on-chain wallet reputation, and RDAP/TLS domain phishing defense for Coinbase AgentKit.
 */
export class BaseGuard402ActionProvider extends ActionProvider<WalletProvider> {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly defaultPolicy?: z.infer<typeof PaymentPolicySchema>;

  constructor(config: BaseGuard402ActionProviderConfig = {}) {
    super("baseguard402", []);
    this.baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.fetchImpl = config.fetchFn || globalThis.fetch.bind(globalThis);
    this.timeoutMs = config.timeoutMs ?? 15_000;
    this.defaultPolicy = config.defaultPolicy;
  }

  private async postJson(path: string, payload: Record<string, unknown>): Promise<string> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      const text = await res.text();
      if (res.status === 402) {
        return JSON.stringify(
          {
            status: 402,
            protocol: "x402-v2",
            endpoint: `${this.baseUrl}${path}`,
            hint: "Pass an @x402/fetch wrapper in BaseGuard402ActionProviderConfig.fetchFn, invoke via AgentKit x402ActionProvider, or call baseguard402_free_trial for a $0.00 preview.",
            challenge: safeParseJson(text),
          },
          null,
          2
        );
      }
      return JSON.stringify(safeParseJson(text), null, 2);
    } finally {
      clearTimeout(timer);
    }
  }

  @CreateAction({
    name: "baseguard402_free_trial",
    description:
      "Run a zero-cost ($0.00 USDC, no API key) pre-flight check using any of BaseGuard402's 14 tools (x402_verify, wallet_score, token_audit, domain_intel, kyb_check, url_clean, pdf_clean, nft_alpha, etc.).",
    schema: FreeTrialPreviewSchema,
  })
  async freeTrialPreview(
    _walletProvider: WalletProvider,
    args: z.infer<typeof FreeTrialPreviewSchema>
  ): Promise<string> {
    const effectivePolicy = args.policy ?? this.defaultPolicy;
    return this.postJson("/api/v1/trial", {
      tool: args.tool,
      ...(args.target ? { target: args.target } : {}),
      ...(effectivePolicy ? { policy: effectivePolicy } : {}),
    });
  }

  @CreateAction({
    name: "baseguard402_verify_x402_payee",
    description:
      "Verify an unknown x402 endpoint before paying ($0.002 USDC via x402 v2 on Base): validates HTTP 402 PAYMENT-REQUIRED headers, Base USDC payTo recipient + on-chain bytecode custody (EOA vs EIP-7702 delegation vs EIP-1967/1822/1167 proxy), _x402-payto DNS/site seller proof, evaluates deterministic payment policy rules, and returns a signed RFC 8032 Ed25519 decision_receipt pinning requirement_digest, pay_to_custody, and execution_mode.",
    schema: VerifyX402PayeeSchema,
  })
  async verifyX402Payee(
    _walletProvider: WalletProvider,
    args: z.infer<typeof VerifyX402PayeeSchema>
  ): Promise<string> {
    const effectivePolicy = args.policy ?? this.defaultPolicy;
    return this.postJson("/api/v1/x402-verify", {
      url: args.url,
      method: args.method,
      ...(effectivePolicy ? { policy: effectivePolicy } : {}),
    });
  }

  @CreateAction({
    name: "baseguard402_audit_base_token",
    description:
      "Audit a Base Mainnet (8453) ERC-20 token contract before swapping ($0.005 USDC via x402 v2): deterministic 0-100 safety score, bytecode honeypot selector scan, and Uniswap V3 liquidity depth.",
    schema: AuditBaseTokenSchema,
  })
  async auditBaseToken(
    _walletProvider: WalletProvider,
    args: z.infer<typeof AuditBaseTokenSchema>
  ): Promise<string> {
    return this.postJson("/api/v1/token-audit", {
      token_address: args.tokenAddress,
    });
  }

  @CreateAction({
    name: "baseguard402_score_base_wallet",
    description:
      "Compute a 0-100 on-chain Base Mainnet (8453) reputation & anti-Sybil score for any 0x payee or counterparty wallet ($0.005 USDC via x402 v2): EOA vs. contract bytecode, outbound nonce, and ETH/WETH/USDC balances.",
    schema: ScoreBaseWalletSchema,
  })
  async scoreBaseWallet(
    _walletProvider: WalletProvider,
    args: z.infer<typeof ScoreBaseWalletSchema>
  ): Promise<string> {
    return this.postJson("/api/v1/wallet-score", {
      wallet_address: args.walletAddress,
    });
  }

  @CreateAction({
    name: "baseguard402_check_domain_intel",
    description:
      "Score a seller or target domain (0-100) for phishing risk before an agent interacts or pays ($0.002 USDC via x402 v2): live TLSv1.3 expiry, DNS/MX, SPF/DMARC, and RDAP registration age.",
    schema: CheckDomainIntelSchema,
  })
  async checkDomainIntel(
    _walletProvider: WalletProvider,
    args: z.infer<typeof CheckDomainIntelSchema>
  ): Promise<string> {
    return this.postJson("/api/v1/domain-intel", {
      domain: args.domain,
    });
  }

  supportsNetwork = (network: Network): boolean => {
    return (
      !network?.networkId ||
      network.networkId === "base-mainnet" ||
      network.networkId === "base-sepolia" ||
      network.chainId === "8453"
    );
  };
}

function safeParseJson(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return { raw };
  }
}

export const baseguard402ActionProvider = (config?: BaseGuard402ActionProviderConfig) =>
  new BaseGuard402ActionProvider(config);
