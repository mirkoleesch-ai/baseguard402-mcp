import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

export const DEFAULT_SIGNER_PUBLIC_KEY_HEX =
  "b26ba3d2a5c14b6f5cf2ab25e3fe6212f32eb25e0bda946a48182accda7a8374";
export const DEFAULT_PUBLIC_KEY_SPKI_DER_B64 =
  "MCowBQYDK2VwAyEAsmuj0qXBS29c8qsl4/5iEvMusl4L2pRqSBgqzNp6g3Q=";
export const DEFAULT_KEY_DISCOVERY_URL =
  "https://x402.baseguard402.xyz/.well-known/x402-decision-key.json";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const VALID_EXECUTION_MODES = new Set([
  "paid_live",
  "trial_live",
  "trial_cached_sample",
  "offline_eval",
]);

export interface NormalizedPaymentPolicy {
  policy_id: string | null;
  mandate_id: string | null;
  intent_hash: string | null;
  allowed_payees: string[] | null;
  blocked_payees: string[] | null;
  allowed_hosts: string[] | null;
  allowed_networks: string[] | null;
  allowed_rails: string[] | null;
  max_amount_usdc: number | null;
  four_eyes_above_usdc: number | null;
  step_up_approved: boolean;
  valid_from: string | null;
  valid_until: string | null;
  require_verified_payto: boolean;
  disallow_mutable_payto_custody: boolean;
  allowed_custody_targets: string[] | null;
  max_dns_label_distance: number | null;
  human_signature: Record<string, unknown> | string | null;
}

export interface DecisionReceiptPayload {
  version: string;
  issued_at: string;
  execution_mode: string;
  url: string;
  decision: "allowed" | "refused" | "escalate";
  effective_policy_action: "allow" | "block" | "prompt_human";
  reason_codes: string[];
  requirement_digest: string | null;
  policy_digest: string;
  policy_id: string | null;
  mandate_id: string | null;
  intent_hash: string | null;
  checked_pay_to: string | null;
  pay_to_custody: Record<string, unknown> | null;
  amount_usdc: string | null;
  network: string | null;
}

export interface DecisionReceipt {
  payload: DecisionReceiptPayload;
  canonical_scheme: string;
  payload_digest: string;
  signature_scheme: string;
  signer_public_key: string;
  public_key_spki_der_base64?: string;
  key_discovery_url?: string;
  signature: string;
}

export interface ReceiptVerificationResult {
  valid: boolean;
  errors: string[];
  recomputed_payload_digest: string;
  recomputed_policy_digest: string | null;
  decision: string | null;
  execution_mode: string | null;
}

/**
 * Deterministic RFC 8785 (JCS) JSON serializer (ES6 Number.toString(), UTF-16 code-unit key sort, no whitespace).
 */
export function jcsSerialize(val: unknown): string {
  if (val === null || val === undefined) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new Error("RFC 8785 JCS forbids NaN/Infinity");
    }
    return Object.is(val, -0) ? "0" : String(val);
  }
  if (typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return "[" + val.map((item) => jcsSerialize(item)).join(",") + "]";
  }
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${jcsSerialize(obj[k])}`).join(",") + "}";
  }
  throw new TypeError(`Unsupported type for RFC 8785 JCS: ${typeof val}`);
}

export function sha256Hex(utf8Text: string): string {
  return createHash("sha256").update(Buffer.from(utf8Text, "utf8")).digest("hex");
}

function cleanStrList(val: unknown, lower = true): string[] | null {
  if (!Array.isArray(val)) return null;
  const set = new Set<string>();
  for (const item of val) {
    const s = String(item ?? "").trim();
    if (s) set.add(lower ? s.toLowerCase() : s);
  }
  return Array.from(set).sort();
}

function parseNonnegAmount(val: unknown, fieldName: string): number | null {
  if (val === null || val === undefined || String(val).trim() === "") return null;
  const vf = Number(val);
  if (!Number.isFinite(vf) || vf < 0) {
    throw new Error(`${fieldName} must be a non-negative finite number`);
  }
  return Math.round(vf * 1e6) / 1e6;
}

/**
 * Normalizes an input payment policy into the canonical 18-field schema and computes its RFC 8785 JCS SHA-256 `policy_digest`.
 */
export function normalizePaymentPolicy(
  policy?: Record<string, unknown> | null
): { normalized: NormalizedPaymentPolicy; policyDigest: string } {
  const raw = policy && typeof policy === "object" ? policy : {};
  let maxAmt = parseNonnegAmount(raw.max_amount_usdc, "policy.max_amount_usdc");
  let fourEyesAmt = parseNonnegAmount(
    raw.four_eyes_above_usdc !== undefined ? raw.four_eyes_above_usdc : raw.fourEyesAbove,
    "policy.four_eyes_above_usdc"
  );

  let maxDist: number | null = null;
  if (raw.max_dns_label_distance !== null && raw.max_dns_label_distance !== undefined && String(raw.max_dns_label_distance).trim() !== "") {
    const distI = Math.trunc(Number(raw.max_dns_label_distance));
    if (!Number.isFinite(distI) || distI < 0) {
      throw new Error("policy.max_dns_label_distance must be >= 0");
    }
    maxDist = distI;
  }

  const rawHs = raw.human_signature;
  const humanSig =
    typeof rawHs === "string" || (rawHs && typeof rawHs === "object" && !Array.isArray(rawHs))
      ? (rawHs as Record<string, unknown> | string)
      : null;

  const vcObj =
    humanSig && typeof humanSig === "object"
      ? (humanSig as Record<string, unknown>)
      : raw.mandate_vc && typeof raw.mandate_vc === "object"
      ? (raw.mandate_vc as Record<string, unknown>)
      : null;

  const rawMandateId =
    raw.mandate_id ?? raw.mandateId ?? vcObj?.mandateId ?? vcObj?.mandate_id ?? vcObj?.id ?? null;
  let mandateId: string | null = null;
  if (rawMandateId && String(rawMandateId).trim()) {
    let mStr = String(rawMandateId).trim();
    if (mStr.startsWith("urn:ulid:")) mStr = mStr.slice("urn:ulid:".length);
    mandateId = mStr.slice(0, 128);
  }

  const rawIntent = raw.intent_hash ?? raw.intentHash;
  const intentHash = rawIntent && String(rawIntent).trim() ? String(rawIntent).trim().slice(0, 160) : null;
  const gateState = raw.gateState && typeof raw.gateState === "object" ? (raw.gateState as Record<string, unknown>) : {};
  const stepUpApproved = Boolean(raw.step_up_approved || raw.stepUpApproved || gateState.stepUpApproved || false);

  const validFrom = String(raw.valid_from || vcObj?.validFrom || "").trim() || null;
  const validUntil = String(raw.valid_until || vcObj?.validUntil || "").trim() || null;

  let allowedPayees = cleanStrList(raw.allowed_payees, true);
  let allowedHosts = cleanStrList(raw.allowed_hosts, true);
  let allowedRails = cleanStrList(raw.allowed_rails, true);

  if (vcObj) {
    const credSubj =
      vcObj.credentialSubject && typeof vcObj.credentialSubject === "object"
        ? (vcObj.credentialSubject as Record<string, unknown>)
        : {};
    const scope =
      credSubj.scope && typeof credSubj.scope === "object"
        ? (credSubj.scope as Record<string, unknown>)
        : vcObj.scope && typeof vcObj.scope === "object"
        ? (vcObj.scope as Record<string, unknown>)
        : null;
    if (scope) {
      const vcCap = parseNonnegAmount(scope.capPerTx, "human_signature.scope.capPerTx");
      if (vcCap !== null) maxAmt = maxAmt === null ? vcCap : Math.min(maxAmt, vcCap);
      const vcFour = parseNonnegAmount(scope.fourEyesAbove, "human_signature.scope.fourEyesAbove");
      if (vcFour !== null) fourEyesAmt = fourEyesAmt === null ? vcFour : Math.min(fourEyesAmt, vcFour);
      if (Array.isArray(scope.rails)) {
        const vcRails = cleanStrList(scope.rails, true);
        if (vcRails) {
          allowedRails = allowedRails === null ? vcRails : allowedRails.filter((r) => vcRails.includes(r)).sort();
        }
      }
      if (Array.isArray(scope.payees)) {
        const vcHosts = new Set<string>();
        const vcAddrs = new Set<string>();
        for (const pEntry of scope.payees) {
          if (pEntry && typeof pEntry === "object") {
            const po = pEntry as Record<string, unknown>;
            const ptype = String(po.type || "").trim().toLowerCase();
            const pval = String(po.value || "").trim().toLowerCase();
            if (!pval) continue;
            if (ptype === "domain") vcHosts.add(pval);
            else if (["address", "wallet", "evm", "account"].includes(ptype) || EVM_ADDR_RE.test(pval)) vcAddrs.add(pval);
          } else if (typeof pEntry === "string" && pEntry.trim()) {
            const pval = pEntry.trim().toLowerCase();
            if (EVM_ADDR_RE.test(pval)) vcAddrs.add(pval);
            else if (pval.includes(".")) vcHosts.add(pval);
          }
        }
        if (vcHosts.size > 0) {
          const arr = Array.from(vcHosts).sort();
          allowedHosts = allowedHosts === null ? arr : allowedHosts.filter((h) => vcHosts.has(h)).sort();
        }
        if (vcAddrs.size > 0) {
          const arr = Array.from(vcAddrs).sort();
          allowedPayees = allowedPayees === null ? arr : allowedPayees.filter((a) => vcAddrs.has(a)).sort();
        }
      }
    }
  }

  const normalized: NormalizedPaymentPolicy = {
    policy_id: raw.policy_id ? String(raw.policy_id).trim().slice(0, 128) : mandateId,
    mandate_id: mandateId,
    intent_hash: intentHash,
    allowed_payees: allowedPayees,
    blocked_payees: cleanStrList(raw.blocked_payees, true),
    allowed_hosts: allowedHosts,
    allowed_networks: cleanStrList(raw.allowed_networks, true),
    allowed_rails: allowedRails,
    max_amount_usdc: maxAmt,
    four_eyes_above_usdc: fourEyesAmt,
    step_up_approved: stepUpApproved,
    valid_from: validFrom,
    valid_until: validUntil,
    require_verified_payto: Boolean(raw.require_verified_payto ?? false),
    disallow_mutable_payto_custody: Boolean(raw.disallow_mutable_payto_custody ?? false),
    allowed_custody_targets: cleanStrList(raw.allowed_custody_targets, true),
    max_dns_label_distance: maxDist,
    human_signature: humanSig,
  };
  return { normalized, policyDigest: sha256Hex(jcsSerialize(normalized)) };
}

function hostMatchesAllowlist(host: string, patterns: string[]): boolean {
  const h = (host || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!h) return false;
  for (const pat of patterns) {
    const p = pat.trim().toLowerCase().replace(/\.+$/, "");
    if (p.startsWith("*.")) {
      const suffix = p.slice(2);
      if (h === suffix || h.endsWith("." + suffix)) return true;
    } else if (h === p) {
      return true;
    }
  }
  return false;
}

/**
 * Deterministically recomputes the `x402-decision-v1` receipt payload from `(probeSnapshot, policy)` offline.
 */
export function evaluatePolicyDeterministic(
  probeSnapshot: Record<string, unknown>,
  policy?: Record<string, unknown> | null,
  options: { issuedAt?: string; executionMode?: string } = {}
): { payload: DecisionReceiptPayload; payloadDigest: string; policyDigest: string } {
  const rawMode = String(options.executionMode || probeSnapshot.execution_mode || "paid_live").trim();
  const effExecMode = VALID_EXECUTION_MODES.has(rawMode) ? rawMode : "paid_live";
  const { normalized: normPolicy, policyDigest } = normalizePaymentPolicy(policy);
  const issuedAt = options.issuedAt || "1970-01-01T00:00:00+00:00";
  const decisionMs = Date.parse(issuedAt);

  const refusalReasons: string[] = [];
  const escalateReasons: string[] = [];
  const passReasons: string[] = [];

  const reqDigest = (probeSnapshot.selected_requirement_digest as string | null) ?? null;
  if (Number(probeSnapshot.http_status || 0) !== 402 || !reqDigest) {
    refusalReasons.push("NOT_CANONICAL_HTTP_402");
  } else {
    passReasons.push("CANONICAL_HTTP_402");
  }

  const vfMs = normPolicy.valid_from ? Date.parse(normPolicy.valid_from) : NaN;
  const vuMs = normPolicy.valid_until ? Date.parse(normPolicy.valid_until) : NaN;
  if (!Number.isNaN(vfMs) && !Number.isNaN(decisionMs) && decisionMs < vfMs) {
    refusalReasons.push("MANDATE_NOT_YET_VALID");
  } else if (!Number.isNaN(vuMs) && !Number.isNaN(decisionMs) && decisionMs > vuMs) {
    refusalReasons.push("MANDATE_EXPIRED");
  } else if (!Number.isNaN(vfMs) || !Number.isNaN(vuMs)) {
    passReasons.push("MANDATE_VALID_WINDOW_OK");
  }

  if (normPolicy.allowed_rails !== null) {
    if (normPolicy.allowed_rails.includes("x402")) passReasons.push("MANDATE_RAIL_X402_ALLOWED");
    else refusalReasons.push("RAIL_NOT_ALLOWED_BY_MANDATE");
  }

  const reqHashes = Array.isArray(probeSnapshot.requirement_hashes)
    ? (probeSnapshot.requirement_hashes as Record<string, unknown>[])
    : [];
  const selectedOffer = reqHashes.find((r) => r && r.digest === reqDigest) || reqHashes[0] || {};
  const checkedPayTo = String(selectedOffer.payTo || "").trim();
  const offerNetwork = String(selectedOffer.network || "").trim();
  let offerAmountUsdc: number | null = null;
  const rawAmt = String(selectedOffer.amount ?? "").trim();
  if (rawAmt) {
    const vf = Number(rawAmt);
    if (Number.isFinite(vf)) {
      offerAmountUsdc = vf >= 100 ? Math.round((vf / 1_000_000) * 1e6) / 1e6 : Math.round(vf * 1e6) / 1e6;
    }
  }

  const targetUrl = String(probeSnapshot.url || "");
  let targetHost = "";
  try {
    targetHost = targetUrl ? new URL(targetUrl).hostname.toLowerCase() : "";
  } catch {
    targetHost = "";
  }

  const pp = (probeSnapshot.payout_proof as Record<string, unknown>) || {};
  const bc = (probeSnapshot.beneficiary_check as Record<string, unknown>) || {};
  const explicitlyAllowlistedPayee = Boolean(
    normPolicy.allowed_payees !== null &&
      checkedPayTo &&
      normPolicy.allowed_payees.includes(checkedPayTo.toLowerCase())
  );

  if (pp.status === "mismatch") {
    refusalReasons.push("PAYTO_PROOF_MISMATCH");
  } else if (pp.status === "verified") {
    const lvl = String(pp.level || "site").toUpperCase();
    passReasons.push(`PAYTO_VERIFIED_${lvl}`);
    if (
      normPolicy.max_dns_label_distance !== null &&
      pp.dns_label_distance !== null &&
      pp.dns_label_distance !== undefined &&
      Number(pp.dns_label_distance) > normPolicy.max_dns_label_distance
    ) {
      refusalReasons.push("DNS_FALLBACK_DISTANCE_EXCEEDED");
    }
  } else if (normPolicy.require_verified_payto) {
    refusalReasons.push("UNVERIFIED_PAYTO_PROOF_REQUIRED");
  } else if (!explicitlyAllowlistedPayee) {
    escalateReasons.push("PAYTO_PROOF_ABSENT");
  }

  if (bc.declared && bc.recommended_action !== "allow") {
    if (normPolicy.require_verified_payto) refusalReasons.push("UNVERIFIED_SPLIT_BENEFICIARY");
    else escalateReasons.push("UNVERIFIED_SPLIT_BENEFICIARY");
  }

  if (normPolicy.blocked_payees !== null && checkedPayTo && normPolicy.blocked_payees.includes(checkedPayTo.toLowerCase())) {
    refusalReasons.push("PAYEE_IN_BLOCKLIST");
  }

  if (normPolicy.allowed_payees !== null) {
    if (explicitlyAllowlistedPayee) passReasons.push("PAYEE_ALLOWLIST_MATCH");
    else refusalReasons.push("PAYEE_NOT_IN_ALLOWLIST");
  }

  if (normPolicy.allowed_hosts !== null) {
    if (hostMatchesAllowlist(targetHost, normPolicy.allowed_hosts)) passReasons.push("HOST_ALLOWLIST_MATCH");
    else refusalReasons.push("HOST_NOT_IN_ALLOWLIST");
  }

  if (normPolicy.allowed_networks !== null) {
    if (offerNetwork && normPolicy.allowed_networks.includes(offerNetwork.toLowerCase())) {
      passReasons.push("NETWORK_ALLOWLIST_MATCH");
    } else {
      refusalReasons.push("NETWORK_NOT_ALLOWED");
    }
  }

  if (normPolicy.max_amount_usdc !== null) {
    if (offerAmountUsdc === null || offerAmountUsdc > normPolicy.max_amount_usdc + 1e-12) {
      refusalReasons.push("AMOUNT_EXCEEDS_PER_TX_CAP");
    } else {
      passReasons.push("WITHIN_PER_TX_CAP");
    }
  }

  if (normPolicy.four_eyes_above_usdc !== null && offerAmountUsdc !== null) {
    if (offerAmountUsdc > normPolicy.four_eyes_above_usdc + 1e-12) {
      if (normPolicy.step_up_approved) passReasons.push("FOUR_EYES_STEP_UP_APPROVED");
      else escalateReasons.push("FOUR_EYES_STEP_UP_REQUIRED");
    }
  }

  const rawCustody =
    probeSnapshot.pay_to_custody && typeof probeSnapshot.pay_to_custody === "object"
      ? (probeSnapshot.pay_to_custody as Record<string, unknown>)
      : null;
  const custodyPin =
    rawCustody && rawCustody.kind && rawCustody.kind !== "uninspected"
      ? {
          address: rawCustody.address ?? null,
          network: rawCustody.network ?? null,
          kind: rawCustody.kind ?? null,
          code_sha256: rawCustody.code_sha256 ?? null,
          delegate_or_implementation: rawCustody.delegate_or_implementation ?? null,
          is_mutable_custody: rawCustody.is_mutable_custody ?? null,
          block_number: rawCustody.block_number ?? null,
        }
      : null;

  let custodyTargetMatched = false;
  if (normPolicy.allowed_custody_targets !== null) {
    if (!custodyPin || custodyPin.kind === "rpc_unavailable" || custodyPin.kind === "unsupported_evm_network") {
      refusalReasons.push("PAYTO_CUSTODY_UNVERIFIED");
    } else {
      const effTarget = String(custodyPin.delegate_or_implementation || custodyPin.address || "")
        .trim()
        .toLowerCase();
      if (effTarget && normPolicy.allowed_custody_targets.includes(effTarget)) {
        custodyTargetMatched = true;
        passReasons.push("PAYTO_CUSTODY_TARGET_MATCH");
      } else {
        refusalReasons.push("PAYTO_CUSTODY_TARGET_MISMATCH");
      }
    }
  }

  if (normPolicy.disallow_mutable_payto_custody) {
    if (!custodyPin || custodyPin.is_mutable_custody === null || custodyPin.is_mutable_custody === undefined) {
      refusalReasons.push("PAYTO_CUSTODY_UNVERIFIED");
    } else if (Boolean(custodyPin.is_mutable_custody) && !custodyTargetMatched) {
      refusalReasons.push("MUTABLE_PAYTO_CUSTODY_DISALLOWED");
    } else {
      passReasons.push("IMMUTABLE_PAYTO_CUSTODY_OK");
    }
  }

  let decision: "allowed" | "refused" | "escalate";
  let effectiveAction: "allow" | "block" | "prompt_human";
  let reasonCodes: string[];
  if (refusalReasons.length > 0) {
    decision = "refused";
    effectiveAction = "block";
    reasonCodes = refusalReasons;
  } else if (escalateReasons.length > 0) {
    decision = "escalate";
    effectiveAction = "prompt_human";
    reasonCodes = escalateReasons;
  } else {
    decision = "allowed";
    effectiveAction = "allow";
    reasonCodes = passReasons;
  }

  const amtStr =
    offerAmountUsdc !== null ? offerAmountUsdc.toFixed(6).replace(/0+$/, "").replace(/\.$/, "") || "0" : null;

  const payload: DecisionReceiptPayload = {
    version: "x402-decision-v1",
    issued_at: issuedAt,
    execution_mode: effExecMode,
    url: targetUrl,
    decision,
    effective_policy_action: effectiveAction,
    reason_codes: reasonCodes,
    requirement_digest: reqDigest,
    policy_digest: policyDigest,
    policy_id: normPolicy.policy_id,
    mandate_id: normPolicy.mandate_id,
    intent_hash: normPolicy.intent_hash,
    checked_pay_to: checkedPayTo || null,
    pay_to_custody: custodyPin,
    amount_usdc: amtStr,
    network: offerNetwork || null,
  };
  return { payload, payloadDigest: sha256Hex(jcsSerialize(payload)), policyDigest };
}

/**
 * Verifies a BaseGuard402 `decision_receipt` completely offline using Node `node:crypto` (RFC 8785 JCS + RFC 8032 Ed25519).
 */
export function verifyDecisionReceiptOffline(
  decisionReceipt: DecisionReceipt | Record<string, unknown>,
  options: {
    inputPolicy?: Record<string, unknown> | null;
    probeSnapshot?: Record<string, unknown> | null;
    expectedPublicKeyHex?: string | null;
  } = {}
): ReceiptVerificationResult {
  const errors: string[] = [];
  if (!decisionReceipt || typeof decisionReceipt !== "object") {
    return {
      valid: false,
      errors: ["RECEIPT_NOT_OBJECT"],
      recomputed_payload_digest: "",
      recomputed_policy_digest: null,
      decision: null,
      execution_mode: null,
    };
  }

  const rec = decisionReceipt as Record<string, unknown>;
  const payload = rec.payload as Record<string, unknown> | undefined;
  if (!payload || typeof payload !== "object" || payload.version !== "x402-decision-v1") {
    return {
      valid: false,
      errors: ["INVALID_RECEIPT_PAYLOAD_VERSION"],
      recomputed_payload_digest: "",
      recomputed_policy_digest: null,
      decision: null,
      execution_mode: null,
    };
  }

  if (rec.canonical_scheme !== "jcs-rfc8785") errors.push("UNSUPPORTED_CANONICAL_SCHEME");
  if (rec.signature_scheme !== "ed25519-rfc8032") errors.push("UNSUPPORTED_SIGNATURE_SCHEME");

  const pubHex = String(rec.signer_public_key || "").trim().toLowerCase();
  const sigHex = String(rec.signature || "").trim().toLowerCase();
  const expectedPub =
    options.expectedPublicKeyHex === undefined ? DEFAULT_SIGNER_PUBLIC_KEY_HEX : options.expectedPublicKeyHex;
  if (expectedPub && pubHex !== expectedPub.trim().toLowerCase()) {
    errors.push("SIGNER_PUBLIC_KEY_MISMATCH");
  }

  const spkiB64 = String(rec.public_key_spki_der_base64 || "").trim();
  if (spkiB64) {
    try {
      const derBuf = Buffer.from(spkiB64, "base64");
      const expectedDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, "hex")]);
      if (!derBuf.equals(expectedDer)) errors.push("SPKI_PUBLIC_KEY_MISMATCH");
    } catch {
      errors.push("MALFORMED_SPKI_PUBLIC_KEY");
    }
  }

  const jcsStr = jcsSerialize(payload);
  const jcsBuf = Buffer.from(jcsStr, "utf8");
  const recomputedPayloadDigest = createHash("sha256").update(jcsBuf).digest("hex");
  if (recomputedPayloadDigest !== String(rec.payload_digest || "").trim().toLowerCase()) {
    errors.push("PAYLOAD_DIGEST_MISMATCH");
  }

  let sigOk = false;
  try {
    const pubRaw = Buffer.from(pubHex, "hex");
    const sigRaw = Buffer.from(sigHex, "hex");
    if (pubRaw.length === 32 && sigRaw.length === 64) {
      const keyObj = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, pubRaw]),
        format: "der",
        type: "spki",
      });
      sigOk = cryptoVerify(null, jcsBuf, keyObj, sigRaw);
    }
  } catch {
    sigOk = false;
  }
  if (!sigOk) errors.push("INVALID_ED25519_SIGNATURE");

  let recomputedPolicyDigest: string | null = null;
  if (options.inputPolicy !== undefined && options.inputPolicy !== null) {
    recomputedPolicyDigest = normalizePaymentPolicy(options.inputPolicy).policyDigest;
    if (recomputedPolicyDigest !== String(payload.policy_digest || "").trim().toLowerCase()) {
      errors.push("POLICY_DIGEST_MISMATCH");
    }
  }

  if (options.probeSnapshot && options.inputPolicy) {
    const expected = evaluatePolicyDeterministic(options.probeSnapshot, options.inputPolicy, {
      issuedAt: String(payload.issued_at || ""),
      executionMode: String(payload.execution_mode || ""),
    });
    if (
      expected.payloadDigest !== recomputedPayloadDigest ||
      jcsSerialize(expected.payload) !== jcsStr
    ) {
      errors.push("DETERMINISTIC_EVALUATION_MISMATCH");
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    recomputed_payload_digest: recomputedPayloadDigest,
    recomputed_policy_digest: recomputedPolicyDigest,
    decision: String(payload.decision || "") || null,
    execution_mode: String(payload.execution_mode || "") || null,
  };
}
