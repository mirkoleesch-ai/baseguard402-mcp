"""Zero-dependency offline verifier for BaseGuard402 `x402-decision-v1` receipts.

Allows any third party to independently recompute and verify — completely offline,
using only the Python >= 3.10 standard library:
  1. Canonical RFC 8785 (JCS) JSON serialization (`jcs_serialize`, UTF-16 key order, no whitespace)
  2. Deterministic payment policy normalization & `policy_digest` (`normalize_payment_policy`)
  3. Deterministic policy -> verdict evaluation (`evaluate_policy_deterministic`: `decision`,
     `effective_policy_action`, `reason_codes`, `pay_to_custody` pinning)
  4. RFC 8032 Ed25519 signature & JCS `payload_digest` verification (`verify_decision_receipt_offline`)
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import math
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

DEFAULT_SIGNER_PUBLIC_KEY_HEX = "b26ba3d2a5c14b6f5cf2ab25e3fe6212f32eb25e0bda946a48182accda7a8374"
DEFAULT_PUBLIC_KEY_SPKI_DER_B64 = "MCowBQYDK2VwAyEAsmuj0qXBS29c8qsl4/5iEvMusl4L2pRqSBgqzNp6g3Q="
DEFAULT_KEY_DISCOVERY_URL = "https://x402.baseguard402.xyz/.well-known/x402-decision-key.json"
VALID_EXECUTION_MODES = frozenset({"paid_live", "trial_live", "trial_cached_sample", "offline_eval"})

EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# --- Pure-Python RFC 8032 Ed25519 Verification (Zero third-party dependencies) ---
_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ZERO = (0, 1, 1, 0)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res = _ED_ZERO
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_add(res, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return res


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _ED_P - 2, _ED_P)
    xp = (x * zinv) % _ED_P
    yp = (y * zinv) % _ED_P
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")


def _ed_decode_point(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    n = int.from_bytes(enc, "little")
    y = n & ((1 << 255) - 1)
    x_sign = (n >> 255) & 1
    if y >= _ED_P:
        return None
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    xx = (u * pow(v, _ED_P - 2, _ED_P)) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        return None
    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def ed25519_verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """Pure-Python RFC 8032 Ed25519 signature verification."""
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    r_enc = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    a_pt = _ed_decode_point(pubkey)
    r_pt = _ed_decode_point(r_enc)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + pubkey + message).digest(), "little") % _ED_L
    lhs = _ed_encode_point(_ed_scalarmult(_ED_B, s))
    rhs = _ed_encode_point(_ed_add(r_pt, _ed_scalarmult(a_pt, k)))
    return lhs == rhs


# --- RFC 8785 (JCS) Canonical JSON Serialization ---
def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_serialize(val: Any) -> str:
    """Deterministic RFC 8785 (JCS) canonical JSON serializer (UTF-16 code-unit key sort, no whitespace)."""
    if val is None:
        return "null"
    if val is True:
        return "true"
    if val is False:
        return "false"
    if isinstance(val, int):
        return "0" if val == 0 else str(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("RFC 8785 JCS forbids NaN/Infinity")
        if val == 0.0:
            return "0"
        if 1e-6 <= abs(val) < 1e21 and val == int(val):
            return str(int(val))
        s = repr(val)
        if "e" in s or "E" in s:
            mant, exp = s.lower().split("e", 1)
            exp_i = int(exp)
            sign = "+" if exp_i >= 0 else "-"
            return f"{mant}e{sign}{abs(exp_i)}"
        return s
    if isinstance(val, str):
        return _jcs_escape_str(val)
    if isinstance(val, (list, tuple)):
        return "[" + ",".join(jcs_serialize(item) for item in val) + "]"
    if isinstance(val, dict):
        sorted_items = sorted(
            ((str(k), v) for k, v in val.items()),
            key=lambda kv: kv[0].encode("utf-16-be"),
        )
        return "{" + ",".join(f"{_jcs_escape_str(k)}:{jcs_serialize(v)}" for k, v in sorted_items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(val)!r}")


# --- Deterministic Policy Normalization & Evaluation ---
def _parse_iso_utc(ts_str: str | None) -> dt.datetime | None:
    s = (ts_str or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _host_matches_allowlist(host: str, patterns: list[str]) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for pat in patterns:
        p = pat.strip().lower().rstrip(".")
        if p.startswith("*."):
            suffix = p[2:]
            if h == suffix or h.endswith("." + suffix):
                return True
        elif h == p:
            return True
    return False


def normalize_payment_policy(policy: dict[str, Any] | None) -> tuple[dict[str, Any], str]:
    """Normalizes an input payment policy into the canonical 18-field schema and returns `(normalized, policy_digest)`."""
    raw = policy if isinstance(policy, dict) else {}

    def _clean_str_list(val: Any, *, lower: bool = True) -> list[str] | None:
        if not isinstance(val, list):
            return None
        return sorted(
            {
                (str(item).strip().lower() if lower else str(item).strip())
                for item in val
                if str(item).strip()
            }
        )

    def _parse_nonneg_amount(val: Any, field_name: str) -> float | None:
        if val is None or str(val).strip() == "":
            return None
        vf = float(val)
        if not math.isfinite(vf) or vf < 0:
            raise ValueError(f"{field_name} must be a non-negative finite number")
        return round(vf, 6)

    max_amt = _parse_nonneg_amount(raw.get("max_amount_usdc"), "policy.max_amount_usdc")
    four_eyes_amt = _parse_nonneg_amount(
        raw.get("four_eyes_above_usdc") if raw.get("four_eyes_above_usdc") is not None else raw.get("fourEyesAbove"),
        "policy.four_eyes_above_usdc",
    )

    max_dist: int | None = None
    if raw.get("max_dns_label_distance") is not None and str(raw.get("max_dns_label_distance")).strip() != "":
        dist_i = int(raw["max_dns_label_distance"])
        if dist_i < 0:
            raise ValueError("policy.max_dns_label_distance must be >= 0")
        max_dist = dist_i

    human_sig = raw.get("human_signature")
    if not isinstance(human_sig, (dict, str)):
        human_sig = None

    vc_obj = human_sig if isinstance(human_sig, dict) else (
        raw.get("mandate_vc") if isinstance(raw.get("mandate_vc"), dict) else None
    )
    raw_mandate_id = (
        raw.get("mandate_id")
        or raw.get("mandateId")
        or (vc_obj.get("mandateId") if isinstance(vc_obj, dict) else None)
        or (vc_obj.get("mandate_id") if isinstance(vc_obj, dict) else None)
        or (vc_obj.get("id") if isinstance(vc_obj, dict) else None)
    )
    mandate_id: str | None = None
    if raw_mandate_id and str(raw_mandate_id).strip():
        m_str = str(raw_mandate_id).strip()
        if m_str.startswith("urn:ulid:"):
            m_str = m_str.split("urn:ulid:", 1)[1]
        mandate_id = m_str[:128]

    raw_intent_hash = raw.get("intent_hash") or raw.get("intentHash")
    intent_hash = str(raw_intent_hash).strip()[:160] if raw_intent_hash and str(raw_intent_hash).strip() else None

    gate_state = raw.get("gateState") if isinstance(raw.get("gateState"), dict) else {}
    step_up_approved = bool(
        raw.get("step_up_approved")
        or raw.get("stepUpApproved")
        or gate_state.get("stepUpApproved")
        or False
    )

    valid_from = (
        str(raw.get("valid_from") or (vc_obj.get("validFrom") if isinstance(vc_obj, dict) else "") or "").strip()
        or None
    )
    valid_until = (
        str(raw.get("valid_until") or (vc_obj.get("validUntil") if isinstance(vc_obj, dict) else "") or "").strip()
        or None
    )

    allowed_payees = _clean_str_list(raw.get("allowed_payees"), lower=True)
    allowed_hosts = _clean_str_list(raw.get("allowed_hosts"), lower=True)
    allowed_rails = _clean_str_list(raw.get("allowed_rails"), lower=True)

    if isinstance(vc_obj, dict):
        cred_subj = vc_obj.get("credentialSubject") if isinstance(vc_obj.get("credentialSubject"), dict) else {}
        scope = cred_subj.get("scope") if isinstance(cred_subj.get("scope"), dict) else (
            vc_obj.get("scope") if isinstance(vc_obj.get("scope"), dict) else {}
        )
        if isinstance(scope, dict) and scope:
            vc_cap = _parse_nonneg_amount(scope.get("capPerTx"), "human_signature.scope.capPerTx")
            if vc_cap is not None:
                max_amt = vc_cap if max_amt is None else min(max_amt, vc_cap)

            vc_four_eyes = _parse_nonneg_amount(scope.get("fourEyesAbove"), "human_signature.scope.fourEyesAbove")
            if vc_four_eyes is not None:
                four_eyes_amt = vc_four_eyes if four_eyes_amt is None else min(four_eyes_amt, vc_four_eyes)

            if isinstance(scope.get("rails"), list):
                vc_rails = _clean_str_list(scope.get("rails"), lower=True)
                if vc_rails is not None:
                    allowed_rails = (
                        vc_rails if allowed_rails is None else sorted(set(allowed_rails) & set(vc_rails))
                    )

            if isinstance(scope.get("payees"), list):
                vc_hosts: set[str] = set()
                vc_addrs: set[str] = set()
                for p_entry in scope["payees"]:
                    if isinstance(p_entry, dict):
                        ptype = str(p_entry.get("type") or "").strip().lower()
                        pval = str(p_entry.get("value") or "").strip().lower()
                        if not pval:
                            continue
                        if ptype == "domain":
                            vc_hosts.add(pval)
                        elif ptype in ("address", "wallet", "evm", "account") or EVM_ADDR_RE.match(pval):
                            vc_addrs.add(pval)
                    elif isinstance(p_entry, str) and p_entry.strip():
                        pval = p_entry.strip().lower()
                        if EVM_ADDR_RE.match(pval):
                            vc_addrs.add(pval)
                        elif "." in pval:
                            vc_hosts.add(pval)
                if vc_hosts:
                    allowed_hosts = sorted(vc_hosts) if allowed_hosts is None else sorted(set(allowed_hosts) & vc_hosts)
                if vc_addrs:
                    allowed_payees = sorted(vc_addrs) if allowed_payees is None else sorted(set(allowed_payees) & vc_addrs)

    norm: dict[str, Any] = {
        "policy_id": str(raw["policy_id"]).strip()[:128] if raw.get("policy_id") else mandate_id,
        "mandate_id": mandate_id,
        "intent_hash": intent_hash,
        "allowed_payees": allowed_payees,
        "blocked_payees": _clean_str_list(raw.get("blocked_payees"), lower=True),
        "allowed_hosts": allowed_hosts,
        "allowed_networks": _clean_str_list(raw.get("allowed_networks"), lower=True),
        "allowed_rails": allowed_rails,
        "max_amount_usdc": max_amt,
        "four_eyes_above_usdc": four_eyes_amt,
        "step_up_approved": step_up_approved,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "require_verified_payto": bool(raw.get("require_verified_payto", False)),
        "disallow_mutable_payto_custody": bool(raw.get("disallow_mutable_payto_custody", False)),
        "allowed_custody_targets": _clean_str_list(raw.get("allowed_custody_targets"), lower=True),
        "max_dns_label_distance": max_dist,
        "human_signature": human_sig,
    }
    digest = hashlib.sha256(jcs_serialize(norm).encode("utf-8")).hexdigest()
    return norm, digest


def evaluate_policy_deterministic(
    probe_snapshot: dict[str, Any],
    policy: dict[str, Any] | None = None,
    *,
    issued_at: str = "1970-01-01T00:00:00+00:00",
    execution_mode: str | None = None,
) -> dict[str, Any]:
    """Recomputes the exact deterministic `x402-decision-v1` receipt payload from `(probe_snapshot, policy)`."""
    raw_mode = str(execution_mode or probe_snapshot.get("execution_mode") or "paid_live").strip()
    eff_exec_mode = raw_mode if raw_mode in VALID_EXECUTION_MODES else "paid_live"
    norm_policy, policy_digest = normalize_payment_policy(policy)
    decision_dt = _parse_iso_utc(issued_at) or dt.datetime.now(dt.timezone.utc)

    refusal_reasons: list[str] = []
    escalate_reasons: list[str] = []
    pass_reasons: list[str] = []

    req_digest = probe_snapshot.get("selected_requirement_digest")
    if int(probe_snapshot.get("http_status") or 0) != 402 or not req_digest:
        refusal_reasons.append("NOT_CANONICAL_HTTP_402")
    else:
        pass_reasons.append("CANONICAL_HTTP_402")

    vf_dt = _parse_iso_utc(norm_policy["valid_from"])
    vu_dt = _parse_iso_utc(norm_policy["valid_until"])
    if vf_dt is not None and decision_dt < vf_dt:
        refusal_reasons.append("MANDATE_NOT_YET_VALID")
    elif vu_dt is not None and decision_dt > vu_dt:
        refusal_reasons.append("MANDATE_EXPIRED")
    elif vf_dt is not None or vu_dt is not None:
        pass_reasons.append("MANDATE_VALID_WINDOW_OK")

    if norm_policy["allowed_rails"] is not None:
        if "x402" in norm_policy["allowed_rails"]:
            pass_reasons.append("MANDATE_RAIL_X402_ALLOWED")
        else:
            refusal_reasons.append("RAIL_NOT_ALLOWED_BY_MANDATE")

    selected_offer: dict[str, Any] = {}
    for item in probe_snapshot.get("requirement_hashes") or []:
        if isinstance(item, dict) and item.get("digest") == req_digest:
            selected_offer = item
            break
    if not selected_offer and isinstance(probe_snapshot.get("requirement_hashes"), list) and probe_snapshot["requirement_hashes"]:
        first_item = probe_snapshot["requirement_hashes"][0]
        if isinstance(first_item, dict):
            selected_offer = first_item

    checked_pay_to = str(selected_offer.get("payTo") or "").strip()
    offer_network = str(selected_offer.get("network") or "").strip()
    offer_amount_usdc: float | None = None
    raw_amt = str(selected_offer.get("amount") or "").strip()
    if raw_amt:
        try:
            vf = float(raw_amt)
            offer_amount_usdc = round(vf / 1_000_000.0, 6) if vf >= 100 else round(vf, 6)
        except ValueError:
            pass

    target_url = str(probe_snapshot.get("url") or "")
    target_host = urllib.parse.urlparse(target_url).netloc.split(":", 1)[0].lower() if target_url else ""
    pp = probe_snapshot.get("payout_proof") if isinstance(probe_snapshot.get("payout_proof"), dict) else {}
    bc = probe_snapshot.get("beneficiary_check") if isinstance(probe_snapshot.get("beneficiary_check"), dict) else {}

    explicitly_allowlisted_payee = bool(
        norm_policy["allowed_payees"] is not None
        and checked_pay_to
        and checked_pay_to.lower() in norm_policy["allowed_payees"]
    )

    if pp.get("status") == "mismatch":
        refusal_reasons.append("PAYTO_PROOF_MISMATCH")
    elif pp.get("status") == "verified":
        lvl = str(pp.get("level") or "site").upper()
        pass_reasons.append(f"PAYTO_VERIFIED_{lvl}")
        if (
            norm_policy["max_dns_label_distance"] is not None
            and pp.get("dns_label_distance") is not None
            and int(pp["dns_label_distance"]) > int(norm_policy["max_dns_label_distance"])
        ):
            refusal_reasons.append("DNS_FALLBACK_DISTANCE_EXCEEDED")
    else:
        if norm_policy["require_verified_payto"]:
            refusal_reasons.append("UNVERIFIED_PAYTO_PROOF_REQUIRED")
        elif not explicitly_allowlisted_payee:
            escalate_reasons.append("PAYTO_PROOF_ABSENT")

    if bc.get("declared") and bc.get("recommended_action") != "allow":
        if norm_policy["require_verified_payto"]:
            refusal_reasons.append("UNVERIFIED_SPLIT_BENEFICIARY")
        else:
            escalate_reasons.append("UNVERIFIED_SPLIT_BENEFICIARY")

    if norm_policy["blocked_payees"] is not None and checked_pay_to and checked_pay_to.lower() in norm_policy["blocked_payees"]:
        refusal_reasons.append("PAYEE_IN_BLOCKLIST")

    if norm_policy["allowed_payees"] is not None:
        if explicitly_allowlisted_payee:
            pass_reasons.append("PAYEE_ALLOWLIST_MATCH")
        else:
            refusal_reasons.append("PAYEE_NOT_IN_ALLOWLIST")

    if norm_policy["allowed_hosts"] is not None:
        if _host_matches_allowlist(target_host, norm_policy["allowed_hosts"]):
            pass_reasons.append("HOST_ALLOWLIST_MATCH")
        else:
            refusal_reasons.append("HOST_NOT_IN_ALLOWLIST")

    if norm_policy["allowed_networks"] is not None:
        if offer_network and offer_network.lower() in norm_policy["allowed_networks"]:
            pass_reasons.append("NETWORK_ALLOWLIST_MATCH")
        else:
            refusal_reasons.append("NETWORK_NOT_ALLOWED")

    if norm_policy["max_amount_usdc"] is not None:
        if offer_amount_usdc is None or offer_amount_usdc > float(norm_policy["max_amount_usdc"]) + 1e-12:
            refusal_reasons.append("AMOUNT_EXCEEDS_PER_TX_CAP")
        else:
            pass_reasons.append("WITHIN_PER_TX_CAP")

    if norm_policy["four_eyes_above_usdc"] is not None and offer_amount_usdc is not None:
        if offer_amount_usdc > float(norm_policy["four_eyes_above_usdc"]) + 1e-12:
            if norm_policy["step_up_approved"]:
                pass_reasons.append("FOUR_EYES_STEP_UP_APPROVED")
            else:
                escalate_reasons.append("FOUR_EYES_STEP_UP_REQUIRED")

    raw_custody = probe_snapshot.get("pay_to_custody") if isinstance(probe_snapshot.get("pay_to_custody"), dict) else None
    custody_pin: dict[str, Any] | None = None
    if raw_custody and raw_custody.get("kind") not in (None, "uninspected"):
        custody_pin = {
            "address": raw_custody.get("address"),
            "network": raw_custody.get("network"),
            "kind": raw_custody.get("kind"),
            "code_sha256": raw_custody.get("code_sha256"),
            "delegate_or_implementation": raw_custody.get("delegate_or_implementation"),
            "is_mutable_custody": raw_custody.get("is_mutable_custody"),
            "block_number": raw_custody.get("block_number"),
        }

    custody_target_matched = False
    if norm_policy["allowed_custody_targets"] is not None:
        if custody_pin is None or custody_pin.get("kind") in ("rpc_unavailable", "unsupported_evm_network"):
            refusal_reasons.append("PAYTO_CUSTODY_UNVERIFIED")
        else:
            eff_target = str(
                custody_pin.get("delegate_or_implementation") or custody_pin.get("address") or ""
            ).strip().lower()
            if eff_target and eff_target in norm_policy["allowed_custody_targets"]:
                custody_target_matched = True
                pass_reasons.append("PAYTO_CUSTODY_TARGET_MATCH")
            else:
                refusal_reasons.append("PAYTO_CUSTODY_TARGET_MISMATCH")

    if norm_policy["disallow_mutable_payto_custody"]:
        if custody_pin is None or custody_pin.get("is_mutable_custody") is None:
            refusal_reasons.append("PAYTO_CUSTODY_UNVERIFIED")
        elif custody_pin.get("is_mutable_custody") and not custody_target_matched:
            refusal_reasons.append("MUTABLE_PAYTO_CUSTODY_DISALLOWED")
        else:
            pass_reasons.append("IMMUTABLE_PAYTO_CUSTODY_OK")

    if refusal_reasons:
        decision = "refused"
        effective_action = "block"
        reason_codes = refusal_reasons
    elif escalate_reasons:
        decision = "escalate"
        effective_action = "prompt_human"
        reason_codes = escalate_reasons
    else:
        decision = "allowed"
        effective_action = "allow"
        reason_codes = pass_reasons

    amt_str = (
        f"{offer_amount_usdc:.6f}".rstrip("0").rstrip(".") or "0"
        if offer_amount_usdc is not None
        else None
    )
    payload: dict[str, Any] = {
        "version": "x402-decision-v1",
        "issued_at": issued_at,
        "execution_mode": eff_exec_mode,
        "url": target_url,
        "decision": decision,
        "effective_policy_action": effective_action,
        "reason_codes": reason_codes,
        "requirement_digest": req_digest,
        "policy_digest": policy_digest,
        "policy_id": norm_policy["policy_id"],
        "mandate_id": norm_policy["mandate_id"],
        "intent_hash": norm_policy["intent_hash"],
        "checked_pay_to": checked_pay_to or None,
        "pay_to_custody": custody_pin,
        "amount_usdc": amt_str,
        "network": offer_network or None,
    }
    payload_digest = hashlib.sha256(jcs_serialize(payload).encode("utf-8")).hexdigest()
    return {
        "payload": payload,
        "payload_digest": payload_digest,
        "policy_digest": policy_digest,
        "normalized_policy": norm_policy,
    }


def verify_decision_receipt_offline(
    decision_receipt: dict[str, Any],
    *,
    input_policy: dict[str, Any] | None = None,
    probe_snapshot: dict[str, Any] | None = None,
    expected_public_key_hex: str | None = DEFAULT_SIGNER_PUBLIC_KEY_HEX,
) -> dict[str, Any]:
    """Verifies a `decision_receipt` completely offline (JCS digest, Ed25519 signature, policy_digest & rule determinism)."""
    errors: list[str] = []
    if not isinstance(decision_receipt, dict):
        return {"valid": False, "errors": ["RECEIPT_NOT_OBJECT"]}

    payload = decision_receipt.get("payload")
    if not isinstance(payload, dict) or payload.get("version") != "x402-decision-v1":
        return {"valid": False, "errors": ["INVALID_RECEIPT_PAYLOAD_VERSION"]}

    if decision_receipt.get("canonical_scheme") != "jcs-rfc8785":
        errors.append("UNSUPPORTED_CANONICAL_SCHEME")
    if decision_receipt.get("signature_scheme") != "ed25519-rfc8032":
        errors.append("UNSUPPORTED_SIGNATURE_SCHEME")

    pub_hex = str(decision_receipt.get("signer_public_key") or "").strip().lower()
    sig_hex = str(decision_receipt.get("signature") or "").strip().lower()
    if expected_public_key_hex and pub_hex != expected_public_key_hex.strip().lower():
        errors.append("SIGNER_PUBLIC_KEY_MISMATCH")

    spki_b64 = str(decision_receipt.get("public_key_spki_der_base64") or "").strip()
    if spki_b64:
        try:
            der_raw = base64.b64decode(spki_b64)
            if der_raw != _ED25519_SPKI_PREFIX + bytes.fromhex(pub_hex):
                errors.append("SPKI_PUBLIC_KEY_MISMATCH")
        except Exception:  # noqa: BLE001
            errors.append("MALFORMED_SPKI_PUBLIC_KEY")

    jcs_bytes = jcs_serialize(payload).encode("utf-8")
    recomputed_payload_digest = hashlib.sha256(jcs_bytes).hexdigest()
    if recomputed_payload_digest != str(decision_receipt.get("payload_digest") or "").strip().lower():
        errors.append("PAYLOAD_DIGEST_MISMATCH")

    sig_ok = False
    try:
        sig_ok = ed25519_verify(bytes.fromhex(pub_hex), jcs_bytes, bytes.fromhex(sig_hex))
    except ValueError:
        sig_ok = False
    if not sig_ok:
        errors.append("INVALID_ED25519_SIGNATURE")

    recomputed_policy_digest: str | None = None
    if input_policy is not None:
        _, recomputed_policy_digest = normalize_payment_policy(input_policy)
        if recomputed_policy_digest != str(payload.get("policy_digest") or "").strip().lower():
            errors.append("POLICY_DIGEST_MISMATCH")

    if probe_snapshot is not None and input_policy is not None:
        expected = evaluate_policy_deterministic(
            probe_snapshot,
            input_policy,
            issued_at=str(payload.get("issued_at") or ""),
            execution_mode=str(payload.get("execution_mode") or ""),
        )
        if expected["payload"] != payload or expected["payload_digest"] != recomputed_payload_digest:
            errors.append("DETERMINISTIC_EVALUATION_MISMATCH")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "recomputed_payload_digest": recomputed_payload_digest,
        "recomputed_policy_digest": recomputed_policy_digest,
        "decision": payload.get("decision"),
        "execution_mode": payload.get("execution_mode"),
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    vec_path = (
        Path(args[0])
        if args
        else Path(__file__).resolve().parent.parent / "fixtures" / "x402-decision-v1-vectors.json"
    )
    corpus = json.loads(vec_path.read_text(encoding="utf-8"))
    pub_hex = corpus["public_key"]["signer_public_key"]
    results = []
    all_ok = True
    for vec in corpus["vectors"]:
        ver = verify_decision_receipt_offline(
            vec["decision_receipt"],
            input_policy=vec["input_policy"],
            probe_snapshot=vec["probe_snapshot"],
            expected_public_key_hex=pub_hex,
        )
        ok = ver["valid"] and ver["decision"] == vec["expected_decision"]
        all_ok = all_ok and ok
        results.append({"id": vec["id"], "ok": ok, **ver})
    print(json.dumps({"ok": all_ok, "verified_vectors": len(results), "results": results}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
