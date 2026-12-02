"""Engine 5 — Event Bus Security, Vault Ephemeral Secrets & ZTNA Micro-Segmentation (Skills #91, #93, #100)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from app.schemas import AuditFinding, EngineResult, Mode, redact_secrets

_DEMO_BUS_KEY = b"aegis-cloud-event-bus-signing-key-v1"


def sign_event_envelope(tenant_id: str, topic: str, body: str) -> str:
    msg = f"{tenant_id}|{topic}|{body}".encode()
    return hmac.new(_DEMO_BUS_KEY, msg, hashlib.sha256).hexdigest()


def evaluate_zero_trust_runtime(payload: dict[str, Any], mode: Mode = "hardened") -> EngineResult:
    """Evaluate Skills #91 (Event Bus), #93 (Vault Ephemeral Secrets), and #100 (ZTNA)."""
    findings: list[AuditFinding] = []

    # ---- Skill #91: Event-Driven Bus & Message Queue Security ----
    bus = payload.get("event_bus")
    if isinstance(bus, dict):
        tenant = str(bus.get("tenant_id") or "")
        topic = str(bus.get("topic") or "")
        body = str(bus.get("message_body") or "")
        sig = str(bus.get("hmac_sha256") or "")
        expected_sig = sign_event_envelope(tenant, topic, body)
        issues_91: list[str] = []
        if not sig or not hmac.compare_digest(sig, expected_sig):
            issues_91.append("message envelope missing or invalid HMAC-SHA256 signature")
        if tenant and topic and not topic.startswith(f"tenant.{tenant}."):
            issues_91.append(f"cross-tenant topic ACL violation ({topic!r} outside tenant.{tenant}.*)")
        if bus.get("schema_validated") is False:
            issues_91.append("broker payload schema validation disabled")
        if issues_91 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-091-EVENTBUS",
                    skill_id=91,
                    title="Event Bus Unsigned Message / Cross-Tenant Topic Violation",
                    severity="high",
                    cwe="CWE-345",
                    detail="; ".join(issues_91),
                    remediation="Sign every Kafka/RabbitMQ/SQS envelope with HMAC-SHA256 or Ed25519, validate strict schemas, and enforce per-tenant topic prefix ACLs.",
                )
            )

    # ---- Skill #93: Ephemeral Dynamic Secrets & Vault Integration ----
    vault = payload.get("secrets_config")
    if isinstance(vault, dict):
        issues_93: list[str] = []
        if vault.get("static_db_password_in_env") or vault.get("raw_env_snippet"):
            snippet = str(vault.get("raw_env_snippet") or "")
            if (
                vault.get("static_db_password_in_env")
                or "password" in snippet.lower()
                or "akia" in snippet.lower()
            ):
                issues_93.append(
                    f"static long-lived credential detected ({redact_secrets(snippet) or '[REDACTED:secret]'})"
                )
        ttl_s = int(vault.get("lease_ttl_seconds") or 0)
        if not vault.get("dynamic_vault_or_oidc") or ttl_s <= 0 or ttl_s > 3600:
            issues_93.append(f"dynamic Vault/OIDC lease missing or TTL too long ({ttl_s}s > 3600s)")
        if issues_93 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-093-VAULT",
                    skill_id=93,
                    title="Static Secrets / Missing Ephemeral Vault Lease",
                    severity="high",
                    cwe="CWE-798",
                    detail="; ".join(issues_93),
                    remediation="Eliminate static DB passwords and API keys from configs; issue short-lived (<=1h) dynamic credentials via HashiCorp Vault or OIDC workload federation.",
                )
            )

    # ---- Skill #100: Zero-Trust Network Access & Micro-Segmentation ----
    ztna = payload.get("ztna_access")
    if isinstance(ztna, dict):
        issues_100: list[str] = []
        if ztna.get("implicit_vpn_perimeter_trust") is True:
            issues_100.append(
                "implicit perimeter/corporate-IP trust bypasses continuous identity verification"
            )
        raw_posture = ztna.get("device_posture")
        posture: dict[str, Any] = raw_posture if isinstance(raw_posture, dict) else {}
        if (
            not posture.get("disk_encrypted")
            or not posture.get("edr_healthy")
            or not posture.get("os_patched")
        ):
            issues_100.append("unhealthy device posture (disk encryption, EDR, or OS patch non-compliant)")
        if ztna.get("lateral_subnet_open") is True:
            issues_100.append(
                "east-west micro-segmentation missing (flat internal subnet allows lateral movement)"
            )
        if issues_100 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-100-ZTNA",
                    skill_id=100,
                    title="Zero-Trust Access / Micro-Segmentation Policy Violation",
                    severity="critical",
                    cwe="CWE-284",
                    detail="; ".join(issues_100),
                    remediation="Enforce continuous per-request identity verification, require compliant device posture (disk encryption + EDR + OS patch), and apply least-privilege east-west micro-segmentation.",
                )
            )

    blocked = mode == "hardened" and bool(findings)
    return EngineResult(
        engine="zero_trust_runtime",
        mode=mode,
        blocked=blocked,
        findings=findings,
        summary=f"Zero-Trust Runtime Engine ({mode}): {len(findings)} finding(s) — {'BLOCKED' if blocked else 'ALLOWED'}",
    )
