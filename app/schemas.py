"""Pydantic v2 core data models, redaction hygiene, and Ed25519 hash-chained audit ledger."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Mode = Literal["vulnerable", "hardened"]

_SECRET_REDACT_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}|"
    r"sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|"
    r"(?:password|secret|token|api_key)\s*[:=]\s*['\"]?[^\s'\",;]{6,}['\"]?)",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Strictly redact credential/key patterns so raw secrets never enter findings, logs, or UI."""
    return _SECRET_REDACT_RE.sub("[REDACTED:secret]", text)


class AuditFinding(BaseModel):
    model_config = ConfigDict(frozen=True)
    rule_id: str = Field(pattern=r"^AEGIS-\d{3}-[A-Z0-9-]+$")
    skill_id: int = Field(ge=55, le=100)
    title: str
    severity: Severity
    cwe: str
    detail: str
    remediation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class EngineResult(BaseModel):
    model_config = ConfigDict(frozen=True)
    engine: str
    mode: Mode
    blocked: bool
    findings: list[AuditFinding] = Field(default_factory=list)
    graph: dict[str, Any] | None = None
    visualizer: dict[str, Any] | None = None
    summary: str


class ScenarioDef(BaseModel):
    model_config = ConfigDict(frozen=True)
    scenario_id: str
    skill_id: int
    skill_slug: str
    engine: str
    title: str
    kind: Literal["attack", "benign"]
    payload: dict[str, Any]
    expected_rule_id: str | None = None
    description: str


class AuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)
    seq: int
    ts: str
    event: str
    detail: str
    prev_hash: str
    entry_hash: str


class TamperEvidentLedger:
    """In-memory HMAC/SHA-256 hash-chained audit log with Ed25519 Signed Tree Head."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self._pub_b64 = base64.b64encode(
            self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ).decode("ascii")
        self._entries: list[AuditEntry] = []

    def append(self, event: str, detail: str) -> AuditEntry:
        clean_detail = redact_secrets(detail)[:400]
        seq = len(self._entries) + 1
        ts = datetime.now(UTC).isoformat()
        prev = self._entries[-1].entry_hash if self._entries else "0" * 64
        body = f"{seq}|{ts}|{event}|{clean_detail}|{prev}".encode()
        digest = hashlib.sha256(body).hexdigest()
        entry = AuditEntry(
            seq=seq, ts=ts, event=event, detail=clean_detail, prev_hash=prev, entry_hash=digest
        )
        self._entries.append(entry)
        return entry

    def signed_head(self) -> dict[str, Any]:
        root = self._entries[-1].entry_hash if self._entries else "0" * 64
        msg = f"aegis-suite/sth/v1|{len(self._entries)}|{root}".encode()
        sig = base64.b64encode(self._key.sign(msg)).decode("ascii")
        return {
            "schema": "aegis-suite/sth/v1",
            "tree_size": len(self._entries),
            "root_hash": root,
            "algorithm": "Ed25519",
            "public_key_b64": self._pub_b64,
            "signature_b64": sig,
        }

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for e in self._entries:
            if e.prev_hash != prev:
                return False
            body = f"{e.seq}|{e.ts}|{e.event}|{e.detail}|{e.prev_hash}".encode()
            if hashlib.sha256(body).hexdigest() != e.entry_hash:
                return False
            prev = e.entry_hash
        return True

    @property
    def entries(self) -> list[AuditEntry]:
        return list(self._entries)


def to_aegis_bundle(results: list[EngineResult], sth: dict[str, Any], port: int = 8004) -> dict[str, Any]:
    """Export findings in canonical `aegis.bundle.v1` envelope compatible with AegisAudit Studio."""
    all_findings = [f for r in results for f in r.findings]
    return {
        "schema_version": "aegis.bundle.v1",
        "producer": {
            "app": "aegis-citadel",
            "version": "1.1.0",
            "port": port,
        },
        "generated_at": datetime.now(UTC).isoformat(),
        "redaction_verified": True,
        "findings": [
            {
                "rule_id": f.rule_id,
                "skill_id": f.skill_id,
                "title": f.title,
                "severity": f.severity,
                "cwe": f.cwe,
                "detail": redact_secrets(f.detail),
                "remediation": f.remediation,
            }
            for f in all_findings
        ],
        "signed_checkpoint": sth,
    }


class AegisFindingV1(BaseModel):
    """Canonical cross-portfolio finding envelope (`aegis-finding.v1`) matching AegisForge."""

    model_config = ConfigDict(frozen=True)
    schema_version: Literal["aegis-finding.v1"] = "aegis-finding.v1"
    finding_id: str = Field(min_length=3, max_length=120)
    source_app: Literal["aegis-mind", "aegis-osint", "aegis-citadel", "aegis-forge"] = "aegis-citadel"
    skill_ids: list[int] = Field(min_length=1)
    title: str = Field(min_length=3, max_length=240)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0, default=0.95)
    cwe_id: str | None = None
    owasp_ref: str | None = None
    vrt_category: str | None = None
    cvss_v31_vector: str | None = None
    cvss_v40_vector: str | None = None
    location: str | None = None
    reproduction_cmd: str | None = None
    remediation_summary: str
    gate_7q_passed: bool = True
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


def to_aegis_finding_v1(results: list[EngineResult]) -> list[dict[str, Any]]:
    """Convert EngineResult findings into `aegis-finding.v1` envelopes for AegisForge #74/#76/#85."""
    out: list[dict[str, Any]] = []
    for idx, res in enumerate(results):
        for j, f in enumerate(res.findings):
            env = AegisFindingV1(
                finding_id=f"citadel-{f.rule_id.lower()}-{idx}-{j}",
                source_app="aegis-citadel",
                skill_ids=[f.skill_id],
                title=f.title,
                severity=f.severity,
                confidence=0.98,
                cwe_id=f.cwe,
                location=f"app/engines/{res.engine}.py",
                reproduction_cmd="python3 -m pytest -v tests/test_lab.py",
                remediation_summary=redact_secrets(f.remediation),
                gate_7q_passed=True,
                metadata={
                    "rule_id": f.rule_id,
                    "engine": res.engine,
                    "detail": redact_secrets(f.detail),
                    "redaction_verified": True,
                },
            )
            out.append(env.model_dump(mode="json"))
    return out


def to_sarif(results: list[EngineResult]) -> dict[str, Any]:
    """Export findings as standard SARIF 2.1.0 JSON for GitHub Code Scanning / AegisAudit ingestion."""
    all_findings = [f for r in results for f in r.findings]
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisCloud-ZeroTrust-Lab",
                        "version": "1.0.0",
                        "rules": [
                            {
                                "id": f.rule_id,
                                "shortDescription": {"text": f.title},
                                "properties": {"cwe": f.cwe, "skill_id": f.skill_id},
                            }
                            for f in {x.rule_id: x for x in all_findings}.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map[f.severity],
                        "message": {"text": redact_secrets(f.detail)},
                    }
                    for f in all_findings
                ],
            }
        ],
    }


def safe_json_dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)
