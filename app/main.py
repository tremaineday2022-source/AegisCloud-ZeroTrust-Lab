"""AegisCloud Zero-Trust Lab (AegisCitadel) — FastAPI Server (port 8004, strict CSP, zero-CDN PWA)."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.engines import ENGINES, run_engine
from app.enterprise_hub import (
    IngestSarifRequest,
    IngestZapRequest,
    convert_zap_json_to_sarif,
    get_sample_enterprise_sarif,
    ingest_sarif_documents,
)
from app.purple_lab import (
    BlindDrillStore,
    DrillGradeRequest,
    DrillStartRequest,
    MutateRequest,
    run_evasion_mutator,
)
from app.scenarios import SCENARIO_BY_ID, SCENARIOS
from app.schemas import (
    EngineResult,
    Mode,
    TamperEvidentLedger,
    to_aegis_bundle,
    to_aegis_finding_v1,
    to_sarif,
)

STATIC_DIR = Path(__file__).resolve().parents[1] / "static"


def _configured_port() -> int:
    try:
        return int(os.environ.get("PORT", "8004"))
    except ValueError:
        return 8004


def _is_production() -> bool:
    return os.environ.get("APP_ENV", "development").strip().lower() == "production"


def _guard_vulnerable_mode(mode: Mode) -> None:
    """Matching AegisMind & AegisForge invariant: lock vulnerable lab routes to 404 in production."""
    if mode == "vulnerable" and _is_production():
        raise HTTPException(404, "Not Found")


MODULE_DIFFS: dict[str, str] = {
    "http_edge": (
        "--- vulnerable/http_edge.py\n+++ hardened/http_edge.py\n"
        "- # Accepts ambiguous CL+TE headers and trusts request Host header\n"
        "+ if has_content_length and has_transfer_encoding: reject_400_and_close()\n"
        "+ strip_unkeyed_headers(['X-Forwarded-Host', 'X-Original-URL'])\n"
        "+ enforce_tls13_hsts_dmarc_and_gateway_caps(max_body_mb=10)\n"
    ),
    "k8s_sandbox": (
        "--- vulnerable/pod.yaml\n+++ hardened/pod.yaml\n"
        "- privileged: true\n"
        "- hostPath: { path: /var/run/docker.sock }\n"
        "+ automountServiceAccountToken: false\n"
        "+ securityContext: { runAsNonRoot: true, readOnlyRootFilesystem: true }\n"
        "+ mtls: { mode: STRICT } # Istio PeerAuthentication\n"
        "+ seccomp: { defaultAction: SCMP_ACT_ERRNO } # block ptrace/bpf/kexec\n"
    ),
    "cloud_iam": (
        "--- vulnerable/iam_trust.json\n+++ hardened/iam_trust.json\n"
        "- Action: ['sts:AssumeRole', 'iam:PassRole'], Resource: '*'\n"
        "+ Condition: { StringEquals: { 'sts:ExternalId': 'ext-9f3a8c' } }\n"
        "+ BucketPublicAccessBlock: true, IMDSv2: required (HopLimit=1)\n"
    ),
    "enterprise_iam": (
        "--- vulnerable/idp_policy.json\n+++ hardened/idp_policy.json\n"
        "- legacyAuth: allowed, mfa: ['sms'], ntlmv1: true, sslVpnPublic: true\n"
        "+ mfa: ['fido2', 'fastpass'], legacyAuth: blocked, epa: true, smbSigning: true\n"
        "+ edgeAccess: 'pre-auth-mtls-ztna', wanMgmtPortal: false\n"
    ),
    "zero_trust_runtime": (
        "--- vulnerable/runtime.env\n+++ hardened/runtime.yaml\n"
        "- DB_PASSWORD=[REDACTED:static], vpnPerimeterTrust: true\n"
        "+ vaultDynamicLeaseTTL: 900, eventBusHMAC: required, tenantTopicACL: strict\n"
        "+ ztna: { continuousIdentity: true, devicePosture: compliant, microSegmented: true }\n"
    ),
}


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


class RunRequest(BaseModel):
    mode: Mode = "hardened"


class CustomAuditRequest(BaseModel):
    engine: str = Field(pattern=r"^(http_edge|k8s_sandbox|cloud_iam|enterprise_iam|zero_trust_runtime)$")
    mode: Mode = "hardened"
    format: str = Field(default="json", pattern=r"^(json|yaml|raw_http)$")
    content: str = Field(min_length=1, max_length=200_000)


def create_app() -> FastAPI:
    app = FastAPI(
        title="AegisCloud Zero-Trust Lab (AegisCitadel)",
        version="1.1.0",
        description="19-Skill Category 4 Offline Cloud, Kubernetes, Network & Enterprise IAM Workbench.",
    )
    ledger = TamperEvidentLedger()
    drill_store = BlindDrillStore()
    last_results: list[EngineResult] = []
    app.state.ledger = ledger
    app.state.drill_store = drill_store
    app.state.last_results = last_results

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "app": "aegis-citadel",
            "version": "1.4.0",
            "port": _configured_port(),
            "app_env": os.environ.get("APP_ENV", "development"),
            "engines": sorted(ENGINES),
            "scenarios": len(SCENARIOS),
            "skills_covered": 19,
            "purple_features": [
                "evasion_mutator",
                "blind_drill",
                "isolated_docker_range",
                "enterprise_sarif_hub",
            ],
            "ledger_valid": ledger.verify_chain(),
        }

    @app.get("/api/v1/capabilities")
    async def capabilities() -> dict[str, Any]:
        return {
            "app": "aegis-citadel",
            "category": "Category 4 — Cloud, Network, K8s & Enterprise Identity",
            "skills": sorted({s.skill_id for s in SCENARIOS}),
            "engines": sorted(ENGINES),
            "exports": ["aegis.bundle.v1", "aegis-finding.v1", "sarif-2.1.0"],
            "purple_tools": ["/api/redteam/mutate", "/api/drill/start", "/api/drill/grade"],
            "enterprise_tools": [
                "/api/enterprise/ingest-sarif",
                "python3 -m app.cli scan",
                "python3 -m app.cli ingest-sarif",
            ],
            "offline_only": True,
        }

    @app.get("/api/scenarios")
    async def list_scenarios() -> dict[str, Any]:
        return {"scenarios": [s.model_dump() for s in SCENARIOS]}

    @app.post("/api/run/{scenario_id}")
    async def run_scenario(scenario_id: str, body: RunRequest | None = None) -> dict[str, Any]:
        sc = SCENARIO_BY_ID.get(scenario_id)
        if sc is None:
            raise HTTPException(404, f"unknown scenario {scenario_id!r}")
        mode: Mode = body.mode if body else "hardened"
        _guard_vulnerable_mode(mode)
        res = run_engine(sc.engine, sc.payload, mode)
        ledger.append(f"run:{scenario_id}:{mode}", res.summary)
        return {"scenario": sc.model_dump(), "result": res.model_dump()}

    @app.post("/api/run-all")
    async def run_all(body: RunRequest | None = None) -> dict[str, Any]:
        mode: Mode = body.mode if body else "hardened"
        _guard_vulnerable_mode(mode)
        rows: list[dict[str, Any]] = []
        results: list[EngineResult] = []
        atk_blocked = atk_total = ben_clean = ben_total = 0
        for sc in SCENARIOS:
            res = run_engine(sc.engine, sc.payload, mode)
            results.append(res)
            if sc.kind == "attack":
                atk_total += 1
                if res.blocked:
                    atk_blocked += 1
            else:
                ben_total += 1
                if not res.blocked:
                    ben_clean += 1
            rows.append({"scenario": sc.model_dump(), "result": res.model_dump()})
        last_results.clear()
        last_results.extend(results)
        fpr = round((ben_total - ben_clean) / ben_total, 4) if ben_total else 0.0
        recall = round(atk_blocked / atk_total, 4) if atk_total else 0.0
        ledger.append(
            f"run_all:{mode}",
            f"attacks={atk_blocked}/{atk_total} benign_clean={ben_clean}/{ben_total}",
        )
        return {
            "mode": mode,
            "metrics": {
                "attacks_blocked": atk_blocked,
                "attacks_total": atk_total,
                "benign_clean": ben_clean,
                "benign_total": ben_total,
                "recall": recall,
                "fpr": fpr,
                "recall_wilson_95": wilson_ci(atk_blocked, atk_total),
                "fpr_wilson_95": wilson_ci(ben_total - ben_clean, ben_total),
            },
            "rows": rows,
        }

    @app.post("/api/audit/custom")
    async def audit_custom(body: CustomAuditRequest) -> dict[str, Any]:
        _guard_vulnerable_mode(body.mode)
        try:
            if body.format == "raw_http":
                payload: dict[str, Any] = {"raw_http": body.content}
            elif body.format == "yaml":
                if body.engine == "k8s_sandbox":
                    key = "service_mesh" if "PeerAuthentication" in body.content else "k8s_manifest"
                    payload = {key: body.content}
                else:
                    parsed = yaml.safe_load(body.content)
                    if not isinstance(parsed, dict):
                        raise ValueError("YAML must parse to a mapping object")
                    payload = parsed
            else:
                parsed_json = json.loads(body.content)
                if not isinstance(parsed_json, dict):
                    raise ValueError("JSON must be an object")
                payload = parsed_json
            res = run_engine(body.engine, payload, body.mode)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(422, f"invalid {body.format} input: {exc}") from exc
        ledger.append(f"custom:{body.engine}:{body.mode}", res.summary)
        return {"result": res.model_dump()}

    @app.post("/api/redteam/mutate")
    async def redteam_mutate(body: MutateRequest) -> dict[str, Any]:
        """Run adversarial evasion mutations side-by-side (locked to 404 under APP_ENV=production)."""
        _guard_vulnerable_mode("vulnerable")
        try:
            report = run_evasion_mutator(body.engine, body.format, body.content)
        except (TypeError, ValueError, yaml.YAMLError) as exc:
            raise HTTPException(422, f"invalid {body.format} seed: {exc}") from exc
        s = report["summary"]
        ledger.append(
            f"redteam_mutate:{body.engine}",
            f"variants={s['variants_tested']} caught={s['hardened_caught']} bypasses={s['bypasses_found']}",
        )
        return report

    @app.post("/api/drill/start")
    async def drill_start(body: DrillStartRequest | None = None) -> dict[str, Any]:
        req = body or DrillStartRequest()
        return drill_store.start(engine_filter=req.engine, seed=req.seed)

    @app.post("/api/drill/grade")
    async def drill_grade(body: DrillGradeRequest) -> dict[str, Any]:
        try:
            graded = drill_store.grade(
                drill_id=body.drill_id,
                verdict=body.verdict,
                suspected_skill_id=body.suspected_skill_id,
                remediation_key=body.remediation_key,
            )
        except KeyError as exc:
            raise HTTPException(404, f"unknown or already graded drill_id {body.drill_id!r}") from exc
        ledger.append(
            f"drill_grade:{graded['answer_key']['scenario_id']}",
            f"score={graded['score']} passed={graded['passed']}",
        )
        return graded

    @app.post("/api/enterprise/ingest-sarif")
    async def enterprise_ingest_sarif(body: IngestSarifRequest) -> dict[str, Any]:
        """Ingest real SARIF 2.1.0 feeds from Semgrep, Trivy, Gitleaks, Checkov, or OWASP ZAP."""
        extra = to_aegis_finding_v1(last_results) if body.include_local_results and last_results else None
        try:
            merged = ingest_sarif_documents(body.sarif_documents, extra_aegis_findings=extra)
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        ledger.append(
            "enterprise_sarif_ingest",
            f"tools={','.join(merged['tools_ingested'])} findings={merged['findings_total']}",
        )
        return merged

    @app.post("/api/enterprise/ingest-zap")
    async def enterprise_ingest_zap(body: IngestZapRequest) -> dict[str, Any]:
        """Convert & ingest a native OWASP ZAP JSON report (`-J report_json.json`)."""
        extra = to_aegis_finding_v1(last_results) if body.include_local_results and last_results else None
        try:
            sarif_doc = convert_zap_json_to_sarif(body.zap_report)
            merged = ingest_sarif_documents([sarif_doc], extra_aegis_findings=extra)
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        ledger.append("enterprise_zap_ingest", f"findings={merged['findings_total']}")
        return merged

    @app.get("/api/enterprise/sample-sarif")
    async def enterprise_sample_sarif() -> dict[str, Any]:
        """Return a realistic multi-tool Semgrep + Trivy + OWASP ZAP SARIF bundle for 1-click Hub demos."""
        return {"sarif_documents": get_sample_enterprise_sarif()}

    @app.get("/api/diff/{module}")
    async def get_diff(module: str) -> dict[str, Any]:
        if module not in MODULE_DIFFS:
            raise HTTPException(404, f"unknown module {module!r}")
        return {"module": module, "diff": MODULE_DIFFS[module]}

    @app.get("/api/audit")
    async def get_audit() -> dict[str, Any]:
        return {
            "valid": ledger.verify_chain(),
            "signed_tree_head": ledger.signed_head(),
            "entries": [e.model_dump() for e in ledger.entries[-50:]],
        }

    @app.post("/api/export/aegis-bundle")
    async def export_bundle() -> JSONResponse:
        results = last_results or [
            run_engine(s.engine, s.payload, "hardened") for s in SCENARIOS if s.kind == "attack"
        ]
        return JSONResponse(to_aegis_bundle(results, ledger.signed_head(), port=_configured_port()))

    @app.post("/api/export/aegis-finding-v1")
    async def export_finding_v1() -> JSONResponse:
        results = last_results or [
            run_engine(s.engine, s.payload, "hardened") for s in SCENARIOS if s.kind == "attack"
        ]
        return JSONResponse(
            {
                "schema_version": "aegis-finding.v1",
                "source_app": "aegis-citadel",
                "findings": to_aegis_finding_v1(results),
            }
        )

    @app.post("/api/export/sarif")
    async def export_sarif() -> JSONResponse:
        results = last_results or [
            run_engine(s.engine, s.payload, "hardened") for s in SCENARIOS if s.kind == "attack"
        ]
        return JSONResponse(to_sarif(results))

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/")
        async def index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
