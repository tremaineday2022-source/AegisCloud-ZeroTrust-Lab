"""Comprehensive test suite for AegisCloud Zero-Trust Lab:
- 19/19 Category 4 attack scenarios blocked in hardened mode (100% recall)
- 19/19 Category 4 attack scenarios allowed in vulnerable mode (proving real diff)
- 19/19 hard-negative benign controls clean in hardened mode (0.0% FPR)
- Cyclic IAM graph guard, secret redaction, strict CSP headers, Ed25519 ledger, aegis.bundle.v1 & SARIF 2.1.0 exports.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.engines import run_engine
from app.main import create_app
from app.scenarios import SCENARIOS

ATTACK_SCENARIOS = [s for s in SCENARIOS if s.kind == "attack"]
BENIGN_SCENARIOS = [s for s in SCENARIOS if s.kind == "benign"]


def test_exactly_19_unique_category4_skills_covered() -> None:
    expected = {55, 56, 57, 59, 62, 63, 64, 65, 66, 67, 68, 69, 70, 89, 91, 92, 93, 98, 100}
    assert {s.skill_id for s in ATTACK_SCENARIOS} == expected
    assert {s.skill_id for s in BENIGN_SCENARIOS} == expected


@pytest.mark.parametrize("sc", ATTACK_SCENARIOS, ids=lambda s: s.scenario_id)
def test_attack_blocked_in_hardened_and_allowed_in_vulnerable(sc: object) -> None:
    from app.schemas import ScenarioDef

    assert isinstance(sc, ScenarioDef)
    hardened = run_engine(sc.engine, sc.payload, "hardened")
    vulnerable = run_engine(sc.engine, sc.payload, "vulnerable")
    assert hardened.blocked is True, f"{sc.scenario_id} was not blocked in hardened mode"
    assert vulnerable.blocked is False, f"{sc.scenario_id} should be vulnerable in vulnerable mode"
    assert any(f.rule_id == sc.expected_rule_id for f in hardened.findings)


@pytest.mark.parametrize("sc", BENIGN_SCENARIOS, ids=lambda s: s.scenario_id)
def test_benign_control_zero_false_positives(sc: object) -> None:
    from app.schemas import ScenarioDef

    assert isinstance(sc, ScenarioDef)
    hardened = run_engine(sc.engine, sc.payload, "hardened")
    assert hardened.blocked is False, (
        f"False positive on benign control {sc.scenario_id}: {hardened.findings}"
    )
    assert hardened.findings == []


def test_secret_redaction_never_leaks_raw_password() -> None:
    sc = next(s for s in ATTACK_SCENARIOS if s.scenario_id == "atk-093-static-secret")
    res = run_engine(sc.engine, sc.payload, "hardened")
    dumped = res.model_dump_json()
    assert "supersecretprod99" not in dumped
    assert "[REDACTED:secret]" in dumped


def test_api_run_all_exports_csp_and_ed25519_ledger() -> None:
    client = TestClient(create_app())
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "default-src 'self'" in r_index.headers["content-security-policy"]
    assert r_index.headers["x-frame-options"] == "DENY"

    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200
    assert r_health.json()["skills_covered"] == 19

    r_all = client.post("/api/run-all", json={"mode": "hardened"})
    assert r_all.status_code == 200
    metrics = r_all.json()["metrics"]
    assert metrics["attacks_blocked"] == 19
    assert metrics["benign_clean"] == 19
    assert metrics["fpr"] == 0.0

    r_bundle = client.post("/api/export/aegis-bundle")
    assert r_bundle.status_code == 200
    bundle = r_bundle.json()
    assert bundle["schema_version"] == "aegis.bundle.v1"
    assert bundle["redaction_verified"] is True
    assert len(bundle["findings"]) == 19

    r_sarif = client.post("/api/export/sarif")
    assert r_sarif.status_code == 200
    assert r_sarif.json()["version"] == "2.1.0"
    assert len(r_sarif.json()["runs"][0]["results"]) == 19

    r_audit = client.get("/api/audit")
    assert r_audit.status_code == 200
    assert r_audit.json()["valid"] is True
    assert r_audit.json()["signed_tree_head"]["algorithm"] == "Ed25519"


def test_custom_config_audit_yaml_and_raw_http() -> None:
    client = TestClient(create_app())
    r_k8s = client.post(
        "/api/audit/custom",
        json={
            "engine": "k8s_sandbox",
            "format": "yaml",
            "mode": "hardened",
            "content": "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: x\n      securityContext:\n        privileged: true\n",
        },
    )
    assert r_k8s.status_code == 200
    assert r_k8s.json()["result"]["blocked"] is True

    r_http = client.post(
        "/api/audit/custom",
        json={
            "engine": "http_edge",
            "format": "raw_http",
            "mode": "hardened",
            "content": "POST / HTTP/1.1\r\nHost: api.aegis.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        },
    )
    assert r_http.status_code == 200
    assert r_http.json()["result"]["blocked"] is True


def test_aegis_manifest_v1_schema_and_exact_19_skills() -> None:
    import json
    from pathlib import Path

    manifest = json.loads((Path(__file__).resolve().parents[1] / "aegis.manifest.json").read_text("utf-8"))
    assert manifest["schema_version"] == "aegis-manifest.v1"
    assert manifest["app_id"] == "aegis-citadel"
    assert manifest["owner_lane"] == "guy-01"
    assert manifest["default_port"] == 8004
    assert manifest["theme"] == "obsidian-amethyst-v1"
    assert sorted(manifest["skills_covered"]) == sorted(
        {55, 56, 57, 59, 62, 63, 64, 65, 66, 67, 68, 69, 70, 89, 91, 92, 93, 98, 100}
    )


def test_export_aegis_finding_v1_matches_aegisforge_contract() -> None:
    client = TestClient(create_app())
    r = client.post("/api/export/aegis-finding-v1")
    assert r.status_code == 200
    data = r.json()
    assert data["schema_version"] == "aegis-finding.v1"
    assert data["source_app"] == "aegis-citadel"
    assert len(data["findings"]) == 19
    sample = data["findings"][0]
    assert sample["schema_version"] == "aegis-finding.v1"
    assert sample["source_app"] == "aegis-citadel"
    assert sample["gate_7q_passed"] is True
    assert "supersecretprod99" not in r.text


def test_app_env_production_locks_vulnerable_mode_to_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    client = TestClient(create_app())
    assert client.post("/api/run/atk-055-smuggle", json={"mode": "vulnerable"}).status_code == 404
    assert client.post("/api/run-all", json={"mode": "vulnerable"}).status_code == 404
    assert (
        client.post(
            "/api/audit/custom",
            json={
                "engine": "http_edge",
                "format": "raw_http",
                "mode": "vulnerable",
                "content": "GET / HTTP/1.1\r\n\r\n",
            },
        ).status_code
        == 404
    )
    # Hardened mode remains available in production
    assert client.post("/api/run/atk-055-smuggle", json={"mode": "hardened"}).status_code == 200


def test_health_reports_default_port_8004_and_respects_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PORT", raising=False)
    client = TestClient(create_app())
    assert client.get("/api/v1/health").json()["port"] == 8004
    monkeypatch.setenv("PORT", "8044")
    assert client.get("/api/v1/health").json()["port"] == 8044
