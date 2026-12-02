"""Tests for AegisCloud Purple-Team Upgrades: Evasion Mutator, Blind Drill, and Isolated Range."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]
from fastapi.testclient import TestClient

from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "engine",
    ["http_edge", "k8s_sandbox", "cloud_iam", "enterprise_iam", "zero_trust_runtime"],
)
def test_evasion_mutator_all_engines_hardened_resilient(engine: str) -> None:
    client = TestClient(create_app())
    resp = client.post("/api/redteam/mutate", json={"engine": engine, "format": "json", "content": ""})
    assert resp.status_code == 200
    body = resp.json()
    summary = body["summary"]
    assert summary["variants_tested"] == 5
    assert summary["vulnerable_exposed"] == 5
    assert summary["hardened_caught"] == 5
    assert summary["bypasses_found"] == 0
    assert summary["resilience_score"] == 1.0
    assert "def test_regression_" in body["generated_pytest"]


def test_evasion_mutator_with_custom_http_seed_and_space_before_colon() -> None:
    client = TestClient(create_app())
    raw = "POST / HTTP/1.1\r\nHost: api.aegis.example\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"
    resp = client.post(
        "/api/redteam/mutate",
        json={"engine": "http_edge", "format": "raw_http", "content": raw},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["summary"]["variants_tested"] == 6
    assert body["summary"]["bypasses_found"] == 0
    assert body["variants"][0]["variant_id"] == "http_edge-ev-00-custom-seed"
    assert body["variants"][0]["hardened_blocked"] is True


def test_evasion_mutator_locked_404_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    client = TestClient(create_app())
    resp = client.post(
        "/api/redteam/mutate", json={"engine": "http_edge", "format": "raw_http", "content": ""}
    )
    assert resp.status_code == 404


def test_blind_drill_start_and_grade_flow() -> None:
    client = TestClient(create_app())
    start_resp = client.post("/api/drill/start", json={"engine": "http_edge", "seed": 7})
    assert start_resp.status_code == 200
    drill = start_resp.json()
    drill_id = drill["drill_id"]
    assert drill["raw_artifact"]
    assert len(drill["skill_options"]) == 19
    assert len(drill["remediation_options"]) == 19

    # Submit a diagnosis and verify structured grading + single-use lock
    grade_resp = client.post(
        "/api/drill/grade",
        json={
            "drill_id": drill_id,
            "verdict": "attack",
            "suspected_skill_id": 55,
            "remediation_key": "reject_ambiguous_http_framing",
        },
    )
    assert grade_resp.status_code == 200
    graded = grade_resp.json()
    assert 0 <= graded["score"] <= 100
    assert graded["session_stats"]["drills_completed"] == 1
    assert "answer_key" in graded

    # Re-grading the same drill_id returns 404
    dup = client.post(
        "/api/drill/grade",
        json={
            "drill_id": drill_id,
            "verdict": "attack",
            "suspected_skill_id": 55,
            "remediation_key": "reject_ambiguous_http_framing",
        },
    )
    assert dup.status_code == 404


def test_isolated_docker_purple_range_compose_invariants() -> None:
    compose_file = REPO_ROOT / "docker-compose.purple-lab.yml"
    assert compose_file.exists()
    data = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
    # Zero external egress enforced via internal: true
    assert data["networks"]["aegis_isolated_range"]["internal"] is True
    for svc_name, svc in data["services"].items():
        assert svc["read_only"] is True, f"{svc_name} must use read_only rootfs"
        assert "ALL" in svc["cap_drop"], f"{svc_name} must drop ALL capabilities"
        for port_mapping in svc["ports"]:
            assert str(port_mapping).startswith("127.0.0.1:"), f"{svc_name} port must bind 127.0.0.1 only"


def test_purple_range_target_app_vuln_vs_hardened(monkeypatch: pytest.MonkeyPatch) -> None:
    spec = importlib.util.spec_from_file_location(
        "purple_target", REPO_ROOT / "purple_range" / "target_app.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    client = TestClient(mod.app)

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("TARGET_MODE", "vulnerable")
    v_reset = client.get("/reset-password", headers={"X-Forwarded-Host": "evil.cdn.test"})
    assert v_reset.status_code == 200
    assert "evil.cdn.test" in v_reset.json()["reset_url"]
    v_imds = client.get("/latest/meta-data/iam/security-credentials/demo-role")
    assert v_imds.status_code == 200

    monkeypatch.setenv("TARGET_MODE", "hardened")
    h_reset = client.get(
        "/reset-password", headers={"Host": "api.aegis.example", "X-Forwarded-Host": "evil.cdn.test"}
    )
    assert h_reset.status_code == 200
    assert "evil.cdn.test" not in h_reset.json()["reset_url"]
    assert "no-store" in h_reset.headers["cache-control"]
    h_imds_unauth = client.get("/latest/meta-data/iam/security-credentials/demo-role")
    assert h_imds_unauth.status_code == 401
    tok = client.put("/latest/api/token", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}).json()[
        "token"
    ]
    h_imds_auth = client.get(
        "/latest/meta-data/iam/security-credentials/demo-role",
        headers={"X-aws-ec2-metadata-token": tok},
    )
    assert h_imds_auth.status_code == 200
