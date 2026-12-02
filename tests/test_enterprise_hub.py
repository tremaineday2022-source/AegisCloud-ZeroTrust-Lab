"""Tests for AegisCloud Enterprise Real-World Config Scanner, CLI & Multi-Tool SARIF 2.1.0 Hub."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]
from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.enterprise_hub import ingest_sarif_documents, scan_path
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]

SAMPLE_SEMGREP_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "Semgrep",
                    "rules": [
                        {
                            "id": "python.lang.security.audit.subprocess-shell-true",
                            "properties": {"security-severity": "8.8", "tags": ["security", "CWE-78"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "python.lang.security.audit.subprocess-shell-true",
                    "level": "error",
                    "message": {"text": "Detected subprocess call with shell=True."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/deploy.py"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}

SAMPLE_TRIVY_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "Trivy",
                    "rules": [
                        {
                            "id": "AVD-KSV-0017",
                            "properties": {"security-severity": "9.4", "tags": ["CWE-250"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "AVD-KSV-0017",
                    "level": "error",
                    "message": {"text": "Container should not run as privileged."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "k8s/api-deploy.yaml"},
                                "region": {"startLine": 19},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}


def test_real_directory_scan_and_cli_exit_codes(tmp_path: Path) -> None:
    bad_pod = tmp_path / "pod.yaml"
    bad_pod.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: prod-api\nspec:\n  hostPID: true\n"
        "  containers:\n    - name: api\n      image: python:3.12\n      securityContext:\n        privileged: true\n",
        encoding="utf-8",
    )
    bad_http = tmp_path / "capture.http"
    bad_http.write_text(
        "POST /login HTTP/1.1\r\nHost: api.aegis.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        encoding="utf-8",
    )

    report = scan_path(tmp_path)
    assert report["scanned_files"] == 2
    assert report["findings_total"] >= 2
    assert report["severity_counts"]["critical"] >= 2
    assert "# Aegis Enterprise Security Gate Report" in report["markdown_report"]

    out_sarif = tmp_path / "out.sarif"
    rc_fail = cli_main(
        ["scan", str(tmp_path), "--format", "sarif", "--out", str(out_sarif), "--fail-on", "high"]
    )
    assert rc_fail == 1
    sarif_parsed = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif_parsed["version"] == "2.1.0"
    assert len(sarif_parsed["runs"][0]["results"]) >= 2

    rc_pass = cli_main(["scan", str(tmp_path), "--format", "markdown", "--fail-on", "none"])
    assert rc_pass == 0


def test_clean_hardened_directory_passes_cli_gate(tmp_path: Path) -> None:
    good_pod = tmp_path / "hardened-pod.yaml"
    good_pod.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: safe-api\nspec:\n  automountServiceAccountToken: false\n"
        "  containers:\n    - name: api\n      image: python:3.12-slim\n      securityContext:\n"
        "        runAsNonRoot: true\n        readOnlyRootFilesystem: true\n",
        encoding="utf-8",
    )
    rc = cli_main(["scan", str(tmp_path), "--format", "json", "--fail-on", "low"])
    assert rc == 0


def test_multitool_sarif_ingestion_dedup_and_cli(tmp_path: Path) -> None:
    f1 = tmp_path / "semgrep.sarif"
    f2 = tmp_path / "trivy.sarif"
    f1.write_text(json.dumps(SAMPLE_SEMGREP_SARIF), encoding="utf-8")
    f2.write_text(json.dumps(SAMPLE_TRIVY_SARIF), encoding="utf-8")

    # Duplicate doc intentionally passed twice to verify deduplication
    merged = ingest_sarif_documents([SAMPLE_SEMGREP_SARIF, SAMPLE_TRIVY_SARIF, SAMPLE_TRIVY_SARIF])
    assert merged["findings_total"] == 2
    assert set(merged["tools_ingested"]) == {"Semgrep", "Trivy"}
    assert merged["severity_counts"]["critical"] == 1
    assert merged["severity_counts"]["high"] == 1
    assert merged["findings"][0]["cwe_id"] == "CWE-250"

    out_md = tmp_path / "exec.md"
    rc = cli_main(
        [
            "ingest-sarif",
            str(f1),
            str(f2),
            "--format",
            "markdown",
            "--out",
            str(out_md),
            "--fail-on",
            "critical",
        ]
    )
    assert rc == 1
    assert "Semgrep" in out_md.read_text(encoding="utf-8")
    assert "Trivy" in out_md.read_text(encoding="utf-8")


def test_enterprise_sarif_api_works_even_in_production_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    client = TestClient(create_app())
    resp = client.post(
        "/api/enterprise/ingest-sarif",
        json={"sarif_documents": [SAMPLE_SEMGREP_SARIF, SAMPLE_TRIVY_SARIF], "include_local_results": False},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["findings_total"] == 2
    assert "Trivy" in body["tools_ingested"]
    assert "Semgrep" in body["tools_ingested"]


def test_enterprise_github_workflow_is_sha_pinned_and_valid_yaml() -> None:
    for wf_name in ("aegis-enterprise-gate.yml", "aegis-authorized-dast.yml"):
        wf_path = REPO_ROOT / ".github" / "workflows" / wf_name
        assert wf_path.exists(), f"Missing workflow {wf_name}"
        wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        assert wf["permissions"]["contents"] == "read"
        assert wf["permissions"]["security-events"] == "write"
        for job in wf["jobs"].values():
            for step in job["steps"]:
                uses = step.get("uses")
                if uses:
                    assert re.search(r"@[0-9a-f]{40}$", str(uses)), f"Workflow action not SHA-pinned: {uses}"


def test_owasp_zap_json_conversion_cli_and_api(tmp_path: Path) -> None:
    zap_sample = {
        "@version": "2.15.0",
        "site": [
            {
                "@name": "https://staging.company.example",
                "alerts": [
                    {
                        "pluginid": "10038",
                        "alert": "Content Security Policy (CSP) Header Not Set",
                        "riskcode": "3",
                        "cweid": "693",
                        "solution": "Enforce strict CSP.",
                        "instances": [{"uri": "https://staging.company.example/login"}],
                    }
                ],
            }
        ],
    }
    zap_file = tmp_path / "report_json.json"
    zap_file.write_text(json.dumps(zap_sample), encoding="utf-8")
    out_sarif = tmp_path / "zap.sarif"
    rc = cli_main(
        ["ingest-zap", str(zap_file), "--format", "sarif", "--out", str(out_sarif), "--fail-on", "high"]
    )
    assert rc == 1
    parsed = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert parsed["runs"][0]["tool"]["driver"]["name"] == "OWASP ZAP"
    assert parsed["runs"][0]["results"][0]["ruleId"] == "ZAP-10038"

    client = TestClient(create_app())
    api_resp = client.post("/api/enterprise/ingest-zap", json={"zap_report": zap_sample})
    assert api_resp.status_code == 200
    assert api_resp.json()["findings_total"] == 1
    assert api_resp.json()["findings"][0]["cwe_id"] == "CWE-693"

    sample_resp = client.get("/api/enterprise/sample-sarif")
    assert sample_resp.status_code == 200
    assert len(sample_resp.json()["sarif_documents"]) == 3
