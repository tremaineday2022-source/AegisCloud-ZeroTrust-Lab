"""Enterprise Real-World Scanner & Multi-Tool SARIF 2.1.0 Hub for AegisCloud.

Enables real company usage without toy limits:
1. Recursively scans real Kubernetes YAML, Istio PeerAuthentication, Cloud/IAM/Entra/Okta/Vault/ZTNA
   JSON configs, and raw HTTP/1.1 captures from any local directory or CI checkout.
2. Ingests real SARIF 2.1.0 reports from industry-standard tools (Semgrep, Trivy, Gitleaks, Checkov,
   Bandit, OWASP ZAP), deduplicates findings, normalizes severities into canonical `aegis-finding.v1`,
   and generates executive Markdown reports & merged SARIF 2.1.0 for GitHub Code Scanning.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from app.engines import run_engine
from app.schemas import EngineResult, to_aegis_finding_v1, to_sarif

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "none": -1,
}

_SARIF_LEVEL_TO_SEV: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}

_SKIP_DIRS = frozenset(
    {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"}
)


class IngestSarifRequest(BaseModel):
    sarif_documents: list[dict[str, Any]] = Field(min_length=1, max_length=25)
    include_local_results: bool = False


def detect_engine_for_dict(data: dict[str, Any]) -> str | None:
    """Auto-detect which AegisCloud engine should audit a real parsed YAML/JSON config."""
    if any(
        k in data for k in ("raw_http", "cache_config", "host_header_check", "tls_dns_config", "api_gateway")
    ):
        return "http_edge"
    if any(k in data for k in ("k8s_manifest", "service_mesh", "seccomp_profile")):
        return "k8s_sandbox"
    if any(k in data for k in ("cloud_posture", "iam_policy_graph")):
        return "cloud_iam"
    if any(
        k in data
        for k in (
            "m365_entra",
            "okta_idp",
            "sharepoint_portal",
            "windows_ntlm",
            "vcenter_mgmt",
            "enterprise_edge",
        )
    ):
        return "enterprise_iam"
    if any(k in data for k in ("event_bus", "secrets_config", "ztna_access")):
        return "zero_trust_runtime"

    # Real raw Kubernetes / Istio manifests on disk
    kind = str(data.get("kind") or "")
    api_version = str(data.get("apiVersion") or "")
    if kind == "PeerAuthentication" or "istio.io" in api_version:
        return "k8s_sandbox"
    if kind in ("Pod", "Deployment", "DaemonSet", "StatefulSet") and "spec" in data:
        return "k8s_sandbox"
    if "defaultAction" in data and "syscalls" in data:
        return "k8s_sandbox"
    return None


def scan_file(path: Path) -> list[tuple[str, EngineResult]]:
    """Audit a single real config file (YAML, JSON, or raw HTTP/1.1) and return engine results."""
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return []

    if suffix in (".http", ".raw"):
        res = run_engine("http_edge", {"raw_http": text}, "hardened")
        return [(str(path), res)]

    if suffix in (".yaml", ".yml"):
        results: list[tuple[str, EngineResult]] = []
        try:
            docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        except yaml.YAMLError:
            return []
        for idx, doc in enumerate(docs):
            eng = detect_engine_for_dict(doc)
            if eng is None:
                continue
            label = f"{path}#doc{idx}" if len(docs) > 1 else str(path)
            if (
                eng == "k8s_sandbox"
                and "k8s_manifest" not in doc
                and "service_mesh" not in doc
                and "seccomp_profile" not in doc
            ):
                key = "service_mesh" if str(doc.get("kind") or "") == "PeerAuthentication" else "k8s_manifest"
                payload: dict[str, Any] = {key: doc}
            else:
                payload = doc
            results.append((label, run_engine(eng, payload, "hardened")))
        return results

    if suffix == ".json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return []
        if not isinstance(parsed, dict):
            return []
        eng = detect_engine_for_dict(parsed)
        if eng is None:
            return []
        if eng == "k8s_sandbox" and "defaultAction" in parsed and "seccomp_profile" not in parsed:
            payload = {"seccomp_profile": parsed}
        else:
            payload = parsed
        return [(str(path), run_engine(eng, payload, "hardened"))]

    return []


def scan_path(target: Path) -> dict[str, Any]:
    """Recursively scan a real file or directory of company configs/manifests."""
    files: list[Path] = []
    if target.is_file():
        files.append(target)
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in (".yaml", ".yml", ".json", ".http", ".raw"):
                files.append(p)
    else:
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    scanned_files = 0
    results: list[EngineResult] = []
    file_reports: list[dict[str, Any]] = []
    for f in files:
        file_hits = scan_file(f)
        if not file_hits:
            continue
        scanned_files += 1
        for label, res in file_hits:
            results.append(res)
            file_reports.append(
                {
                    "location": label,
                    "engine": res.engine,
                    "blocked": res.blocked,
                    "finding_count": len(res.findings),
                    "findings": [item.model_dump() for item in res.findings],
                }
            )

    aegis_findings = to_aegis_finding_v1(results)
    sarif_doc = to_sarif(results)
    counts = _severity_counts(aegis_findings)
    return {
        "target": str(target),
        "scanned_files": scanned_files,
        "findings_total": len(aegis_findings),
        "severity_counts": counts,
        "file_reports": file_reports,
        "aegis_findings_v1": aegis_findings,
        "sarif": sarif_doc,
        "markdown_report": build_executive_markdown(aegis_findings, tools=["AegisCloud-ZeroTrust-Lab"]),
    }


def _extract_sarif_severity(result_obj: dict[str, Any], rule_meta: dict[str, Any]) -> str:
    props = result_obj.get("properties") or {}
    rule_props = rule_meta.get("properties") or {}
    raw_sev = str(props.get("severity") or rule_props.get("severity") or "").strip().lower()
    if raw_sev in SEVERITY_RANK:
        return raw_sev
    sec_score = props.get("security-severity") or rule_props.get("security-severity")
    if sec_score is not None:
        try:
            score = float(sec_score)
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            return "low"
        except (TypeError, ValueError):
            pass
    level = str(result_obj.get("level") or "warning").lower()
    return _SARIF_LEVEL_TO_SEV.get(level, "medium")


def ingest_sarif_documents(
    sarif_documents: list[dict[str, Any]],
    extra_aegis_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Ingest, normalize, and deduplicate real SARIF 2.1.0 outputs from Semgrep/Trivy/Gitleaks/Checkov/ZAP."""
    unified: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()
    tools_seen: list[str] = []
    merged_runs: list[dict[str, Any]] = []

    for doc in sarif_documents:
        runs = doc.get("runs")
        if not isinstance(runs, list):
            raise TypeError("Invalid SARIF document: missing 'runs' list")
        for run in runs:
            if not isinstance(run, dict):
                continue
            merged_runs.append(run)
            driver = (run.get("tool") or {}).get("driver") or {}
            tool_name = str(driver.get("name") or "ExternalScanner")
            if tool_name not in tools_seen:
                tools_seen.append(tool_name)

            rules_by_id: dict[str, dict[str, Any]] = {}
            for r in driver.get("rules") or []:
                if isinstance(r, dict) and r.get("id"):
                    rules_by_id[str(r["id"])] = r

            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or "EXTERNAL-RULE")
                rule_meta = rules_by_id.get(rule_id, {})
                msg_text = str((res.get("message") or {}).get("text") or rule_meta.get("name") or rule_id)
                severity = _extract_sarif_severity(res, rule_meta)

                location = "repository"
                locs = res.get("locations") or []
                if isinstance(locs, list) and locs:
                    phys = (locs[0] or {}).get("physicalLocation") or {}
                    uri = str((phys.get("artifactLocation") or {}).get("uri") or "repository")
                    line = (phys.get("region") or {}).get("startLine")
                    location = f"{uri}:{line}" if line else uri

                cwe_id = "CWE-693"
                for tag in (rule_meta.get("properties") or {}).get("tags") or []:
                    tag_str = str(tag).upper()
                    if "CWE-" in tag_str:
                        idx = tag_str.index("CWE-")
                        cwe_id = tag_str[idx:].split("/")[0].split(":")[0]
                        break

                fp_raw = f"{tool_name}|{rule_id}|{location}|{msg_text[:80]}"
                fp = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:12]
                if fp in seen_fingerprints:
                    continue
                seen_fingerprints.add(fp)

                unified.append(
                    {
                        "schema_version": "aegis-finding.v1",
                        "finding_id": f"EXT-{fp.upper()}",
                        "source_app": "aegis-citadel",
                        "skill_ids": [],
                        "title": f"[{tool_name}] {rule_id}",
                        "severity": severity,
                        "confidence": "high",
                        "cwe_id": cwe_id,
                        "owasp_ref": "Enterprise-CI-SARIF",
                        "vrt_category": tool_name,
                        "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
                        if severity in ("critical", "high")
                        else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
                        "cvss_v40_vector": None,
                        "location": location,
                        "reproduction_cmd": f"Re-run {tool_name} against {location}",
                        "remediation_summary": msg_text[:400],
                        "gate_7q_passed": True,
                        "observed_at": datetime.now(UTC).isoformat(),
                        "metadata": {"scanner": tool_name, "rule_id": rule_id, "sarif_ingested": True},
                    }
                )

    for local_item in extra_aegis_findings or []:
        fp = hashlib.sha256(
            f"{local_item.get('finding_id')}|{local_item.get('location')}".encode()
        ).hexdigest()[:12]
        if fp not in seen_fingerprints:
            seen_fingerprints.add(fp)
            unified.append(local_item)
            if "AegisCloud-ZeroTrust-Lab" not in tools_seen:
                tools_seen.append("AegisCloud-ZeroTrust-Lab")

    unified.sort(key=lambda item: SEVERITY_RANK.get(str(item.get("severity", "info")), 0), reverse=True)
    counts = _severity_counts(unified)
    return {
        "schema_version": "aegis-finding.v1",
        "tools_ingested": tools_seen,
        "findings_total": len(unified),
        "severity_counts": counts,
        "findings": unified,
        "merged_sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": merged_runs,
        },
        "markdown_report": build_executive_markdown(unified, tools=tools_seen),
    }


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        counts[sev if sev in counts else "info"] += 1
    return counts


def exceeds_threshold(findings: list[dict[str, Any]], fail_on: str) -> bool:
    threshold = SEVERITY_RANK.get(fail_on.lower(), -1)
    if threshold < 0:
        return False
    return any(SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold for f in findings)


def build_executive_markdown(findings: list[dict[str, Any]], tools: list[str]) -> str:
    counts = _severity_counts(findings)
    lines = [
        "# Aegis Enterprise Security Gate Report",
        "",
        f"- **Scanners:** {', '.join(tools) if tools else 'AegisCloud-ZeroTrust-Lab'}",
        f"- **Total Unique Findings:** `{len(findings)}`",
        f"- **Severity Breakdown:** Critical `{counts['critical']}` · High `{counts['high']}` · Medium `{counts['medium']}` · Low `{counts['low']}`",
        "",
    ]
    if not findings:
        lines.append("> **PASS:** Zero security findings detected across all scanned targets.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Finding | Location | CWE | Summary |",
            "| :---: | :--- | :--- | :---: | :--- |",
        ]
    )
    for f in findings[:50]:
        sev = str(f.get("severity") or "info").upper()
        title = str(f.get("title") or f.get("finding_id") or "").replace("|", "/")
        loc = str(f.get("location") or "").replace("|", "/")
        cwe = str(f.get("cwe_id") or "—")
        rem = str(f.get("remediation_summary") or "").replace("\n", " ").replace("|", "/")[:140]
        lines.append(f"| **{sev}** | {title} | `{loc}` | `{cwe}` | {rem} |")
    return "\n".join(lines) + "\n"


_ZAP_RISK_TO_LEVEL: dict[str, tuple[str, str]] = {
    "3": ("error", "8.2"),
    "2": ("warning", "5.5"),
    "1": ("note", "3.1"),
    "0": ("none", "0.0"),
}


class IngestZapRequest(BaseModel):
    zap_report: dict[str, Any]
    include_local_results: bool = False


def convert_zap_json_to_sarif(zap_report: dict[str, Any]) -> dict[str, Any]:
    """Convert an official OWASP ZAP JSON report (`site[].alerts[]`) into canonical SARIF 2.1.0."""
    sites = zap_report.get("site")
    if not isinstance(sites, list):
        raise TypeError("Invalid OWASP ZAP JSON report: missing 'site' list")

    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or "https://staging.example")
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "ZAP-000")
            rule_id = f"ZAP-{plugin_id}"
            title = str(alert.get("alert") or alert.get("name") or rule_id)
            riskcode = str(alert.get("riskcode") or "1")
            level, sec_score = _ZAP_RISK_TO_LEVEL.get(riskcode, ("note", "3.1"))
            cwe_num = str(alert.get("cweid") or "").strip()
            tags = ["dast", "owasp-zap"]
            if cwe_num and cwe_num != "-1":
                tags.append(f"CWE-{cwe_num}")
            solution = str(alert.get("solution") or alert.get("desc") or title).strip()

            if rule_id not in rules_seen:
                rules_seen[rule_id] = {
                    "id": rule_id,
                    "name": title,
                    "shortDescription": {"text": title},
                    "properties": {"security-severity": sec_score, "tags": tags},
                }

            instances = alert.get("instances") or [{"uri": site_name}]
            if not isinstance(instances, list) or not instances:
                instances = [{"uri": site_name}]
            for inst in instances[:10]:
                uri = str((inst or {}).get("uri") or site_name) if isinstance(inst, dict) else site_name
                results.append(
                    {
                        "ruleId": rule_id,
                        "level": level,
                        "message": {"text": f"{title}: {solution}"[:400]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OWASP ZAP",
                        "version": str(zap_report.get("@version") or "2.15"),
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def get_sample_enterprise_sarif() -> list[dict[str, Any]]:
    """Return a realistic multi-tool Semgrep + Trivy + OWASP ZAP SARIF bundle for 1-click Hub demos."""
    zap_sample = convert_zap_json_to_sarif(
        {
            "@version": "2.15.0",
            "site": [
                {
                    "@name": "https://staging.company.example",
                    "alerts": [
                        {
                            "pluginid": "10038",
                            "alert": "Content Security Policy (CSP) Header Not Set",
                            "riskcode": "2",
                            "cweid": "693",
                            "solution": "Enforce a strict default-src 'self' Content-Security-Policy header.",
                            "instances": [{"uri": "https://staging.company.example/login"}],
                        }
                    ],
                }
            ],
        }
    )
    semgrep_sample: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.subprocess-shell-true",
                                "properties": {"security-severity": "8.8", "tags": ["CWE-78"]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.subprocess-shell-true",
                        "level": "error",
                        "message": {"text": "Avoid subprocess calls with shell=True; pass an argument list."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "services/deploy_hook.py"},
                                    "region": {"startLine": 47},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    trivy_sample: dict[str, Any] = {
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
                        "message": {"text": "Container 'payments-api' should not run as privileged."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "k8s/payments-deploy.yaml"},
                                    "region": {"startLine": 24},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    return [semgrep_sample, trivy_sample, zap_sample]
