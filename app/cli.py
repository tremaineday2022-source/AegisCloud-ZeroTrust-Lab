"""Production CLI for AegisCloud Enterprise Security Gate (`python3 -m app.cli`).

Usage:
    python3 -m app.cli scan ./k8s --format sarif --out aegis.sarif.json --fail-on high
    python3 -m app.cli ingest-sarif semgrep.sarif trivy.sarif gitleaks.sarif --format markdown --out summary.md --fail-on high
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from app.enterprise_hub import (
    convert_zap_json_to_sarif,
    exceeds_threshold,
    ingest_sarif_documents,
    scan_path,
)


def _write_output(text: str, out_path: str | None) -> None:
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegis-cloud-cli",
        description="AegisCloud Real-World Config Scanner & Multi-Tool SARIF 2.1.0 CI Gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a real file or directory of K8s/Cloud/IAM/HTTP configs")
    p_scan.add_argument("target", help="Path to file or directory to scan")
    p_scan.add_argument(
        "--format",
        choices=("json", "sarif", "aegis-finding-v1", "markdown"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    p_scan.add_argument("--out", default=None, help="Optional output file path")
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high)",
    )

    p_ing = sub.add_parser(
        "ingest-sarif",
        help="Merge and normalize real SARIF 2.1.0 outputs from Semgrep, Trivy, Gitleaks, Checkov, ZAP",
    )
    p_ing.add_argument("files", nargs="+", help="One or more SARIF 2.1.0 JSON files")
    p_ing.add_argument(
        "--format",
        choices=("json", "sarif", "aegis-finding-v1", "markdown"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    p_ing.add_argument("--out", default=None, help="Optional output file path")
    p_ing.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high)",
    )

    p_zap = sub.add_parser(
        "ingest-zap",
        help="Convert and normalize an official OWASP ZAP JSON report (`-J report_json.json`) into SARIF 2.1.0 / Markdown",
    )
    p_zap.add_argument("file", help="Path to OWASP ZAP JSON report")
    p_zap.add_argument(
        "--format",
        choices=("json", "sarif", "aegis-finding-v1", "markdown"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    p_zap.add_argument("--out", default=None, help="Optional output file path")
    p_zap.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high)",
    )

    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = scan_path(Path(args.target))
        except FileNotFoundError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2

        findings: list[dict[str, Any]] = report["aegis_findings_v1"]
        if args.format == "sarif":
            payload_str = json.dumps(report["sarif"], indent=2)
        elif args.format == "aegis-finding-v1":
            payload_str = json.dumps(
                {"schema_version": "aegis-finding.v1", "source_app": "aegis-citadel", "findings": findings},
                indent=2,
            )
        elif args.format == "json":
            payload_str = json.dumps(report, indent=2)
        else:
            payload_str = str(report["markdown_report"])

        _write_output(payload_str, args.out)
        return 1 if exceeds_threshold(findings, args.fail_on) else 0

    if args.command == "ingest-zap":
        p = Path(args.file)
        if not p.exists():
            sys.stderr.write(f"error: ZAP report not found: {p}\n")
            return 2
        try:
            raw_zap = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw_zap, dict):
                raise TypeError("OWASP ZAP JSON root must be an object")
            sarif_doc = convert_zap_json_to_sarif(raw_zap)
            merged = ingest_sarif_documents([sarif_doc])
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            sys.stderr.write(f"error: invalid ZAP report: {exc}\n")
            return 2
        findings = merged["findings"]
        if args.format == "sarif":
            payload_str = json.dumps(merged["merged_sarif"], indent=2)
        elif args.format == "aegis-finding-v1":
            payload_str = json.dumps(
                {
                    "schema_version": "aegis-finding.v1",
                    "tools_ingested": merged["tools_ingested"],
                    "findings": findings,
                },
                indent=2,
            )
        elif args.format == "json":
            payload_str = json.dumps(merged, indent=2)
        else:
            payload_str = str(merged["markdown_report"])
        _write_output(payload_str, args.out)
        return 1 if exceeds_threshold(findings, args.fail_on) else 0

    # ingest-sarif
    docs: list[dict[str, Any]] = []
    for raw_path in args.files:
        p = Path(raw_path)
        if not p.exists():
            sys.stderr.write(f"error: SARIF file not found: {p}\n")
            return 2
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"error: invalid JSON in {p}: {exc}\n")
            return 2
        if not isinstance(loaded, dict):
            sys.stderr.write(f"error: SARIF root must be a JSON object in {p}\n")
            return 2
        docs.append(loaded)

    try:
        merged = ingest_sarif_documents(docs)
    except (TypeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    findings = merged["findings"]
    if args.format == "sarif":
        payload_str = json.dumps(merged["merged_sarif"], indent=2)
    elif args.format == "aegis-finding-v1":
        payload_str = json.dumps(
            {
                "schema_version": "aegis-finding.v1",
                "tools_ingested": merged["tools_ingested"],
                "findings": findings,
            },
            indent=2,
        )
    elif args.format == "json":
        payload_str = json.dumps(merged, indent=2)
    else:
        payload_str = str(merged["markdown_report"])

    _write_output(payload_str, args.out)
    return 1 if exceeds_threshold(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
