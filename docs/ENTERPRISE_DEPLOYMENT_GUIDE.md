# Enterprise Production Deployment & Real-Tool Integration Guide

This guide explains how to run the **Aegis Suite** on **real company repositories, real cloud/Kubernetes configs, real industry security scanners, and real live LLMs**—with zero toy-demo ceilings.

---

## 1. Scan Real Company Configs & Kubernetes Manifests (`AegisCloud` CLI)

Point the built-in CLI directly at any real repo, Helm output, Kubernetes folder, or exported IAM JSON directory:

```bash
# Audit real K8s/Istio YAML, IAM/Cloud JSON, and raw HTTP captures; fail CI on high/critical
python3 -m app.cli scan /path/to/company-infra --format markdown --fail-on high

# Export SARIF 2.1.0 directly for GitHub Code Scanning / Security Tab
python3 -m app.cli scan /path/to/company-infra --format sarif --out aegiscloud.sarif --fail-on none
```

---

## 2. Combine Real Industry Scanners (`Semgrep`, `Trivy`, `Gitleaks`, `Checkov`, `OWASP ZAP`)

Run the industry-standard tools your company authorizes and feed their real SARIF 2.1.0 files into AegisCloud's **Enterprise SARIF Hub** (via CLI or the Web UI **Enterprise SARIF Hub** tab):

```bash
# 1. Code SAST (Semgrep)
semgrep scan --config auto --sarif -o semgrep.sarif .

# 2. Container, CVE & IaC Misconfig (Trivy)
trivy fs --scanners vuln,misconfig,secret --format sarif -o trivy.sarif .

# 3. Secret Detection (Gitleaks)
gitleaks detect --report-format sarif --report-path gitleaks.sarif --no-git

# 4. Merge, deduplicate, generate Executive Markdown + unified aegis-finding.v1, and gate CI:
python3 -m app.cli ingest-sarif semgrep.sarif trivy.sarif gitleaks.sarif \
  --format markdown --out executive-report.md --fail-on high
```

You can also paste any SARIF 2.1.0 JSON directly into **`http://127.0.0.1:8004/` → Enterprise SARIF Hub** (or `POST /api/enterprise/ingest-sarif`) to inspect normalized findings, record them into the Ed25519 audit ledger, and export `aegis-finding.v1` JSON or Markdown reports.

---

## 3. Authorized Staging Website DAST (OWASP ZAP Baseline -> GitHub Security Tab)

Run official **OWASP ZAP Baseline** strictly against your company's explicitly authorized staging URL using [`.github/workflows/aegis-authorized-dast.yml`](../.github/workflows/aegis-authorized-dast.yml) (requires `confirm_written_authorization: YES`), or convert any local ZAP JSON report directly via CLI:

```bash
python3 -m app.cli ingest-zap report_json.json --format sarif --out zap-dast.sarif --fail-on high
```

## 4. Drop-In GitHub Actions CI/CD Gate & 5-Pillar Suite Check

- Call [`.github/workflows/aegis-enterprise-gate.yml`](../.github/workflows/aegis-enterprise-gate.yml) from any company repository to scan every Pull Request, block critical/high issues automatically, post a Markdown summary to the PR job summary, and upload unified SARIF 2.1.0 findings straight into **GitHub → Security → Code Scanning**.
- Verify live 5-Pillar `130/130` portfolio integrity & zero port collisions across all 5 repos at any time:
  ```bash
  python3 tools/verify_five_pillar_suite.py
  ```

## 5. Production Deployment Safety Checklist

When deploying any Aegis workbench inside a company environment:
- Set **`APP_ENV=production`** — automatically locks all deliberately vulnerable/red-team lab routes to `404 Not Found` while keeping every defensive analyzer, SARIF hub, and audit ledger active.
- On **`AegisMind` (`LMM-ai-engineering-app`)**, configure real company `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` and `ACCESS_TOKEN` in `.env` so the 4-layer LLM firewall and Ed25519 Merkle SIEM guard live production AI traffic.
- On **`AegisOSINT` (`Osint-ai-ultra-deep-`)**, run Phase 8 connectors against your company's own real GitHub Actions workflows, CycloneDX/SPDX SBOMs, Android APKs, and public domains.
