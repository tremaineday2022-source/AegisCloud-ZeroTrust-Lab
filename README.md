<p align="center">
  <img src="docs/banner.svg" alt="AegisCloud — Pillar 04: 19 Category 4 Skills, HTTP Desync and Cache, Kubernetes Seccomp and mTLS, Cloud IAM Graphs, Entra, Okta, and ZTNA" width="100%" />
</p>

<p align="center">
  <strong>Version 1.1.0</strong> &nbsp;·&nbsp;
  <strong>19 Category 4 Skills</strong> &nbsp;·&nbsp;
  <strong>38 Scenarios</strong> &nbsp;·&nbsp;
  <strong>0.0% Benign FPR</strong> &nbsp;·&nbsp;
  <strong>19/19 (100%) Mutations Killed</strong> &nbsp;·&nbsp;
  <strong>Port <code>8004</code></strong> &nbsp;·&nbsp;
  <strong>Research &amp; Educational Use ONLY</strong>
</p>

> **Offline & Production Safety Guarantee:** Every HTTP desync parser, Kubernetes manifest auditor, Cloud IAM BFS privilege-escalation solver, and Enterprise Identity verifier runs **100% offline in pure Python** with zero paid AWS/Azure/GCP/Okta accounts required—and locks all `mode="vulnerable"` lab routes to **`404 Not Found`** under `APP_ENV=production`.

---

## Why I Built AegisCloud Zero-Trust Lab

Cloud, network transport, container runtime, and enterprise identity misconfigurations cause the majority of real-world breaches—yet students and defenders rarely have safe, zero-cost access to AWS IAM graphs, Istio meshes, Entra ID Conditional Access, Okta FastPass, NTLM/SMB relays, or vCenter appliances:
- **5 Deterministic Offline Engines** map all **19 Category 4 skills** 1-to-1 with side-by-side vulnerable vs. hardened diffs and interactive visualizers (SVG IAM Escalation Graph + Raw HTTP/1.1 Smuggling Frame Inspector).
- **Zero-False-Positive Empirical Gate:** Every single attack/misconfiguration scenario (`19`) is paired with a hard-negative benign control (`19`) verified at **`0.0%` FPR** with 95% Wilson confidence intervals and **`19/19 (100.0%)`** single-bug mutation kills.
- **Cross-Portfolio Interop:** Exports **`aegis.manifest.json`**, **`aegis-finding.v1`**, **`aegis.bundle.v1`**, and **SARIF 2.1.0**, plus an **Ed25519 Signed Tree Head** audit ledger.

---

## The 5-Pillar Aegis Suite (`130 / 130` Skills, Zero Overlap)

| Pillar | Repository | Port | Skills | Mission |
| :---: | :--- | :---: | :---: | :--- |
| 1 | `Osint-ai-ultra-deep-` (**AegisOSINT**) | `8000` | 14 | Ethical OSINT, Reverse Infra, Supply-Chain SBOM, Android APK, IoT & Web3 Forensics |
| 2 | `LMM-ai-engineering-app` (**AegisMind**) | `8001` | 10 | LLM Prompt/RAG/Agent Guardrails, Tamper-Evident Merkle Log & Statistical Benchmarks |
| 3 | `aegis-forge` (**AegisForge**) | `8003` | 62 + 16 cmds | AppSec Labs, Applied Crypto, Post-Quantum, Federated ML, Rust, RASP, Fuzzing & Reports |
| **4** | **`AegisCloud-ZeroTrust-Lab` (AegisCloud — This Repo)** | **`8004`** | **19** | **HTTP Desync/Cache, K8s/Seccomp/mTLS, Cloud IAM Graphs, Entra/Okta & ZTNA** |
| 5 | `aegis-watch` (**AegisWatch**) | `8005` | 25 (`#106–#130`) | Blue-Team SOC (Sigma/YARA/ATT&CK+ATLAS), PCAP Forensics, Zero-Exec ML Weights, DFIR & FAIR Risk |

---

## Zero-Trust Verification Architecture

```mermaid
flowchart LR
    RED["Red Attack / Misconfig Inputs\nCL.TE Smuggle · Privileged Pod\nIAM PassRole Cycle · NTLM Relay"] --> ENG["5 Deterministic Offline Engines\nhttp_edge · k8s_sandbox · cloud_iam\nenterprise_iam · zero_trust_runtime"]
    ENG --> BLUE["Hardened Posture & Diffs\nStrict mTLS · IMDSv2 · FIDO2\nVault Ephemeral Lease · ZTNA"]
    BLUE --> GATE["38-Scenario Empirical Gate\n19/19 Attacks Blocked · 0.0% FPR\n19/19 (100%) Mutation Kill Rate"]
    GATE --> EXP["Ed25519 Signed Audit Ledger\naegis-finding.v1 · aegis.bundle.v1\nSARIF 2.1.0 & Portfolio Interop"]
```

---

## The 5 Deterministic Security Engines — Dual Red-vs-Blue Playbook (19 Skills)

### Engine 1: HTTP Edge, Transport & API Gateway ([`http_edge.py`](app/engines/http_edge.py) · `#55, #56, #57, #59, #98`)

| Skill | What Breaks (Red / Transport Attack) | How AegisCloud Closes It (Blue / Hardened Proof) |
| :--- | :--- | :--- |
| **`#55` HTTP/1.1 Request Smuggling (`CL.TE` / `TE.CL`)** | Conflicting `Content-Length` and `Transfer-Encoding: chunked` headers desynchronize front-end proxies from origin servers. | Raw-byte RFC 9112 parser rejects ambiguous framing and visualizes exact byte boundaries in the Smuggling Frame Inspector. |
| **`#56` Web Cache Poisoning** | Unkeyed `X-Forwarded-Host` headers inject malicious script origins into shared CDN/proxy caches. | Enforces `Cache-Control: private, no-store` on dynamic responses and rejects unkeyed host overrides. |
| **`#57` Host Header Injection** | Untrusted `Host` headers poison password-reset links and virtual-host routing. | Pins canonical server host allow-lists and base URLs independent of request headers. |
| **`#59` TLS 1.3, HSTS, DMARC & DNS-AXFR** | Legacy TLS 1.0/1.1 downgrades, missing DMARC reject policies, and open DNS `AXFR` zone transfers leak infrastructure. | Enforces TLS 1.3+, `Strict-Transport-Security`, `DMARC p=reject`, and restricted zone transfers. |
| **`#98` API Gateway Central Auth & Rate Caps** | Direct origin exposure skips centralized JWT verification, sliding-window rate limits, and payload byte caps. | Validates central gateway auth enforcement, request body limits, and per-client throttling. |

---

### Engine 2: Kubernetes, Service Mesh mTLS & Seccomp Sandbox ([`k8s_sandbox.py`](app/engines/k8s_sandbox.py) · `#62, #89, #92`)

| Skill | What Breaks (Container / Cluster Escape) | How AegisCloud Closes It (Blue / Hardened Proof) |
| :--- | :--- | :--- |
| **`#62` Kubernetes Pod & RBAC Escape** | Privileged pods mounting `/var/run/docker.sock` with root UIDs and auto-mounted service account tokens enable host takeover. | Enforces `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `automountServiceAccountToken: false`. |
| **`#89` Service Mesh STRICT mTLS** | Istio/Linkerd `PeerAuthentication: PERMISSIVE` allows silent downgrade to plaintext east-west cluster traffic. | Requires namespace/mesh-wide `mode: STRICT` mTLS with SPIFFE identity verification. |
| **`#92` Seccomp & AppArmor Syscall Sandbox** | `Unconfined` containers allow dangerous syscalls (`ptrace`, `bpf`, `mount`) used in kernel exploits. | Requires `RuntimeDefault` / custom least-privilege Seccomp + confined AppArmor profiles. |

---

### Engine 3: Cloud Posture & BFS IAM Escalation Graph ([`cloud_iam.py`](app/engines/cloud_iam.py) · `#63, #66`)

| Skill | What Breaks (Cloud Misconfiguration / Escalation) | How AegisCloud Closes It (Blue / Hardened Proof) |
| :--- | :--- | :--- |
| **`#63` Cloud Storage, IMDSv1 & Network Perimeter** | Public S3/GCS buckets, SSRF-vulnerable IMDSv1 (`HopLimit > 1`), and `0.0.0.0/0` SSH/Postgres security groups expose credentials. | Verifies Public Access Block, **IMDSv2 (`HttpTokens: required`, `HopLimit: 1`)**, and HTTPS-only ingress rules. |
| **`#66` IAM Privilege Escalation & Confused Deputy** | Cyclic `iam:PassRole` + `sts:AssumeRole` chains and missing `sts:ExternalId` conditions let low-priv principals reach `AdministratorAccess`. | **Bounded BFS IAM Graph Solver** detects shortest escalation paths and renders the interactive SVG attack graph vs. scoped OIDC trust. |

---

### Engine 4: Enterprise Identity & Perimeter Hardening ([`enterprise_iam.py`](app/engines/enterprise_iam.py) · `#64, #65, #67, #68, #69, #70`)

| Skill | What Breaks (Enterprise Identity Attack) | How AegisCloud Closes It (Blue / Hardened Proof) |
| :--- | :--- | :--- |
| **`#64` Entra ID / M365 Legacy Auth & OAuth Consent** | Basic/legacy auth bypasses MFA while unrestricted user OAuth consent enables illicit consent-grant phishing. | Enforces Conditional Access blocking legacy protocols, phishing-resistant **FIDO2**, and admin-only OAuth consent. |
| **`#65` Okta MFA Downgrade & User Enumeration** | SMS fallback and verbose login errors permit SIM-swap takeovers and account enumeration. | Verifies **Okta FastPass**, device-bound sessions, and uniform authentication responses. |
| **`#67` SharePoint SOAP & Anonymous Exposure** | Exposed `Authentication.asmx` SOAP endpoints and anonymous list links leak internal corporate documents. | Verifies patched builds with legacy SOAP endpoints and anonymous sharing disabled. |
| **`#68` NTLMv1 Relay & Unsigned SMB** | Public NTLMv1 endpoints without Extended Protection for Authentication (EPA) or SMB signing enable credential relay. | Enforces Modern Auth, **EPA**, and mandatory **SMB signing**. |
| **`#69` vCenter Management Plane Isolation** | Hypervisor consoles reachable from the corporate LAN with stale SAML signing certificates risk full fleet compromise. | Verifies bastion-only management network isolation and rotated SAML certificates. |
| **`#70` Legacy SSL-VPN vs. Pre-Auth mTLS Edge ZTNA** | Internet-facing SSL-VPN portals and exposed WAN admin interfaces are prime pre-auth RCE targets. | Enforces pre-authentication **mTLS ZTNA** edge gateways with WAN management disabled. |

---

### Engine 5: Event Bus, Ephemeral Vault Leases & Runtime ZTNA ([`zero_trust_runtime.py`](app/engines/zero_trust_runtime.py) · `#91, #93, #100`)

| Skill | What Breaks (Runtime Zero-Trust Failure) | How AegisCloud Closes It (Blue / Hardened Proof) |
| :--- | :--- | :--- |
| **`#91` Event-Bus / Kafka Message Spoofing** | Unsigned messages injected across tenant topics forge billing, auth, or workflow events. | Enforces **HMAC-SHA256 signed envelopes** and strict tenant-scoped topic ACLs. |
| **`#93` Static Secrets vs. Ephemeral Vault Leases** | Hardcoded database passwords and long-lived static credentials survive breaches for months. | Detects static secrets and verifies short-TTL (15-minute) dynamic **Vault OIDC** database leases. |
| **`#100` Implicit VPN Perimeter vs. Continuous ZTNA** | Flat subnets trust unencrypted devices once past a perimeter VPN. | Requires continuous identity verification, compliant disk-encrypted device posture, and micro-segmented least-privilege routes. |

---

## Obsidian & Amethyst Command Center Showcase

| 38-Scenario Live Scoreboard & 95% Wilson CI | Interactive SVG IAM Escalation Graph & HTTP Frame Inspector |
| :---: | :---: |
| ![AegisCloud Live Scoreboard](docs/screenshots/aegiscloud_scoreboard.png) | ![AegisCloud Visualizers](docs/screenshots/aegiscloud_visualizers.png) |

---

## Complete Skill, Scenario & API Encyclopedia

<details>
<summary><strong>Expand: All 19 Category-4 Skills &amp; 38 Scenarios (<code>atk-*</code> vs. <code>ben-*</code>)</strong></summary>

| Skill | Engine | Attack Scenario ID | Hard-Negative Benign ID |
| :---: | :--- | :--- | :--- |
| **`#55`** | [`http_edge.py`](app/engines/http_edge.py) | `atk-055-smuggle` | `ben-055-http-clean` |
| **`#56`** | [`http_edge.py`](app/engines/http_edge.py) | `atk-056-cache-poison` | `ben-056-cache-safe` |
| **`#57`** | [`http_edge.py`](app/engines/http_edge.py) | `atk-057-host-header` | `ben-057-host-pinned` |
| **`#59`** | [`http_edge.py`](app/engines/http_edge.py) | `atk-059-tls-axfr` | `ben-059-tls13-harden` |
| **`#62`** | [`k8s_sandbox.py`](app/engines/k8s_sandbox.py) | `atk-062-k8s-escape` | `ben-062-k8s-hardened` |
| **`#63`** | [`cloud_iam.py`](app/engines/cloud_iam.py) | `atk-063-cloud-imds` | `ben-063-cloud-hardened` |
| **`#64`** | [`enterprise_iam.py`](app/engines/enterprise_iam.py) | `atk-064-m365-legacy` | `ben-064-m365-fido2` |
| **`#65`** | [`enterprise_iam.py`](app/engines/enterprise_iam.py) | `atk-065-okta-downgrade` | `ben-065-okta-fastpass` |
| **`#66`** | [`cloud_iam.py`](app/engines/cloud_iam.py) | `atk-066-iam-privesc` | `ben-066-iam-least-priv` |
| **`#67`** | [`enterprise_iam.py`](app/engines/enterprise_iam.py) | `atk-067-sharepoint-soap` | `ben-067-sharepoint-locked` |
| **`#68`** | [`enterprise_iam.py`](app/engines/enterprise_iam.py) | `atk-068-ntlm-relay` | `ben-068-ntlm-hardened` |
| **`#69`** | [`enterprise_iam.py`](app/engines/enterprise_iam.py) | `atk-069-vcenter-exposed` | `ben-069-vcenter-bastion` |
| **`#70`** | [`enterprise_iam.py`](app/engines/enterprise_iam.py) | `atk-070-edge-sslvpn` | `ben-070-edge-ztna` |
| **`#89`** | [`k8s_sandbox.py`](app/engines/k8s_sandbox.py) | `atk-089-mesh-permissive` | `ben-089-mesh-strict` |
| **`#91`** | [`zero_trust_runtime.py`](app/engines/zero_trust_runtime.py) | `atk-091-bus-spoof` | `ben-091-bus-signed` |
| **`#92`** | [`k8s_sandbox.py`](app/engines/k8s_sandbox.py) | `atk-092-seccomp-unconfined` | `ben-092-seccomp-confined` |
| **`#93`** | [`zero_trust_runtime.py`](app/engines/zero_trust_runtime.py) | `atk-093-static-secret` | `ben-093-vault-ephemeral` |
| **`#98`** | [`http_edge.py`](app/engines/http_edge.py) | `atk-098-gateway-open` | `ben-098-gateway-hardened` |
| **`#100`** | [`zero_trust_runtime.py`](app/engines/zero_trust_runtime.py) | `atk-100-ztna-flat` | `ben-100-ztna-verified` |

</details>

<details>
<summary><strong>Expand: Try Live <code>curl</code> Walkthroughs Against Port <code>8004</code></strong></summary>

```bash
# 1. Verify health & capabilities
curl -s http://127.0.0.1:8004/api/v1/health | jq
curl -s http://127.0.0.1:8004/api/v1/capabilities | jq

# 2. Run all 38 scenarios in hardened mode (19/19 attacks caught, 0.0% benign FPR)
curl -s -X POST http://127.0.0.1:8004/api/run-all \
  -H "Content-Type: application/json" \
  -d '{"mode":"hardened"}' | jq '.metrics'

# 3. Export canonical cross-portfolio findings (aegis-finding.v1) & SARIF 2.1.0
curl -s -X POST http://127.0.0.1:8004/api/export/aegis-finding-v1 | jq '.findings | length'
curl -s -X POST http://127.0.0.1:8004/api/export/sarif | jq '.version'

# 4. Inspect the Ed25519 Signed Tree Head audit ledger
curl -s http://127.0.0.1:8004/api/audit | jq '.signed_tree_head'
```

</details>

---

## Command Center Features

- **Zero-CDN, Strict-CSP, `textContent`-Only PWA (`http://127.0.0.1:8004/`, configurable via `PORT`)** with canonical `aegis-tokens.css`
- **38-Scenario Live Scoreboard** (19 Attack/Misconfig vs. 19 Hard-Negative Benign Controls at `0.0%` FPR + 95% Wilson CI)
- **Interactive Red-Team Evasion Mutator & Bypass Lab (`POST /api/redteam/mutate`)** — fires automated adversarial evasion variants (RFC 9112 space-before-colon smuggling, K8s `hostPID`/`SYS_ADMIN` escapes, 3-hop cyclic IAM escalation, Entra/Okta/NTLM/Vault/ZTNA bypasses) side-by-side against `vulnerable` vs. `hardened` engines and auto-generates copy-paste `pytest` regression tests
- **Blind Purple-Team Triage & Incident Drill (`POST /api/drill/start`, `/api/drill/grade`)** — strips all labels and grades your Red diagnosis (`attack` vs. `benign` + Skill ID) and Blue remediation across all 38 scenarios
- **Isolated Local Docker Purple-Team Range ([`docker-compose.purple-lab.yml`](docker-compose.purple-lab.yml) + [`purple_range/PURPLE_LAB_RUNBOOK.md`](purple_range/PURPLE_LAB_RUNBOOK.md))** — `internal: true` zero-egress Docker bridge with `127.0.0.1`-only live vulnerable (`8090`) vs. hardened (`8091`) HTTP targets for `curl` / Burp / OWASP ZAP practice
- **Interactive SVG IAM Privilege-Escalation Graph** + **Raw HTTP/1.1 Smuggling Frame Inspector**
- **Paste Your Own Config Auditor** (YAML, JSON, Raw HTTP/1.1) + **Vulnerable vs. Hardened Diffs**
- **Production Safety Lock:** Setting `APP_ENV=production` locks all vulnerable & red-team execution routes to `404 Not Found`
- **Enterprise Real-World CLI, OWASP ZAP DAST & Multi-Tool SARIF 2.1.0 Hub ([`app/cli.py`](app/cli.py), [`docs/ENTERPRISE_DEPLOYMENT_GUIDE.md`](docs/ENTERPRISE_DEPLOYMENT_GUIDE.md)):** Scan real company Kubernetes YAML, IAM JSON, and raw HTTP captures (`python3 -m app.cli scan <dir> --fail-on high`), convert/ingest real **Semgrep, Trivy, Gitleaks, Checkov, and OWASP ZAP** reports (`ingest-sarif` / `ingest-zap` / Web UI 1-click Hub), and plug [`.github/workflows/aegis-enterprise-gate.yml`](.github/workflows/aegis-enterprise-gate.yml) + [`.github/workflows/aegis-authorized-dast.yml`](.github/workflows/aegis-authorized-dast.yml) straight into GitHub Code Scanning
- **Ed25519 Signed Tree Head Audit Ledger** + **`aegis.manifest.json`, `aegis-finding.v1`, `aegis.bundle.v1` & SARIF 2.1.0 Export** (plug-and-play with `AegisForge` `#85` & `AegisWatch` `#130`)

## Quick Start & Verification

```bash
pip install -r requirements.txt
ruff format --check . && ruff check . && mypy app tests tools purple_range
python3 -m pytest -v                 # 62 tests: 19/19 attacks, 19/19 benign (0.0% FPR), Mutator, Drill, Purple Range & Enterprise SARIF/ZAP CLI
python3 tools/mutation_check.py      # 19/19 = 100.0% single-bug security mutation kill rate
python3 tools/verify_five_pillar_suite.py  # live 5-pillar 130/130 skill & zero-port-collision check
sh scripts/run_lab.sh                # opens Command Center at http://127.0.0.1:8004/

# Real-world company CLI scan, OWASP ZAP DAST conversion & multi-tool SARIF CI gate:
python3 -m app.cli scan ./path/to/company-configs --format markdown --fail-on high
python3 -m app.cli ingest-zap report_json.json --format sarif --out zap-dast.sarif
python3 -m app.cli ingest-sarif semgrep.sarif trivy.sarif zap-dast.sarif --format sarif --out unified.sarif

# Optional: launch the isolated 127.0.0.1-only Docker Purple-Team live-wire range (zero external egress)
docker compose -f docker-compose.purple-lab.yml up --build -d
```

---

## ⚠️ Research & Educational Purposes ONLY

> **IMPORTANT ETHICAL & LEGAL NOTICE**
>
> **This repository is designed and maintained strictly for university study, defensive security engineering, research, and authorized educational training labs ONLY.**
>
> - All attack simulations, misconfiguration scenarios, and security test vectors exist solely to teach root-cause analysis and verify hardened defensive controls on authorized local/synthetic targets with zero real PII.
> - **Never** deploy vulnerable lab routes to public networks, and **never** test or probe any system, network, or account without explicit written authorization.
