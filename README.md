# AegisCloud Zero-Trust Lab — Cloud, Kubernetes, Network & Enterprise IAM Workbench

**19 Category 4 Skills · 38 Deterministic Scenarios · 0.0% False-Positive Rate · 19/19 (100%) Mutation Kill Rate · 100% Offline**

AegisCloud Zero-Trust Lab is part of the unified **Obsidian & Amethyst (`#07060D` / `#7C3AED` / `#A855F7`) Aegis Security Portfolio**, built to study, test, and verify enterprise cloud, container, network transport, and identity defenses without requiring paid AWS, Azure, GCP, Okta, or vCenter accounts.

## 5 Deterministic Security Engines (19 Skills Mapped 1-to-1)

| Engine | Skills | Coverage |
| --- | --- | --- |
| [`app/engines/http_edge.py`](app/engines/http_edge.py) | `#55, #56, #57, #59, #98` | Raw-byte HTTP/1.1 CL.TE/TE.CL desync parser, Web Cache Poisoning, Host-Header injection, TLS 1.3/HSTS/DMARC/DNS-AXFR hardening, API Gateway central auth/rate/body caps |
| [`app/engines/k8s_sandbox.py`](app/engines/k8s_sandbox.py) | `#62, #89, #92` | K8s Pod/Deployment/RBAC posture (`docker.sock`, privileged, non-root, read-only rootfs, SA token), Istio/Linkerd STRICT mTLS, Seccomp/AppArmor syscall sandbox |
| [`app/engines/cloud_iam.py`](app/engines/cloud_iam.py) | `#63, #66` | S3/GCS/Azure Public Access Block, IMDSv2 HopLimit=1, SG management port audit, and **Bounded BFS IAM Privilege-Escalation Graph Solver** (Confused Deputy `sts:ExternalId` + cyclic `AssumeRole`/`PassRole` chains) |
| [`app/engines/enterprise_iam.py`](app/engines/enterprise_iam.py) | `#64, #65, #67, #68, #69, #70` | Entra ID/M365 Conditional Access (FIDO2), Okta FastPass & anti-enumeration, SharePoint SOAP/anonymous lock, NTLM EPA & SMB signing, vCenter bastion isolation, pre-auth mTLS Edge ZTNA |
| [`app/engines/zero_trust_runtime.py`](app/engines/zero_trust_runtime.py) | `#91, #93, #100` | Event-Bus HMAC-SHA256 & tenant-topic ACL verifier, Vault ephemeral dynamic lease & static-secret redactor, ZTNA continuous identity + device posture + micro-segmentation |

## Command Center Features
- **Zero-CDN, Strict-CSP, `textContent`-Only PWA (`http://127.0.0.1:8004/`, configurable via `PORT`)** with canonical `aegis-tokens.css`
- **38-Scenario Live Scoreboard** (19 Attack/Misconfig vs. 19 Hard-Negative Benign Controls at `0.0%` FPR + 95% Wilson CI)
- **Interactive SVG IAM Privilege-Escalation Graph** + **Raw HTTP/1.1 Smuggling Frame Inspector**
- **Paste Your Own Config Auditor** (YAML, JSON, Raw HTTP/1.1) + **Vulnerable vs. Hardened Diffs**
- **Production Safety Lock:** Setting `APP_ENV=production` locks all vulnerable lab execution routes to `404 Not Found`
- **Ed25519 Signed Tree Head Audit Ledger** + **`aegis.manifest.json`, `aegis-finding.v1`, `aegis.bundle.v1` & SARIF 2.1.0 Export** (plug-and-play with `AegisForge` `#85` Master Portfolio Packager)

## Quick Start & Verification
```bash
pip install -r requirements.txt
ruff format --check . && ruff check . && mypy app tests tools
python3 -m pytest -v                 # 46 tests: 19/19 attacks blocked, 19/19 benign clean (0.0% FPR)
python3 tools/mutation_check.py      # 19/19 = 100.0% single-bug security mutation kill rate
sh scripts/run_lab.sh                # opens Command Center at http://127.0.0.1:8004/
```
