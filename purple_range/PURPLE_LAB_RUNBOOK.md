# Isolated Local Docker Purple-Team Range — Live-Wire Runbook

This runbook pairs **AegisCloud Zero-Trust Lab (`127.0.0.1:8004`)** with two live HTTP containers inside an **isolated `internal: true` Docker bridge network** (zero internet egress, `127.0.0.1`-only port bindings, `read_only: true`, `cap_drop: ALL`):

| Service | Local Address | Mode | Purpose |
| :--- | :--- | :--- | :--- |
| `aegis-cloud` | `http://127.0.0.1:8004` | Purple Workbench | 19-skill offline engines, Red-Team Evasion Mutator, Blind Purple Drill & Ed25519 Ledger |
| `purple-target-vuln` | `http://127.0.0.1:8090` | `TARGET_MODE=vulnerable` | Live vulnerable target reflecting `X-Forwarded-Host` / `Host` and permitting IMDSv1 |
| `purple-target-hardened` | `http://127.0.0.1:8091` | `TARGET_MODE=hardened` | Live hardened target enforcing pinned `PUBLIC_BASE_URL`, `private, no-store`, and IMDSv2 `401` |

---

## 1. Launch the Isolated Range

```bash
docker compose -f docker-compose.purple-lab.yml up --build -d
docker compose -f docker-compose.purple-lab.yml ps
```

---

## 2. Live-Wire Red vs. Blue Exercises (`curl`, Burp Suite, or OWASP ZAP)

### Exercise A — Web Cache Poisoning & Host Header Injection (`#56`, `#57`)
```bash
# Red against vulnerable target (8090): untrusted X-Forwarded-Host poisons reset link + public cache!
curl -i -H "X-Forwarded-Host: evil.cdn.test" http://127.0.0.1:8090/reset-password

# Same probe against hardened target (8091): pinned PUBLIC_BASE_URL + Cache-Control: private, no-store!
curl -i -H "X-Forwarded-Host: evil.cdn.test" http://127.0.0.1:8091/reset-password
```

### Exercise B — IMDSv1 SSRF Credential Theft vs. IMDSv2 Token Enforcement (`#63`)
```bash
# Red against vulnerable target (8090): unauthenticated GET dumps synthetic IAM role credentials
curl -s http://127.0.0.1:8090/latest/meta-data/iam/security-credentials/demo-role | jq

# Same probe against hardened target (8091): HTTP 401 Unauthorized without IMDSv2 PUT token!
curl -i http://127.0.0.1:8091/latest/meta-data/iam/security-credentials/demo-role

# Legitimate IMDSv2 flow on hardened target (8091):
TOKEN=$(curl -s -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://127.0.0.1:8091/latest/api/token | jq -r '.token')
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://127.0.0.1:8091/latest/meta-data/iam/security-credentials/demo-role | jq
```

### Exercise C — Automated Evasion Mutator & Blind Purple Drill (`127.0.0.1:8004`)
```bash
# Fire the 5-variant HTTP/1.1 smuggling & cache-poisoning evasion suite
curl -s -X POST http://127.0.0.1:8004/api/redteam/mutate \
  -H "Content-Type: application/json" \
  -d '{"engine":"http_edge","format":"raw_http","content":""}' | jq '.summary'

# Start an unlabeled Blind Purple-Team Triage Drill
curl -s -X POST http://127.0.0.1:8004/api/drill/start \
  -H "Content-Type: application/json" \
  -d '{"engine":"all"}' | jq '{drill_id, engine_hint, raw_artifact}'
```

---

## 3. Tear Down Cleanly

```bash
docker compose -f docker-compose.purple-lab.yml down --remove-orphans
```
