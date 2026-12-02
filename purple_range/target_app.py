"""Local-Only Isolated Purple-Team Target Sandbox (127.0.0.1:8090).

Simulates live HTTP edge behavior (Host-header reflection, unkeyed X-Forwarded-Host cache reflection,
and mock IMDSv1 vs. IMDSv2 metadata endpoints) strictly inside an isolated Docker bridge network
for authorized local Red/Blue live-wire practice with curl, Burp Suite, or OWASP ZAP.

Zero OS shell execution, zero real secrets, zero external network calls.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

PINNED_BASE_URL = "https://api.aegis.example"
ALLOWED_VHOSTS = frozenset({"api.aegis.example", "localhost", "127.0.0.1", "purple-target"})
SYNTHETIC_IMDS_ROLE = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIA_SYNTHETIC_DEMO_KEY_0000",
    "SecretAccessKey": "SYNTHETIC_EDUCATIONAL_TOKEN_DO_NOT_USE",
    "Token": "SYNTHETIC_SESSION_TOKEN_LOCAL_ONLY",
}

app = FastAPI(title="Aegis Purple-Range Local Target", version="1.0.0")


def _mode() -> str:
    if os.environ.get("APP_ENV", "development").strip().lower() == "production":
        return "hardened"
    return os.environ.get("TARGET_MODE", "vulnerable").strip().lower()


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "target": "purple-range-local", "mode": _mode()}


@app.get("/reset-password")
def password_reset_link(
    request: Request,
    x_forwarded_host: str | None = Header(default=None),
) -> JSONResponse:
    """Live HTTP target for Skill #56 (Web Cache Poisoning) & Skill #57 (Host Header Injection)."""
    mode = _mode()
    raw_host = request.headers.get("host", "127.0.0.1:8090")
    host_only = raw_host.split(":", 1)[0].strip().lower()

    if mode == "hardened":
        if host_only not in ALLOWED_VHOSTS:
            raise HTTPException(400, "Rejected unrecognised Host header")
        reset_url = f"{PINNED_BASE_URL}/reset?token=demo-tok-123"
        return JSONResponse(
            {"mode": mode, "reset_url": reset_url, "unkeyed_header_ignored": True},
            headers={"Cache-Control": "private, no-store", "Vary": "Host"},
        )

    # Deliberately vulnerable local mode for Red-Team live-wire observation
    reflected = x_forwarded_host or raw_host
    reset_url = f"http://{reflected}/reset?token=demo-tok-123"
    return JSONResponse(
        {
            "mode": mode,
            "reset_url": reset_url,
            "warning": "Synthetic vulnerable mode reflected untrusted Host/X-Forwarded-Host header",
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.put("/latest/api/token")
def issue_imdsv2_token(
    x_aws_ec2_metadata_token_ttl_seconds: str | None = Header(default=None),
) -> dict[str, str]:
    """Mock IMDSv2 session token issuer for Skill #63 live-wire testing."""
    ttl = int(x_aws_ec2_metadata_token_ttl_seconds or "21600")
    if ttl <= 0 or ttl > 21600:
        raise HTTPException(400, "Invalid IMDSv2 TTL")
    return {"token": "aegis-imdsv2-local-session-token"}


@app.get("/latest/meta-data/iam/security-credentials/demo-role")
def mock_imds_credentials(
    x_aws_ec2_metadata_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Live HTTP target for Skill #63 (IMDSv1 SSRF exposure vs. IMDSv2 HopLimit=1 enforcement)."""
    mode = _mode()
    if mode == "hardened" and x_aws_ec2_metadata_token != "aegis-imdsv2-local-session-token":
        raise HTTPException(401, "IMDSv2 session token required (HTTP 401)")
    return {"mode": mode, "imdsv2_enforced": mode == "hardened", "credentials": SYNTHETIC_IMDS_ROLE}


@app.post("/echo-raw-frame")
async def echo_raw_frame(request: Request) -> dict[str, Any]:
    """Capture incoming HTTP request headers & body as a raw HTTP/1.1 string ready for AegisCloud audit."""
    body_bytes = await request.body()
    lines = [f"{request.method} {request.url.path} HTTP/1.1"]
    for k, v in request.headers.items():
        lines.append(f"{k}: {v}")
    raw_http = "\r\n".join(lines) + "\r\n\r\n" + body_bytes.decode("utf-8", errors="replace")
    return {
        "mode": _mode(),
        "raw_http": raw_http,
        "hint": "POST this raw_http string to http://127.0.0.1:8004/api/audit/custom with engine=http_edge, format=raw_http",
    }
