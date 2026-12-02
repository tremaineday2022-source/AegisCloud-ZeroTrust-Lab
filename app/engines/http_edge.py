"""Engine 1 — HTTP Transport, Web Caching, Host Header, TLS/DNS & API Gateway (Skills #55, #56, #57, #59, #98).

Uses a dedicated raw-byte HTTP/1.1 parser so CL.TE / TE.CL smuggling boundaries are evaluated
deterministically without FastAPI pre-normalising headers.
"""

from __future__ import annotations

from typing import Any

from app.schemas import AuditFinding, EngineResult, Mode

_UNKEYED_POISON_HEADERS = frozenset(
    {"x-forwarded-host", "x-original-url", "x-rewrite-url", "x-forwarded-scheme", "x-host"}
)
_ALLOWED_VHOSTS = frozenset({"api.aegis.example", "app.aegis.example", "localhost", "127.0.0.1"})


def _parse_raw_http_headers(raw_http: str) -> tuple[str, list[tuple[str, str, bool]], str]:
    head, _, body = raw_http.partition("\r\n\r\n")
    if not body and "\n\n" in raw_http:
        head, _, body = raw_http.partition("\n\n")
    lines = [ln for ln in head.replace("\r\n", "\n").split("\n") if ln]
    req_line = lines[0] if lines else ""
    headers: list[tuple[str, str, bool]] = []
    for ln in lines[1:]:
        if ":" in ln:
            raw_k, v = ln.split(":", 1)
            has_ws_before_colon = raw_k != raw_k.rstrip(" \t")
            headers.append((raw_k.strip().lower(), v.strip(), has_ws_before_colon))
    return req_line, headers, body


def evaluate_http_edge(payload: dict[str, Any], mode: Mode = "hardened") -> EngineResult:
    """Evaluate Skills #55, #56, #57, #59, and #98 in vulnerable vs. hardened mode."""
    findings: list[AuditFinding] = []
    visualizer: dict[str, Any] = {"kind": "http_edge", "frames": []}

    # ---- Skill #55: HTTP Request Smuggling (CL.TE / TE.CL / Dual CL) ----
    raw_http = payload.get("raw_http")
    if isinstance(raw_http, str) and raw_http.strip():
        req_line, headers, body = _parse_raw_http_headers(raw_http)
        cls = [v for k, v, _ in headers if k == "content-length"]
        tes = [v.lower() for k, v, _ in headers if k == "transfer-encoding"]
        ws_smuggle = any(ws and k in ("content-length", "transfer-encoding") for k, _, ws in headers)
        obfuscated_te = (
            ws_smuggle
            or any(k.startswith("transfer-encoding") and k != "transfer-encoding" for k, _, _ in headers)
            or any("chunked" in v and v != "chunked" for v in tes)
        )
        has_cl_te = bool(cls and (tes or obfuscated_te))
        has_dual_cl = len(set(cls)) > 1
        visualizer["frames"].append(
            {
                "request_line": req_line,
                "content_length": cls,
                "transfer_encoding": tes,
                "ws_before_colon": ws_smuggle,
                "body_preview": body[:120],
                "desync_detected": has_cl_te or has_dual_cl or obfuscated_te,
            }
        )
        if (has_cl_te or has_dual_cl or obfuscated_te) and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-055-SMUGGLE",
                    skill_id=55,
                    title="HTTP/1.1 Request Smuggling (CL.TE / TE.CL Desync)",
                    severity="critical",
                    cwe="CWE-444",
                    detail="Ambiguous request combines Content-Length and Transfer-Encoding (or duplicate conflicting CL headers); RFC 9112 hardened proxy rejects with HTTP 400 and closes connection.",
                    remediation="Use HTTP/2 end-to-end, reject any request carrying both Content-Length and Transfer-Encoding with 400 Bad Request, and disable upstream connection reuse on framing errors.",
                )
            )

    # ---- Skill #56: Web Cache Poisoning ----
    cache_cfg = payload.get("cache_config")
    if isinstance(cache_cfg, dict):
        incoming_hdrs = {str(k).lower(): str(v) for k, v in (cache_cfg.get("headers") or {}).items()}
        cache_key = {str(k).lower() for k in (cache_cfg.get("cache_key_headers") or [])}
        cache_ctrl = str(cache_cfg.get("cache_control") or "").lower()
        is_dynamic = bool(cache_cfg.get("is_dynamic_personalized", False))
        unkeyed_hits = sorted((set(incoming_hdrs) & _UNKEYED_POISON_HEADERS) - cache_key)
        dynamic_cached = is_dynamic and ("no-store" not in cache_ctrl or "private" not in cache_ctrl)
        if (unkeyed_hits or dynamic_cached) and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-056-CACHE",
                    skill_id=56,
                    title="Web Cache Poisoning / Unkeyed Header Injection",
                    severity="high",
                    cwe="CWE-349",
                    detail=(
                        f"Unkeyed forwarding header(s) {unkeyed_hits} or public caching of dynamic personalised response detected."
                    ),
                    remediation="Strip X-Forwarded-Host / X-Original-URL / X-Rewrite-URL at the edge, include all reflected headers in the cache key, and emit Cache-Control: private, no-store on dynamic responses.",
                )
            )

    # ---- Skill #57: Host Header Injection ----
    host_cfg = payload.get("host_header_check")
    if isinstance(host_cfg, dict):
        host = str(host_cfg.get("host") or "").split(":", 1)[0].strip().lower()
        uses_req_host_for_links = bool(host_cfg.get("builds_reset_url_from_host", False))
        if (host not in _ALLOWED_VHOSTS or uses_req_host_for_links) and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-057-HOST",
                    skill_id=57,
                    title="Host Header Injection / Unvalidated Virtual Host",
                    severity="high",
                    cwe="CWE-644",
                    detail=f"Unrecognised Host header {host!r} or server builds password-reset/callback URLs directly from request Host.",
                    remediation="Drop unrecognised Host headers at a default catch-all virtual host and build absolute URLs strictly from a pinned server PUBLIC_BASE_URL setting.",
                )
            )

    # ---- Skill #59: TLS 1.3 / HSTS / mTLS / DNS AXFR Hardening ----
    tls_cfg = payload.get("tls_dns_config")
    if isinstance(tls_cfg, dict):
        min_tls = str(tls_cfg.get("min_tls_version") or "1.0")
        hsts = bool(tls_cfg.get("hsts_include_subdomains", False))
        axfr_open = bool(tls_cfg.get("dns_axfr_public", False))
        dmarc = str(tls_cfg.get("dmarc_policy") or "none").lower()
        issues: list[str] = []
        if min_tls not in ("1.2", "1.3"):
            issues.append(f"legacy TLS {min_tls}")
        if not hsts:
            issues.append("missing HSTS includeSubDomains")
        if axfr_open:
            issues.append("public DNS AXFR zone transfer enabled")
        if dmarc not in ("reject", "quarantine"):
            issues.append(f"weak DMARC policy ({dmarc})")
        if issues and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-059-HARDEN",
                    skill_id=59,
                    title="Transport TLS / HSTS / DNS Hardening Gap",
                    severity="high",
                    cwe="CWE-326",
                    detail=f"Transport/DNS hardening violations: {', '.join(issues)}.",
                    remediation="Enforce TLS 1.2/1.3 only, HSTS with includeSubDomains, DMARC p=reject, and restrict DNS AXFR to authenticated secondary IPs.",
                )
            )

    # ---- Skill #98: API Gateway Central Auth, Rate Limit & Body Cap ----
    gw_cfg = payload.get("api_gateway")
    if isinstance(gw_cfg, dict):
        central_auth = bool(gw_cfg.get("central_jwt_validation", False))
        rate_rpm = int(gw_cfg.get("rate_limit_rpm") or 0)
        max_body_mb = float(gw_cfg.get("max_body_mb") or 999)
        gw_issues: list[str] = []
        if not central_auth:
            gw_issues.append("gateway bypasses central token validation")
        if rate_rpm <= 0 or rate_rpm > 10_000:
            gw_issues.append("missing or unbounded API rate limit")
        if max_body_mb > 10.0:
            gw_issues.append(f"excessive payload limit ({max_body_mb} MB)")
        if gw_issues and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-098-GATEWAY",
                    skill_id=98,
                    title="API Gateway Enforcement Missing",
                    severity="high",
                    cwe="CWE-770",
                    detail=f"Gateway controls weak/absent: {', '.join(gw_issues)}.",
                    remediation="Enforce centralized JWT/mTLS validation, bounded per-IP/account rate limiting, and <=10 MB payload size limits at the API gateway.",
                )
            )

    blocked = mode == "hardened" and bool(findings)
    summary = (
        f"HTTP & Edge Engine ({mode}): {len(findings)} finding(s) — {'BLOCKED' if blocked else 'ALLOWED'}"
    )
    return EngineResult(
        engine="http_edge",
        mode=mode,
        blocked=blocked,
        findings=findings,
        visualizer=visualizer,
        summary=summary,
    )
