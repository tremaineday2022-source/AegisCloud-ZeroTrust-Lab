"""Engine 4 — Enterprise Identity & Legacy Protocol Defense (Skills #64, #65, #67, #68, #69, #70)."""

from __future__ import annotations

from typing import Any

from app.schemas import AuditFinding, EngineResult, Mode


def evaluate_enterprise_iam(payload: dict[str, Any], mode: Mode = "hardened") -> EngineResult:
    """Evaluate Skills #64 (M365/Entra), #65 (Okta), #67 (SharePoint), #68 (NTLM), #69 (vCenter), #70 (Edge VPN)."""
    findings: list[AuditFinding] = []

    # ---- Skill #64: Microsoft 365 & Entra ID ----
    m365 = payload.get("m365_entra")
    if isinstance(m365, dict):
        issues: list[str] = []
        if not m365.get("phishing_resistant_mfa_fido2"):
            issues.append("phishing-resistant FIDO2/Passkey MFA not enforced")
        if m365.get("legacy_auth_allowed") is True:
            issues.append("legacy IMAP/POP/Basic auth protocols still enabled")
        if m365.get("unrestricted_third_party_oauth_consent") is True:
            issues.append("users allowed to consent to unverified third-party OAuth apps")
        if not m365.get("smart_lockout_enabled", True):
            issues.append("Entra Smart Lockout disabled")
        if issues and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-064-M365",
                    skill_id=64,
                    title="Microsoft 365 / Entra ID Hardening Gap",
                    severity="high",
                    cwe="CWE-308",
                    detail="; ".join(issues),
                    remediation="Enforce FIDO2/Passkeys via Conditional Access, block legacy auth protocols, require admin consent for third-party OAuth apps, and enable Smart Lockout.",
                )
            )

    # ---- Skill #65: Okta IdP Hardening ----
    okta = payload.get("okta_idp")
    if isinstance(okta, dict):
        issues_65: list[str] = []
        if okta.get("unauth_user_enumeration") is True:
            issues_65.append("login/recovery responses leak user existence")
        if okta.get("sms_voice_downgrade_allowed") is True:
            issues_65.append("SMS/voice MFA downgrade factors enabled")
        if not okta.get("fastpass_or_number_challenge"):
            issues_65.append("Okta FastPass / Number Challenge not enforced")
        if not okta.get("device_bound_tokens", True):
            issues_65.append("session tokens not bound to managed device context")
        if issues_65 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-065-OKTA",
                    skill_id=65,
                    title="Okta IdP Phishing / Enumeration Weakness",
                    severity="high",
                    cwe="CWE-204",
                    detail="; ".join(issues_65),
                    remediation="Disable SMS/voice downgrade factors, enable FastPass / Number Challenge, unify login error timing/messages, and bind tokens to device posture.",
                )
            )

    # ---- Skill #67: Enterprise SharePoint & Portal Hardening ----
    sp = payload.get("sharepoint_portal")
    if isinstance(sp, dict):
        issues_67: list[str] = []
        if sp.get("legacy_soap_authentication_asmx_enabled") is True:
            issues_67.append("legacy SOAP /_vti_bin/Authentication.asmx endpoint exposed")
        if sp.get("anonymous_list_api_enabled") is True:
            issues_67.append("anonymous SharePoint REST list enumeration allowed")
        if sp.get("missing_security_cu") is True:
            issues_67.append("SharePoint Server missing latest cumulative security update")
        if issues_67 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-067-SHAREPOINT",
                    skill_id=67,
                    title="SharePoint Portal Legacy Endpoint / Anonymous Exposure",
                    severity="high",
                    cwe="CWE-285",
                    detail="; ".join(issues_67),
                    remediation="Apply cumulative security updates, disable legacy SOAP Authentication.asmx, and lock anonymous list/API access.",
                )
            )

    # ---- Skill #68: Windows IIS / Exchange NTLM Hardening ----
    ntlm = payload.get("windows_ntlm")
    if isinstance(ntlm, dict):
        issues_68: list[str] = []
        if ntlm.get("ntlmv1_or_public_ntlm_enabled") is True:
            issues_68.append("legacy NTLMv1 or public-facing NTLM auth enabled (relay/reflection risk)")
        if not ntlm.get("epa_enabled"):
            issues_68.append("Extended Protection for Authentication (EPA) disabled")
        if not ntlm.get("smb_signing_required"):
            issues_68.append("SMB signing not required")
        if issues_68 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-068-NTLM",
                    skill_id=68,
                    title="Windows NTLM Relay / Missing EPA & SMB Signing",
                    severity="critical",
                    cwe="CWE-287",
                    detail="; ".join(issues_68),
                    remediation="Disable NTLMv1 and public NTLM endpoints in favor of Kerberos/OIDC, enforce EPA on IIS/Exchange, and require SMB signing domain-wide.",
                )
            )

    # ---- Skill #69: Virtualization & Management Plane Isolation ----
    vcenter = payload.get("vcenter_mgmt")
    if isinstance(vcenter, dict):
        issues_69: list[str] = []
        if vcenter.get("public_or_corp_lan_exposed") is True:
            issues_69.append("vCenter/ESXi management plane reachable outside zero-trust bastion")
        if vcenter.get("saml_signer_cert_overdue_days", 0) > 365:
            issues_69.append("vCenter SAML signer certificate rotation overdue (>365d)")
        if vcenter.get("appliance_unpatched") is True:
            issues_69.append("virtualization appliance missing critical security patches")
        if issues_69 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-069-VCENTER",
                    skill_id=69,
                    title="Virtualization Management Plane Exposure",
                    severity="critical",
                    cwe="CWE-668",
                    detail="; ".join(issues_69),
                    remediation="Isolate vCenter/hypervisor interfaces onto dedicated bastion/ZTNA VLANs, rotate SAML signer certs annually, and enforce rapid appliance patching.",
                )
            )

    # ---- Skill #70: Enterprise Edge & SSL-VPN Hardening ----
    edge = payload.get("enterprise_edge")
    if isinstance(edge, dict):
        issues_70: list[str] = []
        if edge.get("legacy_ssl_vpn_public") is True:
            issues_70.append("legacy internet-facing SSL-VPN portal exposed without ZTNA")
        if not edge.get("pre_auth_mtls_required"):
            issues_70.append("pre-authentication mTLS client certificates not required")
        if edge.get("wan_management_portal_enabled") is True:
            issues_70.append("WAN management interface exposed on edge appliance")
        if issues_70 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-070-EDGE",
                    skill_id=70,
                    title="Enterprise Edge / Legacy SSL-VPN Exposure",
                    severity="critical",
                    cwe="CWE-306",
                    detail="; ".join(issues_70),
                    remediation="Replace legacy SSL-VPN portals with ZTNA, enforce pre-auth mTLS client certificates, and disable all WAN management portals.",
                )
            )

    blocked = mode == "hardened" and bool(findings)
    return EngineResult(
        engine="enterprise_iam",
        mode=mode,
        blocked=blocked,
        findings=findings,
        summary=f"Enterprise IAM Engine ({mode}): {len(findings)} finding(s) — {'BLOCKED' if blocked else 'ALLOWED'}",
    )
