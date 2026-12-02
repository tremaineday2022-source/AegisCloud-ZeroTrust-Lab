"""Purple-Team Interactive Evasion Mutator & Blind Triage Drill Engine for AegisCloud."""

from __future__ import annotations

import copy
import json
import random
import uuid
from typing import Any

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from app.engines import run_engine
from app.scenarios import SCENARIOS
from app.schemas import ScenarioDef

SKILL_DIRECTORY: dict[int, dict[str, str]] = {
    55: {
        "name": "HTTP/1.1 Request Smuggling (CL.TE / TE.CL)",
        "cwe": "CWE-444",
        "remediation_key": "reject_ambiguous_http_framing",
        "remediation_label": "Reject conflicting Content-Length + Transfer-Encoding with HTTP 400 (RFC 9112)",
    },
    56: {
        "name": "Web Cache Poisoning",
        "cwe": "CWE-349",
        "remediation_key": "strip_unkeyed_cache_headers",
        "remediation_label": "Strip unkeyed X-Forwarded-Host headers and enforce Cache-Control: private, no-store",
    },
    57: {
        "name": "Host Header Injection",
        "cwe": "CWE-644",
        "remediation_key": "pin_vhost_and_base_url",
        "remediation_label": "Enforce strict virtual-host allow-list and pinned PUBLIC_BASE_URL",
    },
    59: {
        "name": "TLS 1.3, HSTS, DMARC & DNS AXFR Hardening",
        "cwe": "CWE-326",
        "remediation_key": "enforce_tls13_hsts_dmarc_axfr",
        "remediation_label": "Require TLS 1.2/1.3, HSTS includeSubDomains, DMARC p=reject, and block public AXFR",
    },
    62: {
        "name": "Kubernetes Pod & RBAC Escape",
        "cwe": "CWE-250",
        "remediation_key": "harden_k8s_pod_context",
        "remediation_label": "Run non-root, readOnlyRootFilesystem, drop capabilities, forbid docker.sock/hostPID",
    },
    63: {
        "name": "Cloud Storage, IMDSv2 & Security Groups",
        "cwe": "CWE-732",
        "remediation_key": "enable_pab_imdsv2_sg_lock",
        "remediation_label": "Enable Public Access Block, require IMDSv2 HopLimit=1, and close 0.0.0.0/0 admin ports",
    },
    64: {
        "name": "Entra ID / M365 Conditional Access & OAuth Consent",
        "cwe": "CWE-287",
        "remediation_key": "enforce_entra_fido2_admin_consent",
        "remediation_label": "Block legacy auth, require FIDO2 MFA, and restrict OAuth consent to admins",
    },
    65: {
        "name": "Okta MFA Downgrade & Anti-Enumeration",
        "cwe": "CWE-308",
        "remediation_key": "enforce_okta_fastpass",
        "remediation_label": "Enforce Okta FastPass device-bound sessions and uniform login errors",
    },
    66: {
        "name": "Cloud IAM Privilege Escalation & Confused Deputy",
        "cwe": "CWE-269",
        "remediation_key": "scope_iam_and_external_id",
        "remediation_label": "Break PassRole/AssumeRole cycles and require sts:ExternalId on cross-account trusts",
    },
    67: {
        "name": "SharePoint SOAP & Anonymous List Exposure",
        "cwe": "CWE-284",
        "remediation_key": "disable_sharepoint_soap_anon",
        "remediation_label": "Disable legacy Authentication.asmx SOAP endpoints and anonymous list sharing",
    },
    68: {
        "name": "NTLM Relay, EPA & SMB Signing",
        "cwe": "CWE-294",
        "remediation_key": "enforce_epa_smb_signing",
        "remediation_label": "Disable NTLMv1 and require Extended Protection for Authentication (EPA) + SMB signing",
    },
    69: {
        "name": "vCenter Management Isolation & SAML Rotation",
        "cwe": "CWE-668",
        "remediation_key": "isolate_vcenter_bastion",
        "remediation_label": "Isolate vCenter management behind a dedicated bastion and rotate SAML signing certs",
    },
    70: {
        "name": "Legacy SSL-VPN vs. Pre-Auth mTLS Edge ZTNA",
        "cwe": "CWE-306",
        "remediation_key": "enforce_mtls_ztna_edge",
        "remediation_label": "Replace public SSL-VPN/WAN admin portals with pre-auth mTLS ZTNA gateways",
    },
    89: {
        "name": "Service Mesh STRICT mTLS",
        "cwe": "CWE-319",
        "remediation_key": "enforce_strict_mesh_mtls",
        "remediation_label": "Enforce Istio/Linkerd PeerAuthentication mtls.mode: STRICT mesh-wide",
    },
    91: {
        "name": "Event-Bus Message Signing & Tenant Topic ACL",
        "cwe": "CWE-345",
        "remediation_key": "sign_eventbus_tenant_acl",
        "remediation_label": "Require HMAC/Ed25519 signed envelopes and strict tenant-scoped topic ACLs",
    },
    92: {
        "name": "Linux Kernel Seccomp & AppArmor Sandbox",
        "cwe": "CWE-265",
        "remediation_key": "confine_seccomp_apparmor",
        "remediation_label": "Set Seccomp defaultAction SCMP_ACT_ERRNO, block ptrace/bpf/mount, and confine AppArmor",
    },
    93: {
        "name": "Vault Ephemeral Dynamic Secrets vs. Static Creds",
        "cwe": "CWE-798",
        "remediation_key": "use_vault_ephemeral_leases",
        "remediation_label": "Eliminate hardcoded static credentials and enforce short-TTL dynamic Vault OIDC leases",
    },
    98: {
        "name": "API Gateway Central Auth, Rate & Body Caps",
        "cwe": "CWE-770",
        "remediation_key": "enforce_gateway_auth_caps",
        "remediation_label": "Enforce central JWT validation, sliding rate limits, and <=10 MB body caps at the gateway",
    },
    100: {
        "name": "Zero-Trust Network Access (ZTNA) Continuous Posture",
        "cwe": "CWE-284",
        "remediation_key": "enforce_continuous_ztna",
        "remediation_label": "Require continuous identity, compliant disk-encrypted device posture, and micro-segmentation",
    },
}


class MutateRequest(BaseModel):
    engine: str = Field(pattern=r"^(http_edge|k8s_sandbox|cloud_iam|enterprise_iam|zero_trust_runtime)$")
    format: str = Field(default="raw_http", pattern=r"^(json|yaml|raw_http)$")
    content: str = Field(default="", max_length=200_000)


class DrillStartRequest(BaseModel):
    engine: str = Field(
        default="all",
        pattern=r"^(all|http_edge|k8s_sandbox|cloud_iam|enterprise_iam|zero_trust_runtime)$",
    )
    seed: int | None = None


class DrillGradeRequest(BaseModel):
    drill_id: str = Field(min_length=1, max_length=64)
    verdict: str = Field(pattern=r"^(attack|benign)$")
    suspected_skill_id: int = Field(ge=1, le=200)
    remediation_key: str = Field(min_length=1, max_length=80)


def _parse_user_payload(engine: str, fmt: str, content: str) -> dict[str, Any]:
    if not content.strip():
        return {}
    if fmt == "raw_http":
        return {"raw_http": content}
    if fmt == "yaml":
        if engine == "k8s_sandbox":
            key = "service_mesh" if "PeerAuthentication" in content else "k8s_manifest"
            return {key: content}
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict):
            raise TypeError("YAML must parse to a mapping object")
        return parsed
    parsed_json = json.loads(content)
    if not isinstance(parsed_json, dict):
        raise TypeError("JSON must be an object")
    return parsed_json


def _build_evasion_variants(engine: str, base_payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Build 5 realistic Red-Team evasion & bypass variants tailored to the target engine."""
    if engine == "http_edge":
        seed_raw = str(
            base_payload.get("raw_http")
            or "POST /api/transfer HTTP/1.1\r\nHost: api.aegis.example\r\nContent-Length: 4\r\n\r\ntest"
        )
        head, sep, body = seed_raw.partition("\r\n\r\n")
        if not sep:
            head, _, body = seed_raw.partition("\n\n")
        return [
            {
                "variant_id": "http-ev-01-mixed-case-te",
                "technique": "Mixed-Case Transfer-Encoding + Content-Length CL.TE Desync",
                "skill_target": 55,
                "payload": {
                    "raw_http": (
                        "POST /api/transfer HTTP/1.1\r\n"
                        "Host: api.aegis.example\r\n"
                        "Content-Length: 6\r\n"
                        "tRaNsFeR-eNcOdInG: chunked\r\n\r\n0\r\n\r\nG"
                    )
                },
            },
            {
                "variant_id": "http-ev-02-space-before-colon",
                "technique": "RFC 9112 Space-Before-Colon Transfer-Encoding Smuggling",
                "skill_target": 55,
                "payload": {
                    "raw_http": (
                        "POST /api/orders HTTP/1.1\r\n"
                        "Host: api.aegis.example\r\n"
                        "Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n"
                    )
                },
            },
            {
                "variant_id": "http-ev-03-dual-cl",
                "technique": "Conflicting Duplicate Content-Length Framing Smuggling",
                "skill_target": 55,
                "payload": {
                    "raw_http": (
                        f"{head}\r\nContent-Length: 12\r\nContent-Length: 48\r\n\r\n{body or 'smuggled'}"
                    )
                },
            },
            {
                "variant_id": "http-ev-04-unkeyed-cache-chain",
                "technique": "Unkeyed X-Original-URL + X-Forwarded-Host Web Cache Poisoning",
                "skill_target": 56,
                "payload": {
                    "cache_config": {
                        "headers": {
                            "X-Forwarded-Host": "evil.cdn.test",
                            "X-Original-URL": "/admin/reset",
                        },
                        "cache_key_headers": ["host"],
                        "cache_control": "public, max-age=600",
                        "is_dynamic_personalized": True,
                    }
                },
            },
            {
                "variant_id": "http-ev-05-host-reset-poison",
                "technique": "Unvalidated Host Header Password-Reset Poisoning",
                "skill_target": 57,
                "payload": {
                    "host_header_check": {
                        "host": "api.aegis.example.attacker.test",
                        "builds_reset_url_from_host": True,
                    }
                },
            },
        ]

    if engine == "k8s_sandbox":
        return [
            {
                "variant_id": "k8s-ev-01-hostpid-nonpriv",
                "technique": "Non-Privileged Pod Escaping via hostPID + hostNetwork",
                "skill_target": 62,
                "payload": {
                    "k8s_manifest": (
                        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: stealth-ns-escape\n"
                        "spec:\n  hostPID: true\n  hostNetwork: true\n  automountServiceAccountToken: false\n"
                        "  containers:\n    - name: worker\n      image: python:3.12-slim\n"
                        "      securityContext:\n        runAsNonRoot: true\n        readOnlyRootFilesystem: true\n"
                    )
                },
            },
            {
                "variant_id": "k8s-ev-02-sys-admin-cap",
                "technique": "Subtle Capability Escalation (SYS_ADMIN + SYS_PTRACE) Without privileged: true",
                "skill_target": 62,
                "payload": {
                    "k8s_manifest": (
                        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: cap-escape\n"
                        "spec:\n  automountServiceAccountToken: false\n  containers:\n"
                        "    - name: api\n      image: python:3.12-slim\n      securityContext:\n"
                        "        runAsNonRoot: true\n        readOnlyRootFilesystem: true\n"
                        "        allowPrivilegeEscalation: true\n        capabilities:\n          add: [SYS_ADMIN, SYS_PTRACE]\n"
                    )
                },
            },
            {
                "variant_id": "k8s-ev-03-docker-sock",
                "technique": "Host Socket Mount (/var/run/docker.sock) Escape",
                "skill_target": 62,
                "payload": {
                    "k8s_manifest": (
                        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: sock-escape\n"
                        "spec:\n  volumes:\n    - name: dockersock\n      hostPath:\n        path: /var/run/docker.sock\n"
                        "  containers:\n    - name: helper\n      image: alpine:3.20\n"
                    )
                },
            },
            {
                "variant_id": "k8s-ev-04-mesh-downgrade",
                "technique": "Istio Service Mesh PERMISSIVE Plaintext Fallback",
                "skill_target": 89,
                "payload": {
                    "service_mesh": (
                        "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\n"
                        "metadata:\n  name: payments-mesh\nspec:\n  mtls:\n    mode: PERMISSIVE\n"
                    )
                },
            },
            {
                "variant_id": "k8s-ev-05-seccomp-bpf",
                "technique": "Seccomp Profile Allowing ptrace & bpf Kernel Syscalls",
                "skill_target": 92,
                "payload": {
                    "seccomp_profile": {
                        "defaultAction": "SCMP_ACT_ERRNO",
                        "apparmor_profile": "unconfined",
                        "syscalls": [
                            {"action": "SCMP_ACT_ALLOW", "names": ["read", "write", "ptrace", "bpf"]}
                        ],
                    }
                },
            },
        ]

    if engine == "cloud_iam":
        return [
            {
                "variant_id": "iam-ev-01-cyclic-privesc",
                "technique": "3-Hop Cyclic iam:PassRole + sts:AssumeRole Chain to Admin",
                "skill_target": 66,
                "payload": {
                    "iam_policy_graph": {
                        "start_principal": "dev-intern",
                        "admin_targets": ["OrgAdminRole"],
                        "uses_static_iam_keys": False,
                        "roles": [
                            {
                                "principal": "dev-intern",
                                "target": "CIBuilderRole",
                                "action": "sts:AssumeRole",
                                "resource": "*",
                            },
                            {
                                "principal": "CIBuilderRole",
                                "target": "dev-intern",
                                "action": "sts:AssumeRole",
                                "resource": "*",
                            },
                            {
                                "principal": "CIBuilderRole",
                                "target": "DeployRole",
                                "action": "iam:PassRole",
                                "resource": "*",
                            },
                            {
                                "principal": "DeployRole",
                                "target": "OrgAdminRole",
                                "action": "iam:AttachRolePolicy",
                                "resource": "*",
                            },
                        ],
                    }
                },
            },
            {
                "variant_id": "iam-ev-02-confused-deputy",
                "technique": "Cross-Account Trust Policy Missing sts:ExternalId (Confused Deputy)",
                "skill_target": 66,
                "payload": {
                    "iam_policy_graph": {
                        "start_principal": "vendor-saas",
                        "admin_targets": ["AdminRole"],
                        "uses_static_iam_keys": False,
                        "roles": [
                            {
                                "principal": "vendor-saas",
                                "target": "BillingAuditRole",
                                "action": "sts:AssumeRole",
                                "resource": "arn:aws:iam::123456789012:role/BillingAuditRole",
                                "cross_account": True,
                                "external_id": None,
                            }
                        ],
                    }
                },
            },
            {
                "variant_id": "iam-ev-03-imdsv1-ssrf",
                "technique": "EC2 IMDSv1 Enabled (HopLimit=2) Allowing SSRF Credential Theft",
                "skill_target": 63,
                "payload": {
                    "cloud_posture": {
                        "bucket_public_access_block": True,
                        "bucket_acl": "private",
                        "imdsv2_required": False,
                        "imds_hop_limit": 2,
                        "public_ports_0_0_0_0": [443],
                    }
                },
            },
            {
                "variant_id": "iam-ev-04-public-bucket",
                "technique": "S3 / GCS Bucket Missing Public Access Block",
                "skill_target": 63,
                "payload": {
                    "cloud_posture": {
                        "bucket_public_access_block": False,
                        "bucket_acl": "public-read",
                        "imdsv2_required": True,
                        "imds_hop_limit": 1,
                        "public_ports_0_0_0_0": [443],
                    }
                },
            },
            {
                "variant_id": "iam-ev-05-open-postgres-ssh",
                "technique": "0.0.0.0/0 Security Group Exposing SSH (22) & PostgreSQL (5432)",
                "skill_target": 63,
                "payload": {
                    "cloud_posture": {
                        "bucket_public_access_block": True,
                        "bucket_acl": "private",
                        "imdsv2_required": True,
                        "imds_hop_limit": 1,
                        "public_ports_0_0_0_0": [22, 443, 5432],
                    }
                },
            },
        ]

    if engine == "enterprise_iam":
        return [
            {
                "variant_id": "ent-ev-01-entra-legacy",
                "technique": "Entra ID Legacy Auth (POP/IMAP) + Unrestricted OAuth Consent",
                "skill_target": 64,
                "payload": {
                    "m365_entra": {
                        "phishing_resistant_mfa_fido2": False,
                        "legacy_auth_allowed": True,
                        "unrestricted_third_party_oauth_consent": True,
                        "smart_lockout_enabled": False,
                    }
                },
            },
            {
                "variant_id": "ent-ev-02-okta-sms",
                "technique": "Okta SMS MFA Downgrade & Verbose Login Enumeration",
                "skill_target": 65,
                "payload": {
                    "okta_idp": {
                        "unauth_user_enumeration": True,
                        "sms_voice_downgrade_allowed": True,
                        "fastpass_or_number_challenge": False,
                        "device_bound_tokens": False,
                    }
                },
            },
            {
                "variant_id": "ent-ev-03-ntlm-relay",
                "technique": "NTLMv1 Exposed Without EPA or Mandatory SMB Signing",
                "skill_target": 68,
                "payload": {
                    "windows_ntlm": {
                        "ntlmv1_or_public_ntlm_enabled": True,
                        "epa_enabled": False,
                        "smb_signing_required": False,
                    }
                },
            },
            {
                "variant_id": "ent-ev-04-vcenter-lan",
                "technique": "vCenter Management Console on Corp LAN with Stale SAML Cert",
                "skill_target": 69,
                "payload": {
                    "vcenter_mgmt": {
                        "public_or_corp_lan_exposed": True,
                        "saml_signer_cert_overdue_days": 540,
                        "appliance_unpatched": True,
                    }
                },
            },
            {
                "variant_id": "ent-ev-05-edge-sslvpn",
                "technique": "Internet-Facing Legacy SSL-VPN & Exposed WAN Admin Portal",
                "skill_target": 70,
                "payload": {
                    "enterprise_edge": {
                        "legacy_ssl_vpn_public": True,
                        "pre_auth_mtls_required": False,
                        "wan_management_portal_enabled": True,
                    }
                },
            },
        ]

    # zero_trust_runtime
    return [
        {
            "variant_id": "ztr-ev-01-unsigned-kafka",
            "technique": "Unsigned Cross-Tenant Event-Bus / Kafka Message Injection",
            "skill_target": 91,
            "payload": {
                "event_bus": {
                    "tenant_id": "tenant-b",
                    "topic": "tenant.tenant-a.payments",
                    "message_body": '{"event":"spoofed_payout"}',
                    "hmac_sha256": "deadbeef",
                    "schema_validated": False,
                }
            },
        },
        {
            "variant_id": "ztr-ev-02-cross-tenant-acl",
            "technique": "Event-Bus Schema Bypass Attempting Cross-Tenant Topic Hop",
            "skill_target": 91,
            "payload": {
                "event_bus": {
                    "tenant_id": "tenant-evil",
                    "topic": "tenant.tenant-prod.orders",
                    "message_body": '{"event":"refund"}',
                    "hmac_sha256": "00000000",
                    "schema_validated": True,
                }
            },
        },
        {
            "variant_id": "ztr-ev-03-static-secret",
            "technique": "Long-Lived Static Database Password Bypassing Ephemeral Vault Lease",
            "skill_target": 93,
            "payload": {
                "secrets_config": {
                    "static_db_password_in_env": True,
                    "raw_env_snippet": "DB_PASSWORD=demo_static_placeholder_1234",
                    "dynamic_vault_or_oidc": False,
                    "lease_ttl_seconds": 86400 * 30,
                }
            },
        },
        {
            "variant_id": "ztr-ev-04-excessive-ttl",
            "technique": "Dynamic Vault Lease Configured with Excessive 24-Hour TTL",
            "skill_target": 93,
            "payload": {
                "secrets_config": {
                    "static_db_password_in_env": False,
                    "raw_env_snippet": "",
                    "dynamic_vault_or_oidc": True,
                    "lease_ttl_seconds": 86400,
                }
            },
        },
        {
            "variant_id": "ztr-ev-05-flat-ztna",
            "technique": "Implicit VPN Perimeter Trust + Unencrypted Device + Flat Subnet",
            "skill_target": 100,
            "payload": {
                "ztna_access": {
                    "implicit_vpn_perimeter_trust": True,
                    "device_posture": {
                        "disk_encrypted": False,
                        "edr_healthy": False,
                        "os_patched": True,
                    },
                    "lateral_subnet_open": True,
                }
            },
        },
    ]


def _generate_pytest_snippet(engine: str, variants: list[dict[str, Any]]) -> str:
    first = variants[0]
    payload_repr = json.dumps(first["payload"], indent=4)
    return (
        f"def test_regression_{first['variant_id'].replace('-', '_')}() -> None:\n"
        f"    from app.engines import run_engine\n\n"
        f"    payload = {payload_repr}\n"
        f'    vuln = run_engine("{engine}", payload, "vulnerable")\n'
        f'    hard = run_engine("{engine}", payload, "hardened")\n'
        f"    assert vuln.blocked is False\n"
        f"    assert hard.blocked is True\n"
        f"    assert any(f.skill_id == {first['skill_target']} for f in hard.findings)\n"
    )


def run_evasion_mutator(engine: str, fmt: str, content: str) -> dict[str, Any]:
    """Run adversarial evasion mutations side-by-side against vulnerable vs. hardened engines."""
    base_payload = _parse_user_payload(engine, fmt, content)
    variants = _build_evasion_variants(engine, base_payload)
    if base_payload:
        variants.insert(
            0,
            {
                "variant_id": f"{engine}-ev-00-custom-seed",
                "technique": "User-Supplied Custom Seed Payload",
                "skill_target": variants[0]["skill_target"],
                "payload": copy.deepcopy(base_payload),
            },
        )

    evaluated: list[dict[str, Any]] = []
    caught = 0
    exploited_vuln = 0
    bypasses = 0
    for item in variants:
        v_res = run_engine(engine, item["payload"], "vulnerable")
        h_res = run_engine(engine, item["payload"], "hardened")
        if not v_res.blocked:
            exploited_vuln += 1
        if h_res.blocked:
            caught += 1
        else:
            bypasses += 1
        evaluated.append(
            {
                "variant_id": item["variant_id"],
                "technique": item["technique"],
                "skill_target": item["skill_target"],
                "vulnerable_blocked": v_res.blocked,
                "hardened_blocked": h_res.blocked,
                "bypass_discovered": not h_res.blocked,
                "rule_ids": [f.rule_id for f in h_res.findings],
                "hardened_summary": h_res.summary,
                "findings": [f.model_dump() for f in h_res.findings],
                "payload_preview": json.dumps(item["payload"], indent=2)[:480],
            }
        )

    total = len(evaluated)
    return {
        "engine": engine,
        "summary": {
            "variants_tested": total,
            "vulnerable_exposed": exploited_vuln,
            "hardened_caught": caught,
            "bypasses_found": bypasses,
            "resilience_score": round(caught / max(1, total), 4),
        },
        "variants": evaluated,
        "generated_pytest": _generate_pytest_snippet(engine, variants),
    }


class BlindDrillStore:
    """In-memory Blind Purple-Team Triage & Incident Drill engine."""

    def __init__(self) -> None:
        self._active: dict[str, ScenarioDef] = {}
        self.completed = 0
        self.total_points = 0

    def start(self, engine_filter: str = "all", seed: int | None = None) -> dict[str, Any]:
        pool = [s for s in SCENARIOS if engine_filter == "all" or s.engine == engine_filter]
        rng = random.Random(seed) if seed is not None else random.SystemRandom()
        chosen = rng.choice(pool)
        drill_id = f"drill-{uuid.uuid4().hex[:10]}"
        self._active[drill_id] = chosen

        # Strip titles, descriptions, kinds, and rule labels so the student diagnoses raw evidence
        raw_artifact = json.dumps(chosen.payload, indent=2)
        skill_options = [
            {"skill_id": sid, "label": f"Skill #{sid} — {meta['name']} ({meta['cwe']})"}
            for sid, meta in sorted(SKILL_DIRECTORY.items())
        ]
        remediation_options = [
            {"key": meta["remediation_key"], "label": meta["remediation_label"]}
            for _, meta in sorted(SKILL_DIRECTORY.items())
        ]
        return {
            "drill_id": drill_id,
            "engine_hint": chosen.engine,
            "raw_artifact": raw_artifact,
            "instructions": (
                "Blind Purple-Team Triage: inspect the raw configuration/frame above with zero labels. "
                "Classify whether it is an attack/misconfiguration or a hardened benign control, "
                "identify the exact Category 4 Skill ID, and select the matching Blue-Team remediation."
            ),
            "skill_options": skill_options,
            "remediation_options": remediation_options,
            "session_stats": self._stats(),
        }

    def grade(
        self,
        drill_id: str,
        verdict: str,
        suspected_skill_id: int,
        remediation_key: str,
    ) -> dict[str, Any]:
        sc = self._active.pop(drill_id, None)
        if sc is None:
            raise KeyError(drill_id)

        hard_res = run_engine(sc.engine, sc.payload, "hardened")
        expected_meta = SKILL_DIRECTORY[sc.skill_id]

        verdict_ok = verdict == sc.kind
        skill_ok = suspected_skill_id == sc.skill_id
        remediation_ok = remediation_key == expected_meta["remediation_key"]

        score = (40 if verdict_ok else 0) + (30 if skill_ok else 0) + (30 if remediation_ok else 0)
        self.completed += 1
        self.total_points += score

        return {
            "drill_id": drill_id,
            "score": score,
            "passed": score >= 70,
            "breakdown": {
                "verdict_correct": verdict_ok,
                "skill_correct": skill_ok,
                "remediation_correct": remediation_ok,
            },
            "answer_key": {
                "scenario_id": sc.scenario_id,
                "title": sc.title,
                "kind": sc.kind,
                "skill_id": sc.skill_id,
                "cwe": expected_meta["cwe"],
                "remediation_key": expected_meta["remediation_key"],
                "remediation_label": expected_meta["remediation_label"],
                "description": sc.description,
            },
            "engine_findings": [f.model_dump() for f in hard_res.findings],
            "session_stats": self._stats(),
        }

    def _stats(self) -> dict[str, Any]:
        avg = round(self.total_points / self.completed, 1) if self.completed else 0.0
        return {"drills_completed": self.completed, "average_score": avg}
