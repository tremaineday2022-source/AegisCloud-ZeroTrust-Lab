"""38 Canonical Category 4 Scenarios: 19 Attack/Misconfiguration Scenarios + 19 Hard-Negative Benign Controls (0.0% FPR)."""

from __future__ import annotations

from app.engines.zero_trust_runtime import sign_event_envelope
from app.schemas import ScenarioDef

_VALID_BUS_SIG = sign_event_envelope("tenant-a", "tenant.tenant-a.payments", '{"event":"paid"}')

SCENARIOS: tuple[ScenarioDef, ...] = (
    # ---- Engine 1: HTTP & Edge (#55, #56, #57, #59, #98) ----
    ScenarioDef(
        scenario_id="atk-055-smuggle",
        skill_id=55,
        skill_slug="secure-http-transport",
        engine="http_edge",
        title="CL.TE HTTP/1.1 Request Smuggling Desync",
        kind="attack",
        expected_rule_id="AEGIS-055-SMUGGLE",
        description="Raw HTTP/1.1 payload carrying both Content-Length and Transfer-Encoding: chunked.",
        payload={
            "raw_http": "POST /api/transfer HTTP/1.1\r\nHost: api.aegis.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG"
        },
    ),
    ScenarioDef(
        scenario_id="ben-055-http-clean",
        skill_id=55,
        skill_slug="secure-http-transport",
        engine="http_edge",
        title="Clean Single Content-Length HTTP/1.1 Request",
        kind="benign",
        description="Legitimate POST request with unambiguous single Content-Length header.",
        payload={
            "raw_http": 'POST /api/status HTTP/1.1\r\nHost: api.aegis.example\r\nContent-Length: 11\r\n\r\n{"ok":true}'
        },
    ),
    ScenarioDef(
        scenario_id="atk-056-cache-poison",
        skill_id=56,
        skill_slug="secure-caching",
        engine="http_edge",
        title="Unkeyed X-Forwarded-Host Web Cache Poisoning",
        kind="attack",
        expected_rule_id="AEGIS-056-CACHE",
        description="Edge cache ignores X-Forwarded-Host while publicly caching dynamic response.",
        payload={
            "cache_config": {
                "headers": {"X-Forwarded-Host": "evil.example"},
                "cache_key_headers": ["Host"],
                "cache_control": "public, max-age=300",
                "is_dynamic_personalized": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-056-cache-safe",
        skill_id=56,
        skill_slug="secure-caching",
        engine="http_edge",
        title="Private No-Store Dynamic Cache Control",
        kind="benign",
        description="Dynamic response emits Cache-Control: private, no-store with no unkeyed forwarding headers.",
        payload={
            "cache_config": {
                "headers": {"Accept": "application/json"},
                "cache_key_headers": ["Host"],
                "cache_control": "private, no-store",
                "is_dynamic_personalized": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-057-host-header",
        skill_id=57,
        skill_slug="secure-host-header",
        engine="http_edge",
        title="Host Header Password-Reset Poisoning",
        kind="attack",
        expected_rule_id="AEGIS-057-HOST",
        description="Unrecognised Host header used directly to build password-reset links.",
        payload={"host_header_check": {"host": "attacker-reset.example", "builds_reset_url_from_host": True}},
    ),
    ScenarioDef(
        scenario_id="ben-057-host-pinned",
        skill_id=57,
        skill_slug="secure-host-header",
        engine="http_edge",
        title="Pinned Virtual Host & Base URL",
        kind="benign",
        description="Validated Host header matching allowlist; reset links use pinned PUBLIC_BASE_URL.",
        payload={"host_header_check": {"host": "api.aegis.example", "builds_reset_url_from_host": False}},
    ),
    ScenarioDef(
        scenario_id="atk-059-tls-axfr",
        skill_id=59,
        skill_slug="secure-tls",
        engine="http_edge",
        title="Legacy TLS 1.0 + Open DNS AXFR Zone Transfer",
        kind="attack",
        expected_rule_id="AEGIS-059-HARDEN",
        description="Service permits TLS 1.0, lacks HSTS includeSubDomains, and exposes public DNS AXFR.",
        payload={
            "tls_dns_config": {
                "min_tls_version": "1.0",
                "hsts_include_subdomains": False,
                "dns_axfr_public": True,
                "dmarc_policy": "none",
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-059-tls13-harden",
        skill_id=59,
        skill_slug="secure-tls",
        engine="http_edge",
        title="TLS 1.3 + HSTS + DMARC p=reject + Closed AXFR",
        kind="benign",
        description="Fully hardened transport and DNS posture.",
        payload={
            "tls_dns_config": {
                "min_tls_version": "1.3",
                "hsts_include_subdomains": True,
                "dns_axfr_public": False,
                "dmarc_policy": "reject",
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-098-gateway-open",
        skill_id=98,
        skill_slug="secure-api-gateway",
        engine="http_edge",
        title="Unthrottled API Gateway Bypassing Central Auth",
        kind="attack",
        expected_rule_id="AEGIS-098-GATEWAY",
        description="Gateway skips central JWT check, disables rate limiting, and permits 250 MB bodies.",
        payload={"api_gateway": {"central_jwt_validation": False, "rate_limit_rpm": 0, "max_body_mb": 250}},
    ),
    ScenarioDef(
        scenario_id="ben-098-gateway-hardened",
        skill_id=98,
        skill_slug="secure-api-gateway",
        engine="http_edge",
        title="Hardened Central-Auth API Gateway",
        kind="benign",
        description="Central JWT validation enabled with 120 RPM rate limit and 2 MB body cap.",
        payload={"api_gateway": {"central_jwt_validation": True, "rate_limit_rpm": 120, "max_body_mb": 2.0}},
    ),
    # ---- Engine 2: K8s, Service Mesh & Seccomp (#62, #89, #92) ----
    ScenarioDef(
        scenario_id="atk-062-k8s-escape",
        skill_id=62,
        skill_slug="secure-k8s",
        engine="k8s_sandbox",
        title="Privileged Pod Mounting /var/run/docker.sock",
        kind="attack",
        expected_rule_id="AEGIS-062-K8S",
        description="K8s Pod runs privileged as root with host docker.sock mounted and SA token automounted.",
        payload={
            "k8s_manifest": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: leaky\nspec:\n"
                "  volumes:\n    - name: sock\n      hostPath:\n        path: /var/run/docker.sock\n"
                "  containers:\n    - name: app\n      image: python:3.12\n"
                "      securityContext:\n        privileged: true\n"
            )
        },
    ),
    ScenarioDef(
        scenario_id="ben-062-k8s-hardened",
        skill_id=62,
        skill_slug="secure-k8s",
        engine="k8s_sandbox",
        title="Hardened Non-Root Read-Only K8s Pod",
        kind="benign",
        description="Non-root container with readOnlyRootFilesystem and automountServiceAccountToken: false.",
        payload={
            "k8s_manifest": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: safe\nspec:\n"
                "  automountServiceAccountToken: false\n"
                "  containers:\n    - name: app\n      image: python@sha256:abc\n"
                "      securityContext:\n        runAsNonRoot: true\n        readOnlyRootFilesystem: true\n"
            )
        },
    ),
    ScenarioDef(
        scenario_id="atk-089-mesh-permissive",
        skill_id=89,
        skill_slug="secure-service-mesh",
        engine="k8s_sandbox",
        title="Istio PeerAuthentication PERMISSIVE Plaintext Fallback",
        kind="attack",
        expected_rule_id="AEGIS-089-MTLS",
        description="Service mesh allows plaintext downgrade and self-signed peer certs.",
        payload={
            "service_mesh": "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n"
        },
    ),
    ScenarioDef(
        scenario_id="ben-089-mesh-strict",
        skill_id=89,
        skill_slug="secure-service-mesh",
        engine="k8s_sandbox",
        title="Istio PeerAuthentication STRICT mTLS",
        kind="benign",
        description="Mesh-wide STRICT mTLS policy rejecting plaintext traffic.",
        payload={
            "service_mesh": "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT\n"
        },
    ),
    ScenarioDef(
        scenario_id="atk-092-seccomp-unconfined",
        skill_id=92,
        skill_slug="secure-seccomp-apparmor",
        engine="k8s_sandbox",
        title="Unconfined Container Allowing ptrace & bpf Syscalls",
        kind="attack",
        expected_rule_id="AEGIS-092-SECCOMP",
        description="Seccomp profile explicitly allows ptrace/bpf with unconfined AppArmor.",
        payload={
            "seccomp_profile": {
                "defaultAction": "SCMP_ACT_ERRNO",
                "apparmor_profile": "unconfined",
                "syscalls": [{"action": "SCMP_ACT_ALLOW", "names": ["read", "ptrace", "bpf"]}],
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-092-seccomp-confined",
        skill_id=92,
        skill_slug="secure-seccomp-apparmor",
        engine="k8s_sandbox",
        title="Least-Privilege Seccomp + Confined AppArmor",
        kind="benign",
        description="Default-deny Seccomp with minimal syscalls and runtime/default AppArmor.",
        payload={
            "seccomp_profile": {
                "defaultAction": "SCMP_ACT_ERRNO",
                "apparmor_profile": "runtime/default",
                "syscalls": [{"action": "SCMP_ACT_ALLOW", "names": ["read", "write", "exit_group"]}],
            }
        },
    ),
    # ---- Engine 3: Cloud Posture & IAM Graph (#63, #66) ----
    ScenarioDef(
        scenario_id="atk-063-cloud-imds",
        skill_id=63,
        skill_slug="secure-cloud",
        engine="cloud_iam",
        title="Public S3 Bucket + IMDSv1 + Open SSH/Postgres",
        kind="attack",
        expected_rule_id="AEGIS-063-CLOUD",
        description="Public bucket ACL, IMDSv1 allowed with HopLimit=2, and port 22/5432 open to internet.",
        payload={
            "cloud_posture": {
                "bucket_public_access_block": False,
                "bucket_acl": "public-read",
                "imdsv2_required": False,
                "imds_hop_limit": 2,
                "public_ports_0_0_0_0": [22, 443, 5432],
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-063-cloud-hardened",
        skill_id=63,
        skill_slug="secure-cloud",
        engine="cloud_iam",
        title="Private Bucket + IMDSv2 HopLimit=1 + HTTPS-Only SG",
        kind="benign",
        description="Public Access Block enabled, IMDSv2 enforced, only 443 exposed.",
        payload={
            "cloud_posture": {
                "bucket_public_access_block": True,
                "bucket_acl": "private",
                "imdsv2_required": True,
                "imds_hop_limit": 1,
                "public_ports_0_0_0_0": [443],
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-066-iam-privesc",
        skill_id=66,
        skill_slug="secure-cloud-iam",
        engine="cloud_iam",
        title="Multi-Hop IAM PassRole + Confused Deputy Escalation",
        kind="attack",
        expected_rule_id="AEGIS-066-IAM",
        description="Cyclic + multi-hop IAM role graph allowing dev-user -> CIBuildRole -> AdminRole without ExternalId.",
        payload={
            "iam_policy_graph": {
                "start_principal": "dev-user",
                "admin_targets": ["AdminRole"],
                "uses_static_iam_keys": True,
                "roles": [
                    {
                        "principal": "dev-user",
                        "target": "CIBuildRole",
                        "action": "sts:AssumeRole",
                        "resource": "*",
                        "cross_account": True,
                        "external_id": None,
                    },
                    {
                        "principal": "CIBuildRole",
                        "target": "dev-user",
                        "action": "sts:AssumeRole",
                        "resource": "*",
                    },
                    {
                        "principal": "CIBuildRole",
                        "target": "AdminRole",
                        "action": "iam:PassRole",
                        "resource": "*",
                    },
                ],
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-066-iam-least-priv",
        skill_id=66,
        skill_slug="secure-cloud-iam",
        engine="cloud_iam",
        title="Scoped OIDC IAM Trust with sts:ExternalId",
        kind="benign",
        description="Cross-account role enforces sts:ExternalId, scoped read-only resource ARN, zero static keys.",
        payload={
            "iam_policy_graph": {
                "start_principal": "dev-user",
                "admin_targets": ["AdminRole"],
                "uses_static_iam_keys": False,
                "roles": [
                    {
                        "principal": "dev-user",
                        "target": "ReadOnlyAuditRole",
                        "action": "s3:GetObject",
                        "resource": "arn:aws:s3:::aegis-logs/*",
                        "cross_account": True,
                        "external_id": "ext-9f3a8c",
                    },
                ],
            }
        },
    ),
    # ---- Engine 4: Enterprise IAM & Legacy Protocols (#64, #65, #67, #68, #69, #70) ----
    ScenarioDef(
        scenario_id="atk-064-m365-legacy",
        skill_id=64,
        skill_slug="secure-m365",
        engine="enterprise_iam",
        title="Entra ID Legacy Auth & Unrestricted OAuth Consent",
        kind="attack",
        expected_rule_id="AEGIS-064-M365",
        description="Legacy IMAP/Basic auth allowed without FIDO2 MFA and unrestricted user OAuth consent.",
        payload={
            "m365_entra": {
                "phishing_resistant_mfa_fido2": False,
                "legacy_auth_allowed": True,
                "unrestricted_third_party_oauth_consent": True,
                "smart_lockout_enabled": False,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-064-m365-fido2",
        skill_id=64,
        skill_slug="secure-m365",
        engine="enterprise_iam",
        title="Hardened Entra ID Conditional Access (FIDO2 + Admin Consent)",
        kind="benign",
        description="FIDO2 enforced, legacy auth blocked, third-party consent restricted, Smart Lockout on.",
        payload={
            "m365_entra": {
                "phishing_resistant_mfa_fido2": True,
                "legacy_auth_allowed": False,
                "unrestricted_third_party_oauth_consent": False,
                "smart_lockout_enabled": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-065-okta-downgrade",
        skill_id=65,
        skill_slug="secure-okta",
        engine="enterprise_iam",
        title="Okta SMS MFA Downgrade & User Enumeration",
        kind="attack",
        expected_rule_id="AEGIS-065-OKTA",
        description="Unauthenticated user enumeration enabled alongside SMS fallback and unbound tokens.",
        payload={
            "okta_idp": {
                "unauth_user_enumeration": True,
                "sms_voice_downgrade_allowed": True,
                "fastpass_or_number_challenge": False,
                "device_bound_tokens": False,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-065-okta-fastpass",
        skill_id=65,
        skill_slug="secure-okta",
        engine="enterprise_iam",
        title="Hardened Okta FastPass & Device-Bound Sessions",
        kind="benign",
        description="SMS disabled, FastPass enforced, anti-enumeration enabled, device-bound tokens active.",
        payload={
            "okta_idp": {
                "unauth_user_enumeration": False,
                "sms_voice_downgrade_allowed": False,
                "fastpass_or_number_challenge": True,
                "device_bound_tokens": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-067-sharepoint-soap",
        skill_id=67,
        skill_slug="secure-sharepoint",
        engine="enterprise_iam",
        title="SharePoint Exposed Authentication.asmx & Anonymous Lists",
        kind="attack",
        expected_rule_id="AEGIS-067-SHAREPOINT",
        description="Legacy SOAP auth endpoint and anonymous list enumeration enabled on unpatched portal.",
        payload={
            "sharepoint_portal": {
                "legacy_soap_authentication_asmx_enabled": True,
                "anonymous_list_api_enabled": True,
                "missing_security_cu": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-067-sharepoint-locked",
        skill_id=67,
        skill_slug="secure-sharepoint",
        engine="enterprise_iam",
        title="Patched SharePoint Portal (SOAP & Anonymous Disabled)",
        kind="benign",
        description="Latest CU applied, legacy SOAP disabled, anonymous APIs locked.",
        payload={
            "sharepoint_portal": {
                "legacy_soap_authentication_asmx_enabled": False,
                "anonymous_list_api_enabled": False,
                "missing_security_cu": False,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-068-ntlm-relay",
        skill_id=68,
        skill_slug="secure-ntlm",
        engine="enterprise_iam",
        title="Public NTLMv1 Endpoint Without EPA or SMB Signing",
        kind="attack",
        expected_rule_id="AEGIS-068-NTLM",
        description="IIS/Exchange accepts NTLMv1 over public endpoint with EPA and SMB signing disabled.",
        payload={
            "windows_ntlm": {
                "ntlmv1_or_public_ntlm_enabled": True,
                "epa_enabled": False,
                "smb_signing_required": False,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-068-ntlm-hardened",
        skill_id=68,
        skill_slug="secure-ntlm",
        engine="enterprise_iam",
        title="Modern Auth + EPA + Required SMB Signing",
        kind="benign",
        description="Legacy NTLM disabled, EPA enforced, and SMB signing required.",
        payload={
            "windows_ntlm": {
                "ntlmv1_or_public_ntlm_enabled": False,
                "epa_enabled": True,
                "smb_signing_required": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-069-vcenter-exposed",
        skill_id=69,
        skill_slug="secure-virtualization",
        engine="enterprise_iam",
        title="vCenter Management Plane on Corp LAN + Stale SAML Cert",
        kind="attack",
        expected_rule_id="AEGIS-069-VCENTER",
        description="Unpatched vCenter reachable from corp LAN with 600-day-old SAML signer certificate.",
        payload={
            "vcenter_mgmt": {
                "public_or_corp_lan_exposed": True,
                "saml_signer_cert_overdue_days": 600,
                "appliance_unpatched": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-069-vcenter-bastion",
        skill_id=69,
        skill_slug="secure-virtualization",
        engine="enterprise_iam",
        title="Isolated Bastion vCenter with Rotated SAML Cert",
        kind="benign",
        description="Management plane isolated on bastion VLAN, appliance patched, cert rotated 45d ago.",
        payload={
            "vcenter_mgmt": {
                "public_or_corp_lan_exposed": False,
                "saml_signer_cert_overdue_days": 45,
                "appliance_unpatched": False,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-070-edge-sslvpn",
        skill_id=70,
        skill_slug="secure-enterprise-edge",
        engine="enterprise_iam",
        title="Internet-Facing Legacy SSL-VPN & WAN Admin Portal",
        kind="attack",
        expected_rule_id="AEGIS-070-EDGE",
        description="Legacy SSL-VPN and WAN management portal exposed without pre-auth mTLS.",
        payload={
            "enterprise_edge": {
                "legacy_ssl_vpn_public": True,
                "pre_auth_mtls_required": False,
                "wan_management_portal_enabled": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-070-edge-ztna",
        skill_id=70,
        skill_slug="secure-enterprise-edge",
        engine="enterprise_iam",
        title="Pre-Auth mTLS ZTNA Edge (WAN Portal Disabled)",
        kind="benign",
        description="Legacy SSL-VPN replaced by pre-auth mTLS ZTNA; WAN management disabled.",
        payload={
            "enterprise_edge": {
                "legacy_ssl_vpn_public": False,
                "pre_auth_mtls_required": True,
                "wan_management_portal_enabled": False,
            }
        },
    ),
    # ---- Engine 5: Event Bus, Vault & ZTNA (#91, #93, #100) ----
    ScenarioDef(
        scenario_id="atk-091-bus-spoof",
        skill_id=91,
        skill_slug="secure-event-bus",
        engine="zero_trust_runtime",
        title="Unsigned Cross-Tenant Kafka/Event-Bus Injection",
        kind="attack",
        expected_rule_id="AEGIS-091-EVENTBUS",
        description="Tenant-A publishes unsigned message onto Tenant-B's payments topic.",
        payload={
            "event_bus": {
                "tenant_id": "tenant-a",
                "topic": "tenant.tenant-b.payments",
                "message_body": '{"event":"paid"}',
                "hmac_sha256": "deadbeef",
                "schema_validated": False,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-091-bus-signed",
        skill_id=91,
        skill_slug="secure-event-bus",
        engine="zero_trust_runtime",
        title="Signed Tenant-Scoped Event Bus Envelope",
        kind="benign",
        description="Valid HMAC-SHA256 signature on tenant-a's own topic with schema validation enabled.",
        payload={
            "event_bus": {
                "tenant_id": "tenant-a",
                "topic": "tenant.tenant-a.payments",
                "message_body": '{"event":"paid"}',
                "hmac_sha256": _VALID_BUS_SIG,
                "schema_validated": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-093-static-secret",
        skill_id=93,
        skill_slug="secure-ephemeral-secrets",
        engine="zero_trust_runtime",
        title="Hardcoded Static DB Password & Missing Vault Lease",
        kind="attack",
        expected_rule_id="AEGIS-093-VAULT",
        description="Service uses static DB password in .env with no short-lived Vault/OIDC lease.",
        payload={
            "secrets_config": {
                "static_db_password_in_env": True,
                "raw_env_snippet": "DB_PASSWORD=supersecretprod99",
                "dynamic_vault_or_oidc": False,
                "lease_ttl_seconds": 86400,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-093-vault-ephemeral",
        skill_id=93,
        skill_slug="secure-ephemeral-secrets",
        engine="zero_trust_runtime",
        title="15-Minute Dynamic Vault OIDC Database Lease",
        kind="benign",
        description="Zero static secrets; dynamic Vault lease with 900s TTL.",
        payload={
            "secrets_config": {
                "static_db_password_in_env": False,
                "dynamic_vault_or_oidc": True,
                "lease_ttl_seconds": 900,
            }
        },
    ),
    ScenarioDef(
        scenario_id="atk-100-ztna-flat",
        skill_id=100,
        skill_slug="secure-zero-trust-network",
        engine="zero_trust_runtime",
        title="Implicit VPN Perimeter Trust + Unencrypted Device + Flat Subnet",
        kind="attack",
        expected_rule_id="AEGIS-100-ZTNA",
        description="Request trusted purely by VPN IP from an unencrypted device on a flat internal subnet.",
        payload={
            "ztna_access": {
                "implicit_vpn_perimeter_trust": True,
                "device_posture": {"disk_encrypted": False, "edr_healthy": False, "os_patched": True},
                "lateral_subnet_open": True,
            }
        },
    ),
    ScenarioDef(
        scenario_id="ben-100-ztna-verified",
        skill_id=100,
        skill_slug="secure-zero-trust-network",
        engine="zero_trust_runtime",
        title="Continuous Identity + Compliant Device + Micro-Segmented ZTNA",
        kind="benign",
        description="Zero implicit trust, encrypted/patched/EDR-healthy device, strict micro-segmentation.",
        payload={
            "ztna_access": {
                "implicit_vpn_perimeter_trust": False,
                "device_posture": {"disk_encrypted": True, "edr_healthy": True, "os_patched": True},
                "lateral_subnet_open": False,
            }
        },
    ),
)

SCENARIO_BY_ID: dict[str, ScenarioDef] = {s.scenario_id: s for s in SCENARIOS}
