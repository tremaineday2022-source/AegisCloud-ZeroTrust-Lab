"""Engine 2 — Kubernetes, Service Mesh mTLS & Kernel Seccomp/AppArmor Sandbox (Skills #62, #89, #92)."""

from __future__ import annotations

import re
from typing import Any

import yaml  # type: ignore[import-untyped]

from app.schemas import AuditFinding, EngineResult, Mode

MAX_YAML_ANCHORS = 20
_DANGEROUS_SYSCALLS = frozenset({"kexec_load", "ptrace", "bpf", "mount", "reboot", "init_module"})


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _safe_load_yaml_docs(raw: str | dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        return [raw]
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("YAML exceeds 2 MB cap")
    if len(re.findall(r"(?:^|[\s\[{,])&[A-Za-z0-9_-]+", raw)) > MAX_YAML_ANCHORS:
        raise ValueError("YAML exceeds maximum anchor cap")
    return [d for d in yaml.safe_load_all(raw) if isinstance(d, dict)]


def evaluate_k8s_sandbox(payload: dict[str, Any], mode: Mode = "hardened") -> EngineResult:
    """Evaluate Skills #62 (K8s), #89 (Service Mesh mTLS), and #92 (Seccomp/AppArmor)."""
    findings: list[AuditFinding] = []

    # ---- Skill #62: Kubernetes Pod / Cluster Hardening ----
    k8s_raw = payload.get("k8s_manifest")
    if k8s_raw:
        for doc in _safe_load_yaml_docs(k8s_raw):
            kind = str(doc.get("kind") or "")
            spec = _as_dict(doc.get("spec"))
            template = _as_dict(spec.get("template"))
            pod_spec = (
                _as_dict(template.get("spec"))
                if kind in ("Deployment", "DaemonSet", "StatefulSet") and template
                else spec
            )
            issues: list[str] = []

            if doc.get("anonymous_auth") is True:
                issues.append("Kubelet/API --anonymous-auth=true")
            if doc.get("etcd_public_port") is True or doc.get("kubelet_10250_exposed") is True:
                issues.append("Kubelet 10250 or etcd 2379 exposed without NetworkPolicy")
            if pod_spec.get("automountServiceAccountToken") is not False and kind in (
                "Pod",
                "Deployment",
            ):
                issues.append("automountServiceAccountToken not set to false")
            if (
                pod_spec.get("hostPID") is True
                or pod_spec.get("hostNetwork") is True
                or pod_spec.get("hostIPC") is True
            ):
                issues.append("pod shares host namespace (hostPID/hostNetwork/hostIPC)")
            for vol in pod_spec.get("volumes") or []:
                hp = _as_dict(vol.get("hostPath")) if isinstance(vol, dict) else {}
                if hp and "/docker.sock" in str(hp.get("path") or ""):
                    issues.append("mounts /var/run/docker.sock")
            for c in pod_spec.get("containers") or []:
                if not isinstance(c, dict):
                    continue
                sc = _as_dict(c.get("securityContext"))
                if sc.get("privileged") is True:
                    issues.append(f"container {c.get('name')} runs privileged")
                if sc.get("allowPrivilegeEscalation") is True:
                    issues.append(f"container {c.get('name')} sets allowPrivilegeEscalation: true")
                caps = _as_dict(sc.get("capabilities"))
                added_caps = {str(cap).upper() for cap in (caps.get("add") or [])}
                risky_caps = sorted(added_caps & {"SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "ALL"})
                if risky_caps:
                    issues.append(f"container {c.get('name')} adds dangerous capabilities {risky_caps}")
                if sc.get("runAsNonRoot") is not True:
                    issues.append(f"container {c.get('name')} missing runAsNonRoot: true")
                if sc.get("readOnlyRootFilesystem") is not True:
                    issues.append(f"container {c.get('name')} missing readOnlyRootFilesystem: true")

            if issues and mode == "hardened":
                findings.append(
                    AuditFinding(
                        rule_id="AEGIS-062-K8S",
                        skill_id=62,
                        title="Kubernetes & Container Hardening Violation",
                        severity="critical"
                        if any(
                            tok in i
                            for i in issues
                            for tok in ("docker.sock", "privileged", "anonymous", "hostPID", "capabilities")
                        )
                        else "high",
                        cwe="CWE-250",
                        detail="; ".join(issues),
                        remediation="Run containers non-root with readOnlyRootFilesystem: true, drop ALL capabilities, forbid hostPID/hostNetwork/allowPrivilegeEscalation, set automountServiceAccountToken: false, never mount docker.sock, disable --anonymous-auth, and isolate Kubelet/etcd via NetworkPolicies.",
                    )
                )

    # ---- Skill #89: Service Mesh STRICT mTLS ----
    mesh_raw = payload.get("service_mesh")
    if mesh_raw:
        for doc in _safe_load_yaml_docs(mesh_raw):
            spec = _as_dict(doc.get("spec"))
            mtls = _as_dict(spec.get("mtls"))
            mtls_mode = str(mtls.get("mode") or doc.get("mtls_mode") or "PERMISSIVE").upper()
            allow_self_signed = bool(doc.get("allow_self_signed_peer", False))
            if (mtls_mode != "STRICT" or allow_self_signed) and mode == "hardened":
                findings.append(
                    AuditFinding(
                        rule_id="AEGIS-089-MTLS",
                        skill_id=89,
                        title="Service Mesh mTLS Not Enforced (Permissive/Plaintext)",
                        severity="high",
                        cwe="CWE-319",
                        detail=f"PeerAuthentication mode is {mtls_mode!r} (expected STRICT) or self-signed peer certs are accepted.",
                        remediation="Set Istio/Linkerd PeerAuthentication mtls.mode: STRICT mesh-wide and reject plaintext or untrusted CA certificates.",
                    )
                )

    # ---- Skill #92: Linux Kernel Seccomp / AppArmor Sandbox ----
    seccomp = payload.get("seccomp_profile")
    if isinstance(seccomp, dict):
        default_action = str(seccomp.get("defaultAction") or "")
        allowed_syscalls: set[str] = set()
        for rule in seccomp.get("syscalls") or []:
            if isinstance(rule, dict) and str(rule.get("action") or "") == "SCMP_ACT_ALLOW":
                for sc_name in rule.get("names") or []:
                    allowed_syscalls.add(str(sc_name))
        bad_allowed = sorted(allowed_syscalls & _DANGEROUS_SYSCALLS)
        apparmor_profile = str(seccomp.get("apparmor_profile") or "unconfined").lower()
        issues_92: list[str] = []
        if default_action == "SCMP_ACT_ALLOW":
            issues_92.append("seccomp defaultAction is SCMP_ACT_ALLOW (allow-all)")
        if bad_allowed:
            issues_92.append(f"dangerous syscalls explicitly allowed: {', '.join(bad_allowed)}")
        if apparmor_profile == "unconfined":
            issues_92.append("AppArmor/SELinux profile is unconfined")
        if issues_92 and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-092-SECCOMP",
                    skill_id=92,
                    title="Kernel Sandbox (Seccomp / AppArmor) Weak or Unconfined",
                    severity="high",
                    cwe="CWE-265",
                    detail="; ".join(issues_92),
                    remediation="Set Seccomp defaultAction to SCMP_ACT_ERRNO, block kexec_load/ptrace/bpf/mount, and enforce a confined AppArmor/SELinux profile.",
                )
            )

    blocked = mode == "hardened" and bool(findings)
    return EngineResult(
        engine="k8s_sandbox",
        mode=mode,
        blocked=blocked,
        findings=findings,
        summary=f"K8s & Sandbox Engine ({mode}): {len(findings)} finding(s) — {'BLOCKED' if blocked else 'ALLOWED'}",
    )
