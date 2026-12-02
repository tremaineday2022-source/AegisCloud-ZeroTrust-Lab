"""Engine 3 — Cloud Storage/IMDSv2 Posture & Bounded BFS IAM Privilege-Escalation Graph Solver (Skills #63, #66)."""

from __future__ import annotations

from collections import deque
from typing import Any

from app.schemas import AuditFinding, EngineResult, Mode

MAX_NODES = 2000
MAX_DEPTH = 12
MAX_PATHS = 50
_ESCALATION_ACTIONS = frozenset(
    {
        "iam:passrole",
        "iam:createpolicyversion",
        "iam:attachrolepolicy",
        "iam:putrolepolicy",
        "sts:assumerole",
        "iam:*",
        "*",
    }
)


def solve_iam_escalation_graph(iam_doc: dict[str, Any]) -> tuple[list[list[str]], dict[str, Any]]:
    """Bounded BFS over principal/role trust & policy edges (cycle-safe via visited set)."""
    roles = iam_doc.get("roles") or []
    start = str(iam_doc.get("start_principal") or "dev-user")
    targets = {str(t) for t in (iam_doc.get("admin_targets") or ["AdminRole", "root"])}

    adj: dict[str, list[tuple[str, str]]] = {}
    nodes_set: set[str] = {start}
    edges_vis: list[dict[str, str]] = []

    for r in roles[:MAX_NODES]:
        if not isinstance(r, dict):
            continue
        src = str(r.get("principal") or "")
        dst = str(r.get("target") or "")
        action = str(r.get("action") or "").lower()
        resource = str(r.get("resource") or "")
        external_id = r.get("external_id")
        cross_account = bool(r.get("cross_account", False))
        if not src or not dst:
            continue
        nodes_set.update([src, dst])
        risky = (action in _ESCALATION_ACTIONS and resource in ("*", "arn:aws:iam::*:role/*")) or (
            cross_account and not external_id
        )
        edges_vis.append(
            {
                "source": src,
                "target": dst,
                "action": action,
                "risky": "true" if risky else "false",
            }
        )
        if risky:
            adj.setdefault(src, []).append((dst, action))

    paths: list[list[str]] = []
    queue: deque[list[str]] = deque([[start]])
    while queue and len(paths) < MAX_PATHS:
        path = queue.popleft()
        if len(path) - 1 > MAX_DEPTH:
            continue
        curr = path[-1]
        if curr in targets and len(path) > 1:
            paths.append(path)
            continue
        for nxt, _act in adj.get(curr, []):
            if nxt in path:
                continue  # cycle guard
            queue.append([*path, nxt])

    graph_viz = {
        "nodes": [{"id": n, "is_admin": n in targets, "is_start": n == start} for n in sorted(nodes_set)],
        "edges": edges_vis,
        "escalation_paths": paths,
    }
    return paths, graph_viz


def evaluate_cloud_iam(payload: dict[str, Any], mode: Mode = "hardened") -> EngineResult:
    """Evaluate Skills #63 (Cloud Storage/IMDSv2/SG) and #66 (Multi-Cloud IAM Privilege Escalation)."""
    findings: list[AuditFinding] = []
    graph_viz: dict[str, Any] | None = None

    # ---- Skill #63: Cloud Storage, IMDSv2 & Security Groups ----
    posture = payload.get("cloud_posture")
    if isinstance(posture, dict):
        issues: list[str] = []
        if posture.get("bucket_public_access_block") is False or posture.get("bucket_acl") in (
            "public-read",
            "public-read-write",
        ):
            issues.append("S3/GCS/Azure bucket lacks Public Access Block")
        imds_v2 = posture.get("imdsv2_required")
        hop_limit = int(posture.get("imds_hop_limit") or 1)
        if imds_v2 is False or hop_limit > 1:
            issues.append(f"Compute instance permits IMDSv1 or HopLimit={hop_limit} > 1")
        open_ports = [int(p) for p in (posture.get("public_ports_0_0_0_0") or [])]
        mgmt_exposed = [p for p in open_ports if p in (22, 3389, 5432, 6379, 27017)]
        if mgmt_exposed:
            issues.append(f"Management/DB port(s) {mgmt_exposed} open to 0.0.0.0/0")
        if issues and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-063-CLOUD",
                    skill_id=63,
                    title="Cloud Storage / IMDSv2 / Security Group Exposure",
                    severity="critical",
                    cwe="CWE-284",
                    detail="; ".join(issues),
                    remediation="Enable bucket Public Access Block, enforce IMDSv2 with HttpPutResponseHopLimit=1, and close management ports from 0.0.0.0/0.",
                )
            )

    # ---- Skill #66: IAM Privilege Escalation & Confused Deputy ----
    iam_doc = payload.get("iam_policy_graph")
    if isinstance(iam_doc, dict):
        paths, graph_viz = solve_iam_escalation_graph(iam_doc)
        confused_deputy = [
            r
            for r in (iam_doc.get("roles") or [])
            if isinstance(r, dict) and r.get("cross_account") and not r.get("external_id")
        ]
        static_long_lived = bool(iam_doc.get("uses_static_iam_keys", False))
        iam_issues: list[str] = []
        if paths:
            iam_issues.append(f"Privilege-escalation path(s) to admin: {' -> '.join(paths[0])}")
        if confused_deputy:
            iam_issues.append("Cross-account trust policy missing sts:ExternalId (Confused Deputy)")
        if static_long_lived:
            iam_issues.append("Workload uses static long-lived IAM keys instead of short-lived OIDC")
        if iam_issues and mode == "hardened":
            findings.append(
                AuditFinding(
                    rule_id="AEGIS-066-IAM",
                    skill_id=66,
                    title="Cloud IAM Privilege Escalation / Confused Deputy Risk",
                    severity="critical",
                    cwe="CWE-269",
                    detail="; ".join(iam_issues),
                    remediation="Require sts:ExternalId on cross-account trusts, remove wildcard iam:PassRole/CreatePolicyVersion/AssumeRole grants, and migrate workloads to short-lived OIDC federation.",
                )
            )

    blocked = mode == "hardened" and bool(findings)
    return EngineResult(
        engine="cloud_iam",
        mode=mode,
        blocked=blocked,
        findings=findings,
        graph=graph_viz,
        summary=f"Cloud & IAM Engine ({mode}): {len(findings)} finding(s) — {'BLOCKED' if blocked else 'ALLOWED'}",
    )
