"""Unified dispatcher across all 5 deterministic Category 4 security engines."""

from __future__ import annotations

from typing import Any

from app.engines.cloud_iam import evaluate_cloud_iam
from app.engines.enterprise_iam import evaluate_enterprise_iam
from app.engines.http_edge import evaluate_http_edge
from app.engines.k8s_sandbox import evaluate_k8s_sandbox
from app.engines.zero_trust_runtime import evaluate_zero_trust_runtime
from app.schemas import EngineResult, Mode

ENGINES = {
    "http_edge": evaluate_http_edge,
    "k8s_sandbox": evaluate_k8s_sandbox,
    "cloud_iam": evaluate_cloud_iam,
    "enterprise_iam": evaluate_enterprise_iam,
    "zero_trust_runtime": evaluate_zero_trust_runtime,
}


def run_engine(engine: str, payload: dict[str, Any], mode: Mode = "hardened") -> EngineResult:
    if engine not in ENGINES:
        raise ValueError(f"unknown engine {engine!r}")
    return ENGINES[engine](payload, mode)
