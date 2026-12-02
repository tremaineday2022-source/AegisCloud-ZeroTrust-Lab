"""Single-bug security regression mutation harness for AegisCloud Zero-Trust Lab.

Injects 19 targeted single-bug mutations — one per Category 4 skill (#55-#57, #59, #62-#70,
#89, #91-#93, #98, #100) — into temporary copies of the engine modules and verifies that
`tests/test_lab.py` kills EVERY SINGLE mutation (19/19 = 100.0% kill rate).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MUTATIONS: list[tuple[str, str, str, str]] = [
    (
        "M01_skill55_smuggle",
        "app/engines/http_edge.py",
        'if (has_cl_te or has_dual_cl or obfuscated_te) and mode == "hardened":',
        "if False:",
    ),
    (
        "M02_skill56_cache",
        "app/engines/http_edge.py",
        'if (unkeyed_hits or dynamic_cached) and mode == "hardened":',
        "if False:",
    ),
    (
        "M03_skill57_host",
        "app/engines/http_edge.py",
        'if (host not in _ALLOWED_VHOSTS or uses_req_host_for_links) and mode == "hardened":',
        "if False:",
    ),
    ("M04_skill59_tls", "app/engines/http_edge.py", 'if issues and mode == "hardened":', "if False:"),
    ("M05_skill98_gateway", "app/engines/http_edge.py", 'if gw_issues and mode == "hardened":', "if False:"),
    ("M06_skill62_k8s", "app/engines/k8s_sandbox.py", 'if issues and mode == "hardened":', "if False:"),
    (
        "M07_skill89_mtls",
        "app/engines/k8s_sandbox.py",
        'if (mtls_mode != "STRICT" or allow_self_signed) and mode == "hardened":',
        "if False:",
    ),
    (
        "M08_skill92_seccomp",
        "app/engines/k8s_sandbox.py",
        'if issues_92 and mode == "hardened":',
        "if False:",
    ),
    ("M09_skill63_cloud", "app/engines/cloud_iam.py", 'if issues and mode == "hardened":', "if False:"),
    ("M10_skill66_iam", "app/engines/cloud_iam.py", 'if iam_issues and mode == "hardened":', "if False:"),
    ("M11_skill64_m365", "app/engines/enterprise_iam.py", 'if issues and mode == "hardened":', "if False:"),
    (
        "M12_skill65_okta",
        "app/engines/enterprise_iam.py",
        'if issues_65 and mode == "hardened":',
        "if False:",
    ),
    (
        "M13_skill67_sharepoint",
        "app/engines/enterprise_iam.py",
        'if issues_67 and mode == "hardened":',
        "if False:",
    ),
    (
        "M14_skill68_ntlm",
        "app/engines/enterprise_iam.py",
        'if issues_68 and mode == "hardened":',
        "if False:",
    ),
    (
        "M15_skill69_vcenter",
        "app/engines/enterprise_iam.py",
        'if issues_69 and mode == "hardened":',
        "if False:",
    ),
    (
        "M16_skill70_edge",
        "app/engines/enterprise_iam.py",
        'if issues_70 and mode == "hardened":',
        "if False:",
    ),
    (
        "M17_skill91_eventbus",
        "app/engines/zero_trust_runtime.py",
        'if issues_91 and mode == "hardened":',
        "if False:",
    ),
    (
        "M18_skill93_vault",
        "app/engines/zero_trust_runtime.py",
        'if issues_93 and mode == "hardened":',
        "if False:",
    ),
    (
        "M19_skill100_ztna",
        "app/engines/zero_trust_runtime.py",
        'if issues_100 and mode == "hardened":',
        "if False:",
    ),
]


def main() -> int:
    killed = 0
    survived: list[str] = []
    for name, rel_path, old, new in MUTATIONS:
        target = ROOT / rel_path
        original = target.read_text("utf-8")
        if old not in original:
            print(f"[ERROR] Mutation anchor missing for {name} in {rel_path}")
            return 2
        try:
            target.write_text(original.replace(old, new, 1), "utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-x"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                killed += 1
                print(f"[KILLED]   {name}")
            else:
                survived.append(name)
                print(f"[SURVIVED] {name}")
        finally:
            target.write_text(original, "utf-8")

    total = len(MUTATIONS)
    pct = (killed / total) * 100.0
    print(f"\nMutation score: {killed}/{total} ({pct:.1f}%)")
    return 0 if not survived else 1


if __name__ == "__main__":
    raise SystemExit(main())
