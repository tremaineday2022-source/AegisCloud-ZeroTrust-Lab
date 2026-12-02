"""Live 5-Pillar 130/130 Aegis Portfolio Algebra & Zero-Port-Collision Verifier.

Reads all 5 root `aegis.manifest.json` descriptors (local checkouts + live GitHub via `gh api`)
and verifies exact 130/130 skill coverage (#1-#130), 0 overlap, 0 gaps, and 0 port collisions.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
OWNER = "tremaineday2022-source"

PILLAR_REPOS: list[tuple[int, str]] = [
    (1, "Osint-ai-ultra-deep-"),
    (2, "LMM-ai-engineering-app"),
    (3, "aegis-forge"),
    (4, "AegisCloud-ZeroTrust-Lab"),
    (5, "aegis-watch"),
]


def _load_manifest(repo_name: str) -> dict[str, Any]:
    local_path = WORKSPACE_ROOT / repo_name / "aegis.manifest.json"
    if local_path.exists():
        loaded: dict[str, Any] = json.loads(local_path.read_text(encoding="utf-8"))
        return loaded
    raw = subprocess.check_output(
        ["gh", "api", f"repos/{OWNER}/{repo_name}/contents/aegis.manifest.json", "--jq", ".content"],
        text=True,
    ).strip()
    decoded = base64.b64decode(raw).decode("utf-8")
    loaded_remote: dict[str, Any] = json.loads(decoded)
    return loaded_remote


def verify_five_pillar_suite() -> dict[str, Any]:
    seen_skills: dict[int, str] = {}
    overlaps: list[tuple[int, str, str]] = []
    ports: dict[int, str] = {}
    port_collisions: list[tuple[int, str, str]] = []
    total_tests = 0
    rows: list[dict[str, Any]] = []

    for pillar_num, repo_name in PILLAR_REPOS:
        manifest = _load_manifest(repo_name)
        app_id = str(manifest["app_id"])
        port = int(manifest["default_port"])
        skills = [int(s) for s in manifest["skills_covered"]]
        tests = int((manifest.get("gates") or {}).get("tests_passed") or 0)
        total_tests += tests

        if port in ports:
            port_collisions.append((port, ports[port], app_id))
        else:
            ports[port] = app_id

        for sid in skills:
            if sid in seen_skills:
                overlaps.append((sid, seen_skills[sid], app_id))
            else:
                seen_skills[sid] = app_id

        rows.append(
            {
                "pillar": pillar_num,
                "repo": repo_name,
                "app_id": app_id,
                "version": manifest.get("version"),
                "port": port,
                "skills": len(skills),
                "tests_passed": tests,
            }
        )

    expected = set(range(1, 131))
    missing = sorted(expected - set(seen_skills))
    extra = sorted(set(seen_skills) - expected)
    ok = (not overlaps) and (not missing) and (not extra) and (not port_collisions)
    return {
        "verified": ok,
        "skills_total": len(seen_skills),
        "expected_skills": 130,
        "overlaps": overlaps,
        "missing": missing,
        "extra": extra,
        "port_collisions": port_collisions,
        "combined_tests_passed": total_tests,
        "pillars": rows,
    }


def main() -> int:
    report = verify_five_pillar_suite()
    print(json.dumps(report, indent=2))
    if not report["verified"]:
        sys.stderr.write("ERROR: 5-Pillar 130/130 portfolio verification FAILED!\n")
        return 1
    print(
        f"\n[OK] 5-PILLAR SUITE VERIFIED: {report['skills_total']}/130 skills, "
        f"0 overlaps, 0 missing, 0 port collisions, {report['combined_tests_passed']} combined tests!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
