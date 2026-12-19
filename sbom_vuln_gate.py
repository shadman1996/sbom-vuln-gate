#!/usr/bin/env python3
"""Zero-dependency CycloneDX SBOM emitter, unpinned dependency checker, and typosquatting gate."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

POPULAR_PYPI = [
    "requests", "numpy", "pandas", "flask", "django", "pytest", "pydantic",
    "boto3", "cryptography", "urllib3", "jinja2", "fastapi", "sqlalchemy",
    "pyyaml", "pillow", "scipy", "matplotlib", "httpx", "click",
]

POPULAR_NPM = [
    "lodash", "express", "react", "axios", "typescript", "webpack", "eslint",
    "chalk", "commander", "dotenv", "zod", "next", "vite", "jest",
]

REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.+-]+)?")


@dataclass
class Component:
    ecosystem: str
    name: str
    version: str
    pinned: bool
    purl: str


@dataclass
class PolicyFinding:
    rule_id: str
    severity: str
    component: str
    message: str


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def parse_requirements(path: Path) -> List[Component]:
    comps: List[Component] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--", "git+", "http://", "https://")):
            continue
        m = REQ_RE.match(line)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2) or "", m.group(3) or "UNPINNED"
        pinned = op == "==" and bool(ver) and ver != "UNPINNED"
        norm = name.lower().replace("_", "-")
        purl = f"pkg:pypi/{norm}@{ver}" if pinned else f"pkg:pypi/{norm}"
        comps.append(Component("pypi", name, ver, pinned, purl))
    return comps


def parse_package_lock(path: Path) -> List[Component]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    comps: List[Component] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            name = info.get("name") or pkg_path.split("node_modules/")[-1]
            ver = str(info.get("version") or "UNPINNED")
            pinned = ver != "UNPINNED" and not ver.startswith(("^", "~", "*"))
            purl = f"pkg:npm/{name}@{ver}" if pinned else f"pkg:npm/{name}"
            comps.append(Component("npm", name, ver, pinned, purl))
    elif isinstance(data.get("dependencies"), dict):
        for name, info in data["dependencies"].items():
            ver = str((info or {}).get("version") or "UNPINNED")
            pinned = ver != "UNPINNED" and not ver.startswith(("^", "~", "*"))
            purl = f"pkg:npm/{name}@{ver}" if pinned else f"pkg:npm/{name}"
            comps.append(Component("npm", name, ver, pinned, purl))
    return comps


def check_policies(components: List[Component]) -> List[PolicyFinding]:
    findings: List[PolicyFinding] = []
    for c in components:
        if not c.pinned:
            findings.append(
                PolicyFinding(
                    rule_id="SBOM-001",
                    severity="MEDIUM",
                    component=c.name,
                    message=f"Dependency '{c.name}' is unpinned or uses a floating version range ({c.version}).",
                )
            )
        canon = c.name.lower().replace("_", "-")
        ref_list = POPULAR_PYPI if c.ecosystem == "pypi" else POPULAR_NPM
        for popular in ref_list:
            if canon == popular:
                continue
            dist = levenshtein(canon, popular)
            if 1 <= dist <= 2 and min(len(canon), len(popular)) >= 5:
                findings.append(
                    PolicyFinding(
                        rule_id="SBOM-002",
                        severity="HIGH",
                        component=c.name,
                        message=f"Potential typosquatting lookalike: '{c.name}' is edit distance {dist} from popular package '{popular}'.",
                    )
                )
                break
    return findings


def build_cyclonedx(components: List[Component]) -> Dict[str, object]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": [{"vendor": "shadman1996", "name": "sbom-vuln-gate", "version": "1.0.0"}],
        },
        "components": [
            {
                "type": "library",
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "properties": [{"name": "ecosystem", "value": c.ecosystem}, {"name": "pinned", "value": str(c.pinned).lower()}],
            }
            for c in components
        ],
    }


def scan_file(path: Path) -> Tuple[List[Component], List[PolicyFinding], Dict[str, object]]:
    name = path.name.lower()
    if name.endswith(".json"):
        comps = parse_package_lock(path)
    else:
        comps = parse_requirements(path)
    findings = check_policies(comps)
    sbom = build_cyclonedx(comps)
    return comps, findings, sbom


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Emit a CycloneDX SBOM and enforce unpinned/typosquatting CI gates.")
    parser.add_argument("manifest", type=Path, help="Path to requirements.txt or package-lock.json.")
    parser.add_argument("--sbom-out", type=Path, help="Write CycloneDX 1.5 JSON SBOM to this file.")
    parser.add_argument("--fail-on", choices=["NONE", "MEDIUM", "HIGH"], default="HIGH", help="Fail CI when finding meets severity.")
    parser.add_argument("--json", action="store_true", help="Print findings summary as JSON.")
    args = parser.parse_args(argv)

    comps, findings, sbom = scan_file(args.manifest)
    if args.sbom_out:
        args.sbom_out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps({"component_count": len(comps), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"Components parsed: {len(comps)} | Policy findings: {len(findings)}")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} {f.component}: {f.message}")

    rank = {"NONE": 99, "MEDIUM": 1, "HIGH": 2}
    threshold = rank[args.fail_on]
    should_fail = any(rank.get(f.severity, 0) >= threshold for f in findings)
    return 1 if should_fail else 0


if __name__ == "__main__":
    sys.exit(main())
