"""Build the ATT&CK 20.1 replacement and tactic table from MITRE STIX data."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from rangeforge.datasets import EvtxAttackSamples
from rangeforge.source_pins import ATTACK_VERSION

SOURCE_COMMIT = "a8db2f52eb933c9c99060c123e088b3326d3a607"
SOURCE_SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
NOTICE = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed "
    "with the permission of The MITRE Corporation."
)


def generate(bundle_path: Path, license_path: Path, output: Path) -> None:
    bundle_bytes = bundle_path.read_bytes()
    if hashlib.sha256(bundle_bytes).hexdigest() != SOURCE_SHA256:
        raise ValueError("ATT&CK STIX source hash differs from the pinned file")
    license_bytes = license_path.read_bytes()
    if NOTICE not in license_bytes.decode("utf-8"):
        raise ValueError("MITRE notice is missing from the source license")
    objects = json.loads(bundle_bytes)["objects"]
    patterns = {obj["id"]: obj for obj in objects if obj.get("type") == "attack-pattern"}
    external: dict[str, str] = {}
    for stix_id, pattern in patterns.items():
        refs = [
            ref["external_id"]
            for ref in pattern.get("external_references", [])
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id")
        ]
        if len(refs) == 1:
            external[stix_id] = refs[0]

    direct: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "revoked-by":
            continue
        old = external.get(obj["source_ref"])
        new = external.get(obj["target_ref"])
        if old is None or new is None or old == new:
            continue
        if not patterns[obj["source_ref"]].get("revoked"):
            raise ValueError(f"replacement source is not revoked: {old}")
        if old in direct and direct[old] != new:
            raise ValueError(f"ambiguous replacement: {old}")
        direct[old] = new

    def current(technique: str) -> str:
        seen: set[str] = set()
        while technique in direct:
            if technique in seen:
                raise ValueError(f"replacement cycle: {technique}")
            seen.add(technique)
            technique = direct[technique]
        return technique

    replacements = {old: current(old) for old in sorted(direct)}
    active = {
        external[stix_id]: pattern
        for stix_id, pattern in patterns.items()
        if stix_id in external
        and not pattern.get("revoked")
        and not pattern.get("x_mitre_deprecated")
    }
    for old, new in replacements.items():
        if new not in active:
            raise ValueError(f"replacement has no active ATT&CK pattern: {old} -> {new}")
    labels = {technique for entry in EvtxAttackSamples().entries() for technique in entry.labels}
    tactics = {}
    for technique in sorted({current(label) for label in labels}):
        if technique not in active:
            raise ValueError(f"dataset label has no active ATT&CK pattern: {technique}")
        tactics[technique] = sorted(
            {
                phase["phase_name"]
                for phase in active[technique].get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            }
        )
    data = {
        "attack_version": ATTACK_VERSION,
        "source": (
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            f"{SOURCE_COMMIT}/enterprise-attack/enterprise-attack-20.1.json"
        ),
        "source_sha256": SOURCE_SHA256,
        "notice": NOTICE,
        "license": "ATTACK-LICENSE.txt",
        "revoked": replacements,
        "tactics": tactics,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output.parent / "ATTACK-LICENSE.txt").write_bytes(license_bytes)
    print(f"replacements={len(replacements)} tactics={len(tactics)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("license", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    generate(args.bundle, args.license, args.output)
