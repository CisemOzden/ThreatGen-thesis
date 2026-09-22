"""
Normalize Threats to Unified Schema
======================================
Takes a threats JSON file containing a mix of:
  - plain (never-merged) threats, which have "sourceSection" and an original "id"
  - merged threats (from the deduper), which have "merged_from" / "dedupe_reasoning"
    instead of "sourceSection", plus an id like "merged-threat-1-threat-19"

...and outputs a single unified list where every entry has exactly the same
shape, with sequential, gap-free ids ("threat-1", "threat-2", ...) reassigned
in the order threats appear in the input file.

Fields dropped: "sourceSection", "merged_from", "dedupe_reasoning".
Fields kept as-is: "name", "category", "target", "description", "riskLevel",
"mitigations", "diagramID".

Usage:
    python normalize_threats.py input.json output.json
"""

import json
import sys
from typing import Dict, List


UNIFIED_FIELDS_SPOOFING = ["name", "category", "spoofedIdentity", "deceivedComponent", "description", "riskLevel", "mitigations", "diagramID"]
UNIFIED_FIELDS = ["name", "category", "target", "description", "riskLevel", "mitigations", "diagramID"]

def normalize_threat(raw: Dict, new_id: str) -> Dict:
    """
    Builds one unified-schema threat dict, preserving field order to match
    the target format (name, category, target, description, riskLevel,
    mitigations, id, diagramID), and dropping merge/source-tracking fields.
    """
    normalized = {}
    if raw["category"] == "Spoofing":
        for field in UNIFIED_FIELDS_SPOOFING:
            if field in raw:
                normalized[field] = raw[field]
            else:
                # Defensive: if a merged threat is somehow missing a field the
                # unified schema expects, fail loudly rather than silently
                # producing a malformed entry.
                raise ValueError(
                    f"Threat with original id={raw.get('id', '?')} is missing "
                    f"required field '{field}' -- cannot normalize."
                )
    else:
        for field in UNIFIED_FIELDS:
            if field in raw:
                normalized[field] = raw[field]
            else:
                # Defensive: if a merged threat is somehow missing a field the
                # unified schema expects, fail loudly rather than silently
                # producing a malformed entry.
                raise ValueError(
                    f"Threat with original id={raw.get('id', '?')} is missing "
                    f"required field '{field}' -- cannot normalize."
                )

    # id goes after mitigations, before diagramID, to match the target example's
    # field order ("mitigations" -> "id" -> "diagramID")
    if (normalized["category"] == "Spoofing"):
        ordered = {
            "name": normalized["name"],
            "category": normalized["category"],
            "spoofedIdentity": normalized["spoofedIdentity"],
            "deceivedComponent": normalized["deceivedComponent"],
            "description": normalized["description"],
            "riskLevel": normalized["riskLevel"],
            "mitigations": normalized["mitigations"],
            "id": new_id,
            "diagramID": normalized["diagramID"],
        }
    else:
        ordered = {
            "name": normalized["name"],
            "category": normalized["category"],
            "target": normalized["target"],
            "description": normalized["description"],
            "riskLevel": normalized["riskLevel"],
            "mitigations": normalized["mitigations"],
            "id": new_id,
            "diagramID": normalized["diagramID"],
        }
    return ordered


def normalize_threats_file(input_path: str, output_path: str) -> None:
    with open(input_path, "r") as f:
        raw_threats: List[Dict] = json.load(f)

    normalized_threats = []
    for i, raw in enumerate(raw_threats):
        new_id = f"threat-{i + 1}"
        normalized_threats.append(normalize_threat(raw, new_id))

    with open(output_path, "w") as f:
        json.dump(normalized_threats, f, indent=2)

    # Quick summary: how many were originally merged vs. plain, for sanity checking
    num_merged = sum(1 for t in raw_threats if "merged_from" in t)
    num_plain = len(raw_threats) - num_merged
    print(f"Normalized {len(normalized_threats)} threats "
          f"({num_plain} plain, {num_merged} merged) -> {output_path}")
    print(f"IDs reassigned sequentially: threat-1 .. threat-{len(normalized_threats)}")


def normalize_threats(raw_threats: List[Dict]) -> List[Dict]:
    """
    Normalize a list of threat dicts to the unified schema, reassigning sequential IDs.

    Args:
        threats: List of threat dictionaries to normalize.
    """
    normalized_threats = []
    for i, raw in enumerate(raw_threats):
        new_id = f"threat-{i + 1}"
        normalized_threats.append(normalize_threat(raw, new_id))
    return normalized_threats


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python normalize_threats.py <input.json> <output.json>")
        sys.exit(1)

    normalize_threats_file(sys.argv[1], sys.argv[2])