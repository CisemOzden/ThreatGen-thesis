"""
merge_threats_into_threatdragon.py

Takes the list of threat objects produced by the pipeline and inserts them,
in Threat Dragon's own format, into the correct diagram/cells of a Threat
Dragon JSON file.

Usage:
    python merge_threats_into_threatdragon.py \
        --pipeline-threats generated_threats.json \
        --threat-dragon-in auth.json \
        --threat-dragon-out auth_enriched.json

`generated_threats.json` is expected to be a JSON array of threat objects
in the pipeline's output format (one example of which is shown below).

ASSUMPTIONS (see chat for discussion / adjust here if any of these are wrong):
  1. `diagramID` in a pipeline threat is a 1-based index into
     `detail.diagrams`, i.e. "1" -> detail.diagrams[0], "2" -> detail.diagrams[1].
  2. Node/flow IDs (N#, F#) are reconstructed with the same two-pass scan
     the Parser uses: first pass over `cells` assigns N1, N2, ... to
     tm.Process / tm.Actor / tm.Store cells in array order; second pass
     assigns F1, F2, ... to tm.Flow cells in array order.
  3. Spoofing threats are attached to the `spoofedIdentity` component
     (always a single component), not `deceivedComponent`.
  4. A non-Spoofing threat with multiple `target` entries is attached (same
     id) to every target cell's `threats` list, rather than duplicated as
     separate threats.
  5. `detail.threatTop` is used as the running counter for new threats'
     `number` field, and is updated at the end.
"""

import argparse
import json
import re
import uuid


# ----------------------------------------------------------------------
# STRIDE category formatting: pipeline uses Title Case ("Denial of Service"),
# Threat Dragon uses sentence case for multi-word categories
# ("Denial of service"). Adjust here if your TD files differ.
# ----------------------------------------------------------------------
CATEGORY_MAP = {
    "Spoofing": "Spoofing",
    "Tampering": "Tampering",
    "Repudiation": "Repudiation",
    "Information Disclosure": "Information disclosure",
    "Denial of Service": "Denial of service",
    "Elevation of Privilege": "Elevation of privilege",
}

LEVEL_TO_NUM = {"low": 1, "medium": 2, "high": 3}

SEVERITY_MATRIX = {
    (1, 1): "Low",    (1, 2): "Low",    (1, 3): "Medium",
    (2, 1): "Low",    (2, 2): "Medium", (2, 3): "High",
    (3, 1): "Medium", (3, 2): "High",   (3, 3): "Critical",
}

REF_ID_PATTERN = re.compile(r"^([A-Z]\d+)")

# Matches a parenthetical group made up only of N#/F#/B# id tokens, e.g.
# "(N12)", "(N5 and N8)", "(N5, N8)", "(F3/F4)" -- but NOT a parenthetical
# that mixes ids with other words, so genuine clarifying parentheses are
# left untouched.
PARENTHETICAL_IDS_PATTERN = re.compile(
    r"\s*\(\s*[NFB]\d+(?:\s*(?:,|and|&|/)\s*[NFB]\d+)*\s*\)"
)


def strip_parenthetical_ids(text):
    """
    Remove parser-internal id references like "(N12)" or "(N5 and N8)" from
    a piece of text, since they're meaningless once viewed outside the
    pipeline (e.g. in the Threat Dragon UI). Also tidies up any double
    spaces or stray space-before-punctuation left behind by the removal.
    """
    if not text:
        return text
    text = PARENTHETICAL_IDS_PATTERN.sub("", text)
    text = re.sub(r"[ \t]{2,}", " ", text)
    text = re.sub(r"\s+([.,;:!?])", r"\1", text)
    return text.strip()


def severity(impact, likelihood):
    """impact and likelihood are 1 (low), 2 (medium), 3 (high)."""
    return SEVERITY_MATRIX[(likelihood, impact)]


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(obj, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def build_diagram_id_maps(diagram):
    """
    Reconstruct the N#/F# -> cell mapping for a single diagram, replicating
    the Parser's two-pass scan.
    """
    node_map = {}
    flow_map = {}
    cells = diagram.get("cells", [])

    node_counter = 1
    for cell in cells:
        data = cell.get("data", {})
        if data.get("type") in ("tm.Process", "tm.Actor", "tm.Store"):
            node_map[f"N{node_counter}"] = cell
            node_counter += 1

    flow_counter = 1
    for cell in cells:
        data = cell.get("data", {})
        if data.get("type") == "tm.Flow":
            flow_map[f"F{flow_counter}"] = cell
            flow_counter += 1

    return node_map, flow_map


def extract_ref_id(ref_string):
    """
    "N2 [Server ISO15118]" -> "N2"
    "F12 []" -> "F12"
    """
    match = REF_ID_PATTERN.match(ref_string.strip())
    if not match:
        raise ValueError(f"Could not parse a reference ID from: {ref_string!r}")
    return match.group(1)


def resolve_target_cells(ref_ids, node_map, flow_map):
    """
    Given a list of reference strings like ["N2 [Server ISO15118]"],
    return the list of matching Threat Dragon cell dicts.
    Unresolvable / unsupported (e.g. B# boundary) references are skipped
    with a warning rather than raising, so one bad reference doesn't abort
    the whole run.
    """
    resolved = []
    for ref in ref_ids:
        try:
            ref_id = extract_ref_id(ref)
        except ValueError as e:
            print(f"  [warn] {e} -- skipping this target")
            continue

        if ref_id.startswith("N"):
            cell = node_map.get(ref_id)
        elif ref_id.startswith("F"):
            cell = flow_map.get(ref_id)
        else:
            print(f"  [warn] Unsupported reference type '{ref_id}' "
                  f"(expected N# or F#) -- skipping")
            continue

        if cell is None:
            print(f"  [warn] Reference '{ref_id}' not found in this diagram "
                  f"-- skipping")
            continue

        resolved.append(cell)

    return resolved


def format_mitigations(mitigations):
    lines = []
    for i, m in enumerate(mitigations, start=1):
        mtype = m.get("type", "").capitalize()
        name = strip_parenthetical_ids(m.get("name", ""))
        desc = strip_parenthetical_ids(m.get("description", ""))
        lines.append(f"{i}. [{mtype}] {name}: {desc}")
    return "\n".join(lines)


def convert_threat(pipeline_threat, number):
    """
    Build the Threat Dragon-format threat dict (without attachment info)
    for one pipeline threat object.
    """
    category = pipeline_threat["category"]
    td_type = CATEGORY_MAP.get(category, category)

    risk = pipeline_threat.get("riskLevel", {})
    impact_num = LEVEL_TO_NUM.get(risk.get("impact", "").lower())
    likelihood_num = LEVEL_TO_NUM.get(risk.get("likelihood", "").lower())
    if impact_num is None or likelihood_num is None:
        td_severity = "TBD"
    else:
        td_severity = severity(impact_num, likelihood_num)

    return {
        "id": str(uuid.uuid4()),
        "title": strip_parenthetical_ids(pipeline_threat.get("name", "")),
        "status": "Open",
        "severity": td_severity,
        "type": td_type,
        "description": strip_parenthetical_ids(pipeline_threat.get("description", "")),
        "mitigation": format_mitigations(pipeline_threat.get("mitigations", [])),
        "modelType": "STRIDE",
        "new": True,
        "number": number,
        "score": "",
    }


def get_ref_ids_for_threat(pipeline_threat):
    """
    Returns the list of raw reference strings (e.g. "N2 [Server ISO15118]")
    this threat should be attached to, handling the Spoofing/non-Spoofing
    field difference. Spoofing threats use `spoofedIdentity`, which is
    always a single component; non-Spoofing threats use `target`, which
    may contain more than one reference.
    """
    if pipeline_threat["category"] == "Spoofing":
        return pipeline_threat.get("spoofedIdentity", [])
    return pipeline_threat.get("target", [])


def merge(pipeline_threats, td_json):
    diagrams = td_json["detail"]["diagrams"]
    next_number = td_json["detail"].get("threatTop", 0) + 1

    # Group pipeline threats by diagramID so we only rebuild each
    # diagram's id maps once.
    by_diagram = {}
    for threat in pipeline_threats:
        by_diagram.setdefault(threat["diagramID"], []).append(threat)

    for diagram_id_str, threats in by_diagram.items():
        diagram_index = int(diagram_id_str) - 1
        if not (0 <= diagram_index < len(diagrams)):
            print(f"[warn] diagramID '{diagram_id_str}' is out of range "
                  f"for {len(diagrams)} diagrams -- skipping its threats")
            continue

        diagram = diagrams[diagram_index]
        node_map, flow_map = build_diagram_id_maps(diagram)

        print(f"Diagram '{diagram.get('title', diagram_index)}' "
              f"(diagramID {diagram_id_str}): "
              f"{len(node_map)} nodes, {len(flow_map)} flows mapped")

        for pt in threats:
            ref_ids = get_ref_ids_for_threat(pt)
            target_cells = resolve_target_cells(ref_ids, node_map, flow_map)

            if not target_cells:
                print(f"  [warn] Threat '{pt.get('name')}' "
                      f"({pt.get('id')}) has no resolvable targets "
                      f"-- skipping")
                continue

            td_threat = convert_threat(pt, next_number)
            next_number += 1

            for cell in target_cells:
                cell["data"].setdefault("threats", []).append(td_threat)
                cell["data"]["hasOpenThreats"] = True

    td_json["detail"]["threatTop"] = next_number - 1
    return td_json


def main():
    parser = argparse.ArgumentParser(
        description="Merge pipeline-generated threats into a Threat Dragon JSON file."
    )
    parser.add_argument("--pipeline-threats", required=True,
                         help="Path to the pipeline's JSON array of generated threats.")
    parser.add_argument("--threat-dragon-in", required=True,
                         help="Path to the original Threat Dragon JSON file.")
    parser.add_argument("--threat-dragon-out", required=True,
                         help="Path to write the enriched Threat Dragon JSON file.")
    args = parser.parse_args()

    pipeline_threats = load_json(args.pipeline_threats)
    td_json = load_json(args.threat_dragon_in)

    enriched = merge(pipeline_threats, td_json)

    save_json(enriched, args.threat_dragon_out)
    print(f"\nDone. Wrote enriched file to {args.threat_dragon_out}")


if __name__ == "__main__":
    main()
