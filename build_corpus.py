"""
CAPEC / CWE Corpus Builder
============================
Parses the official MITRE CAPEC and CWE XML exports into the flat JSON
corpus format expected by threat_validator.py's CorpusIndex.from_json().

Where to get the source files (download these yourself -- MITRE's domains
aren't reachable from every sandboxed environment):
  CAPEC: https://capec.mitre.org/data/xml/capec_latest.xml
  CWE:   https://cwe.mitre.org/data/xml/cwec_latest.xml

Usage:
    python build_corpus.py --capec capec_latest.xml --cwe cwec_latest.xml --outdir corpus/

Output:
    corpus/capec.json
    corpus/cwe.json

Filtering applied (see FILTERING NOTES at bottom of file for rationale):
  - CAPEC: keep only entries that have at least one Consequence/Scope tag
    (so they can be matched against a STRIDE category) AND a non-empty
    description.
  - CWE: keep only entries that have at least one Potential_Mitigation with
    non-empty text (so retrieval only surfaces weaknesses that actually
    give you something actionable to ground a mitigation suggestion in).

Both catalogs use XML namespaces that change slightly per version, so this
parser matches elements by local tag name (namespace-agnostic) rather than
hardcoding a namespace URI.
"""

import argparse
import json
import os
from lxml import etree
from typing import List, Dict, Optional


def local_tag(elem) -> str:
    """Return an element's tag name without its namespace prefix."""
    tag = elem.tag
    if not isinstance(tag, str):
        return None
    return tag.split("}", 1)[1] if "}" in tag else tag


def find_all_local(elem, tag_name):
    """Find all descendants matching a tag name, ignoring namespace."""
    return [e for e in elem.iter() if local_tag(e) == tag_name]


def find_children_local(elem, tag_name):
    """Find direct children matching a tag name, ignoring namespace."""
    return [e for e in elem if local_tag(e) == tag_name]


def text_of(elem) -> str:
    """Flatten all text content of an element (and its children) into one string."""
    if elem is None:
        return ""
    return " ".join(t.strip() for t in elem.itertext() if t.strip())


# ---------------------------------------------------------------------------
# CAPEC parsing
# ---------------------------------------------------------------------------

def parse_capec(path: str) -> List[Dict]:
    tree = etree.parse(path)
    root = tree.getroot()

    patterns = find_all_local(root, "Attack_Pattern")
    entries = []

    for ap in patterns:
        ap_id = ap.get("ID")
        name = ap.get("Name", "").strip()
        status = ap.get("Status", "")
        if status == "Deprecated":
            continue

        description_elem = find_children_local(ap, "Description")
        description = text_of(description_elem[0]) if description_elem else ""

        likelihood_elem = find_children_local(ap, "Likelihood_Of_Attack")
        likelihood = text_of(likelihood_elem[0]) if likelihood_elem else ""

        severity_elem = find_children_local(ap, "Typical_Severity")
        severity = text_of(severity_elem[0]) if severity_elem else ""
        
        if not description:
            continue  # nothing useful to embed/search on

        # Consequences -> Scope values (maps to STRIDE via STRIDE_CONSEQUENCE_MAP)
        consequences = []
        for cons_block in find_all_local(ap, "Consequences"):
            for scope_elem in find_all_local(cons_block, "Scope"):
                scope_text = text_of(scope_elem).strip()
                if scope_text:
                    consequences.append(scope_text)
        consequences = sorted(set(consequences))
        if not consequences:
            continue  # can't be STRIDE-filtered later, skip

        # Prerequisites -> free text list (used by structural cross-checks)
        prerequisites = []
        for prereq_block in find_all_local(ap, "Prerequisites"):
            for prereq_elem in find_all_local(prereq_block, "Prerequisite"):
                p_text = text_of(prereq_elem).strip()
                if p_text:
                    prerequisites.append(p_text)

        # Mitigations -> free text list
        mitigations = []
        for mit_block in find_all_local(ap, "Mitigations"):
            for mit_elem in find_all_local(mit_block, "Mitigation"):
                m_text = text_of(mit_elem).strip()
                if m_text:
                    mitigations.append(m_text)

        entries.append({
            "id": f"CAPEC-{ap_id}",
            "source": "CAPEC",
            "name": name,
            "description": description,
            "likelihood": likelihood,
            "severity": severity,
            "consequences": consequences,
            "prerequisites": prerequisites,
            "mitigations": mitigations,
        })

    return entries


# ---------------------------------------------------------------------------
# CWE parsing
# ---------------------------------------------------------------------------

def parse_cwe(path: str) -> List[Dict]:
    tree = etree.parse(path)
    root = tree.getroot()

    weaknesses = find_all_local(root, "Weakness")
    entries = []

    for w in weaknesses:
        w_id = w.get("ID")
        name = w.get("Name", "").strip()
        status = w.get("Status", "")
        if status in ("Deprecated", "Obsolete"):
            continue

        description_elem = find_children_local(w, "Description")
        description = text_of(description_elem[0]) if description_elem else ""
        if not description:
            continue

        likelihood_elem = find_children_local(w, "Likelihood_Of_Exploit")
        likelihood = text_of(likelihood_elem[0]) if likelihood_elem else ""

        # Common_Consequences -> Scope values
        consequences = []
        for cons_block in find_all_local(w, "Common_Consequences"):
            for scope_elem in find_all_local(cons_block, "Scope"):
                scope_text = text_of(scope_elem).strip()
                if scope_text:
                    consequences.append(scope_text)
        consequences = sorted(set(consequences))

        # Potential_Mitigations -> Description text per mitigation
        mitigations = []
        for mit_block in find_all_local(w, "Potential_Mitigations"):
            for mit_elem in find_all_local(mit_block, "Mitigation"):
                mit_desc = find_children_local(mit_elem, "Description")
                m_text = text_of(mit_desc[0]) if mit_desc else text_of(mit_elem)
                m_text = m_text.strip()
                if m_text:
                    mitigations.append(m_text)

        # Filtering rule: CWE entries are only useful to us here as a
        # mitigation source, so drop ones with nothing actionable.
        if not mitigations:
            continue

        entries.append({
            "id": f"CWE-{w_id}",
            "source": "CWE",
            "name": name,
            "description": description,
            "consequences": consequences,
            "prerequisites": [],  # CWE doesn't have a comparable field
            "mitigations": mitigations,
            "likelihood": likelihood,
            "severity": "",  # CWE doesn't have a comparable field
        })

    return entries


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Build CAPEC/CWE corpus JSON for RAG validator.")
    parser.add_argument("--capec", required=True, help="Path to capec_latest.xml")
    parser.add_argument("--cwe", required=True, help="Path to cwec_latest.xml")
    parser.add_argument("--outdir", default="corpus", help="Output directory")
    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)

    print(f"Parsing CAPEC from {args.capec} ...")
    capec_entries = parse_capec(args.capec)
    capec_out = os.path.join(args.outdir, "capec.json")
    with open(capec_out, "w") as f:
        json.dump(capec_entries, f, indent=2)
    print(f"  -> {len(capec_entries)} CAPEC entries written to {capec_out}")

    print(f"Parsing CWE from {args.cwe} ...")
    cwe_entries = parse_cwe(args.cwe)
    cwe_out = os.path.join(args.outdir, "cwe.json")
    with open(cwe_out, "w") as f:
        json.dump(cwe_entries, f, indent=2)
    print(f"  -> {len(cwe_entries)} CWE entries written to {cwe_out}")

    # Quick sanity summary: how many entries fall into each STRIDE-relevant scope
    print("\nConsequence/Scope distribution (CAPEC):")
    scope_counts = {}
    for e in capec_entries:
        for c in e["consequences"]:
            scope_counts[c] = scope_counts.get(c, 0) + 1
    for scope, count in sorted(scope_counts.items(), key=lambda x: -x[1]):
        print(f"  {scope}: {count}")


if __name__ == "__main__":
    main()


# ---------------------------------------------------------------------------
# FILTERING NOTES
# ---------------------------------------------------------------------------
# - CAPEC has ~600 attack patterns; after filtering to ones with both a
#   description and at least one Consequence/Scope tag, expect roughly
#   300-450 usable entries. That's small enough that BM25 over the full set
#   is fast with no further pruning needed.
# - CWE has 900+ weaknesses; filtering to "has at least one non-empty
#   mitigation" typically cuts this to a few hundred as well. If your
#   corpus/cwe.json ends up in the thousands, consider also requiring a
#   non-empty consequences list (mirroring the CAPEC filter) to shrink it
#   further -- most of CWE's more abstract/high-level entries (Pillars,
#   Classes) don't have concrete mitigations anyway and will already be
#   dropped by the mitigation-text filter.
# - Both parsers use `status` to drop Deprecated/Obsolete entries, since
#   including them just adds retrieval noise for no benefit.
# - If you want CAPEC "Related_Weaknesses" (CWE IDs) captured too, for a
#   tighter CAPEC<->CWE cross-link at validation time, that's a small
#   addition to parse_capec() -- ask if you want it added.
