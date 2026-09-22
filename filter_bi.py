"""
filter_bidirectional_asymmetry.py

Issue 1 fix (deterministic, not prompt-based — the prompt-level "only
generate both directions if genuinely distinct" instruction was tested and
confirmed NOT to suppress this pattern; see conversation history).

For threats anchored at the two endpoints of the same bidirectional flow,
within the same sourceSection: if the model's own riskLevel scores show one
direction is strictly weaker (lower likelihood AND/OR impact) than the
other, drop the weaker one. Only keep both if they're rated equal — that's
treated as the model asserting they're independently significant.

This does not touch the Issue 2 pattern (same flow *name* rediscovered
across different hops/sections) or Issue 3 (same-node convergence within
one section) — those are separate, already being handled elsewhere.

Usage:
    python filter_bidirectional_asymmetry.py threats.json diagram_flows.json > filtered.json

Where diagram_flows.json is the "flows" list from
ThreatDragonParser.prepareDFDJSONInput() for the relevant diagram — needed
to know which flows are bidirectional and what their two endpoints are.
"""

import json
import sys
from collections import defaultdict


RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def risk_score(threat):
    rl = threat.get("riskLevel", {})
    likelihood = RISK_ORDER.get(rl.get("likelihood", "medium"), 1)
    impact = RISK_ORDER.get(rl.get("impact", "medium"), 1)
    return likelihood, impact


def strictly_weaker(a, b):
    """True if risk score `a` is <= `b` on both axes and < on at least one."""
    return a[0] <= b[0] and a[1] <= b[1] and a != b


def anchor_id(threat):
    # target like "N7 [Mobile App]" -> "N7"
    raw = threat.get("target", [""])[0]
    return raw.split()[0] if raw else None


def build_bidirectional_pairs(flows):
    """Returns list of (node_a, node_b) for every bidirectional flow."""
    pairs = []
    for f in flows:
        if f.get("bidirectional"):
            pairs.append(tuple(sorted([f["source"], f["target"]])))
    return set(pairs)


def filter_threats(threats, flows):
    bidir_pairs = build_bidirectional_pairs(flows)

    # Group threats by (sourceSection, category) so we only compare threats
    # that came from the same call and category — never merge across
    # sections (that's Issue 2's legitimate multiplicity, not this issue).
    grouped = defaultdict(list)
    for t in threats:
        key = (t.get("sourceSection"), t.get("category"))
        grouped[key].append(t)

    to_drop = set()
    for key, group in grouped.items():
        by_anchor = defaultdict(list)
        for t in group:
            aid = anchor_id(t)
            if aid:
                by_anchor[aid].append(t)

        anchors = list(by_anchor.keys())
        for i in range(len(anchors)):
            for j in range(i + 1, len(anchors)):
                a, b = anchors[i], anchors[j]
                if tuple(sorted([a, b])) not in bidir_pairs:
                    continue  # not a bidirectional pair, not this issue

                # Compare every threat at anchor a against every threat at
                # anchor b within this section; drop clearly weaker ones.
                for ta in by_anchor[a]:
                    for tb in by_anchor[b]:
                        score_a, score_b = risk_score(ta), risk_score(tb)
                        if strictly_weaker(score_a, score_b):
                            to_drop.add(ta.get("id"))
                        elif strictly_weaker(score_b, score_a):
                            to_drop.add(tb.get("id"))
                        # equal risk scores -> keep both, no action

    kept = [t for t in threats if t.get("id") not in to_drop]
    return kept, to_drop


def main(threats_path, flows_path):
    with open(threats_path) as f:
        threats = json.load(f)
    with open(flows_path) as f:
        flows = json.load(f)
        # allow either a bare flow list or the full diagram dict
        if isinstance(flows, dict) and "flows" in flows:
            flows = flows["flows"]

    kept, dropped = filter_threats(threats, flows)

    print(json.dumps(kept, indent=2))
    if dropped:
        print(f"\n# Dropped {len(dropped)} threat(s) as the weaker direction of a "
              f"bidirectional pair: {sorted(dropped)}", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python filter_bidirectional_asymmetry.py threats.json diagram_flows.json", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])