"""
dfd_splitter.py

Splits a single diagram's architecture (as returned by
ThreatDragonParser.prepareDFDJSONInput()) into smaller, zone/interface-scoped
sections, so each LLM call sees a narrow slice of the system instead of the
whole diagram at once.

Global N#/F# IDs are preserved as-is (no re-numbering per section), so
aggregating outputs across sections is a plain concatenation — no ID
reconciliation needed downstream.

Two kinds of sections are produced per diagram:
  - "interface" sections: one per pair of zones connected by a boundary-
    crossing flow (e.g. EVSE <-> CPMS). Contains the flow(s) crossing that
    specific pair, plus both endpoint nodes as full (not "foreign") members —
    the section IS the interface, not one zone plus borrowed context.
  - "internal" sections: one per zone, containing that zone's nodes and any
    flow that stays fully inside the zone (never crosses a boundary). Every
    zone gets an internal section even with zero internal flows, so nodes
    that only ever appear as interface endpoints still have a home for
    node-level (non-flow) threats, e.g. tampering with data at rest.

Zone derivation collapses two kinds of boundary noise automatically, so this
generalizes beyond the EV-charging test case:
  - Boundaries with identical member sets (e.g. CPMS/CPO in the sample
    diagram — same two nodes under two labels) collapse into one zone,
    named after whichever boundary has the lowest ID.
  - "Wrapper" boundaries — those whose member set is a strict superset of
    two or more other boundaries' member sets — are dropped from zone
    assignment (e.g. a generic "Trust Boundary" that just wraps several
    more specific boundaries and adds no partition value on its own).
  - Nodes with no boundary membership at all become their own "External"
    zone (untrusted actors / entry points).

These two rules were reverse-engineered from one sample diagram — worth
sanity-checking node_zone's output against a couple more DFDs before trusting
it blindly on inputs very different in shape from the EV-charging case.
"""

from collections import defaultdict
from typing import Dict, List, Any, Tuple, Set


class DFDSplitter:
    """
    Splits a single diagram's architecture into smaller, zone/interface-
    scoped sections, so each LLM call sees a narrow slice of the system
    instead of the whole diagram at once.

    Usage:
        splitter = DFDSplitter()
        sections = splitter.split_diagram(parser, diagram_index=0)
    """

    # -----------------------------------------------------------------
    # 1. Zone derivation
    # -----------------------------------------------------------------

    def build_zones(self, diagram_json: Dict[str, Any]) -> Dict[str, str]:
        """
        Returns {node_id: zone_name} for every component in the diagram.
        """
        boundaries = diagram_json["trust_boundaries"]
        components = diagram_json["components"]

        boundary_by_id = {b["id"]: b for b in boundaries}

        # Group boundaries by identical member set -> collapse duplicates
        by_members: Dict[frozenset, List[Dict[str, Any]]] = defaultdict(list)
        for b in boundaries:
            by_members[frozenset(b["members"])].append(b)

        canonical_for_members: Dict[frozenset, Dict[str, Any]] = {}
        for members, blist in by_members.items():
            # Deterministic pick among duplicates: lowest boundary id
            canonical_for_members[members] = sorted(blist, key=lambda b: b["id"])[0]

        member_sets = list(canonical_for_members.keys())

        # Drop "wrapper" boundaries: member set strictly contains >=2 other
        # canonical member sets (i.e. it's a superset wrapper, not a
        # distinguishing zone on its own).
        wrapper_boundary_ids: Set[str] = set()
        for members in member_sets:
            contained = [m for m in member_sets if m != members and m < members]
            if len(contained) >= 2:
                wrapper_boundary_ids.add(canonical_for_members[members]["id"])

        def zone_name_for(members: frozenset) -> str:
            return canonical_for_members[members]["name"]

        node_zone: Dict[str, str] = {}
        for c in components:
            node_id = c["id"]
            b_ids = c.get("boundaries", [])

            if not b_ids:
                node_zone[node_id] = "External"
                continue

            candidates: List[Tuple[str, int]] = []  # (zone_name, member_count)
            for bid in b_ids:
                if bid in wrapper_boundary_ids:
                    continue
                b = boundary_by_id[bid]
                members = frozenset(b["members"])
                candidates.append((zone_name_for(members), len(members)))

            if not candidates:
                # Every boundary this node belongs to was a wrapper — fall back
                # to the smallest (most specific) one instead of dropping the node.
                b_objs = [boundary_by_id[bid] for bid in b_ids]
                smallest = min(b_objs, key=lambda b: len(b["members"]))
                node_zone[node_id] = smallest["name"]
                continue

            # Multiple remaining candidates (rare after collapsing) -> most specific wins
            node_zone[node_id] = min(candidates, key=lambda t: t[1])[0]

        return node_zone

    # -----------------------------------------------------------------
    # 2. Section derivation (interfaces + internal-per-zone)
    # -----------------------------------------------------------------

    def build_sections(self, diagram_json: Dict[str, Any], node_zone: Dict[str, str]) -> List[Dict[str, Any]]:
        """
        Returns a list of section dicts:
          {
            "section_id": str,
            "type": "interface" | "internal",
            "zones": (zone_a,) or (zone_a, zone_b),
            "flow_ids": [F#, ...],
            "node_ids": [N#, ...],
          }
        """
        flows = diagram_json["flows"]

        interface_flows: Dict[Tuple[str, str], List[str]] = defaultdict(list)
        internal_flows: Dict[str, List[str]] = defaultdict(list)

        for f in flows:
            src_zone = node_zone.get(f["source"])
            tgt_zone = node_zone.get(f["target"])
            if src_zone is None or tgt_zone is None:
                continue  # shouldn't happen, but don't crash on malformed input

            if src_zone == tgt_zone:
                internal_flows[src_zone].append(f["id"])
            else:
                key = tuple(sorted([src_zone, tgt_zone]))
                interface_flows[key].append(f["id"])

        flow_by_id = {f["id"]: f for f in flows}
        sections: List[Dict[str, Any]] = []

        # Interface sections
        for (zone_a, zone_b), flow_ids in interface_flows.items():
            node_ids: Set[str] = set()
            for fid in flow_ids:
                f = flow_by_id[fid]
                node_ids.add(f["source"])
                node_ids.add(f["target"])

            sections.append({
                "section_id": f"{zone_a}<->{zone_b}",
                "type": "interface",
                "zones": (zone_a, zone_b),
                "flow_ids": flow_ids,
                "node_ids": sorted(node_ids, key=lambda x: int(x[1:])),
            })

        # Internal sections — one per zone, even if it has zero internal flows,
        # so every node has a home for node-level (non-flow) threats.
        all_zones = sorted(set(node_zone.values()))
        for zone in all_zones:
            zone_node_ids = [nid for nid, z in node_zone.items() if z == zone]
            sections.append({
                "section_id": f"{zone}_internal",
                "type": "internal",
                "zones": (zone,),
                "flow_ids": internal_flows.get(zone, []),
                "node_ids": sorted(zone_node_ids, key=lambda x: int(x[1:])),
            })

        return sections

    def build_whole_diagram_section(self, diagram_json: Dict[str, Any],
                                     node_zone: Dict[str, str]) -> List[Dict[str, Any]]:
        """
        The "splitting off" counterpart to build_sections(): a single section
        covering every node and flow in the diagram, in the same dict shape
        build_sections() produces (so render_section_text and everything
        downstream needs no special-casing).
 
        `zones` is set to every zone name that exists, rather than empty —
        render_section_text() computes "other zones not detailed here" as
        (all_zone_names - section["zones"]); with zones=() that would
        wrongly print every zone as excluded even though nothing is
        excluded. Setting zones to the full set makes that list correctly
        empty.
        """
        all_zone_names = tuple(sorted(set(node_zone.values())))
        return [{
            "section_id": "whole_diagram",
            "type": "whole",
            "zones": all_zone_names,
            "flow_ids": [f["id"] for f in diagram_json["flows"]],
            "node_ids": sorted((c["id"] for c in diagram_json["components"]), key=lambda x: int(x[1:])),
        }]

    # -----------------------------------------------------------------
    # 3. Render a section back to a text block matching your existing prompt style
    # -----------------------------------------------------------------

    def render_section_text(self, diagram_json: Dict[str, Any], section: Dict[str, Any],
                             node_zone: Dict[str, str], all_zone_names: List[str], use_splitting: bool = True) -> str:
        components_by_id = {c["id"]: c for c in diagram_json["components"]}
        flows_by_id = {f["id"]: f for f in diagram_json["flows"]}

        other_zones = [z for z in all_zone_names if z not in section["zones"]]

        out = []
        if use_splitting:
            out.append(
                f"This is the '{section['section_id']}' section of a larger system DFD "
                f"(the full diagram also includes these zones, not detailed here: "
                f"{', '.join(other_zones) or 'none'}). "
                f"Focus your analysis only on the components and flows listed below.\n"
            )
        else:
            out.append(
                f"This is the full system DFD. "
                f"Focus your analysis only on the components and flows listed below.\n"
            )

        out.append("Nodes:")
        for nid in section["node_ids"]:
            c = components_by_id[nid]
            out.append(f"- [{nid}] {c['name']} (Type: {c['type']}, Zone: {node_zone[nid]})")

        out.append("\nFlows:")
        if not section["flow_ids"]:
            out.append("(none)")
        for fid in section["flow_ids"]:
            f = flows_by_id[fid]
            arrow = "\u2194" if f.get("bidirectional") else "\u2192"
            out.append(
                f"- [{fid}] {f['source']} {arrow} {f['target']} "
                f"(Name: {f['label']}, Encrypted: {f['encrypted']}, "
                f"Public Network: {f['public_network']}, "
                f"Crosses Boundary: {f['crosses_boundary']})"
            )

        return "\n".join(out)

    # -----------------------------------------------------------------
    # 4. Top-level driver: build every section's text for one diagram
    # -----------------------------------------------------------------

    def split_diagram(self, full_arch: Dict[str, Any], diagram_index: int,  use_splitting: bool = True) -> List[Dict[str, Any]]:
        """
        Returns a list of {"section_id", "type", "zones", "text"} for one
        diagram, ready to feed one at a time into your existing analyze()
        per category. Does not modify `parser` or require any changes to
        ThreatDragonParser.
        """
        diagram_json = full_arch["diagrams"][0]

        node_zone = self.build_zones(diagram_json)
        all_zone_names = sorted(set(node_zone.values()))

        if use_splitting:
            sections = self.build_sections(diagram_json, node_zone)
        else:
            sections = self.build_whole_diagram_section(diagram_json, node_zone)

        results = []
        for section in sections:
            text = self.render_section_text(diagram_json, section, node_zone, all_zone_names, use_splitting=use_splitting)
            results.append({
                "section_id": section["section_id"],
                "type": section["type"],
                "zones": section["zones"],
                "text": text,
            })
        return results


if __name__ == "__main__":
    # Quick manual check against your sample diagram — adjust the path,
    # then eyeball that the printed sections match what we worked out by
    # hand earlier in the conversation (8 interfaces + 6 internal zones
    # for diagram 1; 2 interfaces + 3 internal zones for diagram 2).
    from parser import ThreatDragonParser

    p = ThreatDragonParser("input_jsons/auth.json")
    p.load()
    p.parse()

    splitter = DFDSplitter()

    # for d_index in range(len(p.diagrams)):
    #     print(f"\n=== Diagram {d_index + 1} sections ===")
        # for section in splitter.split_diagram(p, d_index):
            # print(f"\n--- {section['section_id']} ({section['type']}) ---")
        # print(section["text"])