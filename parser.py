import json
import os
from typing import Dict, Any, Optional

def is_inside(node, boundary):
    return (
        boundary["x"] <= node["x"] <= boundary["x"] + boundary["width"]
        and
        boundary["y"] <= node["y"] <= boundary["y"] + boundary["height"]
    )

# Threat Dragon's ground-truth category strings don't match your LLM's category
# strings ("Denial of service" vs "Denial of Service", "Elevation of privilege"
# vs "Elevation of Privilege") — normalize both to Title Case before comparing.
_CATEGORY_NORMALIZE = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "information disclosure": "Information Disclosure",
    "denial of service": "Denial of Service",
    "elevation of privilege": "Elevation of Privilege",
}

def _normalize_category(raw: str) -> str:
    return _CATEGORY_NORMALIZE.get(raw.strip().lower(), raw)

class ThreatDragonParser:
    def __init__(self, filepath):
        self.filepath = filepath
        self.description = None
        self.data = None

        self.diagrams = []
        
        #self.nodes = []
        #self.flows = []
        #self.boundaries = []

   
    def extract_ground_truth_threats(self):
        """
        Extract ground-truth threats from the raw Threat Dragon cells, grouped
        per diagram, then by STRIDE category. Uses the same N#/F# labeling
        logic as prepareDFDJSONInput() so anchors line up with the LLM output
        for the same diagram.

        Returns: dict like
        {
            "diagram_1": { "Denial of Service": [...], "Tampering": [...] },
            "diagram_2": { ... }
        }
        """
        diagrams = self.data.get("detail", {}).get("diagrams", [])
        result = {}

        for d_index, diagram in enumerate(diagrams):
            diagram_id = f"diagram_{d_index + 1}"
            cells = diagram.get("cells", [])

            node_cells = [c for c in cells if c.get("data", {}).get("type", "") in
                        ("tm.Process", "tm.Store", "tm.Actor")]
            flow_cells = [c for c in cells if "tm.Flow" in c.get("data", {}).get("type", "")]

            node_labels = {c["id"]: f"N{i+1}" for i, c in enumerate(node_cells)}
            flow_labels = {c["id"]: f"F{i+1}" for i, c in enumerate(flow_cells)}

            grouped = {}

            def _emit(cell, label_map):
                data = cell.get("data", {})
                name = (data.get("name") or "").replace("\n", " ")
                label = label_map.get(cell["id"], "??")
                for t in data.get("threats", []):
                    category = _normalize_category(t.get("type", ""))
                    grouped.setdefault(category, []).append({
                        "name": t.get("title", ""),
                        "category": category,
                        "description": t.get("description", ""),
                        "target": [f"{label} [{name}]"],
                        "mitigations": (
                            [{"name": "", "description": t.get("mitigation", ""), "type": ""}]
                            if t.get("mitigation") else []
                        ),
                        "id": t.get("id"),
                    })

            for c in node_cells:
                _emit(c, node_labels)
            for c in flow_cells:
                _emit(c, flow_labels)

            result[diagram_id] = grouped

        return result


    def save_ground_truth_threats(self, output_dir: str, prefix: str = "ground_truth") -> None:
        """
        Extract ground-truth threats grouped per diagram, then by STRIDE
        category, and write one JSON file per diagram:
        {output_dir}/{prefix}_diagram_1.json, {output_dir}/{prefix}_diagram_2.json, ...
        Each file's content: { category: [...] }
        """
        os.makedirs(output_dir, exist_ok=True)
        result = self.extract_ground_truth_threats()

        for diagram_id, categories in result.items():
            path = os.path.join(output_dir, f"{prefix}_{diagram_id}.json")
            with open(path, "w") as f:
                json.dump(categories, f, indent=2)
            total = sum(len(v) for v in categories.values())
            print(f"Saved {total} ground truth threats across {len(categories)} categories to {path}")

    def load(self):
        with open(self.filepath, 'r') as f:
            self.data = json.load(f)

    def parse(self):
        if not self.data:
            raise Exception("JSON not loaded")

        self.description = self.data.get("summary", {}).get("description", "")
        diagrams = self.data.get("detail", {}).get("diagrams", [])

        for diagram in diagrams:
            nodes = []
            flows = []
            boundaries = []
            cells = diagram.get("cells", [])

            # 1. First Pass: Collect everything
            for cell in cells:
                cell_type = cell.get("data", {}).get("type", "")
                # ... [Keep your existing node/boundary collection code here] ...
                if "tm.Process" in cell_type or \
                   "tm.Store" in cell_type or \
                   "tm.Actor" in cell_type:

                    node = {
                        "id": cell.get("id"),
                        "name": cell.get("attrs", {}).get("text", {}).get("text").replace("\n", " "),
                        "type": cell_type.replace("tm.", ""),
                        "x": cell.get("position", {}).get("x"),
                        "y": cell.get("position", {}).get("y"),
                        "trustBoundary": []
                    }
                    nodes.append(node)

                elif "tm.Boundary" in cell_type:
                    boundaries.append({
                        "id": cell.get("id"),
                        "name": cell.get("data", {}).get("name"),
                        "x": cell.get("position", {}).get("x"),
                        "y": cell.get("position", {}).get("y"),
                        "width": cell.get("size", {}).get("width"),
                        "height": cell.get("size", {}).get("height"),
                        "nodes": []
                    })

            # 2. Assign Nodes to Boundaries (Geometric check)
            # We need a quick lookup for node boundaries
            node_to_boundary_map = {} 
            for node in nodes:
                for boundary in boundaries:
                    if is_inside(node, boundary):
                        boundary["nodes"].append(node["id"])
                        node["trustBoundary"].append(boundary["id"])
                        if node["id"] not in node_to_boundary_map:
                            node_to_boundary_map[node["id"]] = []
                        node_to_boundary_map[node["id"]].append(boundary["id"])

            # 3. Second Pass: Process Flows using the Boundary Map
            for cell in cells:
                cell_type = cell.get("data", {}).get("type", "")
                if "tm.Flow" in cell_type:
                    flow_data = cell.get("data", {})
                    src_id = cell.get("source", {}).get("cell")
                    tgt_id = cell.get("target", {}).get("cell")
                    
                    # Get the boundaries for both ends
                    src_boundary = node_to_boundary_map.get(src_id)
                    #print(f"Source Node {src_id} is in boundaries: {src_boundary}")
                    tgt_boundary = node_to_boundary_map.get(tgt_id)
                    #print(f"Target Node {tgt_id} is in boundaries: {tgt_boundary}")
                
                    # Logic: It crosses if IDs are different and neither is None
                    # OR if it uses the explicit trustBoundaryIds from Threat Dragon
                    crossed_ids = flow_data.get("trustBoundaryIds", [])
                    
                    if src_boundary and tgt_boundary:
                        for src_b in src_boundary:
                            if src_b not in tgt_boundary:
                                crossed_ids.append(src_b)

                        for tgt_b in tgt_boundary:
                            if tgt_b not in src_boundary:
                                crossed_ids.append(tgt_b)

                    elif src_boundary and not tgt_boundary:
                        for src_b in src_boundary:
                            crossed_ids.append(src_b)

                    elif tgt_boundary and not src_boundary:
                        for tgt_b in tgt_boundary:
                            crossed_ids.append(tgt_b)

                    flow = {
                        "id": cell.get("id"),
                        "source": src_id,
                        "target": tgt_id,
                        "name": flow_data.get("name"),
                        "isBidirectional": flow_data.get("isBidirectional"),
                        "isEncrypted": flow_data.get("isEncrypted"),
                        "isPublicNetwork": flow_data.get("isPublicNetwork"),
                        "crosses_boundary": len(crossed_ids) > 0,
                        "crossed_boundaries": list(set(crossed_ids)) # Remove duplicates
                    }
                    flows.append(flow)

            self.diagrams.append({"nodes": nodes, "flows": flows, "boundaries": boundaries})
        
    def print_summary(self):
        for d in self.diagrams:
            print("diagram: ")
            print("\n=== NODES ===")
            for n in d["nodes"]:
                print(n)
    
            print("\n=== FLOWS ===")
            for f in d["flows"]:
                print(f)
    
            print("\n=== TRUST BOUNDARIES ===")
            for b in d["boundaries"]:
                print(b)
    
    def prepareDFDInput(self, diagram_index: Optional[int] = None) -> str:
        systemDescription = ""

        # If a specific diagram is requested, only process that one — but keep
        # its label using its REAL position (d_index + 1), not always "DIAGRAM 1",
        # so the LLM's output diagramID stays consistent with your ground truth
        # file naming (ground_truth_diagram_2.json etc.) even when it's the only
        # diagram in the input.
        if diagram_index is not None:
            if not (0 <= diagram_index < len(self.diagrams)):
                raise IndexError(f"diagram_index {diagram_index} out of range (0..{len(self.diagrams)-1})")
            diagrams_to_process = [(diagram_index, self.diagrams[diagram_index])]
        else:
            diagrams_to_process = list(enumerate(self.diagrams))

        for d_index, diagram in diagrams_to_process:
            systemDescription += f"\n=== DIAGRAM {d_index + 1} ===\n"

            # ---- everything below is your existing logic, unchanged ----
            boundary_id_map = {}
            boundary_label_map = {}
            boundary_nodes_map = {}

            for i, boundary in enumerate(diagram["boundaries"]):
                b_label = f"B{i+1}"
                b_id = boundary.get("id")
                b_name = boundary.get("name", "Unnamed")
                b_nodes = boundary.get("nodes")

                boundary_id_map[b_id] = b_name
                boundary_label_map[b_id] = b_label
                boundary_nodes_map[b_id] = b_nodes

            systemDescription += "\nNodes:\n"
            node_id_map = {}
            node_label_map = {}
            node_boundary_sets = {}

            for i, node in enumerate(diagram["nodes"]):
                n_label = f"N{i+1}"
                n_id = node.get("id")
                n_name = node.get("name", "Unnamed")
                n_type = node.get("type", "Unknown")

                node_id_map[n_id] = n_name
                node_label_map[n_id] = n_label

                b_ids = set(node.get("trustBoundary", []))
                node_boundary_sets[n_id] = b_ids

                if b_ids:
                    boundary_list = [
                        f"{boundary_id_map.get(bid, 'Unknown')} [{boundary_label_map.get(bid, '??')}]"
                        for bid in b_ids
                    ]
                    boundary_str = ", ".join(boundary_list)
                else:
                    boundary_str = "None"

                systemDescription += (
                    f"- [{n_label}] {n_name} "
                    f"(Type: {n_type}, Boundaries: {boundary_str})\n"
                )

            systemDescription += "\nFlows:\n"

            for i, flow in enumerate(diagram["flows"]):
                f_label = f"F{i+1}"
                s_id = flow.get("source")
                t_id = flow.get("target")

                source_label = node_label_map.get(s_id, "Unknown")
                target_label = node_label_map.get(t_id, "Unknown")

                name = flow.get("name") or "N/A"
                isEncrypted = flow.get("isEncrypted", False)
                isPublicNetwork = flow.get("isPublicNetwork", False)
                crosses = flow.get("crosses_boundary")

                src_bs = node_boundary_sets.get(s_id, set())
                tgt_bs = node_boundary_sets.get(t_id, set())

                exited = src_bs - tgt_bs
                entered = tgt_bs - src_bs
                stayed = src_bs & tgt_bs

                transition_parts = []
                if exited:
                    exited_str = ", ".join([f"{boundary_id_map.get(b)} [{boundary_label_map.get(b)}]" for b in exited])
                    transition_parts.append(f"Exited: {exited_str}")
                if entered:
                    entered_str = ", ".join([f"{boundary_id_map.get(b)} [{boundary_label_map.get(b)}]" for b in entered])
                    transition_parts.append(f"Entered: {entered_str}")

                if not transition_parts:
                    stayed_str = ", ".join([boundary_label_map.get(b) for b in stayed]) or "None"
                    crosses_str = f"Internal (Stayed in {stayed_str})"
                else:
                    crosses_str = " | ".join(transition_parts)
                    if stayed:
                        stayed_str = ", ".join([boundary_label_map.get(b) for b in stayed])
                        crosses_str += f" (Stayed in {stayed_str})"

                bidirectional = flow.get("isBidirectional", False)
                arrow = "↔" if bidirectional else "→"

                systemDescription += (
                    f"- [{f_label}] {source_label} {arrow} {target_label} "
                    f"(Name: {name}, "
                    f"Encrypted: {isEncrypted}, "
                    f"Public Network: {isPublicNetwork}, "
                    f"Crosses Boundary: {crosses}, "
                    f"Transitions: {crosses_str})\n"
                )

            systemDescription += "\nTrust Boundaries:\n"
            for b_id, b_name in boundary_id_map.items():
                b_label = boundary_label_map[b_id]
                systemDescription += f"- [{b_label}] {b_name}\n"
                for n_id in boundary_nodes_map.get(b_id, []):
                    systemDescription += f"  - [{node_label_map.get(n_id, '??')}] {node_id_map.get(n_id, 'Unknown')}\n"

            systemDescription += "\n"

        return systemDescription
    
    def prepareDFDTableInput(self):
        systemDescription = ""

        for d_index, diagram in enumerate(self.diagrams):
            systemDescription += f"\n### DIAGRAM {d_index + 1} ###\n"

            # 1. PRE-PROCESS MAPS
            boundary_id_map = {b["id"]: b for b in diagram["boundaries"]}
            boundary_labels = {b["id"]: f"B{i+1}" for i, b in enumerate(diagram["boundaries"])}
            node_labels = {n["id"]: f"N{i+1}" for i, n in enumerate(diagram["nodes"])}
            node_boundary_ids = {n["id"]: set(n.get("trustBoundary", [])) for n in diagram["nodes"]}

            # 2. NODES TABLE (Same logic as before, just joining the sets)
            systemDescription += "\n**Components Table**\n"
            systemDescription += "| ID | Name | Type | Trust Boundary |\n"
            systemDescription += "|:---|:---|:---|:---|\n"
            
            for n in diagram["nodes"]:
                n_id = n["id"]
                b_ids = node_boundary_ids.get(n_id, set())
                if b_ids:
                    b_str = ", ".join([f"{boundary_id_map[bid]['name']} [{boundary_labels[bid]}]" for bid in b_ids])
                else:
                    b_str = "None"
                systemDescription += f"| {node_labels[n_id]} | {n['name']} | {n['type']} | {b_str} |\n"

            # 3. FLOWS TABLE (Improved Transition Logic)
            systemDescription += "\n**Data Flows Table**\n"
            systemDescription += "| ID | Connection | Label | Encrypted | Public Network | Boundary Transition | Bidirectional |\n"
            systemDescription += "|:---|:---|:---|:---|:---|:---|:---|:---|:---|\n"

            for i, flow in enumerate(diagram["flows"]):
                f_label = f"F{i+1}"
                src_id, tgt_id = flow.get("source"), flow.get("target")
                src_label, tgt_label = node_labels.get(src_id, "???"), node_labels.get(tgt_id, "???")
                
                # Use sets to find differences
                src_boundaries = node_boundary_ids.get(src_id, set())
                tgt_boundaries = node_boundary_ids.get(tgt_id, set())
                
                # Logical Sets
                exited = src_boundaries - tgt_boundaries
                entered = tgt_boundaries - src_boundaries
                stayed = src_boundaries & tgt_boundaries # Common boundaries
                
                # Formatting the transition string
                parts = []
                if exited:
                    parts.append(f"Exit: {', '.join([boundary_labels[b] for b in exited])}")
                if entered:
                    parts.append(f"Enter: {', '.join([boundary_labels[b] for b in entered])}")
                
                if not exited and not entered:
                    transition_str = f"Internal ({', '.join([boundary_labels[b] for b in stayed]) or 'None'})"
                else:
                    transition_str = " | ".join(parts)

                name = flow.get("name")
                if name == "":
                    name = "N/A"
                arrow = "<->" if flow.get("isBidirectional") else "->"
                systemDescription += (
                    f"| {f_label} | {src_label} {arrow} {tgt_label} | "
                    f"{name} | {flow.get('isEncrypted', 'N/A')} | {flow.get('isPublicNetwork', 'N/A')} | {transition_str} | "
                    f"{flow.get('isBidirectional')} |\n"
                )

            # 4. TRUST BOUNDARIES SUMMARY
            systemDescription += "\n**Trust Boundary Definitions**\n"
            for b_id, b in boundary_id_map.items():
                label = boundary_labels[b_id]
                node_list = [node_labels[nid] for nid in b.get("nodes", []) if nid in node_labels]
                systemDescription += f"- **{label} ({b['name']})**: Contains {', '.join(node_list)}\n"

        return systemDescription
    
    def _compute_boundary_parents(self, boundaries):
        """Geometric nesting: parent = the smallest boundary that fully
        encloses this one. Assumes true nesting was intended in the diagram;
        verify against a real export before relying on this."""
        parents = {}
        for b in boundaries:
            candidates = []
            for other in boundaries:
                if other["id"] == b["id"]:
                    continue
                encloses = (
                    other["x"] <= b["x"] and other["y"] <= b["y"]
                    and other["x"] + other["width"] >= b["x"] + b["width"]
                    and other["y"] + other["height"] >= b["y"] + b["height"]
                )
                if encloses:
                    candidates.append(other)
            if candidates:
                # smallest-area enclosing boundary = immediate parent
                smallest = min(candidates, key=lambda o: o["width"] * o["height"])
                parents[b["id"]] = smallest["id"]
            else:
                parents[b["id"]] = None
        return parents

    def prepareDFDJSONInput(self, diagram_index: Optional[int] = None) -> dict:
        diagrams_out = []

        if diagram_index is not None:
            if not (0 <= diagram_index < len(self.diagrams)):
                raise IndexError(f"diagram_index {diagram_index} out of range (0..{len(self.diagrams)-1})")
            diagrams_to_process = [(diagram_index, self.diagrams[diagram_index])]
        else:
            diagrams_to_process = list(enumerate(self.diagrams))

        for d_index, diagram in diagrams_to_process:
            boundary_labels = {b["id"]: f"B{i+1}" for i, b in enumerate(diagram["boundaries"])}
            node_labels = {n["id"]: f"N{i+1}" for i, n in enumerate(diagram["nodes"])}
            flow_labels = {f["id"]: f"F{i+1}" for i, f in enumerate(diagram["flows"])}
            node_boundary_ids = {n["id"]: set(n.get("trustBoundary", [])) for n in diagram["nodes"]}
            parents = self._compute_boundary_parents(diagram["boundaries"])

            trust_boundaries_out = []
            for b in diagram["boundaries"]:
                members = [node_labels[nid] for nid in b.get("nodes", []) if nid in node_labels]
                trust_boundaries_out.append({
                    "id": boundary_labels[b["id"]],
                    "name": b.get("name", "Unnamed"),
                    "parent": boundary_labels.get(parents.get(b["id"])) if parents.get(b["id"]) else None,
                    "members": members
                })

            components_out = []
            for n in diagram["nodes"]:
                b_ids = node_boundary_ids.get(n["id"], set())
                components_out.append({
                    "id": node_labels[n["id"]],
                    "name": n.get("name", "Unnamed"),
                    "type": n.get("type", "Unknown"),
                    "boundaries": sorted([boundary_labels[b] for b in b_ids], key=lambda x: int(x[1:])),
                    "description": n.get("description")
                })

            flows_out = []
            for flow in diagram["flows"]:
                s_id, t_id = flow.get("source"), flow.get("target")
                src_bs = node_boundary_ids.get(s_id, set())
                tgt_bs = node_boundary_ids.get(t_id, set())
                exited = src_bs - tgt_bs
                entered = tgt_bs - src_bs
                stayed = src_bs & tgt_bs

                flows_out.append({
                    "id": flow_labels[flow["id"]],
                    "source": node_labels.get(s_id, "Unknown"),
                    "target": node_labels.get(t_id, "Unknown"),
                    "bidirectional": flow.get("isBidirectional", False),
                    "label": flow.get("name") or "N/A",
                    "encrypted": flow.get("isEncrypted", False),
                    "public_network": flow.get("isPublicNetwork", False),
                    "crosses_boundary": flow.get("crosses_boundary", False),
                    "boundary_transition": {
                        "exited": sorted([boundary_labels[b] for b in exited], key=lambda x: int(x[1:])),
                        "entered": sorted([boundary_labels[b] for b in entered], key=lambda x: int(x[1:])),
                        "stayed_in": sorted([boundary_labels[b] for b in stayed], key=lambda x: int(x[1:]))
                    }
                })

            diagrams_out.append({
                "diagram_id": f"diagram_{d_index + 1}",  # real position, matches ground truth filenames
                "trust_boundaries": trust_boundaries_out,
                "components": components_out,
                "flows": flows_out
            })

        return {
            "system_description": getattr(self, "description", ""),
            "diagrams": diagrams_out
        }
    
    def get_node_registry(self, diagram_index: int) -> Dict[str, str]:
        """Returns {'N1': 'OCPP Client', 'N2': 'Server ISO15118', ...} for one diagram —
        the same labeling used in prepareDFDInput/prepareDFDJSONInput, so LLM output
        referencing 'N3' can be resolved back to its canonical name deterministically."""
        diagram = self.diagrams[diagram_index]
        return {
            f"N{i+1}": node.get("name", "Unnamed")
            for i, node in enumerate(diagram["nodes"])
        }
    
    def get_flow_registry(self, diagram_index: int) -> Dict[str, str]:
        """Returns {'F1': 'Flow 1', 'F2': 'Flow 2', ...} for one diagram —
        the same labeling used in prepareDFDInput/prepareDFDJSONInput, so LLM output
        referencing 'F3' can be resolved back to its canonical name deterministically."""
        diagram = self.diagrams[diagram_index]
        return {
            f"F{i+1}": flow.get("name", "Unnamed")
            for i, flow in enumerate(diagram["flows"])
        }
    
    def get_flow_endpoints(self, diagram_index: int) -> Dict[str, tuple]:
        """
        Returns {'F1': ('N2', 'N3'), 'F2': ('N4', 'N5'), ...} for one diagram --
        source/target node labels per flow, using the same N#/F# labeling as
        prepareDFDJSONInput/get_node_registry, so this lines up with LLM
        annotation output keyed by the same IDs.

        Ground truth from the parsed diagram structure (not the LLM) -- feed
        this into the deterministic capability-derivation step alongside the
        LLM's node/flow annotations.
        """
        diagram = self.diagrams[diagram_index]
        node_labels = {n["id"]: f"N{i+1}" for i, n in enumerate(diagram["nodes"])}

        endpoints = {}
        for i, flow in enumerate(diagram["flows"]):
            f_label = f"F{i+1}"
            src_label = node_labels.get(flow.get("source"), "Unknown")
            tgt_label = node_labels.get(flow.get("target"), "Unknown")
            endpoints[f_label] = (src_label, tgt_label)
        return endpoints