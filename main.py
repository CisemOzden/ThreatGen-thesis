"""
Core functionality for the AI Agent for Threat Modeling.
Provides threat modeling analysis functions used by the web application.
"""

import json
from typing import Dict, List, Any

from openai import OpenAI

from llm import llmConfig
from threat_model import stride_analyzer
from parser import ThreatDragonParser
from llm import llmConfig
import re

NODE_ANNOTATION_PROMPT = """
You are a cybersecurity and systems architecture expert. You will be given a full system
architecture (all components, all data flows, all trust boundaries) for a Data Flow Diagram (DFD).
The architecture represents an offline firmware update system in Electrical Vehicle Charging Stations.

### YOUR TASK
Annotate EVERY node and EVERY flow listed.

--- NODES ---
For each node, answer two questions:

1. ROLE: What is this component, in plain real-world terms? If the name is a common abbreviation,
   acronym, or domain-specific term, state what it stands for and what it actually does.
   Keep this to one sentence. Base this ONLY on well-established, generic meaning of the
   term/component type — do not invent capabilities not implied by the name and type given.

2. INTERACTION MODE: Classify as exactly one of:
   - "active" — this component runs logic, can receive input, and makes a decision (accept/reject,
     process/forward, authenticate/deny) based on what it receives. It CAN be deceived, because it
     has a trust decision to exploit.
   - "passive" — this component is a static or non-interactive artifact (e.g. a printed/displayed
     code, a physical token whose only behavior is being read, a label). It has no logic of its own
     and CANNOT receive a request or be deceived directly — it can only be physically substituted,
     copied, or corrupted, which then deceives whatever ACTIVE component later consumes it.
   - "storage" — this component's primary role is holding data at rest (a database, a repository,
     a content store) rather than actively deciding on identity or authorization.

If a node's name/abbreviation is not immediately clear on its own, resolve it using, in order:
1. FLOW LABELS connecting to this node — often the strongest evidence of real relationship/purpose.
2. The node's TYPE (Process/Store/Actor) and its neighbors' roles.
Judge interaction mode from the node's fundamental nature, not from how one flow happens to label
an arrow. If you cannot confidently resolve an ambiguous name even after checking flow
labels and neighbors, do NOT guess a specific expansion anyway — state that it's unclear instead.

### FOR AMBIGUOUS NAMES, YOU MUST INCLUDE A "confidence" FIELD:
- "confidence": "known" — the term is unambiguous/well-established.
- "confidence": "inferred" — the term was ambiguous, but a SPECIFIC flow ID or neighbor provided
  clear supporting evidence. You MUST name that exact flow ID or neighbor in your role text.
- "confidence": "unresolved" — the term was ambiguous and no specific flow/neighbor evidence was
  strong enough to justify a specific answer. In this case, role MUST be a generic placeholder
  ("Unclear component. Insufficient evidence to determine specific function") — do NOT provide any
  specific expansion of the abbreviation when confidence is "unresolved".

--- FLOWS ---
For each flow, answer two questions:

1. FLOW_KIND: Classify as exactly one of:
   - "action" — this flow represents a command or request that triggers behavior at the destination.
   - "data_transfer" — this flow represents data/content moving between components with no implied
     command.
   - "notification" — this flow represents a passive/informational signal not directly actionable
     on its own.

2. DESCRIPTION: One sentence describing what actually moves across this flow, and how the two
   connected nodes relate through it — e.g. who initiates it, who acts on what's received, or which
   side supplies vs. consumes it. Reference both nodes by name. Do NOT restate each node's fundamental
   role/identity (that's already captured separately) — describe only the relationship this specific
   flow creates between them.

If a flow's label is missing ("N/A") or ambiguous, do not invent a specific meaning — describe the
relationship generically based on the connected nodes' roles, and say so if genuinely unclear.

### OUTPUT
Output ONLY a JSON object inside a ```json code block, with a "nodes" key and a "flows" key, IDs
exactly as given in the input:

{
  "nodes": {
    "N1": {"role": "one sentence", "interaction_mode": "active|passive|storage", "confidence": "known|inferred|unresolved"},
  },
  "flows": {
    "F1": {"flow_kind": "action|data_transfer|notification", "description": "one sentence"},
  }
}

Include EVERY node ID and EVERY flow ID from the input. Do not skip any, and do not include IDs
not present in the input.
"""

client = OpenAI()  # assumes OPENAI_API_KEY is set, same as your existing pipeline


def annotate_nodes(parser: ThreatDragonParser, diagram_index: int, model: str) -> dict:
    arch_json = json.dumps(parser.prepareDFDInput(diagram_index=diagram_index), indent=2)
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": NODE_ANNOTATION_PROMPT},
            {"role": "user", "content": arch_json},
        ],
        temperature=1,
    )
    raw = response.choices[0].message.content.strip().replace("```json", "").replace("```", "").strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        print(f"WARNING: node annotation response wasn't valid JSON, proceeding without annotations. Raw:\n{raw[:500]}")
        return {}
    
def load_annotations(path: str) -> dict:
    try:
        with open(path, "r") as f:
            annotations = json.load(f)
    except FileNotFoundError:
        print(f"WARNING: annotation file '{path}' not found — proceeding without enrichment.")
        return {"nodes": {}, "flows": {}}
    except json.JSONDecodeError as e:
        print(f"WARNING: annotation file '{path}' is not valid JSON ({e}) — proceeding without enrichment.")
        return {"nodes": {}, "flows": {}}

    if "nodes" not in annotations or "flows" not in annotations:
        print(f"WARNING: annotation file '{path}' missing 'nodes' or 'flows' key — proceeding with what's present.")
        annotations.setdefault("nodes", {})
        annotations.setdefault("flows", {})

    return annotations

def perform_threat_analysis(description: str, use_parallel: bool = False, model: str = None) -> Dict[str, Any]:
    """Perform threat analysis on an architecture description."""
    
    try:                
        # Use parallel or sequential threat analysis based on parameter
        if use_parallel:
            threats = stride_analyzer.analyze_threats_parallel(description, model=model)
        else:
            threats = stride_analyzer.analyze_threats(description, model=model)

        return build_threat_model("Analyzed Application", description, threats)
    except Exception as e:
        raise Exception(f"Error during threat analysis: {str(e)}")


def build_threat_model(name: str, description: str, 
                       threats: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "application": {
            "name": name,
            "owner": "Threat Modeling Tool User"
        },
        "description": description,
        "threats": threats,
    }

_REF_FIELDS = ["spoofedIdentity", "deceivedComponent"]

def normalize_threat_refs(threats: list, registry: dict) -> list:
    """Rewrites every node reference field to the canonical 'N# Name' form,
    regardless of what bracket/prefix noise the LLM wrapped it in."""
    for t in threats:
        ref_fields = _REF_FIELDS if t["category"] == "Spoofing" else ["target"]
        for field in ref_fields:
            if field not in t:
                continue
            fixed = []
            raw = t[field]
            match = re.search(r"[NF]\d+", raw)
            print(f"Normalizing threat {t.get('id')} field '{field}': raw='{raw}', match='{match.group(0) if match else None}'")
            if not match:
                fixed.append(raw)  # leave untouched, can't resolve — worth logging
                continue
            node_id = match.group(0)
            name = registry.get(node_id, "UNKNOWN")
            #print(f" - Resolved {node_id} to '{name}'")
            fixed.append(f"{node_id} [{name}]")
            if node_id not in registry:
                print(f"WARNING: threat {t.get('id')} references unknown node ID {node_id}")
            t[field] = fixed
    return threats

# if __name__ == '__main__':
#     parser = ThreatDragonParser("input_jsons/auth.json")
#     parser.load()
#     #parser.save_ground_truth_threats("ground_truth/")

#     parser.parse()
#     #parser.print_summary()
#     arch = parser.prepareDFDInput()
#     #arch = parser.prepareDFDTableInput()
#     #arch = parser.prepareDFDJSONInput()
#     print(arch)
#     # with open("input_arch/arch_json.json", "w") as f:
#     #     json.dump(arch, f, indent=2)
#     threat_model = perform_threat_analysis(arch, use_parallel=False, model="gpt-4o-mini")
#     with open("output/3_s+t_text_gptmini_analyzer.json", "w") as f:
#         json.dump(threat_model["threats"], f, indent=2)
#     #print(threat_model["threats"])

if __name__ == '__main__':
    parser = ThreatDragonParser("input_jsons/auth.json")
    parser.load()
    #parser.save_ground_truth_threats("ground_truth/fw_update/")


    # parser.parse()

    # num_diagrams = len(parser.diagrams)
    # print(f"Found {num_diagrams} diagram(s) in the input file.")

    # #num_diagrams = 1  # Limit to the first diagram for testing purposes
    # for d_index in range(num_diagrams):
    #     diagram_number = d_index + 1
    #     print(f"\n--- Analyzing diagram {diagram_number} ---")

    #     #text as input
    #     arch = parser.prepareDFDInput(diagram_index=d_index)
    #     print(arch)

    
    parser.parse()

    num_diagrams = len(parser.diagrams)
    print(f"Found {num_diagrams} diagram(s) in the input file.")

    num_diagrams = 1  # Limit to the first diagram for testing purposes
    for d_index in range(num_diagrams):
        diagram_number = d_index + 1
        print(f"\n--- Analyzing diagram {diagram_number} ---")

        #text as input
        # arch = parser.prepareDFDInput(diagram_index=d_index)
        # print(arch)

        #json as input
        #arch = json.dumps(parser.prepareDFDJSONInput(diagram_index=d_index), indent=2)

        # without splitting the dfd (usual logic)
        # threat_model = perform_threat_analysis(arch, use_parallel=False, model="gpt-4o-mini")
        # threats = threat_model["threats"]

        # annotations = annotate_nodes(parser, diagram_index=d_index, model="gpt-4o-mini")

        annotations = load_annotations(f"input_jsons/annotations/auth/annotations_d{diagram_number}.json")

        # with splitting the dfd (new logic)
        threats = stride_analyzer.analyze_threats_split(parser, diagram_index=d_index, model="gpt-4o-mini", annotations=annotations)
        

        # normalize entity references in the threats
        node_registry = parser.get_node_registry(diagram_index=d_index)
        flow_registry = parser.get_flow_registry(diagram_index=d_index)
        registry = {**node_registry, **flow_registry}
        # print(f"Node registry for diagram {diagram_number}: {node_registry}")
        # print(f"Flow registry for diagram {diagram_number}: {flow_registry}")
        threats = normalize_threat_refs(threats, registry)


        # Safety net: force diagramID to the actual diagram number rather than
        # trusting the model to always infer it correctly from the "=== DIAGRAM N ==="
        # label in the input text. Cheap, deterministic, and removes one more
        # place a silent mismatch (like the one we just found) could creep back in.
        for threat in threats:
            threat["diagramID"] = str(diagram_number)

        output_path = f"output/auth/6_e_text_gptmini_split_analyzer_enriched_d{diagram_number}.json"
        with open(output_path, "w") as f:
            json.dump(threats, f, indent=2)

        print(f"Saved {len(threats)} threats for diagram {diagram_number} to {output_path}")