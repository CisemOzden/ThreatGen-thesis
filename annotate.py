from collections import defaultdict
import json
import os
from typing import Dict
import ollama
from openai import OpenAI

from call_tracker import CallTracker, call_llm
from llm.llmConfig import get_huggingface_response
from parser import ThreatDragonParser
from google import genai
from google.genai import types

NODE_ANNOTATION_PROMPT = """
You are a cybersecurity and systems architecture expert. You will be given a full system
architecture (all components, all data flows, all trust boundaries) for a Data Flow Diagram (DFD).
The architecture represents a specific cyber physical system.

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
     Note that if a component refers to a human, it is still considered "active".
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
- "confidence": "high" — the term is unambiguous/well-established.
- "confidence": "medium" — the term was ambiguous, but a SPECIFIC flow ID or neighbor provided
  clear supporting evidence. You MUST name that exact flow ID or neighbor in your role text.
- "confidence": "low" — the term was ambiguous and no specific flow/neighbor evidence was
  strong enough to justify a specific answer. In this case, role MUST be a generic placeholder
  ("Unclear component. Insufficient evidence to determine specific function") — do NOT provide any
  specific expansion of the abbreviation when confidence is "low".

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
    "N1": {"role": "one sentence", "interaction_mode": "active|passive|storage", "confidence": "high|medium|low"},
  },
  "flows": {
    "F1": {"flow_kind": "action|data_transfer|notification", "description": "one sentence"},
  }
}

Include EVERY node ID and EVERY flow ID from the input. Do not skip any, and do not include IDs
not present in the input.
"""

client = OpenAI()  # assumes OPENAI_API_KEY is set, same as your existing pipeline

def get_node_types(parser: ThreatDragonParser, diagram_index: int) -> Dict[str, str]:
    """
    Returns {'N1': 'Process', 'N6': 'Actor', ...} for one diagram -- ground
    truth node types, using the same N# labeling as get_node_registry/
    prepareDFDJSONInput.
    """
    diagram = parser.diagrams[diagram_index]
    return {
        f"N{i+1}": node.get("type", "Unknown")
        for i, node in enumerate(diagram["nodes"])
    }

    

def annotate_nodes(parser: ThreatDragonParser, arch_json: str, diagram_index: int, model: str, tracker: CallTracker, diagram_label: str = None) -> dict:
    arch= json.dumps(arch_json, indent=2)

       # Was: response = client.chat.completions.create(model=model, messages=[...], temperature=1)
    #      raw = response.choices[0].message.content.strip()...
    # call_llm does the same request/response handling, plus tracking and
    # retry-on-transient-error, and returns the response text directly.
    raw = call_llm(
        system_prompt=NODE_ANNOTATION_PROMPT,
        user_prompt=arch,
        model=model,
        tracker=tracker,
        stage="semantic_annotation",
        client=client,                                    # the HF-router client above, not a default OpenAI() one
        diagram_id=diagram_label or str(diagram_index + 1),
    )
    raw = raw.strip().replace("```json", "").replace("```", "").strip()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        print(f"WARNING: node annotation response wasn't valid JSON, proceeding without annotations. Raw:\n{raw[:500]}")
        return {}
 
    # Inject ground-truth type as the first field per node -- deterministic,
    # not trusted to the LLM, since this is already known from the parsed
    # Threat Dragon file rather than something requiring judgment.
    node_types = get_node_types(parser, diagram_index)
    for node_id, ann in parsed.get("nodes", {}).items():
        true_type = node_types.get(node_id, ann.get("type", "Unknown"))
        parsed["nodes"][node_id] = {"type": true_type, **{k: v for k, v in ann.items() if k != "type"}}
    for flow_id, ann in parsed.get("flows", {}).items():
        parsed["flows"][flow_id] = {"type": "Flow", **{k: v for k, v in ann.items() if k != "type"}}
    return parsed


    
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
    
if __name__ == '__main__':
    parser = ThreatDragonParser("input_jsons/auth.json")
    parser.load()
    parser.parse()

    flow_endpoints = parser.get_flow_endpoints(0)
    annotations = annotate_nodes(parser, diagram_index=0, model="gpt-4o-mini")
    print(f"Node annotations for diagram 2:\n{json.dumps(annotations, indent=2)}")

