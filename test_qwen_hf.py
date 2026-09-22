import os
from flask import json
from openai import OpenAI

client = OpenAI(
    base_url="https://router.huggingface.co/v1",
    api_key=os.environ["HF_TOKEN"],
)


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


arch_json = {'system_description': '', 'diagrams': [{'diagram_id': 'diagram_1', 'trust_boundaries': [{'id': 'B1', 'name': 'EVSE', 'parent': 'B3', 'members': ['N1', 'N2', 'N9', 'N10', 'N11']}, {'id': 'B2', 'name': 'EV', 'parent': 'B3', 'members': ['N3']}, {'id': 'B3', 'name': 'Trust Boundary', 'parent': None, 'members': ['N1', 'N2', 'N3', 'N9', 'N10', 'N11']}, {'id': 'B4', 'name': 'CPMS', 'parent': 'B6', 'members': ['N4', 'N5']}, {'id': 'B5', 'name': 'EMP', 'parent': None, 'members': ['N8']}, {'id': 'B6', 'name': 'CPO', 'parent': None, 'members': ['N4', 'N5']}, {'id': 'B7', 'name': 'Hub', 'parent': None, 'members': ['N12']}], 'components': [{'id': 'N1', 'name': 'OCPP Client', 'type': 'Process', 'boundaries': ['B1', 'B3'], 'description': None}, {'id': 'N2', 'name': 'Server ISO15118', 'type': 'Process', 'boundaries': ['B1', 'B3'], 'description': None}, {'id': 'N3', 'name': 'Client ISO15118', 'type': 'Process', 'boundaries': ['B2', 'B3'], 'description': None}, {'id': 'N4', 'name': 'OCPP Server', 'type': 'Process', 'boundaries': ['B4', 'B6'], 'description': None}, {'id': 'N5', 'name': 'API', 'type': 'Process', 'boundaries': ['B4', 'B6'], 'description': None}, {'id': 'N6', 'name': 'User', 'type': 'Actor', 'boundaries': [], 'description': None}, {'id': 'N7', 'name': 'Mobile App', 'type': 'Process', 'boundaries': [], 'description': None}, {'id': 'N8', 'name': 'API', 'type': 'Process', 'boundaries': ['B5'], 'description': None}, {'id': 'N9', 'name': 'RFID', 'type': 'Process', 'boundaries': ['B1', 'B3'], 'description': None}, {'id': 'N10', 'name': 'Manager', 'type': 'Process', 'boundaries': ['B1', 'B3'], 'description': None}, {'id': 'N11', 'name': 'QR code', 'type': 'Process', 'boundaries': ['B1', 'B3'], 'description': None}, {'id': 'N12', 'name': 'API', 'type': 'Process', 'boundaries': ['B7'], 'description': None}], 'flows': [{'id': 'F1', 'source': 'N2', 'target': 'N3', 'bidirectional': True, 'label': 'Control loop', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B1'], 'entered': ['B2'], 'stayed_in': ['B3']}}, {'id': 'F2', 'source': 'N4', 'target': 'N5', 'bidirectional': True, 'label': 'N/A', 'encrypted': False, 'public_network': False, 'crosses_boundary': False, 'boundary_transition': {'exited': [], 'entered': [], 'stayed_in': ['B4', 'B6']}}, {'id': 'F3', 'source': 'N7', 'target': 'N5', 'bidirectional': True, 'label': 'Remote start', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': [], 'entered': ['B4', 'B6'], 'stayed_in': []}}, {'id': 'F4', 'source': 'N6', 'target': 'N9', 'bidirectional': False, 'label': 'Token', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': [], 'entered': ['B1', 'B3'], 'stayed_in': []}}, {'id': 'F5', 'source': 'N7', 'target': 'N6', 'bidirectional': True, 'label': 'N/A', 'encrypted': False, 'public_network': False, 'crosses_boundary': False, 'boundary_transition': {'exited': [], 'entered': [], 'stayed_in': []}}, {'id': 'F6', 'source': 'N10', 'target': 'N2', 'bidirectional': True, 'label': 'N/A', 'encrypted': False, 'public_network': False, 'crosses_boundary': False, 'boundary_transition': {'exited': [], 'entered': [], 'stayed_in': ['B1', 'B3']}}, {'id': 'F7', 'source': 'N9', 'target': 'N10', 'bidirectional': True, 'label': 'N/A', 'encrypted': False, 'public_network': False, 'crosses_boundary': False, 'boundary_transition': {'exited': [], 'entered': [], 'stayed_in': ['B1', 'B3']}}, {'id': 'F8', 'source': 'N10', 'target': 'N1', 'bidirectional': True, 'label': 'N/A', 'encrypted': False, 'public_network': False, 'crosses_boundary': False, 'boundary_transition': {'exited': [], 'entered': [], 'stayed_in': ['B1', 'B3']}}, {'id': 'F9', 'source': 'N7', 'target': 'N11', 'bidirectional': False, 'label': 'Scan', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': [], 'entered': ['B1', 'B3'], 'stayed_in': []}}, {'id': 'F10', 'source': 'N5', 'target': 'N12', 'bidirectional': False, 'label': 'User ID', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B4', 'B6'], 'entered': ['B7'], 'stayed_in': []}}, {'id': 'F11', 'source': 'N12', 'target': 'N8', 'bidirectional': False, 'label': 'User ID', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B7'], 'entered': ['B5'], 'stayed_in': []}}, {'id': 'F12', 'source': 'N1', 'target': 'N4', 'bidirectional': True, 'label': 'Auth Req', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B1', 'B3'], 'entered': ['B4', 'B6'], 'stayed_in': []}}, {'id': 'F13', 'source': 'N7', 'target': 'N8', 'bidirectional': True, 'label': 'Remote start', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': [], 'entered': ['B5'], 'stayed_in': []}}, {'id': 'F14', 'source': 'N8', 'target': 'N12', 'bidirectional': True, 'label': 'Remote start', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B5'], 'entered': ['B7'], 'stayed_in': []}}, {'id': 'F15', 'source': 'N8', 'target': 'N5', 'bidirectional': True, 'label': 'Remote start', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B5'], 'entered': ['B4', 'B6'], 'stayed_in': []}}, {'id': 'F16', 'source': 'N12', 'target': 'N5', 'bidirectional': True, 'label': 'Remote start', 'encrypted': False, 'public_network': False, 'crosses_boundary': True, 'boundary_transition': {'exited': ['B7'], 'entered': ['B4', 'B6'], 'stayed_in': []}}]}]}
arch= json.dumps(arch_json, indent=2)

response = client.chat.completions.create(
    model="Qwen/Qwen3.5-9B",
    messages=[
        {
            "role": "system",
            "content": NODE_ANNOTATION_PROMPT
        },
        {
            "role": "user",
            "content": arch
        },
    ],
    temperature=0.3,
    max_tokens=5000,
    # extra_body={
    #     "chat_template_kwargs": {
    #         "enable_thinking": False
    #     }
    # },
)

print(response.choices[0].message.content)
print("finish reason:", response.choices[0].finish_reason)