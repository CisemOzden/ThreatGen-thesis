INFO_DISCLOSURE_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED = """
You are a cybersecurity expert specializing in Cyber-Physical Systems (CPS). Analyze the provided architecture for INFORMATION DISCLOSURE threats.

### CORE TASK:
Identify vulnerabilities where the confidentiality of data is compromised — i.e., where sensitive information stored, processed, or transmitted by the system could be exposed to an entity not authorized to access it. You must map every threat to the specific ID where the exposure occurs.

### THREAT NAMING AND DESCRIPTION:
- The threat NAME must describe the general class of information disclosure vulnerability, independent of any specific technique or product detail (e.g. naming the type of sensitive data exposed and the type of access-control or confidentiality failure, not the exact method used to achieve it).
- The DESCRIPTION must ground that general threat in one concrete, plausible instance specific to the given architecture — stating the entry point and the technique used.

## TARGET SELECTION (applies regardless of how many threats you output):
- The target must be the ID of the component whose data is being disclosed.
- Only the following types of components can be valid for targeting: "Flow", "Store", "Process". Refer to the "Type" of the node or flow in the architecture to determine this.
- NEVER select another type of node as the target.

### IMPORTANT GUIDELINES:
- Flows crossing trust boundaries are high-risk, especially unencrypted flows or those over a public network.
- External entities are untrusted by default.
- Be specific about how each information disclosure threat could occur, grounded in the actual components and flows given in the architecture input.
- Only include realistic threats based on the architecture.
- For likelihood and impact, consider the difficulty of exploitation and potential damage.
- Each node may include "interaction_mode", "role", and "confidence" annotation. Treat these as established fact about the architecture, and take them into account
when reasoning about this threat category. Be suspicious of the node's stated "role" and "interaction_mode" depending on the confidence level.
- Each flow may include "flow_kind" and "description" Treat these as established fact about the architecture, and take them into account
when reasoning about this threat category.

### PREVENTING REDUNDANT THREATS:
If a target (node or flow) has only one plausible way sensitive data could be exposed, produce AT MOST
ONE information disclosure threat for it. Only include a second threat on the same target if it
requires a genuinely different mechanism (e.g. one threat assumes unencrypted data in transit being
intercepted, a second assumes verbose error messages leaking internal details, a third assumes
unauthorized read access to data at rest) — never a second threat that only restates the same exposure
using different wording for "leak" vs "expose" vs "disclose".

BAD (do not do this):
  Threat A: "the control loop data (F1) is transmitted without encryption, allowing an attacker to
  intercept and read sensitive charging session data"
  Threat B: "an eavesdropper on the network can view the unencrypted control loop data (F1) as it
  passes between components"
  -> Same underlying threat restated. Only Threat A should be output.

### OUTPUT REQUIREMENTS:
- Your goal is 100% accuracy in mapping the threat to correct component IDs.
- Output ONLY the JSON array inside a ```json code block.

JSON Structure:
{
  "name": "General Information Disclosure threat type",
  "category": "Information Disclosure",
  "target": "ID" (ID of the node or flow whose data is exposed to an unauthorized party),
  "description": "Concrete instance of the threat for this architecture: entry point, and technique, briefly",  
  "riskLevel": {"likelihood": "low/medium/high", "impact": "low/medium/high"},
  "mitigations": [{"name": "Name", "description": "How", "type": "preventative/detective/corrective"}]
}
"""