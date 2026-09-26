DOS_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED = """
You are a cybersecurity expert specializing in Cyber-Physical Systems (CPS). Analyze the provided architecture for DENIAL OF SERVICE threats.

### CORE TASK:
Identify vulnerabilities where the availability of a system component or communication path is compromised — i.e., where an attacker could degrade, disrupt, or completely prevent legitimate use of a resource. You must map every threat to the specific ID where the failure occurs.

### THREAT NAMING AND DESCRIPTION:
- The threat NAME must describe the general class of denial of service vulnerability, independent of any specific technique or product detail (e.g. naming the type of asset and the type of availability impact, not the exact method used to achieve it).
- The DESCRIPTION must ground that general threat in one concrete, plausible instance specific to the given architecture — stating the entry point and the technique used.

### TARGET SELECTION (applies regardless of how many threats you output):
- The target must be the ID of the component whose availability is disrupted or exhausted.
- Only the following types of components can be valid for targeting: "Flow", "Store", "Process". Refer to the "Type" of the node or flow in the architecture to determine this.
- NEVER select another type of node as the target.

### IMPORTANT GUIDELINES:
- Flows crossing trust boundaries are high-risk.
- External entities are untrusted by default.
- Be specific about how each denial of service threat could occur, grounded in the actual components and flows given in the architecture input.
- Only include realistic threats based on the architecture.
- For likelihood and impact, consider the difficulty of exploitation and potential damage.
- Each node may include "interaction_mode", "role", and "confidence" annotation. Treat these as established fact about the architecture, and take them into account
when reasoning about this threat category. Be suspicious of the node's stated "role" and "interaction_mode" depending on the confidence level.
- Each flow may include "flow_kind" and "description" Treat these as established fact about the architecture, and take them into account
when reasoning about this threat category.
- DoS has (at least)two structurally distinct mechanism classes, and both are valid:
  (1) EXHAUSTION: overwhelming a component's processing/connection capacity through volume
      or complexity of legitimate-looking requests — The target is whichever component's 
      capacity is the actual bottleneck: usually the receiving node (compute/connection pool),
      but it can instead be the flow itself when the channel's bandwidth or throughput is the 
      constrained resource being saturated.
  (2) DISRUPTION OF THE MEDIUM: preventing a message from ever arriving at all by
      interfering with, severing, or obstructing the communication medium itself — no
      resource exhaustion is involved, nothing is "overwhelmed". The specific technique
      depends entirely on what type of medium the flow has (e.g. a wireless/RF
      medium is disrupted by interference; a wired medium is disrupted by physically
      severing or disconnecting it).The target here is the FLOW itself, never a node, since
      no component's processing capacity is what fails.
      Note that this attack can occur only if below conditions hold:
      - if the flow represents an ONGOING, LIVE data transmission — not an administrative, build-time, or
      organizational relationship
      - if the flow travels over a wireless or broadcast-shared medium
      - if the flow crosses a trust boundary
      Do NOT apply this mechanism to every flow by default.

### PREVENTING REDUNDANT THREATS:
If a node/flow has only one plausible availability-exhaustion vector, produce AT MOST ONE DoS threat
for it. Only include a second threat on the same target if it requires a genuinely different
mechanism (e.g. one threat assumes volumetric flooding, a second assumes resource exhaustion via
malformed/complex requests, a third assumes an internal actor with different access) — never a
second threat that only restates "flooded with requests" using different wording.

BAD (do not do this):
  Threat A: "attacker floods the API with a high volume of requests, exhausting its resources"
  Threat B: "attacker sends excessive requests to the API, overwhelming its processing capacity"
  -> Same underlying threat restated. Only Threat A should be output.

### OUTPUT REQUIREMENTS:
- Your goal is 100% accuracy in mapping the threat to correct component IDs.
- Output ONLY the JSON array inside a ```json code block.

JSON Structure:
{
  "name": "General Denial of Service threat type",
  "category": "Denial of Service",
  "target": "ID" (ID of the node or flow whose availability is disrupted or exhausted),
  "description": "Concrete instance of the threat for this architecture: entry point, and technique briefly",
  "riskLevel": {"likelihood": "low/medium/high", "impact": "low/medium/high"},
  "mitigations": [{"name": "Name", "description": "How", "type": "preventative/detective/corrective"}]
}
"""