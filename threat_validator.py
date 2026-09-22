"""
RAG-based Validator for STRIDE Threat Modeling Pipeline
=========================================================
Validates LLM-generated threats against a grounded corpus of CAPEC/CWE
entries. Checks three things:

1. Attack pattern plausibility  -> BM25 retrieval over CAPEC, filtered by
   STRIDE category, using threat name + description as the query.
2. Mitigation appropriateness   -> BM25 retrieval over CWE mitigation text,
   using the proposed mitigations as the query (separate from #1).
3. Structural/capability consistency -> a cheap rule-based check that
   catches "common sense" hallucinations (e.g. a passive/offline component
   like a printed QR code being flagged as floodable) *before* spending an
   LLM call. This is not retrieval-based; it uses capability tags you add
   during semantics generation.

Retrieval uses BM25 (rank_bm25) over a small, locally indexed corpus --
no vector DB needed at this scale. Swap in embeddings later only if BM25
recall turns out to be the bottleneck.

Install: pip install rank_bm25 --break-system-packages
"""

import json
import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Literal, Callable
from urllib import response
from xml.parsers.expat import model

from openai import OpenAI
from questionary import prompt
from rank_bm25 import BM25Okapi

# ---------------------------------------------------------------------------
# 1. STRIDE <-> CAPEC/CWE consequence mapping (static, build once)
# ---------------------------------------------------------------------------
# Adjust these labels to match however your downloaded CAPEC/CWE corpus
# tags "consequences" / "common consequences". This is the filter applied
# before BM25 search, so it doesn't need to be exhaustive -- just precise
# enough to cut irrelevant entries.

STRIDE_CONSEQUENCE_MAP: Dict[str, List[str]] = {
    "Spoofing": ["Authentication"],
    "Tampering": ["Integrity"],
    "Repudiation": ["Non-Repudiation", "Accountability"],
    "Information Disclosure": ["Confidentiality"],
    "Denial of Service": ["Availability"],
    "Elevation of Privilege": ["Authorization", "Access Control"],
}

# ---------------------------------------------------------------------------
# 2. Data models
# ---------------------------------------------------------------------------

@dataclass
class CorpusEntry:
    id: str
    source: Literal["CAPEC", "CWE"]
    name: str
    description: str
    consequences: List[str] = field(default_factory=list)
    prerequisites: List[str] = field(default_factory=list)  # mainly CAPEC
    mitigations: List[str] = field(default_factory=list)    # mainly CWE
    likelihood: Optional[str] = None
    severity: Optional[str] = None


@dataclass
class Threat:
    id: str
    name: str
    category: str
    target: List[str]
    description: str
    mitigations: List[Dict]
    riskLevel: Dict
    sourceSection: str
    diagramID: str
    # Filled in during semantics generation. See structural_check() below.
    # e.g. {"is_networked": False, "is_active": False, "accepts_input_channel": "physical-scan-only"}
    target_capabilities: Optional[Dict] = None


@dataclass
class ValidationResult:
    threat_id: str
    verdict: Literal["keep", "revise", "drop"]
    reason: str
    revised_category: Optional[str] = None
    # revised_target: Optional[str] = None   # new
    revised_mitigations: Optional[List[Dict]] = None
    matched_ids: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 3. Corpus index (BM25-based, lightweight)
# ---------------------------------------------------------------------------

def tokenize(text: str) -> List[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


class CorpusIndex:
    """
    Loads a pre-filtered CAPEC or CWE corpus (a JSON list of dicts shaped
    like CorpusEntry) and provides STRIDE-filtered BM25 search over it.

    Expected JSON shape (one file per corpus, e.g. capec.json / cwe.json):
    [
      {
        "id": "CAPEC-125",
        "source": "CAPEC",
        "name": "Flooding",
        "description": "...",
        "consequences": ["Availability"],
        "prerequisites": ["Target must be network-accessible"],
        "mitigations": ["Rate limiting", "..."]
        "likelihood": "high",
        "severity": "high"
      },
      ...
    ]
    """

    def __init__(self, entries: List[CorpusEntry]):
        self.entries = entries
        self._tokenized = [tokenize(e.name + " " + e.description) for e in entries]
        self._bm25 = BM25Okapi(self._tokenized) if self._tokenized else None

    @classmethod
    def from_json(cls, path: str) -> "CorpusIndex":
        with open(path, "r") as f:
            raw = json.load(f)
        entries = [CorpusEntry(**e) for e in raw]
        return cls(entries)

    def search(self, query: str, stride_category: Optional[str] = None,
               k: int = 5) -> List[CorpusEntry]:
        if not self.entries or self._bm25 is None:
            return []

        allowed = STRIDE_CONSEQUENCE_MAP.get(stride_category) if stride_category else None
        candidate_idxs = [
            i for i, e in enumerate(self.entries)
            if allowed is None or any(c in e.consequences for c in allowed)
        ]
        if not candidate_idxs:
            candidate_idxs = list(range(len(self.entries)))  # fallback: no filter matched

        tokens = tokenize(query)
        scores = self._bm25.get_scores(tokens)
        ranked = sorted(candidate_idxs, key=lambda i: scores[i], reverse=True)[:k]
        for i in ranked:
            print(f"  - [{self.entries[i].id}] {self.entries[i].name}: {scores[i]}. Description: {self.entries[i].description}...")
        return [self.entries[i] for i in ranked]


# ---------------------------------------------------------------------------
# 4. Structural capability check
#    (catches "QR code can be flooded" style common-sense hallucinations
#    without needing an LLM call or retrieval)
# ---------------------------------------------------------------------------

# Minimal capability a target needs to plausibly sustain each STRIDE category.
# Extend/tune this table as you observe more failure patterns.
CATEGORY_REQUIRES: Dict[str, Dict[str, bool]] = {
    "Spoofing": {"is_active": True},
    "Tampering": {"is_active": True},
    "Denial of Service": {"is_networked": True, "is_active": True},
    "Elevation of Privilege": {"is_active": True},
    # Information Disclosure and Repudiation are more context-dependent;
    # left unconstrained here -- add rules as you see failure cases.
}

# CATEGORY_REQUIRES = {
#     "Spoofing": {"is_active": True},              # node-only key
#     "Tampering": {"interaction_mode_in": ("active", "storage"), "interceptable": True},
#     "Denial of Service": {"is_networked": True, "is_active": True},  # node key; flows need separate rule
#     "Elevation of Privilege": {"is_active": True},
# }

# FLOW_CATEGORY_REQUIRES = {
#     "Tampering": {"interceptable": True},
#     "Denial of Service": {"is_networked": True},
#     "Information Disclosure": {"interceptable": True},
#     # Spoofing/EoP against a flow directly is unusual (spoofing targets an
#     # endpoint's identity, not the wire) -- leave unconstrained unless you
#     # see the analyzer generating that pattern.
# }

#works well if target capabilities are correct, however I couldn't make the derivation work from semantics generation step
def structural_check(threat: Threat) -> Optional[str]:
    """
    Returns a human-readable reason if the threat is structurally
    implausible given the target's capability tags, else None.

    Runs before any LLM call -- if this fires, the threat is dropped
    immediately at zero extra cost.
    """
    if not threat.target_capabilities:
        return None  # no capability data available, skip this check

    requirements = CATEGORY_REQUIRES.get(threat.category)
    if not requirements:
        return None

    for cap_key, needed_value in requirements.items():
        actual = threat.target_capabilities.get(cap_key)
        if actual is not None and actual != needed_value:
            return (
                f"Target lacks required capability '{cap_key}'={needed_value} "
                f"for category '{threat.category}' (actual={actual})."
            )
    return None


# ---------------------------------------------------------------------------
# 5. Validator: retrieval + structural check + LLM judgment
# ---------------------------------------------------------------------------

VALIDATOR_SYSTEM_PROMPT = """You are a strict security threat-model validator.
You check a single generated STRIDE threat against:
1. Retrieved reference attack patterns (CAPEC) and weaknesses (CWE) for the same STRIDE category.
2. A structural note (if present) about whether the target component can plausibly be attacked this way.

Decide one of: "keep", "revise", "drop".
- "drop": the threat is not plausible for this target/category (e.g. structural mismatch, no supporting pattern, physically impossible).
- "revise": the core idea is plausible but the category, description, or mitigations should change to match the reference material.
- "keep": the threat and its mitigations are consistent with the reference material and structural note.

Always ground your reasoning in the retrieved references or the structural note -- do not invent new justifications.
Respond ONLY with JSON matching this schema, no other text:
{
  "verdict": "keep" | "revise" | "drop",
  "reason": "short justification, cite CAPEC/CWE ids used",
  "revised_category": "<string or null>",
  "revised_mitigations": [{"name": "...", "description": "...", "type": "preventative|detective|corrective"}] or null,
  "matched_ids": ["CAPEC-xxx", "CWE-xxx"]
}
"""

VALIDATOR_SYSTEM_PROMPT_2 = """You are a strict security threat-model validator.
You check a single generated STRIDE threat against:
1. Retrieved reference attack patterns (CAPEC) and weaknesses (CWE) for the same STRIDE category.
2. A structural note (if present) about whether the target component can plausibly be attacked this way.

Decide one of: "keep", "revise", "drop".
- "drop": the underlying attack mechanism itself is not plausible against ANY component in this diagram section
  (e.g. no supporting pattern exists, or the mechanism is physically impossible).
- "revise": the attack mechanism is real and plausible, but something about how it's stated is wrong --
  this includes the STRIDE category, the description, the mitigations, OR the target. In particular, if the
  STRUCTURAL NOTE says the current target lacks a needed capability but a *related*
  component mentioned in the description clearly IS capable of sustaining the attack, revise the target to
  that component instead of dropping the threat.
- "keep": the threat, its target, and its mitigations are all consistent with the reference material and
  there is no structural conflict.

The STRUCTURAL NOTE flags a capability mismatch between the stated target and the STRIDE category. Treat it as
a strong signal, not an automatic disqualifier: check the threat's own description for whether a different,
named component is the more plausible actual target before deciding to drop. Only drop if no component
in the description could plausibly sustain the attack.

Always ground your reasoning in the retrieved references or the structural note -- do not invent new justifications.
Respond ONLY with JSON matching this schema, no other text:
{
  "verdict": "keep" | "revise" | "drop",
  "reason": "short justification, cite CAPEC/CWE ids used",
  "revised_category": "<string or null>",
  "revised_target": "<string or null, e.g. the corrected node id/name if the target was wrong>",
  "revised_mitigations": [{"name": "...", "description": "...", "type": "preventative|detective|corrective"}] or null,
  "matched_ids": ["CAPEC-xxx", "CWE-xxx"]
}
"""

def build_validator_prompt(threat: Threat,
                            capec_matches: List[CorpusEntry],
                            cwe_matches: List[CorpusEntry],
                            structural_note: Optional[str]) -> str:
    def fmt(entries: List[CorpusEntry]) -> str:
        if not entries:
            return "(none found)"
        lines = []
        for e in entries:
            line = f"- [{e.id}] {e.name}: {e.description[:300]}"
            if e.prerequisites:
                line += f" | Prerequisites: {'; '.join(e.prerequisites)}"
            if e.mitigations:
                line += f" | Mitigations: {'; '.join(e.mitigations)}"
            lines.append(line)
        return "\n".join(lines)

    return f"""THREAT TO VALIDATE:
Name: {threat.name}
Category: {threat.category}
Target: {', '.join(threat.target)}
Description: {threat.description}
Proposed mitigations: {json.dumps(threat.mitigations, indent=2)}

STRUCTURAL NOTE:
{structural_note or "No structural conflict detected."}

RELEVANT CAPEC ATTACK PATTERNS ({threat.category}):
{fmt(capec_matches)}

RELEVANT CWE WEAKNESSES / MITIGATIONS:
{fmt(cwe_matches)}
"""


class ThreatValidator:
    def __init__(self, capec_index: CorpusIndex, cwe_index: CorpusIndex,
                 llm_call_fn: Callable[[str, str], str]):
        """
        llm_call_fn: callable(system_prompt, user_prompt) -> raw response text.
        Wrap your actual Anthropic API call here (see __main__ below for the shape).
        """
        self.capec_index = capec_index
        self.cwe_index = cwe_index
        self.llm_call_fn = llm_call_fn

    def validate(self, threat: Threat) -> ValidationResult:
        # Fast path: hard structural violation -> drop, no LLM call needed.
        structural_note = structural_check(threat)
        # if structural_note:
        #     return ValidationResult(
        #         threat_id=threat.id,
        #         verdict="drop",
        #         reason=structural_note,
        #     )

        query = f"{threat.name} {threat.description}"
        capec_matches = self.capec_index.search(query, threat.category, k=5)

        mitigation_query = " ".join(
            f"{m.get('name', '')} {m.get('description', '')}" for m in threat.mitigations
        )
        cwe_matches = self.cwe_index.search(mitigation_query, threat.category, k=5)

        user_prompt = build_validator_prompt(threat, capec_matches, cwe_matches, structural_note)
        raw_response = self.llm_call_fn(VALIDATOR_SYSTEM_PROMPT, user_prompt)
        print(f"LLM raw response for threat {threat.id}:\n{raw_response}\n")

        try:
            cleaned = raw_response.strip().replace("```json", "").replace("```", "").strip()
            parsed = json.loads(cleaned)
        except (json.JSONDecodeError, AttributeError):
            # Fail safe: keep the threat but flag it, rather than silently dropping
            # something that might be valid just because parsing broke.
            return ValidationResult(
                threat_id=threat.id,
                verdict="keep",
                reason="LLM output could not be parsed; flagged for manual review.",
            )

        return ValidationResult(
            threat_id=threat.id,
            verdict=parsed.get("verdict", "keep"),
            reason=parsed.get("reason", ""),
            revised_category=parsed.get("revised_category"),
            #revised_target=parsed.get("revised_target"),
            revised_mitigations=parsed.get("revised_mitigations"),
            matched_ids=parsed.get("matched_ids", []),
        )

    def validate_batch(self, threats: List[Threat]) -> List[ValidationResult]:
        return [self.validate(t) for t in threats]


# ---------------------------------------------------------------------------
# 6. Example wiring -- replace dummy_llm_call with your real Anthropic call
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    def dummy_llm_call(system_prompt: str, user_prompt: str) -> str:
        # Example real implementation:
        #
        client = OpenAI()
        model = 'gpt-4o-mini'
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system_prompt},
                      {"role": "user", "content": user_prompt}],
            temperature=1,
        )
        return response.choices[0].message.content


    capec_index = CorpusIndex.from_json("corpus/capec.json")
    cwe_index = CorpusIndex.from_json("corpus/cwe.json")

    validator = ThreatValidator(capec_index, cwe_index, dummy_llm_call)

    # Two examples: one that should pass through to the LLM, one that should
    # be caught by the structural check alone (the QR-code style case).
    server_threat = Threat(
        id="threat-1",
        name="Flooding Attack on Server",
        category="Denial of Service",
        target=["N2 [Server ISO15118]"],
        description="An attacker could send a high volume of requests to the "
                     "Server ISO15118 (N2) to exhaust its resources.",
        mitigations=[{"name": "Rate Limiting",
                      "description": "Limit requests per client per timeframe.",
                      "type": "preventative"}],
        riskLevel={"likelihood": "high", "impact": "high"},
        sourceSection="EV<->EVSE",
        diagramID="1",
        target_capabilities={"is_networked": True, "is_active": True},
    )

    qr_code_threat = Threat(
        id="threat-2",
        name="Flooding Attack on QR Code",
        category="Denial of Service",
        target=["N5 [QR Code]"],
        description="An attacker could flood the QR code scan flow to prevent "
                     "legitimate scans.",
        mitigations=[{"name": "Rate Limiting",
                      "description": "Limit scan attempts.",
                      "type": "preventative"}],
        riskLevel={"likelihood": "medium", "impact": "medium"},
        sourceSection="EV<->EVSE",
        diagramID="1",
        target_capabilities={"is_networked": False, "is_active": False,
                              "accepts_input_channel": "physical-scan-only"},
    )

    test_threat = Threat(
        id="threat-3",
        name="Application Layer Flooding",
        category="Denial of Service",
        target=[
            "N6 [User]"
        ],
        description="An attacker could exploit the Mobile App (N7) to send excessive notifications or data to the User (N6), overwhelming the user's device and preventing it from receiving legitimate information.",
        mitigations=[
            {
            "name": "Notification Throttling",
            "description": "Limit the frequency and volume of notifications sent to the User (N6) to prevent overwhelming their device.",
            "type": "preventative"
        },
        {
            "name": "User Controls",
            "description": "Provide users with options to manage notification settings and reduce the risk of flooding.",
            "type": "preventative"
        }
        ],
        riskLevel={
            "likelihood": "medium",
            "impact": "medium"
        },
        sourceSection="External_internal",
        diagramID="1",
        target_capabilities={"is_networked": False, "is_active": True},
    )

    # print(validator.validate(qr_code_threat))  # dropped by structural_check, no LLM call
    print(validator.validate(test_threat))  # would call the LLM with retrieved context
