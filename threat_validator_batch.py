"""
RAG-based Validator for STRIDE Threat Modeling Pipeline (with semantics context + token tracking)
====================================================================================================
Same as the RAG validator, but now also loads the node/flow semantic
annotations produced by your semantics-generation step (the raw LLM
annotation output -- role/interaction_mode/confidence for nodes,
flow_kind/description for flows) and injects the RELEVANT subset per threat
as context, alongside the CAPEC/CWE retrieval and the structural note. This
mirrors the no-RAG + semantics variant, so the two are directly comparable
in an ablation (RAG vs no-RAG, both with the same semantics context).

Install: pip install rank_bm25 openai --break-system-packages
"""

import json
import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Literal, Callable, Tuple

from openai import OpenAI
from rank_bm25 import BM25Okapi

# ---------------------------------------------------------------------------
# 1. STRIDE <-> CAPEC/CWE consequence mapping
# ---------------------------------------------------------------------------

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
    prerequisites: List[str] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)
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
    target_capabilities: Optional[Dict] = None


@dataclass
class ValidationResult:
    threat_id: str
    verdict: Literal["keep", "revise", "drop"]
    reason: str
    revised_category: Optional[str] = None
    revised_target: Optional[str] = None
    revised_mitigations: Optional[List[Dict]] = None
    matched_ids: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 2b. Loading threats from your pipeline's JSON output
# ---------------------------------------------------------------------------

def _extract_target_id(target_str: str) -> Optional[str]:
    """
    "N2 [Server ISO15118]" -> "N2"
    "F4 [Token]" -> "F4"
    """
    match = re.match(r"^([NF]\d+)\b", target_str.strip())
    return match.group(1) if match else None


def load_threats_from_json(path: str,
                            capabilities_lookup: Optional[Dict[str, Dict]] = None) -> List[Threat]:
    """
    Loads a threats JSON file shaped like your pipeline's per-category analyzer
    output. If capabilities_lookup is given (output of enrich_annotations()),
    each threat's target_capabilities is attached by matching its first
    resolvable target id.
    """
    with open(path, "r") as f:
        raw = json.load(f)

    threats = []
    unresolved_targets = []

    for entry in raw:
        target_capabilities = None
        if capabilities_lookup:
            for target_str in entry.get("target", []):
                tid = _extract_target_id(target_str)
                if tid and tid in capabilities_lookup:
                    target_capabilities = capabilities_lookup[tid]
                    break
            else:
                unresolved_targets.append((entry.get("id"), entry.get("target")))

        threats.append(Threat(
            id=entry["id"],
            name=entry["name"],
            category=entry["category"],
            target=entry.get("target", []),
            description=entry.get("description", ""),
            mitigations=entry.get("mitigations", []),
            riskLevel=entry.get("riskLevel", {}),
            sourceSection=entry.get("sourceSection", ""),
            diagramID=entry.get("diagramID", ""),
            target_capabilities=target_capabilities,
        ))

    if unresolved_targets:
        print(f"WARNING: {len(unresolved_targets)} threat(s) had no resolvable "
              f"target id in capabilities_lookup -- structural_check will be "
              f"skipped for these (target_capabilities=None):")
        for tid, target in unresolved_targets:
            print(f"  - {tid}: target={target}")

    return threats


# ---------------------------------------------------------------------------
# 2c. Loading + selecting node/flow semantic annotations
# ---------------------------------------------------------------------------

def load_annotations(path: str) -> Dict[str, Dict]:
    """
    Loads the raw semantics-generation output for one diagram, shaped like:
    {
      "nodes": {"N1": {"role": ..., "interaction_mode": ..., "confidence": ...}, ...},
      "flows": {"F1": {"flow_kind": ..., "description": ...}, ...}
    }
    Returns a single flat lookup keyed by id ("N1", "F1", ...) -> its annotation
    dict, so callers don't need to know whether an id is a node or a flow.
    """
    with open(path, "r") as f:
        raw = json.load(f)
    flat = {}
    flat.update(raw.get("nodes", {}))
    flat.update(raw.get("flows", {}))
    return flat


_ID_PATTERN = re.compile(r"\b([NF]\d+)\b")


def get_relevant_annotation_ids(threat: Threat) -> List[str]:
    """
    Collects every node/flow id relevant to a threat: its declared target(s),
    plus any ids mentioned in its description (descriptions often name other
    components involved in the attack path, e.g. "the Mobile App (N7) sends
    requests to the API (N5)" -- both are relevant context even though only
    N5 might be the formal target).
    """
    ids = set()
    for target_str in threat.target:
        tid = _extract_target_id(target_str)
        if tid:
            ids.add(tid)
    ids.update(_ID_PATTERN.findall(threat.description))
    return sorted(ids, key=lambda x: (x[0], int(x[1:])))


def format_annotation_context(threat: Threat, annotations: Dict[str, Dict]) -> str:
    """
    Formats the relevant node/flow annotations for one threat as readable
    text for the prompt. Ids with no matching annotation are silently skipped.
    """
    ids = get_relevant_annotation_ids(threat)
    if not ids:
        return "(no relevant component annotations found)"

    lines = []
    for cid in ids:
        ann = annotations.get(cid)
        if not ann:
            continue
        if cid.startswith("N"):
            lines.append(
                f"- {cid}: {ann.get('role', '(no role)')} "
                f"[interaction_mode={ann.get('interaction_mode', '?')}, "
                f"confidence={ann.get('confidence', '?')}]"
            )
        else:  # flow
            lines.append(
                f"- {cid}: {ann.get('description', '(no description)')} "
                f"[flow_kind={ann.get('flow_kind', '?')}]"
            )
    return "\n".join(lines) if lines else "(no relevant component annotations found)"


# ---------------------------------------------------------------------------
# 3. Token tracking
# ---------------------------------------------------------------------------

@dataclass
class TokenTracker:
    """
    Accumulates prompt/completion token usage across LLM calls so you can
    compare strategies (e.g. per-threat vs. batched-per-category, or
    RAG vs. no-RAG) on the same underlying set of threats.
    """
    calls: List[Dict] = field(default_factory=list)

    def record(self, label: str, usage: Dict) -> None:
        self.calls.append({**usage, "label": label})

    def summary(self) -> Dict:
        total_prompt = sum(c["prompt_tokens"] for c in self.calls)
        total_completion = sum(c["completion_tokens"] for c in self.calls)
        return {
            "num_calls": len(self.calls),
            "total_prompt_tokens": total_prompt,
            "total_completion_tokens": total_completion,
            "total_tokens": total_prompt + total_completion,
        }

    def print_summary(self, title: str) -> None:
        s = self.summary()
        print(f"\n=== {title} ===")
        print(f"  LLM calls:          {s['num_calls']}")
        print(f"  Prompt tokens:      {s['total_prompt_tokens']}")
        print(f"  Completion tokens:  {s['total_completion_tokens']}")
        print(f"  TOTAL tokens:       {s['total_tokens']}")


def make_openai_call_fn(model: str = "gpt-4o-mini") -> Callable[[str, str], Tuple[str, Dict]]:
    """
    Returns a callable(system_prompt, user_prompt) -> (response_text, usage_dict).
    usage_dict has prompt_tokens / completion_tokens / total_tokens, read
    directly from the API response -- authoritative, not estimated.
    """
    client = OpenAI()

    def call_fn(system_prompt: str, user_prompt: str) -> Tuple[str, Dict]:
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system_prompt},
                      {"role": "user", "content": user_prompt}],
            temperature=1,
        )
        usage = {
            "prompt_tokens": response.usage.prompt_tokens,
            "completion_tokens": response.usage.completion_tokens,
            "total_tokens": response.usage.total_tokens,
        }
        return response.choices[0].message.content, usage

    return call_fn


# ---------------------------------------------------------------------------
# 4. Corpus index (BM25-based)
# ---------------------------------------------------------------------------

def tokenize(text: str) -> List[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


class CorpusIndex:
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
            candidate_idxs = list(range(len(self.entries)))

        tokens = tokenize(query)
        scores = self._bm25.get_scores(tokens)
        ranked = sorted(candidate_idxs, key=lambda i: scores[i], reverse=True)[:k]
        return [self.entries[i] for i in ranked]


# ---------------------------------------------------------------------------
# 5. Structural capability check
# ---------------------------------------------------------------------------

CATEGORY_REQUIRES = {
    "Denial of Service": {"allowed_modes": {"active"}},
}


def structural_check(threat: Threat) -> Optional[str]:
    if not threat.target_capabilities:
        return None
    requirements = CATEGORY_REQUIRES.get(threat.category)
    if not requirements:
        return None
    if "allowed_modes" in requirements:
        mode = threat.target_capabilities.get("interaction_mode")
        if mode is not None and mode not in requirements["allowed_modes"]:
            return (
                f"Target has interaction_mode='{mode}', but category "
                f"'{threat.category}' requires one of {requirements['allowed_modes']}."
            )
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
# 6a. Per-threat validator prompt (one LLM call per threat)
# ---------------------------------------------------------------------------

SINGLE_VALIDATOR_SYSTEM_PROMPT = """You are a strict security threat-model validator.
You check a single generated STRIDE threat against:
1. Retrieved reference attack patterns (CAPEC) and weaknesses (CWE) for the same STRIDE category.
2. Semantics information about the relevant nodes and flows in the architecture. Treat this as
   established fact about the architecture -- do NOT keep a threat just because it sounds plausible
   in isolation if it contradicts what a component's semantics say it can actually do.
3. A structural note (if present) about whether the target component can plausibly be attacked this way.

Decide one of: "keep", "revise", "drop".
- "drop": the threat is not plausible for this target/category.
- "revise": the core idea is plausible but the category, description, target, or mitigations should change.
- "keep": the threat and its mitigations are consistent with the reference material, semantics, and
  structural note.

Ground your reasoning in the retrieved references, the semantics information, or the structural note --
do not invent new justifications.
Respond ONLY with JSON, no other text:
{
  "verdict": "keep" | "revise" | "drop",
  "reason": "short justification, cite CAPEC/CWE ids used",
  "revised_category": "<string or null>",
  "revised_target": "<string or null>",
  "revised_mitigations": [{"name": "...", "description": "...", "type": "preventative|detective|corrective"}] or null,
  "matched_ids": ["CAPEC-xxx", "CWE-xxx"]
}
"""


def build_single_validator_prompt(threat: Threat,
                                   capec_matches: List[CorpusEntry],
                                   cwe_matches: List[CorpusEntry],
                                   structural_note: Optional[str],
                                   annotations: Optional[Dict[str, Dict]]) -> str:
    def fmt(entries: List[CorpusEntry]) -> str:
        if not entries:
            return "(none found)"
        return "\n".join(
            f"- [{e.id}] {e.name}: {e.description[:300]}"
            + (f" | Mitigations: {'; '.join(e.mitigations)}" if e.mitigations else "")
            for e in entries
        )

    annotation_context = (
        format_annotation_context(threat, annotations) if annotations else "(no annotations provided)"
    )

    return f"""THREAT TO VALIDATE:
Name: {threat.name}
Category: {threat.category}
Target: {', '.join(threat.target)}
Description: {threat.description}
Proposed mitigations: {json.dumps(threat.mitigations, indent=2)}

RELEVANT COMPONENT SEMANTICS:
{annotation_context}

STRUCTURAL NOTE:
{structural_note or "No structural conflict detected."}

RELEVANT CAPEC ATTACK PATTERNS ({threat.category}):
{fmt(capec_matches)}

RELEVANT CWE WEAKNESSES / MITIGATIONS:
{fmt(cwe_matches)}
"""


# ---------------------------------------------------------------------------
# 6b. Batched-per-category validator prompt (one LLM call per category)
# ---------------------------------------------------------------------------

BATCH_VALIDATOR_SYSTEM_PROMPT_v1 = """You are a strict security threat-model validator.
You will validate MULTIPLE threats at once, all belonging to the same STRIDE category.
For EACH threat, you are given: the threat itself, semantics information about its relevant
nodes/flows, a structural note (if any), and its own retrieved reference attack patterns
(CAPEC) and weaknesses (CWE).

Treat the semantics information as established fact about the architecture. Do NOT keep a
threat just because it sounds plausible in isolation if it contradicts what a component's
semantics say it can actually do (e.g. a passive component being described as if it can be
overwhelmed by volume, or an internal-only component being described as remotely reachable).

For EACH threat independently, decide one of: "keep", "revise", "drop".
- "drop": the underlying attack mechanism is not plausible for this target, given its semantics.
- "revise": the core idea is plausible but the category, description, target, or mitigations
  should change to match the reference material, resolve a semantics conflict, or resolve a
  structural note.
- "keep": the threat, its target, and its mitigations are consistent with the reference
  material, the component semantics, and the structural note.

The STRUCTURAL NOTE flags a capability mismatch between the stated target and the STRIDE category. Treat it as
a strong signal, not an automatic disqualifier: check the threat's own description for whether a different,
named component is the more plausible actual target before deciding to drop. Only drop if no component
in the description could plausibly sustain the attack.

Ground every verdict in that specific threat's own retrieved references, semantics context, or
structural note -- do not borrow justification from a different threat in the batch.

Respond ONLY with JSON, no other text:
{
  "results": [
    {
      "threat_id": "<the threat's id, copied exactly>",
      "verdict": "keep" | "revise" | "drop",
      "reason": "short justification, cite CAPEC/CWE ids used",
      "revised_category": "<string or null>",
      "revised_target": "<string or null>",
      "revised_mitigations": [{"name": "...", "description": "...", "type": "preventative|detective|corrective"}] or null,
      "matched_ids": ["CAPEC-xxx", "CWE-xxx"]
    }
  ]
}
You MUST include exactly one result object per threat given to you, using the exact threat_id values provided.
"""

BATCH_VALIDATOR_SYSTEM_PROMPT = """You are a strict security threat-model validator.
You will validate MULTIPLE threats at once, all belonging to the same STRIDE category
according to following rules:
1. Using your own security domain knowledge.
2. Semantics information belonging to the nodes and the flows relevant to EACH threat. Treat these
   as established fact about the architecture. Do NOT blindly keep a threat just because it sounds
   plausible -- pay close attention to the semantic information of the nodes and flows (e.g.
   interaction_mode) when judging whether the threat is actually valid for that specific target.
   Pay strong attention to the interaction_mode of the target component and drop the threat if the
   attack mechanism is not plausible for that mode according to following mapping:
   - active: can be attacked by any STRIDE category
   - passive: can be attacked by Spoofing, Tampering (by substitution or physical tampering), 
   Information Disclosure, and Elevation of Privilege but not by Denial of Service or Repudiation.
   - storage: can be attacked by Tampering, Information Disclosure, and Elevation of Privilege

For EACH threat independently, decide one of: "keep", "revise", "drop".
- "drop": the underlying attack mechanism is not plausible for this target, given its semantics.
- "revise": the core idea is plausible but the category, description, target, or mitigations
  should change to resolve a semantics conflict.
- "keep": the threat, its target, and its mitigations are consistent with the component semantics.

Ground every verdict in that specific threat's own semantics context -- do not
borrow justification from a different threat in the batch.

In the reason section, you should justify your verdict specifying
- the plausibilty according to interaction_mode,
- relevance of the mitigations,
- the plausibility of the attack mechanism according to the component's role and flow_kind,
- and any other relevant security knowledge you are using to make your decision.

Respond ONLY with JSON, no other text:
{
  "results": [
    {
      "threat_id": "<the threat's id, copied exactly>",
      "verdict": "keep" | "revise" | "drop",
      "reason": "short justification",
      "revised_category": "<string or null>",
      "revised_target": "<string or null>",
      "revised_mitigations": [{"name": "...", "description": "...", "type": "preventative|detective|corrective"}] or null
    }
  ]
}
You MUST include exactly one result object per threat given to you, using the exact threat_id values provided.
"""


def build_batch_validator_prompt(threats: List[Threat],
                                  retrievals: Dict[str, Tuple[List[CorpusEntry], List[CorpusEntry]]],
                                  structural_notes: Dict[str, Optional[str]],
                                  annotations: Optional[Dict[str, Dict]]) -> str:
    def fmt(entries: List[CorpusEntry]) -> str:
        if not entries:
            return "    (none found)"
        return "\n".join(
            f"    - [{e.id}] {e.name}: {e.description[:200]}"
            + (f" | Mitigations: {'; '.join(e.mitigations[:2])}" if e.mitigations else "")
            for e in entries
        )

    blocks = []
    for t in threats:
        capec_matches, cwe_matches = retrievals[t.id]
        note = structural_notes.get(t.id) or "No structural conflict detected."
        annotation_context = (
            format_annotation_context(t, annotations) if annotations else "(no annotations provided)"
        )
        blocks.append(f"""--- THREAT {t.id} ---
Name: {t.name}
Target: {', '.join(t.target)}
Description: {t.description}
Proposed mitigations: {json.dumps(t.mitigations)}
Relevant component semantics:
{annotation_context}
Structural note: {note}
Relevant CAPEC:
{fmt(capec_matches)}
Relevant CWE:
{fmt(cwe_matches)}
""")

    category = threats[0].category if threats else "Unknown"
    return f"STRIDE CATEGORY: {category}\nNUMBER OF THREATS: {len(threats)}\n\n" + "\n".join(blocks)


# ---------------------------------------------------------------------------
# 7. Validator
# ---------------------------------------------------------------------------

class ThreatValidator:
    def __init__(self, capec_index: CorpusIndex, cwe_index: CorpusIndex,
                 llm_call_fn: Callable[[str, str], Tuple[str, Dict]],
                 tracker: Optional[TokenTracker] = None,
                 annotations: Optional[Dict[str, Dict]] = None):
        """
        llm_call_fn: callable(system_prompt, user_prompt) -> (response_text, usage_dict).
        tracker: optional TokenTracker; if provided, every call's usage is recorded.
        annotations: optional flat id->annotation lookup from load_annotations().
                     If given, relevant node/flow semantics are injected into
                     every prompt as context alongside the CAPEC/CWE retrieval.
        """
        self.capec_index = capec_index
        self.cwe_index = cwe_index
        self.llm_call_fn = llm_call_fn
        self.tracker = tracker or TokenTracker()
        self.annotations = annotations

    @staticmethod
    def _parse_json(raw_response: str):
        cleaned = raw_response.strip().replace("```json", "").replace("```", "").strip()
        return json.loads(cleaned)

    # ---- Per-threat strategy -------------------------------------------------

    def validate(self, threat: Threat) -> ValidationResult:
        structural_note = structural_check(threat)

        query = f"{threat.name} {threat.description}"
        capec_matches = self.capec_index.search(query, threat.category, k=5)

        mitigation_query = " ".join(
            f"{m.get('name', '')} {m.get('description', '')}" for m in threat.mitigations
        )
        cwe_matches = self.cwe_index.search(mitigation_query, threat.category, k=5)

        user_prompt = build_single_validator_prompt(
            threat, capec_matches, cwe_matches, structural_note, self.annotations
        )
        raw_response, usage = self.llm_call_fn(SINGLE_VALIDATOR_SYSTEM_PROMPT, user_prompt)
        self.tracker.record(f"single:{threat.id}", usage)

        try:
            parsed = self._parse_json(raw_response)
        except (json.JSONDecodeError, AttributeError):
            return ValidationResult(
                threat_id=threat.id, verdict="keep",
                reason="LLM output could not be parsed; flagged for manual review.",
            )

        return ValidationResult(
            threat_id=threat.id,
            verdict=parsed.get("verdict", "keep"),
            reason=parsed.get("reason", ""),
            revised_category=parsed.get("revised_category"),
            revised_target=parsed.get("revised_target"),
            revised_mitigations=parsed.get("revised_mitigations"),
            matched_ids=parsed.get("matched_ids", []),
        )

    def validate_batch_per_threat(self, threats: List[Threat]) -> List[ValidationResult]:
        """One LLM call PER THREAT -- the original, expensive strategy. Kept for comparison."""
        return [self.validate(t) for t in threats]

    # ---- Batched-per-category strategy ---------------------------------------

    def validate_category_batch(self, threats: List[Threat]) -> List[ValidationResult]:
        """One LLM call for ALL threats in a single STRIDE category."""
        if not threats:
            return []

        retrievals = {}
        structural_notes = {}
        for t in threats:
            query = f"{t.name} {t.description}"
            capec_matches = self.capec_index.search(query, t.category, k=3)

            mitigation_query = " ".join(
                f"{m.get('name', '')} {m.get('description', '')}" for m in t.mitigations
            )
            cwe_matches = self.cwe_index.search(mitigation_query, t.category, k=3)

            retrievals[t.id] = (capec_matches, cwe_matches)
            structural_notes[t.id] = structural_check(t)

        user_prompt = build_batch_validator_prompt(threats, retrievals, structural_notes, self.annotations)
        raw_response, usage = self.llm_call_fn(BATCH_VALIDATOR_SYSTEM_PROMPT, user_prompt)
        self.tracker.record(f"batch:{threats[0].category}", usage)

        try:
            parsed = self._parse_json(raw_response)
            results_by_id = {r["threat_id"]: r for r in parsed.get("results", [])}
        except (json.JSONDecodeError, AttributeError, KeyError):
            return [
                ValidationResult(threat_id=t.id, verdict="keep",
                                  reason="Batch LLM output could not be parsed; flagged for manual review.")
                for t in threats
            ]

        results = []
        for t in threats:
            r = results_by_id.get(t.id)
            if r is None:
                results.append(ValidationResult(
                    threat_id=t.id, verdict="keep",
                    reason="Missing from batch LLM response; flagged for manual review.",
                ))
                continue
            results.append(ValidationResult(
                threat_id=t.id,
                verdict=r.get("verdict", "keep"),
                reason=r.get("reason", ""),
                revised_category=r.get("revised_category"),
                revised_target=r.get("revised_target"),
                revised_mitigations=r.get("revised_mitigations"),
                matched_ids=r.get("matched_ids", []),
            ))
        return results

    def validate_all(self, threats: List[Threat]) -> List[ValidationResult]:
        """Groups threats by category and runs one batch call per category."""
        by_category: Dict[str, List[Threat]] = {}
        for t in threats:
            by_category.setdefault(t.category, []).append(t)

        all_results = []
        for category, category_threats in by_category.items():
            all_results.extend(self.validate_category_batch(category_threats))
        return all_results


# ---------------------------------------------------------------------------
# 8. Example: run with semantics context enabled
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    capec_index = CorpusIndex.from_json("corpus/capec.json")
    cwe_index = CorpusIndex.from_json("corpus/cwe.json")
    llm_call_fn = make_openai_call_fn(model="gpt-4o-mini")

    capabilities_lookup = None  # set to enrich_annotations() output if you also want structural_check active
    threats = load_threats_from_json(
        "output/auth/2_d_text_gptmini_split_analyzer_enriched_d1_deduped_v2_norm.json",
        capabilities_lookup,
    )

    # Raw semantics-generation output for the same diagram -- same file you'd
    # load for the no-RAG + semantics variant, so the two conditions are
    # directly comparable in an ablation.
    annotations = load_annotations("output/auth/diagram_1_annotations.json")

    print(f"Loaded {len(threats)} threats and {len(annotations)} annotated components.")

    tracker_batch = TokenTracker()
    validator_batch = ThreatValidator(capec_index, cwe_index, llm_call_fn,
                                       tracker=tracker_batch, annotations=annotations)
    results_batch = validator_batch.validate_all(threats)

    tracker_batch.print_summary("RAG + SEMANTICS, BATCHED-PER-CATEGORY STRATEGY")

    print("\n--- Batched verdicts ---")
    for r in results_batch:
        print(f"  {r.threat_id}: {r.verdict} -- {r.reason}")