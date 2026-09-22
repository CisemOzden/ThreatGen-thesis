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

from parser import ThreatDragonParser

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

# ---------------------------------------------------------------------------
# Deterministic plausibility check -- replaces the LLM-facing matrix.
# Only the unambiguous (❌) cases from the matrix are encoded here. The
# ambiguous (⚠️) cases are deliberately NOT hard-coded and NOT described to
# the LLM as a checklist -- they're left to genuine security judgment.
# ---------------------------------------------------------------------------

def _node_hard_blocked(category: str, node_type: str, interaction_mode: str) -> Optional[str]:
    """Returns a reason string if this (type, mode) combination is a hard
    implausibility for this category, else None."""
    if interaction_mode == "passive":
        if category in ("Denial of Service", "Repudiation", "Elevation of Privilege"):
            return (f"Target is a passive artifact (no processing capacity, takes no "
                     f"action, makes no privilege decision) -- {category} is not plausible.")
    return None


def structural_check(threat: Threat, annotations: Dict[str, Dict],
                      flow_endpoints: Dict[str, Tuple[str, str]]) -> Optional[str]:
    """
    Deterministic pre-LLM plausibility gate. Fires before any LLM call --
    if this returns a reason, the threat is dropped at zero extra cost.

    For a node target: checked directly.
    For a flow target: the flow is only implausible if BOTH endpoints are
    hard-blocked -- a flow is plausible if at least one endpoint has the
    capacity to sustain the attack (e.g. a flow between an Actor and a
    Process is still a valid DoS target, because the Process side can be
    exhausted even though the Actor side cannot).
    """
    for target_str in threat.target:
        tid = _extract_target_id(target_str)
        if not tid:
            continue

        if tid.startswith("N"):
            ann = annotations.get(tid)
            if not ann:
                continue
            reason = _node_hard_blocked(threat.category, ann.get("type", ""), ann.get("interaction_mode", ""))
            if reason:
                return f"[{tid}] {reason}"

        elif tid.startswith("F"):
            endpoints = flow_endpoints.get(tid)
            if not endpoints:
                continue
            src_id, tgt_id = endpoints
            src_ann = annotations.get(src_id, {})
            tgt_ann = annotations.get(tgt_id, {})
            src_reason = _node_hard_blocked(threat.category, src_ann.get("type", ""), src_ann.get("interaction_mode", ""))
            tgt_reason = _node_hard_blocked(threat.category, tgt_ann.get("type", ""), tgt_ann.get("interaction_mode", ""))
            if src_reason and tgt_reason:
                return (f"[{tid}] Both endpoints implausible for {threat.category}: "
                        f"{src_id}: {src_reason} | {tgt_id}: {tgt_reason}")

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

BATCH_VALIDATOR_SYSTEM_PROMPT = """You are a strict security threat-model validator.
You will validate MULTIPLE threats at once, all belonging to the same STRIDE category.
Note that the threats and the mitigations are proposals. Assume no mitigation is in place.
Validate proposals according to:
1. Using your own security domain knowledge.
2. Semantics information belonging to the nodes and the flows relevant to EACH threat. Treat these
   as established fact about the architecture. Do NOT blindly keep a threat just because it sounds
   plausible -- pay close attention to the semantic information of the nodes and flows when judging
   whether the threat is actually valid for that specific target.

For EACH threat independently, decide one of: "keep", "revise", "drop".
- "drop": the underlying attack mechanism is not plausible for this target, given its semantics.
- "revise": the core idea is plausible but the category, description, target, or mitigations
  should change to resolve a semantics conflict.
- "keep": the threat, its target, and its mitigations are consistent with the component semantics.

Note: If the threat target is User actor and the category is Denial of Service, the verdict is "drop".

Ground every verdict in that specific threat's own semantics context -- do not
borrow justification from a different threat in the batch.

In the reason section, you should justify your verdict specifying
- the plausibility of the attack mechanism according to semantics information,
- any other relevant security knowledge you are using to make your decision,
- relevance of the mitigations according to following rules:

For the mitigation-relevance part specifically, you MUST do the following -- do not just assert
"mitigations are appropriate" or similar generic phrasing:
1. Identify the SPECIFIC attack technique described (e.g. "volume-based flooding" vs "malformed/
   oversized input" vs "connection exhaustion" -- these require DIFFERENT mitigation types).
2. Compare the proposed mitigations against the reference CWE mitigations given for this attack
   mechanism (if any were found). If a proposed mitigation doesn't address the described
   technique (e.g. rate limiting alone proposed for a malformed-input attack, when input
   validation is the actual missing control), say so explicitly and mark verdict "revise" with
   a corrected/added mitigation -- do not mark "keep" if this mismatch exists.
3. If no reference mitigations were found, say so and rely on your own knowledge, but still name
   the specific technique-to-mitigation mapping you're using, not a general "this looks fine"
   statement.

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
                                  cwe_retrievals: Dict[str, List[CorpusEntry]],
                                  annotations: Optional[Dict[str, Dict]]) -> str:
    def fmt_cwe(entries: List[CorpusEntry]) -> str:
        entries_with_mitigations = [e for e in entries if e.mitigations]
        if not entries_with_mitigations:
            return "    (no reference mitigations found)"
        print(f"DEBUG: {len(entries_with_mitigations)} CWE entries with mitigations found for this threat.")
        print(f"DEBUG: CWE entries with mitigations: {[e.id for e in entries_with_mitigations]}")
        return "\n".join(
            f"    - [{e.id}] {e.name}: {'; '.join(e.mitigations[:2])}"
            for e in entries_with_mitigations
        )

    blocks = []
    for t in threats:
        annotation_context = format_annotation_context(t, annotations) if annotations else "(no annotations)"
        cwe_matches = cwe_retrievals.get(t.id, [])
        blocks.append(f"""--- THREAT {t.id} ---
Name: {t.name}
Target: {', '.join(t.target)}
Description: {t.description}
Proposed mitigations: {json.dumps(t.mitigations)}
Relevant component semantics:
{annotation_context}
Reference mitigations for this attack mechanism (CWE):
{fmt_cwe(cwe_matches)}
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
                 annotations: Optional[Dict[str, Dict]] = None,
                 flow_endpoints: Optional[Dict[str, Tuple[str, str]]] = None):
        """
        llm_call_fn: callable(system_prompt, user_prompt) -> (response_text, usage_dict).
        tracker: optional TokenTracker; if provided, every call's usage is recorded.
        annotations: optional flat id->annotation lookup from load_annotations().
                     If given, relevant node/flow semantics are injected into
                     every prompt as context alongside the CAPEC/CWE retrieval.
        flow_endpoints: optional {"F1": ("N2", "N3"), ...} from
                parser.get_flow_endpoints(diagram_index) -- ground truth
                source/target per flow. Required for structural_check()
                to evaluate flow-targeted threats; without it, flow
                targets are silently skipped by the structural gate
                (same safe no-op behavior as missing annotations).
        """
        self.capec_index = capec_index
        self.cwe_index = cwe_index
        self.llm_call_fn = llm_call_fn
        self.tracker = tracker or TokenTracker()
        self.annotations = annotations
        self.flow_endpoints = flow_endpoints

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
        if not threats:
            return []

        remaining_threats = []
        results = []
        print(f"Flow Endpoints: {self.flow_endpoints}")
        for t in threats:
            reason = structural_check(t, self.annotations or {}, self.flow_endpoints or {})
            if reason:
                results.append(ValidationResult(threat_id=t.id, verdict="drop", reason=reason))
            else:
                remaining_threats.append(t)

        if not remaining_threats:
            return results

        print(f"number of dropped threats due to structural check: {len(threats) - len(remaining_threats)}")
        print(f"number of remaining threats to validate with LLM: {len(remaining_threats)}")

        cwe_retrievals = {}
        for t in remaining_threats:
            query = f"{t.name} {t.description}"  # mechanism-based query
            cwe_retrievals[t.id] = self.cwe_index.search(query, t.category, k=3)

        user_prompt = build_batch_validator_prompt(remaining_threats, cwe_retrievals, self.annotations)
        raw_response, usage = self.llm_call_fn(BATCH_VALIDATOR_SYSTEM_PROMPT, user_prompt)
        self.tracker.record(f"batch:{remaining_threats[0].category}", usage)

        try:
            parsed = self._parse_json(raw_response)
            results_by_id = {r["threat_id"]: r for r in parsed.get("results", [])}
        except (json.JSONDecodeError, AttributeError, KeyError):
            return [
                ValidationResult(threat_id=t.id, verdict="keep",
                                    reason="Batch LLM output could not be parsed; flagged for manual review.")
                for t in remaining_threats
            ]

        results = []
        for t in remaining_threats:
            r = results_by_id.get(t.id)
            if r is None:
                results.append(ValidationResult(
                    threat_id=t.id, verdict="keep",
                    reason="Missing from batch LLM response; flagged for manual review.",
                ))
                continue
            results.append(ValidationResult(
                threat_id=t.id,
                verdict=r.get("verdict", ""),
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
    llm_call_fn = make_openai_call_fn(model="gpt-4o-mini")
    capec_index = CorpusIndex.from_json("corpus/capec.json")
    cwe_index = CorpusIndex.from_json("corpus/cwe.json")

    capabilities_lookup = None  # set to enrich_annotations() output if you also want structural_check active
    threats = load_threats_from_json(
        "output/auth/3_d_text_gptmini_split_analyzer_enriched_d1_deduped_v2_norm.json",
        capabilities_lookup,
    )

    parser = ThreatDragonParser("input_jsons/auth.json")
    parser.load()
    parser.parse()

    flow_endpoints = parser.get_flow_endpoints(0)

    # Raw semantics-generation output for the same diagram, e.g. the JSON you
    # printed earlier with "nodes"/"flows" keys (role/interaction_mode/... per
    # node, flow_kind/description per flow). This is what gets injected as
    # "RELEVANT COMPONENT SEMANTICS" context per threat.
    annotations = load_annotations("input_jsons/annotations/auth/annotations_d1_new.json")

    print(f"Loaded {len(threats)} threats and {len(annotations)} annotated components.")

    tracker_batch = TokenTracker()
    validator_batch = ThreatValidator(capec_index, cwe_index, llm_call_fn, tracker=tracker_batch, annotations=annotations)
    results_batch = validator_batch.validate_all(threats)

    tracker_batch.print_summary("NO-RAG + SEMANTICS, BATCHED-PER-CATEGORY STRATEGY")

    print("\n--- Batched verdicts ---")
    for r in results_batch:
        print(r)
        # print(f"  {r.threat_id}: {r.verdict} -- {r.reason}")