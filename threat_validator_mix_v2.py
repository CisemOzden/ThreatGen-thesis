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
from unicodedata import category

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
    description: str
    mitigations: List[Dict]
    riskLevel: Dict
    sourceSection: str
    diagramID: str
    target: Optional[List[str]] = None
    spoofedIdentity: Optional[List[str]] = None
    deceivedComponent: Optional[List[str]] = None
    target_capabilities: Optional[Dict] = None


@dataclass
class ValidationResult:
    threat_id: str
    verdict: Literal["keep", "revise", "drop"]
    reason: str
    revised_category: Optional[str] = None
    revised_target: Optional[str] = None
    revised_spoofedIdentity: Optional[str] = None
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
        # if capabilities_lookup:
        #     for target_str in entry.get("target", []):
        #         tid = _extract_target_id(target_str)
        #         if tid and tid in capabilities_lookup:
        #             target_capabilities = capabilities_lookup[tid]
        #             break
        #     else:
        #         unresolved_targets.append((entry.get("id"), entry.get("target")))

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

def retrieve_threats_from_json(raw: List[Dict],
                            capabilities_lookup: Optional[Dict[str, Dict]] = None) -> List[Threat]:
    """
    Loads a threats JSON file shaped like your pipeline's per-category analyzer
    output. If capabilities_lookup is given (output of enrich_annotations()),
    each threat's target_capabilities is attached by matching its first
    resolvable target id.
    """

    threats = []
    unresolved_targets = []

    for entry in raw:
        target_capabilities = None
        # if capabilities_lookup:
        #     for target_str in entry.get("target", []):
        #         tid = _extract_target_id(target_str)
        #         if tid and tid in capabilities_lookup:
        #             target_capabilities = capabilities_lookup[tid]
        #             break
        #     else:
        #         unresolved_targets.append((entry.get("id"), entry.get("target")))

        if (entry["category"] == "Spoofing"):
            threats.append(Threat(
                id=entry["id"],
                name=entry["name"],
                category=entry["category"],
                spoofedIdentity=entry.get("spoofedIdentity", []),
                deceivedComponent=entry.get("deceivedComponent", []),
                description=entry.get("description", ""),
                mitigations=entry.get("mitigations", []),
                riskLevel=entry.get("riskLevel", {}),
                sourceSection=entry.get("sourceSection", ""),
                diagramID=entry.get("diagramID", ""),
                target_capabilities=target_capabilities,
                ))

        else:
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
    if threat.category == "Spoofing":
        for target_str in threat.spoofedIdentity:
            tid = _extract_target_id(target_str)
            if tid:
                ids.add(tid)
        for target_str in threat.deceivedComponent:
            tid = _extract_target_id(target_str)
            if tid:
                ids.add(tid)
    else:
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

@dataclass
class StructuralCheckResult:
    verdict: Optional[Literal["drop", "revise"]] = None  # None = no structural issue
    reason: Optional[str] = None
    revised_deceivedComponent: Optional[List[str]] = None  # only set when verdict == "revise"


# Spoofing only deceived component pruning, if there are invalid ones.
def prune_invalid_deceived_components(threats: List[dict], annotations: Dict[str, Dict],
                                       flow_endpoints: Dict[str, Tuple[str, str]]) -> List[dict]:
    """
    Pre-dedup structural pass, Spoofing only: removes implausible deceived
    components (passive-mode check) from each threat's deceivedComponent list
    BEFORE the deduper's LLM merge step ever sees them -- this prevents a
    merged threat's description from referencing a component that gets
    pruned only after merging.

    - If ALL deceived components are invalid, the threat is dropped entirely
      (not passed into dedup at all).
    - If SOME are invalid, the threat survives with only the valid subset,
      so dedup and later description-generation never see the invalid ones.
    - Non-Spoofing threats pass through untouched.
    """
    kept = []
    for t in threats:
        if t.get("category") != "Spoofing":
            kept.append(t)
            continue

        valid, dropped_any = [], False
        for deceived_str in t.get("deceivedComponent", []):
            tid = _extract_target_id(deceived_str)
            if not tid:
                valid.append(deceived_str)
                continue
            reason = None
            if tid.startswith("N"):
                ann = annotations.get(tid)
                if ann:
                    reason = _deceived_component_hard_blocked(ann.get("interaction_mode", ""))
            if reason:
                dropped_any = True
                print(f"PRE-DEDUP PRUNE: threat {t.get('id')} dropped deceived component "
                      f"{deceived_str} -- {reason}")
            else:
                valid.append(deceived_str)

        if not valid:
            print(f"PRE-DEDUP DROP: threat {t.get('id')} dropped entirely -- "
                  f"all deceived components implausible.")
            continue  # threat excluded entirely, never reaches dedup

        if dropped_any:
            t = {**t, "deceivedComponent": valid}  # copy, don't mutate the original dict in place
        kept.append(t)

    return kept


# checks for implausible based on passiveness of the target node, or if endpoints of a flow are implausible
def _node_hard_blocked(category: str, node_type: str, interaction_mode: str) -> Optional[str]:
    """Returns a reason string if this (type, mode) combination is a hard
    implausibility for this category, else None."""
    if interaction_mode == "passive":
        if category in ("Denial of Service", "Repudiation", "Elevation of Privilege"):
            return (f"Target is a passive artifact (no processing capacity, takes no "
                     f"action, makes no privilege decision) -- {category} is not plausible.")
    return None

def _deceived_component_hard_blocked(interaction_mode: str) -> Optional[str]:
    """
    A deceived party must have logic to be tricked into a wrong trust
    decision -- a passive artifact (no logic of its own) cannot be
    "deceived" in the Spoofing sense, only physically substituted (which is
    what the spoofedIdentity side covers). This is intentionally separate
    from _node_hard_blocked, since passive is fine as a SPOOFED IDENTITY
    (substitution) but not as a DECEIVED COMPONENT (nothing to fool).
    """
    if interaction_mode == "passive":
        return "Deceived component is a passive artifact -- it has no logic to be deceived/tricked."
    return None

def _node_hard_blocked_by_entity_rule(category: str, node_type: str) -> Optional[str]:
    """Returns a reason string if this (type) combination is a hard
    implausibility for this category, else None."""
    if node_type == "Actor":
        if category in ("Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"):
            return (f"Target is an Actor (external entity) -- {category} is not plausible.")
    elif node_type == "Store":
        if category in ("Spoofing","Elevation of Privilege"):
            return (f"Target is a Store (passive data storage) -- {category} is not plausible.")
    return None

def _flow_hard_blocked_by_entity_rule(category: str) -> Optional[str]:
    """Returns a reason string if this (src_type, tgt_type) combination is a hard
    implausibility for this category, else None."""
    if category in ("Spoofing", "Repudiation", "Elevation of Privilege"):
            return (f"Target is a Flow -- {category} is not plausible.")
    return None

def structural_check(threat: Threat, annotations: Dict[str, Dict],
                      flow_endpoints: Dict[str, Tuple[str, str]]) -> StructuralCheckResult:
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
    if threat.category == "Spoofing":
        # ---- 1. Spoofed-identity check: entity-type rule, hard precondition ----
        if not threat.spoofedIdentity:
            return StructuralCheckResult()

        identity_str = threat.spoofedIdentity[0]
        identity_tid = _extract_target_id(identity_str)
        if identity_tid and identity_tid.startswith("N"):
            identity_ann = annotations.get(identity_tid)
            if identity_ann:
                identity_reason = _node_hard_blocked_by_entity_rule(
                    threat.category, identity_ann.get("type", "")
                )
                if identity_reason:
                    # Hard fail on the premise itself -- deceived components
                    # are irrelevant if this identity can't be spoofed at all.
                    return StructuralCheckResult(
                        verdict="drop",
                        reason=f"[{identity_tid}] Spoofed identity: {identity_reason}",
                    )

    target_str = threat.target[0] if threat.target else None
    tid = _extract_target_id(target_str) if target_str else None

    if not tid:
        return StructuralCheckResult()

    if tid.startswith("N"):
        ann = annotations.get(tid)
        if not ann:
            return StructuralCheckResult()

        mode_reason = _node_hard_blocked(threat.category, ann.get("type", ""), ann.get("interaction_mode", ""))
        type_reason = _node_hard_blocked_by_entity_rule(threat.category, ann.get("type", ""))

        reasons = [r for r in (mode_reason, type_reason) if r]
        if reasons:
            return StructuralCheckResult(verdict="drop", reason=f"[{tid}] " + " | ".join(reasons))

    elif tid.startswith("F"):
        endpoints = flow_endpoints.get(tid)
        if not endpoints:
            return StructuralCheckResult()

        src_id, tgt_id = endpoints
        src_ann = annotations.get(src_id, {})
        tgt_ann = annotations.get(tgt_id, {})

        flow_reason = _flow_hard_blocked_by_entity_rule(threat.category)
        src_reason = _node_hard_blocked(threat.category, src_ann.get("type", ""), src_ann.get("interaction_mode", ""))
        tgt_reason = _node_hard_blocked(threat.category, tgt_ann.get("type", ""), tgt_ann.get("interaction_mode", ""))

        if src_reason and tgt_reason:
            mode_reason = f"Both endpoints implausible for {threat.category}: {src_id}: {src_reason} | {tgt_id}: {tgt_reason}"
        elif src_reason:
            mode_reason = f"Source endpoint implausible for {threat.category}: {src_id}: {src_reason}"
        elif tgt_reason:
            mode_reason = f"Target endpoint implausible for {threat.category}: {tgt_id}: {tgt_reason}"
        else:
            mode_reason = None

        reasons = [r for r in (mode_reason, flow_reason) if r]
        if reasons:
            return StructuralCheckResult(verdict="drop", reason=f"[{tid}] " + " | ".join(reasons))

    return StructuralCheckResult()


# ---------------------------------------------------------------------------
# TWO STAGED VALIDATOR PROMPTS
# ---------------------------------------------------------------------------


STAGE1_PLAUSIBILITY_SYSTEM_PROMPT = """You are a strict security threat-model validator.
You will validate MULTIPLE threats at once, all belonging to the same STRIDE category.
Your ONLY job in this stage is to judge PLAUSIBILITY of the attack mechanism.

For each threat, you are given: the threat itself, relevant component semantics (type,
interaction_mode), and retrieved reference attack patterns (CAPEC) for this STRIDE category.

Decide one of: "keep", "drop".
- "drop": the underlying attack mechanism is not plausible for this target -- ground this in
  either a semantics conflict (see component semantics) or the absence of any supporting CAPEC
  pattern for this mechanism. Do not invent a plausibility rule that isn't grounded in the
  semantics or the retrieved CAPEC patterns.
- "keep": the attack mechanism is plausible -- either it matches a retrieved CAPEC pattern, or it
  is consistent with the component's semantics and general well-established attack categories
  even if no CAPEC pattern was retrieved (retrieval may miss valid patterns; absence of a match is
  not itself grounds to drop).

Cite the specific CAPEC id(s) that support your verdict when applicable. If you drop a threat, you
MUST base the reason on the component semantics (e.g. being apassive artifact doesn't support a
specific type of threat, or from the role you decide that it doesn't align with the attack's
requirements etc.) or explicitly note that no CAPEC pattern was found for this mechanism AND it's
not independently well-established.

Respond ONLY with JSON, no other text:
{
  "results": [
    {
      "threat_id": "<the threat's id, copied exactly>",
      "verdict": "keep" | "drop",
      "reason": "short justification, cite CAPEC ids if used",
      "matched_ids": ["CAPEC-xxx"]
    }
  ]
}
You MUST include exactly one result object per threat given to you, using the exact threat_id values provided.
"""


STAGE2_MITIGATION_SYSTEM_PROMPT = """You are a strict security mitigation reviewer.
You have ALREADY confirmed the threats given to you are plausible -- do NOT re-judge plausibility
and do NOT drop any threat in this stage. Your ONLY job is to judge whether the PROPOSED
MITIGATIONS actually address the described attack mechanism.

For each threat, you are given: the threat itself, its proposed mitigations, and retrieved
reference mitigations (CWE) for this attack mechanism.

Decide one of: "keep", "revise".
- "keep": the proposed mitigations adequately address the specific attack mechanism described,
  consistent with the reference CWE mitigations (if any were found).
- "revise": the proposed mitigations are missing, generic, or do not address the specific
  mechanism described (e.g. only rate limiting proposed for a malformed-input/parsing attack,
  when input validation is the actually-missing control) -- in this case you MUST provide
  corrected/added mitigations in "revised_mitigations". Note that you must assign the correct
  "type" to each mitigation (preventative, detective, corrective). Do not invent other mitigation types.

You MUST identify the SPECIFIC technique described and check whether the proposed mitigations
match that technique, grounded in the reference CWE mitigations where available. Do not default
to "keep" with a generic "mitigations are appropriate" justification -- name the technique and
explain the match or mismatch specifically.

Respond ONLY with JSON, no other text:
{
  "results": [
    {
      "threat_id": "<the threat's id, copied exactly>",
      "verdict": "keep" | "revise",
      "reason": "short justification naming the specific technique and mitigation match/mismatch",
      "revised_mitigations": [{"name": "...", "description": "...", "type": "preventative|detective|corrective"}] or null,
      "matched_ids": ["CWE-xxx"]
    }
  ]
}
You MUST include exactly one result object per threat given to you, using the exact threat_id values provided.
"""

def build_stage1_prompt(threats: List[Threat],
                         capec_retrievals: Dict[str, List[CorpusEntry]],
                         annotations: Optional[Dict[str, Dict]]) -> str:
    def fmt_capec(entries: List[CorpusEntry]) -> str:
        if not entries:
            return "    (none found)"
        return "\n".join(
            f"    - [{e.id}] {e.name}: {e.description[:250]}"
            for e in entries
        )

    blocks = []
    for t in threats:
        annotation_context = format_annotation_context(t, annotations) if annotations else "(no annotations)"
        if t.category == "Spoofing":
            blocks.append(f"""--- THREAT {t.id} ---
    Name: {t.name}
    Spoofed Identity: {', '.join(t.spoofedIdentity)}
    Deceived Component: {', '.join(t.deceivedComponent)}
    Description: {t.description}
    Relevant component semantics:
    {annotation_context}
    Relevant CAPEC attack patterns ({t.category}):
    {fmt_capec(capec_retrievals.get(t.id, []))}
    """)
        else:
            blocks.append(f"""--- THREAT {t.id} ---
            Name: {t.name}
            Target: {', '.join(t.target)}
            Description: {t.description}
            Relevant component semantics:
            {annotation_context}
            Relevant CAPEC attack patterns ({t.category}):
            {fmt_capec(capec_retrievals.get(t.id, []))}
            """)
    category = threats[0].category if threats else "Unknown"
    return f"STRIDE CATEGORY: {category}\nNUMBER OF THREATS: {len(threats)}\n\n" + "\n".join(blocks)


def build_stage2_prompt(threats: List[Threat],
                         cwe_retrievals: Dict[str, List[CorpusEntry]]) -> str:
    def fmt_cwe(entries: List[CorpusEntry]) -> str:
        entries_with_mitigations = [e for e in entries if e.mitigations]
        if not entries_with_mitigations:
            return "    (no reference mitigations found)"
        return "\n".join(
            f"    - [{e.id}] {e.name}: {'; '.join(e.mitigations[:2])}"
            for e in entries_with_mitigations
        )

    blocks = []
    for t in threats:
        blocks.append(f"""--- THREAT {t.id} ---
Name: {t.name}
Description: {t.description}
Proposed mitigations: {json.dumps(t.mitigations)}
Reference mitigations for this attack mechanism (CWE):
{fmt_cwe(cwe_retrievals.get(t.id, []))}
""")
    category = threats[0].category if threats else "Unknown"
    return f"STRIDE CATEGORY: {category}\nNUMBER OF THREATS (already confirmed plausible): {len(threats)}\n\n" + "\n".join(blocks)



# ---------------------------------------------------------------------------
# Consolidator (final output)
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 9. Finalization: apply validation verdicts, produce clean output + audit trail
# ---------------------------------------------------------------------------

def apply_validation_results(threats: List[Threat],
                              results: List[ValidationResult]) -> Tuple[List[Dict], List[Dict]]:
    results_by_id = {r.threat_id: r for r in results}
    kept_or_revised = []
    audit_log = []

    for t in threats:
        r = results_by_id.get(t.id)

        if r is None:
            audit_log.append({
                "original_id": t.id, "name": t.name, "category": t.category,
                "verdict": "keep",
                "reason": "No validation result found for this threat_id -- kept conservatively.",
                "matched_ids": [], "included_in_final": True, "mitigations_revised": False,
            })
            kept_or_revised.append((t, None, threat_to_unified_dict(t)))
            continue

        if r.verdict == "drop":
            audit_log.append({
                "original_id": t.id, "name": t.name, "category": t.category,
                "verdict": "drop", "reason": r.reason, "matched_ids": r.matched_ids,
                "included_in_final": False,
            })
            continue

        final_dict = threat_to_unified_dict(
            t,
            override_category=r.revised_category,
            override_target=[r.revised_target] if r.revised_target else None,
            override_mitigations=r.revised_mitigations,
        )
        kept_or_revised.append((t, r, final_dict))

        audit_log.append({
            "original_id": t.id, "name": t.name, "category": t.category,
            "verdict": r.verdict, "reason": r.reason, "matched_ids": r.matched_ids,
            "included_in_final": True,
            "mitigations_revised": r.revised_mitigations is not None,
            "target_revised": r.revised_target is not None,
            "category_revised": r.revised_category is not None,
        })

    final_threats = []
    for i, (t, r, final_dict) in enumerate(kept_or_revised):
        new_id = f"threat-{i + 1}"
        final_dict["id"] = new_id
        final_threats.append(final_dict)
        for entry in audit_log:
            if entry["original_id"] == t.id and entry["included_in_final"]:
                entry["final_id"] = new_id
                break

    return final_threats, audit_log


def threat_to_unified_dict(threat: Threat,
                            override_category: Optional[str] = None,
                            override_target: Optional[List[str]] = None,
                            override_mitigations: Optional[List[Dict]] = None) -> Dict:
    if threat.category == "Spoofing":
        return {
            "name": threat.name,
            "category": override_category or threat.category,
            "spoofedIdentity": threat.spoofedIdentity,  # never revised
            "deceivedComponent": threat.deceivedComponent,
            "description": threat.description,
            "riskLevel": threat.riskLevel,
            "mitigations": override_mitigations or threat.mitigations,
            "diagramID": threat.diagramID,
        }
    else:
        return {
            "name": threat.name,
            "category": override_category or threat.category,
            "target": override_target or threat.target,
            "description": threat.description,
            "riskLevel": threat.riskLevel,
            "mitigations": override_mitigations or threat.mitigations,
            "diagramID": threat.diagramID,
        }


def save_validated_output(threats: List[Threat], results: List[ValidationResult],
                           final_output_path: str, audit_output_path: str) -> None:
    final_threats, audit_log = apply_validation_results(threats, results)

    with open(final_output_path, "w") as f:
        json.dump(final_threats, f, indent=2)

    with open(audit_output_path, "w") as f:
        json.dump(audit_log, f, indent=2)

    num_dropped = sum(1 for e in audit_log if not e["included_in_final"])
    num_revised = sum(1 for e in audit_log if e.get("mitigations_revised") or e.get("target_revised") or e.get("category_revised"))
    print(f"Finalized {len(final_threats)} threats ({num_dropped} dropped, {num_revised} revised) "
          f"-> {final_output_path}")
    print(f"Full audit trail ({len(audit_log)} entries) -> {audit_output_path}")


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

    # ---- Batched-per-category strategy ---------------------------------------

    def validate_category_batch(self, threats: List[Threat]) -> List[ValidationResult]:
        if not threats:
            return []

        remaining = []
        results_by_id: Dict[str, ValidationResult] = {}
        structural_notes: Dict[str, str] = {}  # id -> reason, for threats that survived pruned

        for t in threats:
            sc = structural_check(t, self.annotations or {}, self.flow_endpoints or {})
            if sc.verdict == "drop":
                results_by_id[t.id] = ValidationResult(threat_id=t.id, verdict="drop", reason=sc.reason)
            else:
                remaining.append(t)

        if not remaining:
            return list(results_by_id.values())

        print(f"number of dropped threats due to structural check: "
            f"{len(threats) - len(remaining) - len(structural_notes)}")
        print(f"number of structurally revised threats: {len(structural_notes)}")
        print(f"number of remaining threats to validate with LLM: {len(remaining)}")

        # --- Stage 1: plausibility, CAPEC-grounded (unchanged) ---
        capec_retrievals = {
            t.id: self.capec_index.search(f"{t.name} {t.description}", t.category, k=3)
            for t in remaining
        }
        stage1_prompt = build_stage1_prompt(remaining, capec_retrievals, self.annotations)
        raw1, usage1 = self.llm_call_fn(STAGE1_PLAUSIBILITY_SYSTEM_PROMPT, stage1_prompt)
        self.tracker.record(f"stage1:{remaining[0].category}", usage1)

        try:
            parsed1 = self._parse_json(raw1)
            stage1_by_id = {r["threat_id"]: r for r in parsed1.get("results", [])}
        except (json.JSONDecodeError, AttributeError, KeyError):
            for t in remaining:
                results_by_id[t.id] = ValidationResult(
                    threat_id=t.id, verdict="keep",
                    reason="Stage 1 LLM output could not be parsed; flagged for manual review.",
                )
            return list(results_by_id.values())

        stage1_keepers = []
        for t in remaining:
            r = stage1_by_id.get(t.id)
            if r is None:
                results_by_id[t.id] = ValidationResult(
                    threat_id=t.id, verdict="keep",
                    reason="Missing from stage 1 response; flagged for manual review.",
                )
                continue
            if r.get("verdict") == "drop":
                results_by_id[t.id] = ValidationResult(
                    threat_id=t.id, verdict="drop",
                    reason=r.get("reason", ""),
                    matched_ids=r.get("matched_ids", []),
                )
            else:
                stage1_keepers.append((t, r))

        if not stage1_keepers:
            return list(results_by_id.values())

        # --- Stage 2: mitigation adequacy, CWE-grounded (unchanged) ---
        keeper_threats = [t for t, _ in stage1_keepers]
        cwe_retrievals = {
            t.id: self.cwe_index.search(f"{t.name} {t.description}", t.category, k=3)
            for t in keeper_threats
        }
        stage2_prompt = build_stage2_prompt(keeper_threats, cwe_retrievals)
        raw2, usage2 = self.llm_call_fn(STAGE2_MITIGATION_SYSTEM_PROMPT, stage2_prompt)
        self.tracker.record(f"stage2:{keeper_threats[0].category}", usage2)

        try:
            parsed2 = self._parse_json(raw2)
            stage2_by_id = {r["threat_id"]: r for r in parsed2.get("results", [])}
        except (json.JSONDecodeError, AttributeError, KeyError):
            for t, r1 in stage1_keepers:
                results_by_id[t.id] = ValidationResult(
                    threat_id=t.id, verdict="keep",
                    reason=f"Stage 1: {r1.get('reason', '')} | Stage 2 output could not be parsed.",
                    matched_ids=r1.get("matched_ids", []),
                )
            return list(results_by_id.values())

        # --- Final assembly: fold in the structural "revise" note if present ---
        for t, r1 in stage1_keepers:
            r2 = stage2_by_id.get(t.id)
            structural_prefix = f"Structural: {structural_notes[t.id]} | " if t.id in structural_notes else ""

            if t.id not in structural_notes:
                if r2 is None:
                    results_by_id[t.id] = ValidationResult(
                        threat_id=t.id, verdict="keep",
                        reason=f"Stage 1: {r1.get('reason', '')} | Missing from stage 2 response.",
                        matched_ids=r1.get("matched_ids", []),
                    )
                    continue
                verdict = r2.get("verdict", "keep")
                stage2_reason = r2.get("reason", "")
                revised_mitigations = r2.get("revised_mitigations")
                matched_ids = list(set(r1.get("matched_ids", []) + r2.get("matched_ids", [])))
            else:
                # Structural revise always wins the reported verdict, since the
                # output threat genuinely differs from the input (fewer targets)
                # regardless of what Stage 2 says about mitigations.
                verdict = "revise"
                stage2_reason = r2.get("reason", "") if r2 else ""
                revised_mitigations = r2.get("revised_mitigations") if r2 else None
                matched_ids = list(set(r1.get("matched_ids", []) + (r2.get("matched_ids", []) if r2 else [])))

            results_by_id[t.id] = ValidationResult(
                threat_id=t.id,
                verdict=verdict,
                reason=f"{structural_prefix}Stage 1: {r1.get('reason', '')} | Stage 2: {stage2_reason}",
                revised_mitigations=revised_mitigations,
                matched_ids=matched_ids,
            )

        return list(results_by_id.values())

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
    print(cwe_index.search("Client Impersonation An attacker could impersonate the Client ISO15118 by sending requests to the Server ISO15118, exploiting the lack of proper authentication mechanisms on the control loop flow.", "Spoofing", k=5))
    print(cwe_index.search("Unauthorized modification of remote start commands in transit An attacker intercepts the flow of remote start commands between the Hub API and EMP API, modifying the command to either start or stop the process without authorization.", "Tampering", k=5))

    exit(0)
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

    save_validated_output(
        threats, results_batch,
        final_output_path="output/auth/3d_d1_final.json",
        audit_output_path="output/auth/3d_d1_audit.json",
        )