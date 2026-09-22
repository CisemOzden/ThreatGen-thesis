"""
validator_rag.py

RAG for the Validator stage — a different retrieval shape than
semantics_rag.py. There, queries came from the ARCHITECTURE (component/flow
names), run BEFORE generation, to inject general background. Here, queries
come from the GENERATED THREATS themselves (name + description), run AFTER
generation, to retrieve evidence the validator can check each threat
against.

This module does NOT mechanically accept/reject by similarity score.
Retrieved evidence is handed to an LLM judge, because "is this threat
plausible" is a reasoning judgment, not a similarity threshold — the
corpus will never cover every real technique, so absence of a matching
chunk must NOT be treated as grounds for rejection. The validator prompt
below says this explicitly.
"""

from typing import List, Dict, Any
from retriever import Retriever


def build_validation_evidence(threats: List[Dict[str, Any]], retriever: Retriever,
                               top_k: int = 2, threshold: float = 0.3) -> Dict[str, List[str]]:
    """
    One retrieval per threat, keyed by threat id — NOT deduped across
    threats like semantics_rag's block, since each threat needs its own
    evidence attached individually for the validator to judge it against.
    """
    evidence = {}
    for t in threats:
        query = f"{t.get('name', '')}. {t.get('description', '')}"
        hits = retriever.query(query, top_k=top_k, threshold=threshold)
        evidence[t["id"]] = [h["text"] for h in hits]
    return evidence


def _anchor_str(threat: Dict[str, Any]) -> str:
    raw = threat.get("compromisedAsset", threat.get("target", []))
    if isinstance(raw, list):
        return ", ".join(raw)
    return str(raw)


def format_threats_for_validation(threats: List[Dict[str, Any]],
                                   evidence: Dict[str, List[str]]) -> str:
    """
    Renders every threat plus its retrieved evidence (or an explicit
    "none retrieved" note) into one text block for a single validator call
    covering the whole diagram+category list at once — same batching shape
    as your deduper, so validator and deduper can plug in the same way.
    """
    blocks = []
    for t in threats:
        hits = evidence.get(t["id"], [])
        if hits:
            evidence_text = "\n".join(f"    - {h}" for h in hits)
        else:
            evidence_text = "    (no directly matching known pattern retrieved — judge on general plausibility, not on absence of evidence)"

        blocks.append(
            f"- id: {t['id']}\n"
            f"  name: {t.get('name')}\n"
            f"  anchor: {_anchor_str(t)}\n"
            f"  description: {t.get('description')}\n"
            f"  retrieved evidence:\n{evidence_text}"
        )
    return "\n\n".join(blocks)


VALIDATOR_SYSTEM_PROMPT = """
You are validating a list of previously generated threats against the
system architecture and, where available, retrieved reference knowledge
about known real-world attack techniques.

### YOUR TASK
For each threat, judge two things:

1. GROUNDING: does the anchor actually exist in the given architecture,
   and is the described technique consistent with that component/flow's
   actual role and annotations (not contradicting an established fact
   about it)?

2. PLAUSIBILITY: is the described technique realistic? Judge this using
   retrieved evidence when available. If NO evidence was retrieved for a
   threat, that is NOT grounds for marking it invalid — the reference
   corpus is incomplete and will never cover every real technique. In
   that case, judge plausibility on general security reasoning instead,
   the same way you would without any retrieved evidence at all.

### VERDICT
For each threat, output exactly one of:
- "valid": grounded, and plausible (whether via evidence or general reasoning).
- "invalid": the anchor does not exist in the architecture, OR the
  technique is inconsistent with the architecture/annotations, OR it
  directly contradicts retrieved evidence.
- "uncertain": you cannot confidently judge either way — keep the threat
  in the output but flag it for human review.

### OUTPUT REQUIREMENTS
Output ONLY a JSON array inside a ```json code block, one object per input
threat id, in this shape:
{"id": "...", "verdict": "valid|invalid|uncertain", "reasoning": "one sentence"}
"""


def build_validation_prompt(threats: List[Dict[str, Any]], architecture_text: str,
                             retriever: Retriever) -> str:
    """
    Full prompt body (system prompt is VALIDATOR_SYSTEM_PROMPT, passed
    separately to your existing llm_call_fn the same way analyze() does).
    """
    evidence = build_validation_evidence(threats, retriever)
    threats_block = format_threats_for_validation(threats, evidence)

    return (
        f"System Architecture:\n{architecture_text}\n\n"
        f"Threats to validate:\n\n{threats_block}"
    )
