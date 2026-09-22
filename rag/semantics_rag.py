"""
semantics_rag.py

Integrates RAG retrieval into the Semantics Generation stage.

Your current semantics step takes parser.prepareDFDInput(diagram_index) —
one text blob for the whole diagram — and makes ONE LLM call to annotate
every node/flow. RAG plugs in *before* that call:

  1. Enumerate every node and flow in the diagram (using
     prepareDFDJSONInput(), which is easier to iterate than the raw
     parser.diagrams entries).
  2. For each one, query the retriever with a short description of it.
  3. Collect all hits across every entity, deduped by chunk id (so a
     generic chunk like "unencrypted relay MITM" that matches five
     different flows only appears once in the final block, not five
     times).
  4. Render the deduped hits into a single, clearly-labeled text block —
     kept visually separate from the architecture text, so the model
     doesn't conflate "specific fact about this system" with "general
     background knowledge that may or may not apply."
  5. Prepend/append that block to your existing prepareDFDInput() text and
     make the same single LLM call as before.

This adds exactly ONE extra thing per diagram: a batch of retrieval calls
before the semantics LLM call (not one extra LLM call — retrieval is
embedding lookups, much cheaper). The rest of your pipeline is untouched.
"""

from typing import List, Dict, Any
from retriever import Retriever


def _entity_queries(diagram_json: Dict[str, Any]) -> List[tuple]:
    """Returns [(entity_id, query_text), ...] for every component and flow."""
    queries = []
    for c in diagram_json["components"]:
        queries.append((c["id"], f"{c['name']} ({c['type']})"))
    for f in diagram_json["flows"]:
        queries.append((f["id"], f"{f['label']} flow"))
    return queries


def build_reference_knowledge_block(diagram_json: Dict[str, Any], retriever: Retriever,
                                     top_k: int = 2, threshold: float = 0.25) -> str:
    """
    Runs retrieval for every node/flow in the diagram, dedupes hits by
    chunk id, and renders a single reference block. Returns "" if nothing
    cleared the relevance threshold anywhere — that's the expected,
    correct outcome when the corpus has nothing relevant to this diagram,
    not a failure.
    """
    entities = _entity_queries(diagram_json)

    seen_chunk_ids = set()
    lines = []

    for entity_id, query_text in entities:
        hits = retriever.query(query_text, top_k=top_k, threshold=threshold)
        new_hits = [h for h in hits if h["id"] not in seen_chunk_ids]
        if not new_hits:
            continue
        for h in new_hits:
            seen_chunk_ids.add(h["id"])
        hit_lines = "\n".join(f"    - {h['text']}" for h in new_hits)
        lines.append(f"  [{entity_id}] {query_text}:\n{hit_lines}")

    if not lines:
        return ""

    return (
        "### RELEVANT KNOWN THREAT PATTERNS (general background reference — "
        "NOT specific facts about this particular system; use only where it "
        "genuinely applies to a component or flow below):\n"
        + "\n".join(lines)
    )


def generate_semantics_with_rag(parser, diagram_index: int, retriever: Retriever,
                                 semantics_system_prompt: str, llm_call_fn,
                                 model=None) -> str:
    """
    Drop-in replacement for your current semantics-generation call.
    `llm_call_fn` is your existing llmConfig.get_llm_response (or
    equivalent) — passed in rather than imported directly so this module
    doesn't need to know your project's import layout.
    """
    architecture_text = parser.prepareDFDInput(diagram_index=diagram_index)

    diagram_json = parser.prepareDFDJSONInput(diagram_index=diagram_index)["diagrams"][0]
    reference_block = build_reference_knowledge_block(diagram_json, retriever)

    prompt_parts = [f"System Architecture:\n{architecture_text}"]
    if reference_block:
        prompt_parts.append(reference_block)
    prompt_parts.append("Generate semantic annotations for each node and flow as described.")

    prompt = "\n\n".join(prompt_parts)

    return llm_call_fn(
        prompt=prompt,
        system_message=semantics_system_prompt,
        model=model,
    )
