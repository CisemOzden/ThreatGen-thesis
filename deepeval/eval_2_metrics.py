import json
from difflib import SequenceMatcher
from typing import List, Dict, Any, Optional
from openai import OpenAI
from deepeval.metrics import BaseMetric
from deepeval.test_case import LLMTestCase
import os
import glob
import re
from collections import defaultdict

client = OpenAI()

_ANCHOR_FIELD_BY_CATEGORY = {
    "Spoofing": "spoofedIdentity",
    # everything else falls back to "target" (see DEFAULT_ANCHOR_FIELD below)
}
DEFAULT_ANCHOR_FIELD = "target"

def _anchor_field_for(category: str) -> str:
    return _ANCHOR_FIELD_BY_CATEGORY.get(category, DEFAULT_ANCHOR_FIELD)

# def _anchor_set(threat: Dict[str, Any], category: str) -> set:
#     field = _anchor_field_for(category)
#     values = threat.get(field) or threat.get("target") or []
#     if isinstance(values, str):
#         values = [values]
#     return set(values)

def _anchor_ids(threat: Dict[str, Any], category: str) -> set:
    field = _anchor_field_for(category)
    values = threat.get(field) or threat.get("target") or []
    if isinstance(values, str):
        values = [values]
    ids = set()
    for v in values:
        match = re.search(r"[NF]\d+", v)
        if match:
            ids.add(match.group(0))
        else:
            print(f"WARNING: could not extract node ID from anchor value '{v}' in threat {threat.get('id')}")
    return ids


def _best_candidate(gt_threat: Dict[str, Any], candidates: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Among LLM threats sharing an anchor with this GT threat, pick the
    closest one by cheap string similarity on name+description, so we don't
    burn an LLM call just to pick which candidate to score in detail."""
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    def sim(c):
        gt_text = gt_threat.get("name", "") + " " + gt_threat.get("description", "")
        llm_text = c.get("name", "") + " " + c.get("description", "")
        return SequenceMatcher(None, gt_text.lower(), llm_text.lower()).ratio()

    return max(candidates, key=sim)


# ============================================================
# RECALL-side judge: one call for all matched pairs in a category
# ============================================================

def _llm_judge_batch(pairs: List[Dict[str, Any]], model: str) -> List[Dict[str, Any]]:
    """
    One LLM call for a category's matched pairs (ground truth <-> best LLM
    candidate sharing the same anchor). Judges name/type match and
    mitigation quality per pair. Drives the RECALL side of the metric.
    """
    if not pairs:
        return []

    pair_blocks = []
    for p in pairs:
        gt, llm = p["gt"], p["llm"]
        gt_mitigations = "; ".join(m.get("description", "") for m in gt.get("mitigations", [])) or "None provided"
        llm_mitigations = "; ".join(m.get("description", "") for m in llm.get("mitigations", [])) or "None provided"

        pair_blocks.append(f"""PAIR {p['index']}:
GROUND TRUTH THREAT:
Name: {gt.get('name', '')}
Description: {gt.get('description', '')}
Mitigation: {gt_mitigations}

CANDIDATE THREAT:
Name: {llm.get('name', '')}
Description: {llm.get('description', '')}
Mitigation: {llm_mitigations}
""")

    prompt = f"""You will judge {len(pairs)} pairs of threats. Each pair compares a ground truth threat
against a candidate threat for the SAME anchored component/flow.

For EACH pair, judge two things:
1. name_match: is the candidate describing the same general type of attack/vulnerability as the ground truth
   (even if worded differently)? Answer "yes", "partial" (related but not quite the same attack), or "no"
   (unrelated or the description doesn't even make sense for this anchor).
2. mitigation_quality: is the candidate's mitigation the same as, or a reasonable alternative to, the ground
   truth's mitigation? If the ground truth provides no mitigation ("None provided"), judge the candidate's
   mitigation on its own technical merit instead: does it plausibly and mechanistically address the specific
   attack technique described in the threat (not just the general threat category)? Answer "same",
   "reasonable", or "none" (missing, or doesn't actually address the described mechanism).

{"".join(pair_blocks)}

Respond ONLY with a JSON array, no other text, with exactly {len(pairs)} entries in the SAME order as the
pairs above:
[
  {{"index": 0, "name_match": "...", "mitigation_quality": "...", "reasoning": "one sentence"}},
  ...
]"""

    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        temperature=1,
    )
    raw = response.choices[0].message.content.strip()
    raw = raw.replace("```json", "").replace("```", "").strip()

    try:
        judgments = json.loads(raw)
    except json.JSONDecodeError:
        print(f"WARNING: batch judgment response wasn't valid JSON, defaulting all pairs to 'no'/'none'. Raw response:\n{raw[:500]}")
        return [{"index": p["index"], "name_match": "no", "mitigation_quality": "none",
                  "reasoning": "Batch judgment call failed to parse."} for p in pairs]

    by_index = {j.get("index"): j for j in judgments if isinstance(j, dict)}
    results = []
    for p in pairs:
        j = by_index.get(p["index"])
        if j is None:
            print(f"WARNING: no judgment returned for pair index {p['index']}, defaulting to 'no'/'none'.")
            j = {"name_match": "no", "mitigation_quality": "none", "reasoning": "Missing from batch response."}
        results.append(j)
    return results


# ============================================================
# PRECISION-side judge: one call for all unmatched LLM threats in a category
# ============================================================

def _llm_judge_extras_batch(extras: List[Dict[str, Any]], model: str) -> List[Dict[str, Any]]:
    """
    One LLM call for all LLM threats that had NO matching ground truth anchor
    in a category. Judges each as plausible (a real, coherent threat that
    just happens not to be in the curated ground truth) or implausible
    (hallucinated / technically incoherent for its stated anchor). Drives
    the PRECISION side of the metric — replaces the old flat penalty, which
    couldn't distinguish "valid threat GT didn't happen to include" from
    "actual hallucination."
    """
    if not extras:
        return []

    blocks = []
    for i, t in enumerate(extras):
        anchor = ", ".join(t.get("target", [])) or "unknown"
        mitigations = "; ".join(m.get("description", "") for m in t.get("mitigations", [])) or "None provided"
        blocks.append(f"""THREAT {i}:
Name: {t.get('name', '')}
Anchor: {anchor}
Description: {t.get('description', '')}
Mitigation: {mitigations}
""")

    prompt = f"""You will judge {len(extras)} candidate security threats. None of these has a matching
ground-truth threat at the same anchor — but that does NOT automatically mean they are wrong. Ground
truth here is a curated, non-exhaustive sample of known threats, not a complete catalog, so a threat
can be entirely valid and simply not be one the human annotator happened to write down.

For EACH threat, judge whether it is PLAUSIBLE — a coherent, technically sound threat that could
realistically apply to its stated anchor and mechanism — or IMPLAUSIBLE — hallucinated, technically
incoherent, or describing a mechanism/anchor combination that doesn't actually make sense.

{"".join(blocks)}

Respond ONLY with a JSON array, no other text, with exactly {len(extras)} entries in the SAME order
as above:
[
  {{"index": 0, "plausible": "yes"/"no", "reasoning": "one sentence"}},
  ...
]"""

    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        temperature=1,
    )
    raw = response.choices[0].message.content.strip()
    raw = raw.replace("```json", "").replace("```", "").strip()

    try:
        judgments = json.loads(raw)
    except json.JSONDecodeError:
        print(f"WARNING: extras batch judgment wasn't valid JSON, defaulting all to implausible. Raw response:\n{raw[:500]}")
        return [{"index": i, "plausible": "no", "reasoning": "Batch judgment call failed to parse."} for i in range(len(extras))]

    by_index = {j.get("index"): j for j in judgments if isinstance(j, dict)}
    results = []
    for i in range(len(extras)):
        j = by_index.get(i)
        if j is None:
            print(f"WARNING: no judgment returned for extras index {i}, defaulting to implausible.")
            j = {"plausible": "no", "reasoning": "Missing from batch response."}
        results.append(j)
    return results


# ============================================================
# The metric
# ============================================================

class ThreatIdentificationMetric(BaseMetric):
    """
    Anchor-based threat identification metric, reporting RECALL and
    PRECISION separately (plus F1 as a single comparison number).

    RECALL: (correct + 0.5*partial) / total_ground_truth
        - based only on ground-truth threats and whether a matching LLM
          threat was found and how good that match was. Unaffected by
          anything else the LLM produced.

    PRECISION: (correct + 0.5*partial + valid_extra) / total_llm_threats
        - based on the LLM's own output: matched threats contribute their
          correct/partial credit, and UNMATCHED threats are judged on
          their own plausibility rather than automatically penalized —
          a valid threat with no ground-truth counterpart now counts
          toward precision instead of being treated as a false positive.

    self.score is set to F1 (harmonic mean of precision/recall) for
    threshold/success purposes; self.precision and self.recall are also
    set directly for anyone who wants the disaggregated numbers.
    """

    def __init__(self, threshold: float = 0.5, judge_model: str = "gpt-5-mini",
                 model: Optional[str] = None):
        # `model` kept for interface/logging consistency with the rest of your
        # pipeline (e.g. if you ever want to log which pipeline model produced
        # the threats being evaluated) — it is NOT used for judging.
        self.threshold = threshold
        self.judge_model = judge_model
        self.model = model or judge_model
        self.score = 0.0
        self.precision = 0.0
        self.recall = 0.0
        self.reason = ""
        self.success = False

    def measure(self, test_case: LLMTestCase) -> float:
        gt_threats = json.loads(test_case.expected_output)
        llm_threats = json.loads(test_case.actual_output)

        matched_llm_indices = set()
        pending_pairs = []
        per_threat_results = []

        category = (gt_threats[0].get("category") if gt_threats else
            llm_threats[0].get("category") if llm_threats else
            "Unknown")

        # ---- Matching (deterministic, no LLM calls) ----
        for gt in gt_threats:
            gt_anchors = _anchor_ids(gt, category)
            candidates = [
                llm for i, llm in enumerate(llm_threats)
                if i not in matched_llm_indices and _anchor_ids(llm, category) & gt_anchors
            ]
            best = _best_candidate(gt, candidates)

            if best is None:
                per_threat_results.append({
                    "gt_name": gt.get("name", ""),
                    "anchor": list(gt_anchors),
                    "status": "missed",
                    "score": 0.0,
                    "reasoning": "No LLM threat found at this anchor.",
                })
                continue

            best_index = llm_threats.index(best)
            matched_llm_indices.add(best_index)

            pending_pairs.append({
                "index": len(pending_pairs),
                "gt": gt,
                "llm": best,
                "anchor": list(gt_anchors),
            })

        # ---- RECALL side: one batch call for all matched pairs ----
        judgments = _llm_judge_batch(pending_pairs, self.judge_model)

        for pair, judgment in zip(pending_pairs, judgments):
            gt, best = pair["gt"], pair["llm"]
            name_score = {"yes": 1.0, "partial": 0.5, "no": 0.0}.get(judgment.get("name_match", "no"), 0.0)
            mitigation_score = {"same": 1.0, "reasonable": 0.5, "none": 0.0}.get(
                judgment.get("mitigation_quality", "none"), 0.0
            )
            total = 1.0 + name_score + mitigation_score

            status = "correct" if total >= 2.5 else "partial"

            per_threat_results.append({
                "gt_name": gt.get("name", ""),
                "llm_name": best.get("name", ""),
                "anchor": pair["anchor"],
                "status": status,
                "score": total,
                "name_match": judgment.get("name_match"),
                "mitigation_quality": judgment.get("mitigation_quality"),
                "reasoning": judgment.get("reasoning", ""),
            })

        # ---- PRECISION side: one batch call for all unmatched LLM threats ----
        irrelevant = [llm for i, llm in enumerate(llm_threats) if i not in matched_llm_indices]
        extras_judgments = _llm_judge_extras_batch(irrelevant, self.judge_model)

        extras_results = []
        valid_extra = 0
        for extra, judgment in zip(irrelevant, extras_judgments):
            is_plausible = judgment.get("plausible", "no") == "yes"
            if is_plausible:
                valid_extra += 1
            anchor = _anchor_field_for(extra.get("category", category))
            extras_results.append({
                "name": extra.get("name", ""),
                "anchor": extra.get(anchor, []),
                "plausible": is_plausible,
                "reasoning": judgment.get("reasoning", ""),
            })

        # ---- Compute recall / precision / F1 ----
        correct = sum(1 for r in per_threat_results if r["status"] == "correct")
        partial = sum(1 for r in per_threat_results if r["status"] == "partial")
        missed = sum(1 for r in per_threat_results if r["status"] == "missed")
        invalid_extra = len(irrelevant) - valid_extra

        total_gt = len(gt_threats) or 1
        total_llm = len(llm_threats) or 1

        recall = (correct + 0.5 * partial) / total_gt
        precision = (correct + 0.5 * partial + valid_extra) / total_llm
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        self.recall = recall
        self.precision = precision
        self.score = f1
        self.success = self.score >= self.threshold

        # ---- Build a detailed, readable reason ----
        lines = [
            f"Recall: {recall:.2f} ({correct} correct + {partial} partial*0.5, out of {total_gt} ground truth threats)",
            f"Precision: {precision:.2f} ({correct} correct + {partial} partial*0.5 + {valid_extra} valid-extra, out of {total_llm} produced)",
            f"F1: {f1:.2f}",
            f"Missed: {missed}, Invalid/hallucinated extra: {invalid_extra}",
            "",
            "-- Matched pairs (recall basis) --",
        ]
        for r in per_threat_results:
            if r["status"] == "missed":
                lines.append(f"[MISSED] '{r['gt_name']}' at {r['anchor']}: {r['reasoning']}")
            else:
                lines.append(
                    f"[{r['status'].upper()}] GT: '{r['gt_name']}' <-> LLM: '{r['llm_name']}' "
                    f"at {r['anchor']} | name_match={r['name_match']}, mitigation={r['mitigation_quality']}, "
                    f"score={r['score']:.1f}/3.0 — {r['reasoning']}"
                )
        if extras_results:
            lines.append("")
            lines.append("-- Unmatched LLM threats (precision basis) --")
            for r in extras_results:
                tag = "VALID-EXTRA" if r["plausible"] else "INVALID/HALLUCINATED"
                lines.append(f"[{tag}] '{r['name']}' at {r['anchor']}: {r['reasoning']}")

        self.reason = "\n".join(lines)
        return self.score

    async def a_measure(self, test_case: LLMTestCase) -> float:
        return self.measure(test_case)

    def is_successful(self) -> bool:
        return self.success

    @property
    def __name__(self):
        return "Threat Identification"


# ============================================================
# File loading / orchestration — unchanged except reporting extra fields
# ============================================================

def load_pipeline_output_by_diagram(base_path: str) -> dict:
    pattern = f"{base_path}_d*.json"
    files = sorted(glob.glob(pattern))

    if not files:
        raise FileNotFoundError(
            f"No files matching '{pattern}' found. Check base_path and that "
            f"the pipeline has actually written output there."
        )

    result = {}
    for path in files:
        match = re.search(r"_d(\d+)\.json$", path)
        if not match:
            print(f"WARNING: couldn't parse a diagram number from filename '{path}', skipping.")
            continue

        diagram_number = int(match.group(1))
        diagram_id = f"diagram_{diagram_number}"

        with open(path) as f:
            flat_threats = json.load(f)

        mismatches = [t for t in flat_threats if str(t.get("diagramID")) != str(diagram_number)]
        if mismatches:
            print(f"WARNING: {len(mismatches)} threat(s) in '{path}' have a diagramID "
                  f"that disagrees with the filename (expected {diagram_number}). "
                  f"Using the filename as the source of truth.")

        categories = defaultdict(list)
        for threat in flat_threats:
            categories[threat.get("category", "Unknown")].append(threat)

        result[diagram_id] = dict(categories)
        print(f"Loaded {len(flat_threats)} threats for {diagram_id} from {path}")

    return result


def evaluate_pipeline_output_by_diagram(base_path: str, ground_truth_dir: str = "ground_truth",
                                         gt_prefix: str = "ground_truth",
                                         threshold: float = 0.5, judge_model: str = "gpt-5-mini"):
    grouped_output = load_pipeline_output_by_diagram(base_path)

    all_results = {}

    for diagram_id, categories_produced in grouped_output.items():
        # if diagram_id == "diagram_1":
        #     print(f"Skipping {diagram_id} for testing purposes.")
        #     continue
        gt_path = os.path.join(ground_truth_dir, f"{gt_prefix}_{diagram_id}.json")
        try:
            with open(gt_path) as f:
                gt_categories = json.load(f)
        except FileNotFoundError:
            print(f"WARNING: no ground truth file found at {gt_path}, skipping {diagram_id}")
            continue

        tested_categories = sorted(categories_produced.keys())

        diagram_results = {}
        for category in tested_categories:
            gt_threats = gt_categories.get(category, [])
            llm_threats = categories_produced.get(category, [])

            if category not in gt_categories:
                print(f"NOTE: '{category}' has no ground truth entries for {diagram_id} — "
                      f"scoring against an empty reference.")

            test_case = LLMTestCase(
                input=f"Identify {category} threats in the given system architecture.",
                actual_output=json.dumps(llm_threats),
                expected_output=json.dumps(gt_threats),
            )

            metric = ThreatIdentificationMetric(threshold=threshold, judge_model=judge_model)
            metric.measure(test_case)

            print(f"\n=== {diagram_id} / {category} ===")
            print(f"Recall: {metric.recall:.2f}  Precision: {metric.precision:.2f}  F1: {metric.score:.2f}")
            print("Reason:\n", metric.reason)

            diagram_results[category] = {
                "recall": metric.recall,
                "precision": metric.precision,
                "f1": metric.score,
                "success": metric.success,
                "reason": metric.reason,
            }

        all_results[diagram_id] = diagram_results
        break  # For testing purposes, only process the first diagram. Remove this line for full evaluation.

    return all_results


if __name__ == "__main__":
    results = evaluate_pipeline_output_by_diagram(
        base_path="output/fw_update/final_all_test3.3",
        ground_truth_dir="ground_truth/fw_update/",
        threshold=0.5,
        judge_model="gpt-5-mini"
    )