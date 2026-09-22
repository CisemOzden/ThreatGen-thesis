import json
from difflib import SequenceMatcher
from typing import List, Dict, Any, Optional
from openai import OpenAI
from deepeval.metrics import BaseMetric
from deepeval.test_case import LLMTestCase
import os
import glob
from collections import defaultdict

# This script runs LLM call for each matched pair of threats. Matching is done based on the anchor.

client = OpenAI()  # assumes OPENAI_API_KEY is set, same as your existing pipeline


def _anchor_set(threat: Dict[str, Any]) -> set:
    return set(threat.get("target", []))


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


def _llm_judge_batch(pairs: List[Dict[str, Any]], model: str) -> List[Dict[str, Any]]:
    """
    One LLM call for an ENTIRE category's matched pairs, instead of one call
    per pair. `pairs` is a list of {"index": i, "gt": gt_threat, "llm": llm_threat}.
    Returns a list of judgments in the same order/length as `pairs`.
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
   truth's mitigation? Answer "same", "reasonable", or "none" (missing, or doesn't actually address the threat).

{"".join(pair_blocks)}

Respond ONLY with a JSON array, no other text, with exactly {len(pairs)} entries in the SAME order as the
pairs above:
[
  {{"index": 0, "name_match": "...", "mitigation_quality": "...", "reasoning": "one sentence"}},
  {{"index": 1, "name_match": "...", "mitigation_quality": "...", "reasoning": "one sentence"}},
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

    # Re-index by declared 'index' field rather than trusting list order alone —
    # protects against the model reordering or dropping an entry.
    by_index = {j.get("index"): j for j in judgments if isinstance(j, dict)}
    results = []
    for p in pairs:
        j = by_index.get(p["index"])
        if j is None:
            print(f"WARNING: no judgment returned for pair index {p['index']}, defaulting to 'no'/'none'.")
            j = {"name_match": "no", "mitigation_quality": "none", "reasoning": "Missing from batch response."}
        results.append(j)
    return results


class ThreatIdentificationMetric(BaseMetric):
    """
    Anchor-based threat identification metric.

    Ground truth threats and LLM threats are first paired by shared anchor.
    Each matched pair is scored on:
      - anchor match:      1.0 (guaranteed, since pairing requires it)
      - name/type match:   1.0 (yes) / 0.5 (partial) / 0.0 (no)
      - mitigation quality: 1.0 (same) / 0.5 (reasonable) / 0.0 (none)

    Per-pair total (max 3.0) classifies the GT threat as:
      - correct  (>= 2.5)
      - partial  (0 < score < 2.5)
      - missed   (no LLM threat found at that anchor at all)

    LLM threats with no anchor match to any GT threat are counted as
    irrelevant/extra and penalize the overall score.
    """

    def __init__(self, threshold: float = 0.5, model: str = "gpt-4o-mini",
                 irrelevant_penalty: float = 0.25):
        self.threshold = threshold
        self.model = model
        self.irrelevant_penalty = irrelevant_penalty
        self.score = 0.0
        self.reason = ""
        self.success = False

    def measure(self, test_case: LLMTestCase) -> float:
        gt_threats = json.loads(test_case.expected_output)
        llm_threats = json.loads(test_case.actual_output)

        matched_llm_indices = set()
        pending_pairs = []       # pairs needing an LLM judgment
        per_threat_results = []  # final results, filled in as we go (missed ones now, matched ones after batch call)
        missed_gt = []

        for gt in gt_threats:
            gt_anchors = _anchor_set(gt)
            candidates = [
                llm for i, llm in enumerate(llm_threats)
                if i not in matched_llm_indices and _anchor_set(llm) & gt_anchors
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

        # ONE call for the whole category, instead of one call per pair
        judgments = _llm_judge_batch(pending_pairs, self.model)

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

        irrelevant = [
            llm for i, llm in enumerate(llm_threats) if i not in matched_llm_indices
        ]

        correct = sum(1 for r in per_threat_results if r["status"] == "correct")
        partial = sum(1 for r in per_threat_results if r["status"] == "partial")
        missed = sum(1 for r in per_threat_results if r["status"] == "missed")
        irrelevant_count = len(irrelevant)
        total_gt = len(gt_threats) or 1

        raw_score = (correct + 0.5 * partial) / total_gt
        penalty = self.irrelevant_penalty * irrelevant_count / total_gt
        self.score = max(0.0, min(1.0, raw_score - penalty))
        self.success = self.score >= self.threshold

        lines = [
            f"Correct: {correct}, Partial: {partial}, Missed: {missed}, Irrelevant/extra: {irrelevant_count} "
            f"(out of {total_gt} ground truth threats, {len(llm_threats)} produced).",
            f"Raw match score: {raw_score:.2f}, irrelevant penalty: -{penalty:.2f}, final: {self.score:.2f}",
            "",
            "-- Per-threat breakdown --",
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
        if irrelevant:
            lines.append("")
            lines.append("-- Irrelevant/extra LLM threats (no GT counterpart at their anchor) --")
            for r in irrelevant:
                lines.append(f"[IRRELEVANT] '{r.get('name', '')}' at {r.get('target', [])}")

        self.reason = "\n".join(lines)
        return self.score

    async def a_measure(self, test_case: LLMTestCase) -> float:
        return self.measure(test_case)

    def is_successful(self) -> bool:
        return self.success

    @property
    def __name__(self):
        return "Threat Identification"
    

# new methods for reading the llm output from the file
import re

def load_pipeline_output_by_diagram(base_path: str) -> dict:
    """
    Loads pipeline output files matching {base_path}_d1.json, {base_path}_d2.json,
    etc. Each file is expected to belong to exactly ONE diagram (per the new
    one-diagram-per-call pipeline), so grouping only needs to happen by
    category within each file — the diagram identity comes from the filename,
    not from each threat's own 'diagramID' field.

    Returns: { "diagram_1": { "Spoofing": [...], "Tampering": [...] },
               "diagram_2": { ... } }
    """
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

        # Sanity check: confirm each threat's own diagramID field (if present)
        # agrees with what the filename says. This is the same kind of check
        # that would have caught the earlier diagram-1-vs-diagram-2 mismatch —
        # cheap insurance now that both filename and field carry this info.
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
                                         threshold: float = 0.5, model: str = "gpt-4o-mini"):
    """
    Loads one file per diagram ({base_path}_d1.json, _d2.json, ...), loads
    matching ground truth per diagram, and runs ThreatIdentificationMetric
    once per category — only for categories actually present in each file.
    """
    grouped_output = load_pipeline_output_by_diagram(base_path)

    all_results = {}

    for diagram_id, categories_produced in grouped_output.items():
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

            metric = ThreatIdentificationMetric(threshold=threshold, model=model)
            metric.measure(test_case)

            print(f"\n=== {diagram_id} / {category} ===")
            print("Score:", metric.score)
            print("Success:", metric.success)
            print("Reason:\n", metric.reason)

            diagram_results[category] = {
                "score": metric.score,
                "success": metric.success,
                "reason": metric.reason,
            }

        all_results[diagram_id] = diagram_results

    return all_results


# works for output file loading
if __name__ == "__main__":
    results = evaluate_pipeline_output_by_diagram(
        base_path="output/4_s+t_text_gptmini_analyzer",
        ground_truth_dir="ground_truth",
        threshold=0.5,
        model="gpt-5-mini"
    )