import json
from difflib import SequenceMatcher
import time
from typing import List, Dict, Any, Optional
from openai import OpenAI
from deepeval.metrics import BaseMetric
from deepeval.test_case import LLMTestCase
import os
import glob
import re
from collections import defaultdict

from call_tracker import CallTracker
 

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

def _llm_judge_batch(pairs: List[Dict[str, Any]],  model: str, tracker: Optional["CallTracker"] = None,
                      diagram_id: Optional[str] = None,
                      category: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    One LLM call for a category's matched pairs. Classifies each pair
    directly as correct / partial / miss based on MECHANISM EQUIVALENCE
    ONLY -- no intermediate scoring, no blended arithmetic.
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

    prompt = f"""You will classify {len(pairs)} pairs of threats. Each pair compares a ground truth
threat against a candidate threat raised against the SAME anchored component/flow.

Classify each pair by MECHANISM EQUIVALENCE ONLY -- ignore wording, phrasing, or naming
differences entirely if the underlying attack mechanism is the same. The deciding question is:
"would fixing the ground truth threat also fix the candidate threat, and vice versa?" (i.e. do
they describe the same root vulnerability and the same way an attacker would exploit it).

Classify as exactly one of:
- "correct": the candidate describes the SAME attack mechanism as the ground truth -- same
  vulnerability, same exploitation technique -- regardless of how differently it's worded or named.
- "partial": the candidate describes a RELATED mechanism in the same general vulnerability class,
  but with a meaningful difference -- e.g. a narrower or broader scope, a different specific
  technique variant, or a different entry point/precondition, such that fixing one would NOT fully
  address the other.
- "miss": the candidate's attack mechanism is SUBSTANTIVELY DIFFERENT from the ground truth, even
  though it shares the same anchor/target. Sharing a target does NOT make two threats the same --
  if the actual exploitation technique differs meaningfully, this is a miss, not a partial or correct
  match.

For "partial" and "miss", state the SPECIFIC reason the mechanisms diverge (e.g. "GT describes
volumetric flooding, candidate describes malformed-input exhaustion -- related DoS class but
different technique" or "GT is about missing encryption, candidate is about missing authentication
-- different vulnerability entirely despite same target").

Separately, for pairs classified "correct" or "partial", also assess mitigation_quality as
descriptive information (this does NOT affect the correct/partial/miss classification):
"adequate" (addresses the specific mechanism), "generic" (addresses the general category but not
the specific technique), or "missing" (no mitigation given, or given mitigation doesn't apply at all).

{"".join(pair_blocks)}

Respond ONLY with a JSON array, no other text, with exactly {len(pairs)} entries in the SAME order:
[
  {{"index": 0, "classification": "correct"|"partial"|"miss",
    "reason": "specific reason, esp. for partial/miss",
    "mitigation_quality": "adequate"|"generic"|"missing"|null}},
  ...
]"""

    start = time.perf_counter()
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        #temperature=0,   # restored -- see note above
    )
    duration_s = time.perf_counter() - start
    raw = response.choices[0].message.content.strip().replace("```json", "").replace("```", "").strip()

    if tracker is not None:
        usage = response.usage
        tracker.record(
            stage=f"eval:judge_batch:{category or 'unknown'}", model=model,
            prompt_tokens=usage.prompt_tokens, completion_tokens=usage.completion_tokens,
            total_tokens=usage.total_tokens, duration_s=duration_s,
            diagram_id=diagram_id,
        )

    try:
        judgments = json.loads(raw)
    except json.JSONDecodeError:
        print(f"WARNING: batch judgment response wasn't valid JSON, defaulting all pairs to 'miss'. Raw response:\n{raw[:500]}")
        return [{"index": p["index"], "classification": "miss", "reason": "Batch judgment call failed to parse.",
                  "mitigation_quality": None} for p in pairs]

    by_index = {j.get("index"): j for j in judgments if isinstance(j, dict)}
    results = []
    for p in pairs:
        j = by_index.get(p["index"])
        if j is None:
            print(f"WARNING: no judgment returned for pair index {p['index']}, defaulting to 'miss'.")
            j = {"classification": "miss", "reason": "Missing from batch response.", "mitigation_quality": None}
        results.append(j)
    return results


# ============================================================
# PRECISION-side judge: one call for all unmatched LLM threats in a category
# ============================================================

def _llm_judge_extras_batch(extras: List[Dict[str, Any]], model: str, tracker: Optional["CallTracker"] = None,
                             diagram_id: Optional[str] = None,
                             category: Optional[str] = None) -> List[Dict[str, Any]]:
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

    start = time.perf_counter()
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        #temperature=1,
    )
    duration_s = time.perf_counter() - start
    raw = response.choices[0].message.content.strip()
    raw = raw.replace("```json", "").replace("```", "").strip()

    if tracker is not None:
        usage = response.usage
        tracker.record(
            stage=f"eval:judge_extras:{category or 'unknown'}", model=model,
            prompt_tokens=usage.prompt_tokens, completion_tokens=usage.completion_tokens,
            total_tokens=usage.total_tokens, duration_s=duration_s,
            diagram_id=diagram_id,
        )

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
                 model: Optional[str] = None, tracker: Optional["CallTracker"] = None,
             diagram_id: Optional[str] = None):
        # `model` kept for interface/logging consistency with the rest of your
        # pipeline (e.g. if you ever want to log which pipeline model produced
        # the threats being evaluated) — it is NOT used for judging.
        self.threshold = threshold
        self.judge_model = judge_model
        self.model = model or judge_model
        self.tracker = tracker
        self.diagram_id = diagram_id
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
                    "status": "missed",  # no candidate found at this anchor at all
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

        # ---- Mechanism classification: one batch call for matched pairs ----
        judgments = _llm_judge_batch(pending_pairs, self.judge_model, tracker=self.tracker, diagram_id=self.diagram_id, category=category)

        for pair, judgment in zip(pending_pairs, judgments):
            gt, best = pair["gt"], pair["llm"]
            classification = judgment.get("classification", "miss")  # "correct"|"partial"|"miss"
            per_threat_results.append({
                "gt_name": gt.get("name", ""),
                "llm_name": best.get("name", ""),
                "anchor": pair["anchor"],
                "status": classification,
                "reasoning": judgment.get("reason", ""),
                "mitigation_quality": judgment.get("mitigation_quality"),
            })

        # ---- Precision side: unmatched-anchor LLM threats ----
        irrelevant = [llm for i, llm in enumerate(llm_threats) if i not in matched_llm_indices]
        extras_judgments = _llm_judge_extras_batch(irrelevant, self.judge_model, tracker=self.tracker, diagram_id=self.diagram_id, category=category)

        extras_results = []
        valid_extra = 0
        for extra, judgment in zip(irrelevant, extras_judgments):
            is_plausible = judgment.get("plausible", "no") == "yes"
            if is_plausible:
                valid_extra += 1
            anchor_field = _anchor_field_for(extra.get("category", category))
            extras_results.append({
                "name": extra.get("name", ""),
                "anchor": extra.get(anchor_field, []),
                "plausible": is_plausible,
                "reasoning": judgment.get("reasoning", ""),
            })

        # ---- Tally buckets (pure counts, no scoring) ----
        correct = sum(1 for r in per_threat_results if r["status"] == "correct")
        partial = sum(1 for r in per_threat_results if r["status"] == "partial")
        mechanism_miss = sum(1 for r in per_threat_results if r["status"] == "miss")
        no_candidate = sum(1 for r in per_threat_results if r["status"] == "missed")
        total_missed = mechanism_miss + no_candidate
        invalid_extra = len(irrelevant) - valid_extra

        total_gt = len(gt_threats) or 1
        total_llm = len(llm_threats) or 1

        recall_strict = correct / total_gt
        recall_lenient = (correct + partial) / total_gt
        precision = (correct + valid_extra) / total_llm
        precision_lenient = (correct + partial + valid_extra) / total_llm

        def _f1(p, r):
            return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0

        f1_strict = _f1(precision, recall_strict)
        f1_lenient = _f1(precision, recall_lenient)

        # Expose both strictness levels — pick your headline metric explicitly
        self.recall_strict = recall_strict
        self.recall_lenient = recall_lenient
        self.recall = recall_strict  # for backward compatibility, default to strict
        self.precision = precision
        self.precision_lenient = precision_lenient
        self.f1_strict = f1_strict
        self.f1_lenient = f1_lenient
        self.score = f1_strict
        self.success = self.score >= self.threshold

        lines = [
            f"Recall (strict, exact mechanism):  {recall_strict:.2f}  ({correct}/{total_gt})",
            f"Recall (lenient, +partial):        {recall_lenient:.2f}  ({correct}+{partial}/{total_gt})",
            f"Precision (strict):                {precision:.2f}  ({correct}+{valid_extra}/{total_llm})",
            f"Precision (lenient):               {precision_lenient:.2f}  ({correct}+{partial}+{valid_extra}/{total_llm})",
            f"F1 strict / lenient:               {f1_strict:.2f} / {f1_lenient:.2f}",
            f"Mechanism-miss (matched anchor, wrong mechanism): {mechanism_miss}",
            f"No-candidate miss (no anchor match at all): {no_candidate}",
            f"Invalid/hallucinated extra: {invalid_extra}",
            "",
            "-- Matched pairs --",
        ]
        for r in per_threat_results:
            if r["status"] == "missed":
                lines.append(f"[MISSED] '{r['gt_name']}' at {r['anchor']}: {r['reasoning']}")
            else:
                lines.append(
                    f"[{r['status'].upper()}] GT: '{r['gt_name']}' <-> LLM: '{r['llm_name']}' "
                    f"at {r['anchor']} | mitigation={r.get('mitigation_quality')} — {r['reasoning']}"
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
    eval_tracker = CallTracker(config_tag=f"eval_judge={judge_model}_base_path={base_path}")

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

            metric = ThreatIdentificationMetric(threshold=threshold, judge_model=judge_model, tracker=eval_tracker, diagram_id=diagram_id)
            metric.measure(test_case)

            print(f"\n=== {diagram_id} / {category} ===")
            print(f"Recall (strict): {metric.recall_strict:.2f}  Precision (strict): {metric.precision:.2f}  F1 (strict): {metric.f1_strict:.2f}")
            print("Reason:\n", metric.reason)
            print(f"Recall (lenient): {metric.recall_lenient:.2f}  Precision (lenient): {metric.precision_lenient:.2f}  F1 (lenient): {metric.f1_lenient:.2f}")

            diagram_results[category] = {
                "recall_strict": metric.recall_strict,
                "recall_lenient": metric.recall_lenient,
                "precision": metric.precision,
                "f1_strict": metric.f1_strict,
                "f1_lenient": metric.f1_lenient,
                "success": metric.success,
                "reason": metric.reason,
            }

        all_results[diagram_id] = diagram_results
        #break  # For testing purposes, only process the first diagram. Remove this line for full evaluation.

    eval_tracker.to_jsonl(f"{ground_truth_dir}/eval_calls.jsonl")
    print(f"Evaluation LLM call summary: {eval_tracker.summary()}")
    print(f"By stage: {eval_tracker.by_stage()}")

    return all_results


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--base-path", required=True,
                         help="e.g. output/fw_update/final_all_test3.2")
    parser.add_argument("--ground-truth-dir", required=True,
                         help="e.g. ground_truth/fw_update/")
    parser.add_argument("--gt-prefix", default="ground_truth")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--judge-model", default="gpt-5-mini")
    args = parser.parse_args()

    results = evaluate_pipeline_output_by_diagram(
        base_path=args.base_path,
        ground_truth_dir=args.ground_truth_dir,
        gt_prefix=args.gt_prefix,
        threshold=args.threshold,
        judge_model=args.judge_model,
    )


if __name__ == "__main__":
    main()