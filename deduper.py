from collections import defaultdict
import json
import time
from typing import Dict, Dict, List, Optional
from matplotlib import category
from unicodedata import category
from openai import OpenAI

from call_tracker import CallTracker
from llm import llmConfig


client = OpenAI()  # assumes OPENAI_API_KEY is set, same as your existing pipeline


# def _anchor_key_for(t: dict, category: str) -> tuple:
#     if category == "Spoofing":
#         spoofed = tuple(sorted(t.get("spoofedIdentity", [])))
#         deceived = tuple(sorted(t.get("deceivedComponent", [])))
#         return (spoofed, deceived)
#     return (tuple(sorted(t.get("target", []))),)


_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}

DEDUP_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "clusters": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "group": {
                        "type": "INTEGER"
                    },
                    "indices": {
                        "type": "ARRAY",
                        "items": {
                            "type": "INTEGER"
                        }
                    },
                    "reasoning": {
                        "type": "STRING"
                    },
                    "merged_name": {
                        "type": "STRING"
                    },
                    "merged_description": {
                        "type": "STRING"
                    },
                    "merged_mitigations": {
                        "type": "ARRAY",
                        "items": {
                            "type": "OBJECT",
                            "properties": {
                                "name": {"type": "STRING"},
                                "description": {"type": "STRING"},
                                "type": {
                                    "type": "STRING",
                                    "enum": [
                                        "preventative",
                                        "detective",
                                        "corrective"
                                    ]
                                }
                            },
                            "required": [
                                "name",
                                "description",
                                "type"
                            ]
                        }
                    }
                },
                "required": [
                    "group",
                    "indices",
                    "reasoning",
                    "merged_name",
                    "merged_description",
                    "merged_mitigations"
                ]
            }
        }
    },
    "required": ["clusters"]
}

SPOOFING_DEDUP_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "clusters": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "group": {
                        "type": "INTEGER"
                    },
                    "reasoning": {
                        "type": "STRING"
                    },
                    "merged_name": {
                        "type": "STRING"
                    },
                    "merged_description": {
                        "type": "STRING"
                    },
                    "merged_mitigations": {
                        "type": "ARRAY",
                        "items": {
                            "type": "OBJECT",
                            "properties": {
                                "name": {"type": "STRING"},
                                "description": {"type": "STRING"},
                                "type": {
                                    "type": "STRING",
                                    "enum": [
                                        "preventative",
                                        "detective",
                                        "corrective"
                                    ]
                                }
                            },
                            "required": [
                                "name",
                                "description",
                                "type"
                            ]
                        }
                    }
                },
                "required": [
                    "group",
                    "reasoning",
                    "merged_name",
                    "merged_description",
                    "merged_mitigations"
                ]
            }
        }
    },
    "required": ["clusters"]
}


class Deduper:
    def __init__(self, model: str = "gpt-4o-mini", client: OpenAI = None, tracker: Optional[CallTracker] = None, diagram_id: Optional[str] = None):
        """
        model: OpenAI model to use for the LLM merge-judgment call.
        client: optional pre-built OpenAI client (e.g. if you want to share
                one client instance across pipeline steps). Creates its own
                if not given -- assumes OPENAI_API_KEY is set.
        """
        self.model = model
        self.client = client or OpenAI()
        self.tracker = tracker
        self.diagram_id = diagram_id


    # ------------------------------------------------------------------
    # Deterministic anchor grouping -- no LLM involved
    # ------------------------------------------------------------------
 

    @staticmethod
    def _max_risk_level(members: list) -> dict:
        likelihoods = [m.get("riskLevel", {}).get("likelihood", "low") for m in members]
        impacts = [m.get("riskLevel", {}).get("impact", "low") for m in members]
        return {
            "likelihood": max(likelihoods, key=lambda x: _RISK_ORDER.get(x, 0)),
            "impact": max(impacts, key=lambda x: _RISK_ORDER.get(x, 0)),
        }

    @staticmethod
    def _anchor_key_for(t: dict, category: str) -> tuple:
        if category == "Spoofing":
            return (tuple(sorted(t.get("spoofedIdentity", []))),)
        return (tuple(sorted(t.get("target", []))),)



    def group_threats_by_anchor(self,threats: list, category: str) -> dict:
        """
        Deterministic grouping — no LLM involved. Groups threats by their exact
        target value (as a sorted tuple, so anchor order doesn't matter).
        Only groups with more than one threat are actual dedupe candidates.
        """
        groups = defaultdict(list)
        for i, t in enumerate(threats):
            key = self._anchor_key_for(t, category)
            groups[key].append(i)
        return dict(groups)

    @staticmethod
    def _format_anchor_key(anchor_key: tuple) -> str:
        # if category == "Spoofing":
        #     spoofed, deceived = anchor_key
        #     return f"spoofed={', '.join(spoofed)} | deceived={', '.join(deceived)}"
        (target,) = anchor_key
        return f"target={', '.join(target)}"


# ------------------------------------------------------------------
# LLM cluster-judgment call
# ------------------------------------------------------------------

    def _llm_merge_content_for_spoofing(self, threats: list, candidate_groups: dict) -> dict:
        """
        Spoofing-only. Grouping is ALREADY fully determined by candidate_groups
        (from group_threats_by_anchor -- one merge per anchor group, always,
        per your rule that Spoofing merges unconditionally within an identity).
        This call ONLY asks the LLM to synthesize merged content (name/
        description/mitigations) per already-known group -- it never proposes
        indices, so it cannot get the grouping wrong.
        """
        if not candidate_groups:
            return {"clusters": []}

        group_list = list(candidate_groups.items())
        blocks = []
        for group_num, (anchor_key, indices) in enumerate(group_list):
            anchor_str = self._format_anchor_key(anchor_key)
            blocks.append(f"\nGROUP {group_num} ({anchor_str}):")
            for i in indices:
                t = threats[i]
                blocks.append(f"""  THREAT {i}:
                                Name: {t.get('name', '')}
                                Deceived component: {', '.join(t.get('deceivedComponent', []))}
                                Description: {t.get('description', '')}
                            """)

        prompt = f"""You will write a merged summary for {len(group_list)} groups of Spoofing threats.
            Each group already shares the EXACT SAME spoofed identity -- these threats WILL be merged
            into one, this is already decided. Your only job is to write the merged content for each
            group.

            For EACH group (identified by its GROUP number), write:
            - a MERGED name that captures the spoofed identity being impersonated
            - a MERGED description that summarizes the deception across ALL member threats in that
            group, mentioning every distinct deceived component
            - a deduplicated MERGED mitigations list among the member threats, with correct "type"
            (preventative, detective, corrective) -- do not invent other types

            {"".join(blocks)}

            Respond ONLY with JSON, no other text, with EXACTLY {len(group_list)} entries (one per
            GROUP number above):
            {{
            "clusters": [
                {{"group": 0, "reasoning": "one sentence",
                "merged_name": "...", "merged_description": "...",
                "merged_mitigations": [{{"name": "...", "description": "...", "type": "..."}}, ...]}}
            ]
            }}"""


        start = time.perf_counter()
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
        )
        duration_s = time.perf_counter() - start
        raw = response.choices[0].message.content.strip().replace("```json", "").replace("```", "").strip()

        if self.tracker is not None:
            usage = response.usage
            self.tracker.record(
                stage="dedupe:spoofing_merge", model=self.model,
                prompt_tokens=usage.prompt_tokens, completion_tokens=usage.completion_tokens,
                total_tokens=usage.total_tokens, duration_s=duration_s,
                diagram_id=self.diagram_id,
            )

        #print(f"DEBUG: raw spoofing merge-content response:\n{raw[:1000]}")

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            print(f"WARNING: spoofing merge-content response wasn't valid JSON. Raw:\n{raw[:500]}")
            return {"clusters": []}

        clusters = []
        for c in parsed.get("clusters", []):
            group_num = c.get("group")
            if group_num is None or not (0 <= group_num < len(group_list)):
                print(f"WARNING: LLM returned an invalid group number {group_num}, skipping.")
                continue
            _, indices = group_list[group_num]
            clusters.append({**c, "indices": indices})  # deterministic indices, never LLM-derived

        if len(clusters) != len(group_list):
            print(f"WARNING: expected {len(group_list)} merged groups back, got {len(clusters)}.")

        return {"clusters": clusters}


    def dedupe_threats(self, threats: list, category: str) -> list:
        if not threats:
            return []

        groups = self.group_threats_by_anchor(threats, category)

        if category == "Spoofing":
            candidate_groups = {k: v for k, v in groups.items() if len(v) > 1}
            #print(f"DEBUG: {len(candidate_groups)} candidate anchor group(s) for {category} with 2+ threats: {list(candidate_groups.values())}")
            result = self._llm_merge_content_for_spoofing(threats, candidate_groups)
        else:
            result = self._llm_dedupe_within_anchors(threats, groups, category)

        # ... everything below (building merged dicts from result["clusters"],
        # the cross-anchor safety check, the final output assembly) stays
        # EXACTLY as it already is -- unchanged for both branches.
        merged_indices = set()
        output = []
        for cluster in result.get("clusters", []):
            indices = cluster.get("indices", [])
            anchor_keys = {self._anchor_key_for(threats[i], category) for i in indices if 0 <= i < len(threats)}
            if len(anchor_keys) > 1:
                print(f"WARNING: dedupe suggested merging across different anchors {anchor_keys}, ignoring this cluster.")
                continue
            members = [threats[i] for i in indices if 0 <= i < len(threats)]
            if len(members) < 2:
                continue

            if category == "Spoofing":
                all_deceived = []
                seen = set()
                for m in members:
                    for d in m.get("deceivedComponent", []):
                        if d not in seen:
                            all_deceived.append(d)
                            seen.add(d)
                merged_anchor_fields = {
                    "spoofedIdentity": members[0].get("spoofedIdentity", []),
                    "deceivedComponent": all_deceived,
                }
            else:
                merged_anchor_fields = {"target": members[0].get("target", [])}

            merged = {
                "name": cluster.get("merged_name"),
                "category": category,
                **merged_anchor_fields,
                "description": cluster.get("merged_description"),
                "riskLevel": self._max_risk_level(members),
                "mitigations": cluster.get("merged_mitigations"),
                "diagramID": members[0].get("diagramID", ""),
                "id": f"merged-{'-'.join(str(m.get('id', i)) for i, m in zip(indices, members))}",
                "merged_from": [{"id": m.get("id"), "section": m.get("sourceSection"), "name": m.get("name")} for m in members],
                "dedupe_reasoning": cluster.get("reasoning", ""),
            }
            output.append(merged)
            merged_indices.update(indices)

        for i, t in enumerate(threats):
            if i not in merged_indices:
                output.append(t)

        return output


    def _llm_dedupe_within_anchors(self, threats: list, groups: dict, category: str) -> dict:
        candidate_groups = {k: v for k, v in groups.items() if len(v) > 1}
        #print(f"DEBUG: {len(candidate_groups)} candidate anchor group(s) for {category} with 2+ threats: {list(candidate_groups.values())}")
        if not candidate_groups:
            return {"clusters": []}

        group_list = list(candidate_groups.items())  # fixed order, so "group" numbers are stable

        blocks = []
        for group_num, (anchor_key, indices) in enumerate(group_list):
            anchor_str = self._format_anchor_key(anchor_key)
            blocks.append(f"\nGROUP {group_num} ({anchor_str}):")
            for i in indices:
                t = threats[i]
                if category == "Spoofing":
                    blocks.append(f"""  THREAT {i}:
                                    Name: {t.get('name', '')}
                                    Spoofed identity: {', '.join(t.get('spoofedIdentity', []))}
                                    Deceived component: {', '.join(t.get('deceivedComponent', []))}
                                    Description: {t.get('description', '')}
                                """)
                else:
                    blocks.append(f"""  THREAT {i}:
                                    Name: {t.get('name', '')}
                                    Target: {', '.join(t.get('target', []))}
                                    Description: {t.get('description', '')}
                                """)

        task_instruction = """
            For each GROUP, decide which threats within that SAME group are duplicates of each other —
            i.e. describe the same root vulnerability and would be addressed by essentially the same
            mitigation, even if worded differently — versus genuinely distinct attack vectors on that
            same component. Judge by root cause and fix, not by surface wording similarity.

            A single GROUP may produce zero, one, or multiple clusters (e.g. if 4 threats in one group
            split into 2 pairs of duplicates). Only include a cluster for threats you judge to be
            actual duplicates -- threats not mentioned in any cluster are assumed distinct.

            For each cluster you identify, also write a MERGED name and description that summarizes
            the threat of ALL member threats — do not simply copy one member's text and discard the
            rest, and write a deduplicated MERGED mitigations list among the member threats, with the
            correct "type" (preventative, detective, corrective) -- do not invent other types.
        """

        prompt = f"""You will review {len(group_list)} groups of {category} threats, numbered GROUP 0
            through GROUP {len(group_list) - 1}. Each group shares the EXACT SAME anchor (target) —
            threats in a group were all raised against the same component.

            CRITICAL: every cluster you propose MUST specify which GROUP number it belongs to, and its
            "indices" list MUST be a subset of ONLY that group's own threat indices, listed above under
            that GROUP's heading. NEVER include an index from a different GROUP in the same cluster,
            even if it seems related -- that comparison is out of scope for this task.

            {task_instruction}

            {"".join(blocks)}

            Respond ONLY with JSON, no other text:
            {{
            "clusters": [
                {{"group": 0, "indices": [3, 5], "reasoning": "one sentence",
                "merged_name": "...", "merged_description": "...",
                "merged_mitigations": [{{"name": "...", "description": "...", "type": "..."}}, ...]}}
            ]
            }}
            Only include entries you judge to be actual duplicate clusters."""

        

        # open ai call
        start = time.perf_counter()
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
        )
        duration_s = time.perf_counter() - start
        raw = response.choices[0].message.content.strip().replace("```json", "").replace("```", "").strip()

        if self.tracker is not None:
            usage = response.usage
            self.tracker.record(
                stage=f"dedupe:{category}", model=self.model,
                prompt_tokens=usage.prompt_tokens, completion_tokens=usage.completion_tokens,
                total_tokens=usage.total_tokens, duration_s=duration_s,
                diagram_id=self.diagram_id,
            )

        #print(f"DEBUG: raw dedupe response for {category}:\n{raw[:1000]}")

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            print(f"WARNING: dedupe response wasn't valid JSON, skipping dedupe for this category. Raw:\n{raw[:500]}")
            return {"clusters": []}

        # Validate each cluster against its DECLARED group -- precise membership
        # check, not a reconstructed-anchor guess. Any index outside the
        # declared group is dropped from that cluster (not the whole cluster
        # rejected), so a single stray index doesn't lose an otherwise-valid merge.
        validated_clusters = []
        for c in parsed.get("clusters", []):
            group_num = c.get("group")
            if group_num is None or not (0 <= group_num < len(group_list)):
                print(f"WARNING: cluster references invalid group {group_num}, skipping.")
                continue
            _, valid_indices_for_group = group_list[group_num]
            valid_set = set(valid_indices_for_group)

            proposed = c.get("indices", [])
            kept = [i for i in proposed if i in valid_set]
            dropped = [i for i in proposed if i not in valid_set]
            if dropped:
                print(f"WARNING: cluster for group {group_num} referenced index/indices {dropped} "
                    f"not in that group ({sorted(valid_set)}); dropped from cluster, kept {kept}.")

            if len(kept) < 2:
                continue  # not a valid merge anymore after filtering

            validated_clusters.append({**c, "indices": kept})

        return {"clusters": validated_clusters}


    # version 2 (returning as usual threat format)
    def dedupe_threats_2(self, threats: list, category: str) -> list:
        if not threats:
            return []

        groups = self.group_threats_by_anchor(threats, category)
        result = self._llm_dedupe_within_anchors(threats, groups, category)

        merged_indices = set()
        output = []

        for cluster in result.get("clusters", []):
            indices = cluster.get("indices", [])
            # Safety check: reject any cluster that spans more than one anchor
            # group, in case the model ignores the instruction — this should
            # never legitimately happen given the prompt, but it's cheap
            # insurance against exactly the kind of cross-anchor merge you
            # explicitly don't want.

            anchor_keys = {self._anchor_key_for(threats[i], category) for i in indices if 0 <= i < len(threats)}
            if len(anchor_keys) > 1:
                print(f"WARNING: dedupe suggested merging across different anchors {anchor_keys}, ignoring this cluster.")
                continue

            members = [threats[i] for i in indices if 0 <= i < len(threats)]
            if len(members) < 2:
                continue

            combined_mitigations = []
            seen_desc = set()
            for m in members:
                for mit in m.get("mitigations", []):
                    desc = mit.get("description", "")
                    if desc and desc not in seen_desc:
                        combined_mitigations.append(mit)
                        seen_desc.add(desc)
                        
            # if category == "Spoofing":
            #     merged_anchor_fields = {
            #         "spoofedIdentity": members[0].get("spoofedIdentity", []),
            #         "deceivedComponent": members[0].get("deceivedComponent", []),
            #     }
            # else:
            #     merged_anchor_fields = {"target": members[0].get("target", [])}

            if category == "Spoofing":
                all_deceived = []
                seen = set()
                for m in members:
                    for d in m.get("deceivedComponent", []):
                        if d not in seen:
                            all_deceived.append(d)
                            seen.add(d)
                merged_anchor_fields = {
                    "spoofedIdentity": members[0].get("spoofedIdentity", []),  # safe: guaranteed identical across members by the key
                    "deceivedComponent": all_deceived,
                }
            else:
                merged_anchor_fields = {"target": members[0].get("target", [])}

            merged = {
                "name": cluster.get("merged_name"),
                "category": category,
                **merged_anchor_fields,
                "description": cluster.get("merged_description"),
                "riskLevel": self._max_risk_level(members),
                "mitigations": cluster.get("merged_mitigations"),
                "diagramID": members[0].get("diagramID", ""),
                "id": f"merged-{'-'.join(str(m.get('id', i)) for i, m in zip(indices, members))}",
                "merged_from": [{"id": m.get("id"), "section": m.get("sourceSection"), "name": m.get("name")} for m in members],
                "dedupe_reasoning": cluster.get("reasoning", ""),
            }
            output.append(merged)
            merged_indices.update(indices)

        for i, t in enumerate(threats):
            if i not in merged_indices:
                output.append(t)

        return output

    def dedupe_all_categories(self, threats: List[dict]) -> List[dict]:
        by_category: Dict[str, List[dict]] = defaultdict(list)
        for t in threats:
            by_category[t.get("category", "Unknown")].append(t)

        all_deduped = []
        for category, category_threats in by_category.items():
            all_deduped.extend(self.dedupe_threats(category_threats, category))
        return all_deduped

# if __name__ == '__main__':
#     input_path = "output/auth/3_d_text_gptmini_split_analyzer_enriched_d1.json"
#     with open(input_path, "r") as f:
#         threats = json.load(f)
#     deduped_threats = dedupe_threats_2(threats, "Denial of Service", "gpt-4o-mini")

#     output_path = input_path.replace(".json", "_deduped_v2.json")
#     with open(output_path, "w") as f:
#         json.dump(deduped_threats, f, indent=2)

#     print(f"Saved {len(deduped_threats)} threats for diagram 1 to {output_path}")


