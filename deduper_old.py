from collections import defaultdict
import json
from typing import Dict, Dict, List
from openai import OpenAI


client = OpenAI()  # assumes OPENAI_API_KEY is set, same as your existing pipeline


# def _anchor_key_for(t: dict, category: str) -> tuple:
#     if category == "Spoofing":
#         spoofed = tuple(sorted(t.get("spoofedIdentity", [])))
#         deceived = tuple(sorted(t.get("deceivedComponent", [])))
#         return (spoofed, deceived)
#     return (tuple(sorted(t.get("target", []))),)


_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


class Deduper:
    def __init__(self, model: str = "gpt-4o-mini", client: OpenAI = None):
        """
        model: OpenAI model to use for the LLM merge-judgment call.
        client: optional pre-built OpenAI client (e.g. if you want to share
                one client instance across pipeline steps). Creates its own
                if not given -- assumes OPENAI_API_KEY is set.
        """
        self.model = model
        self.client = client or OpenAI()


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


    def _llm_dedupe_within_anchors(self, threats: list, groups: dict, category: str) -> dict:
        """
        One LLM call per category. For each anchor group with 2+ threats, judges
        whether they're duplicates (same root vulnerability, would be fixed by
        the same mitigation) or genuinely distinct attack vectors on the same
        component. NEVER compares across different anchors — clustering is
        strictly confined to threats that already share the identical anchor.
        """
        candidate_groups = {k: v for k, v in groups.items() if len(v) > 1}
        if not candidate_groups:
            return {"clusters": []}

        blocks = []
        for anchor_key, indices in candidate_groups.items():
            anchor_str = self._format_anchor_key(anchor_key)
            blocks.append(f"\nANCHOR GROUP: {anchor_str}")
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


        spoofingPrompt_old = f"""
            Each group below shares the EXACT SAME spoofed identity — the same component/actor is being
            impersonated in every threat in a group.

            The threats in a group may target different deceived components. That alone does NOT make them
            distinct — if the underlying vulnerability is the same (e.g. "this component sends unauthenticated
            requests, so anything downstream that trusts it can be deceived"), merge them into one threat, even
            if the specific deceived component differs across members. List every distinct deceived component in
            the merged result.

            Only keep threats SEPARATE within a group if they describe a genuinely different attack mechanism or
            entry point — e.g. physical credential cloning vs. remote network impersonation, or a threat that
            crosses a trust boundary (public network) vs. one confined to an internal, already-trusted zone. A
            difference in trust boundary is a strong signal of a genuinely distinct threat, even with the same
            spoofed identity and a similar-sounding description — flag this in your reasoning if you keep them
            separate for this reason.
        """

        generalPrompt_old = f"""
            Each group below shares the EXACT SAME
            anchor (target) — these threats were all raised against the same component.

            For EACH group, decide which threats within that SAME group are duplicates of each other —
            i.e. describe the same root vulnerability and would be addressed by essentially the same
            mitigation — versus genuinely distinct attack vectors on that same component (e.g. physical
            tampering vs. remote credential theft would be distinct even on the same anchor).
        """

        spoofingPrompt = f"""
            Each group below shares the EXACT SAME spoofed identity — the same component/actor is being
            impersonated in every threat in this group. This grouping is only used to narrow down which
            threats are worth comparing to each other -- it does NOT by itself mean threats in this group
            are duplicates.

            Within this group, only merge threats that ALSO target the SAME deceived component AND
            describe the same underlying deception mechanism (even if worded differently) -- i.e. they'd
            be fixed by the same specific mitigation applied at that same target. Judge by root cause and
            fix, not by surface wording similarity.

            Do NOT merge threats that share this spoofed identity but affect DIFFERENT deceived
            components, even if the mechanism is otherwise identical.

            Only keep threats SEPARATE within this group if they also target the same deceived component
            but describe a genuinely different deception mechanism or entry point -- e.g. physical
            credential cloning vs. remote network impersonation, or a threat that crosses a trust boundary
            (public network) vs. one confined to an internal, already-trusted zone. A difference in trust
            boundary is a strong signal of a genuinely distinct threat -- flag this in your reasoning if
            kept separate for that reason.
        """

        generalPrompt = f"""
            Each group below shares the EXACT SAME anchor (target) — these threats were all raised
            against the same component.

            For EACH group, decide which threats within that SAME group are duplicates of each other —
            i.e. describe the same root vulnerability and would be addressed by essentially the same
            mitigation, even if worded differently — versus genuinely distinct attack vectors on that
            same component (e.g. physical tampering vs. remote credential theft would be distinct even
            on the same anchor). Judge by root cause and fix, not by surface wording similarity.
        """

        insidePrompt = spoofingPrompt if category == "Spoofing" else generalPrompt

        prompt_old = f"""You will review groups of {category} threats.
            {insidePrompt}

            IMPORTANT: Only ever cluster threats that appear within the SAME anchor group listed below.
            Never suggest merging threats from two different anchor groups, even if they sound similar —
            that comparison is out of scope for this task.

            For each cluster you identify, also write a MERGED name, description, and mitigations that combine the
            distinguishing detail from ALL member threats — do not simply copy one member's text and
            discard the rest. If members differ in entry point, technique, or affected sub-flow, the
            merged description should reflect that breadth (e.g. "via either X or Y") rather than
            silently keeping only one variant.

            {"".join(blocks)}

            Respond ONLY with JSON, no other text:
            {{
            "clusters": [
                {{"indices": [3, 5], "reasoning": "one sentence",
                "merged_name": "...", "merged_description": "...", }}
            ]
            }}
            Only include clusters of 2+ indices that you judge to be duplicates. Threats not mentioned in
            any cluster are assumed distinct and will be kept as-is — you do not need to list them."""
        
        prompt = f"""You will review groups of {category} threats.
            {insidePrompt}

            IMPORTANT: Only ever cluster threats that appear within the SAME anchor group listed below.
            Never suggest merging threats from two different anchor groups, even if they sound similar —
            that comparison is out of scope for this task.

            For each cluster you identify, also write a MERGED name and description that summarizes the
            threat of ALL member threats — do not simply copy one member's text and
            discard the rest.

            For each cluster you identify, also write a deduplicated MERGED mitigations list among the
            member threats. Note that you must assign the correct "type" to each mitigation
            (preventative, detective, corrective). Do not invent other mitigation types.

            {"".join(blocks)}

            Respond ONLY with JSON, no other text:
            {{
            "clusters": [
                {{"indices": [3, 5], "reasoning": "one sentence",
                "merged_name": "...", "merged_description": "...", "merged_mitigations": [{{"name": "...", "description": "...", "type": "..."}}, ...]}}
            ]
            }}
            Only include clusters of 2+ indices that you judge to be duplicates. Threats not mentioned in
            any cluster are assumed distinct and will be kept as-is — you do not need to list them."""

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
        )
        raw = response.choices[0].message.content.strip().replace("```json", "").replace("```", "").strip()

        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            print(f"WARNING: dedupe response wasn't valid JSON, skipping dedupe for this category. Raw:\n{raw[:500]}")
            return {"clusters": []}


    def dedupe_threats(self, threats: list, category: str) -> list:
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
                    "deceivedComponent": all_deceived,  # union — members may legitimately differ here now
                }
            else:
                merged_anchor_fields = {"target": members[0].get("target", [])}

            merged = {
                "name": cluster.get("merged_name") or members[0].get("name", ""),
                "category": category,
                **merged_anchor_fields,
                "description": cluster.get("merged_description"),
                "riskLevel": self._max_risk_level(members),
                "mitigations": combined_mitigations,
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
                    "deceivedComponent": all_deceived,  # union — members may legitimately differ here now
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
            all_deduped.extend(self.dedupe_threats_2(category_threats, category))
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


