"""
STRIDE Threat Analysis Coordinator module.

This module orchestrates the STRIDE threat analysis by calling each
individual analyzer (Spoofing, Tampering, Repudiation, etc.) and
combining their results.
"""

import re
from typing import Dict, Any, List, Optional
import concurrent.futures

from call_tracker import CallTracker
from llm.prompts.stride.dos_expert import DOS_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED
from llm.prompts.stride.elevation_expert import ELEVATION_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED
from llm.prompts.stride.info_disclosure_expert import INFO_DISCLOSURE_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED
from llm.prompts.stride.repudiation_expert import REPUDIATION_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED
from llm.prompts.stride.spoofing_expert import SPOOFING_ANALYST_PROMPT_SPLITTER_FOCUSED, SPOOFING_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED
from llm.prompts.stride.tampering_expert import TAMPERING_ANALYST_PROMPT_SPLITTER_FOCUSED, TAMPERING_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED
from . import spoofing_analyzer
from . import tampering_analyzer
from . import repudiation_analyzer
from . import info_disclosure_analyzer
from . import dos_analyzer
from . import elevation_analyzer
from utils.utils import analyze
from utils.utils import analyze_collaboratively
from llm.prompts import SPOOFING_EXPERT_PROMPT1
from llm.prompts import SPOOFING_EXPERT_PROMPT2
from llm.prompts import SPOOFING_ANALYST_PROMPT
from llm.prompts import TAMPERING_EXPERT_PROMPT
from llm.prompts import TAMPERING_ANALYST_PROMPT
from llm.prompts import TAMPERING_ANALYST_PROMPT_3
from llm.prompts import TAMPERING_CORRECTOR_SYSTEM_PROMPT
from llm.prompts import TAMPERING_REPLICATOR_SYSTEM_PROMPT
from llm.prompts import REPUDIATION_EXPERT_PROMPT
from llm.prompts import REPUDIATION_EXPERT_PROMPT2
from llm.prompts import REPUDIATION_ANALYST_PROMPT
from llm.prompts import INFO_DISCLOSURE_EXPERT_PROMPT
from llm.prompts import INFO_DISCLOSURE_EXPERT_PROMPT2
from llm.prompts import INFO_DISCLOSURE_ANALYST_PROMPT
from llm.prompts import DOS_EXPERT_PROMPT
from llm.prompts import DOS_EXPERT_PROMPT2
from llm.prompts import DOS_ANALYST_PROMPT
from llm.prompts import ELEVATION_EXPERT_PROMPT
from llm.prompts import ELEVATION_ANALYST_PROMPT
from threat_model.dfd_splitter import split_diagram


def enrich_section_text(section: dict, annotations: dict) -> str:
    """
    Takes a section dict (as shown: has 'text' with Nodes:/Flows: listings using
    [N#]/[F#] labels) and the global annotation dict ({"nodes": {...}, "flows": {...}}),
    and rewrites the text to inject role/interaction_mode for nodes and
    flow_kind/description for flows, keyed by ID.
    """
    text = section["text"]
    node_ann = annotations.get("nodes", {})
    flow_ann = annotations.get("flows", {})
    #print(f"   Enriching section text with {len(node_ann)} node annotations and {len(flow_ann)} flow annotations...")
    #print("   Original section text:\n" + text + "\n")

    # Match lines like: "- [N2] Server ISO15118 (Type: Process, Zone: EVSE)"
    def _enrich_node_line(match):
        node_id = match.group(1)
        rest = match.group(0)
        ann = node_ann.get(node_id)
        if not ann:
            return rest
        extra = f", Role: {ann['role']}, Interaction: {ann['interaction_mode']}, Confidence: {ann['confidence']}"
        return rest.rstrip(")") + extra + ")"

    text = re.sub(r"- \[(N\d+)\][^\n]*\([^)]*\)", _enrich_node_line, text)

    # Match lines like: "- [F1] N2 ↔ N3 (Name: Control loop, Encrypted: False, ...)"
    def _enrich_flow_line(match):
        flow_id = match.group(1)
        rest = match.group(0)
        ann = flow_ann.get(flow_id)
        if not ann:
            return rest
        extra = f", Kind: {ann['flow_kind']}, Note: {ann['description']}"
        return rest.rstrip(")") + extra + ")"

    text = re.sub(r"- \[(F\d+)\][^\n]*\([^)]*\)", _enrich_flow_line, text)

    return text



def analyze_threats_section(section,  model: Optional[str] = None, annotations: Optional[Dict] = None, tracker: Optional[CallTracker] = None, diagram_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Same STRIDE coverage as analyze_threats, but run once per
    zone/interface section instead of once for the whole diagram.
    """

    print(f" - Analyzing section '{section['section_id']}' ({section['type']})...")
    #print(f"   Original section text:\n{section['text']}\n")
    enriched_text = enrich_section_text(section, annotations) if annotations else section["text"]
    #print(f"   Enriched section text:\n{enriched_text}\n")
    #return
    # section_threats = analyze_threats(enriched_text, model=model, threat_category=section.get("threat_category"), tracker=tracker, diagram_id=diagram_id)
    # for t in section_threats:
    #     t["sourceSection"] = section["section_id"]

    return []


def analyze_threats(architecture: str, model: Optional[str] = None, threat_category: Optional[str] = None, stage: str = "default",
                     tracker: Optional[CallTracker] = None, diagram_id: Optional[str] = None) -> List[Dict[str, Any]]:
    all_threats = []
 
    spoofing_threats = analyze(architecture, model=model, system_prompt=SPOOFING_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED, threat_category="Spoofing", tracker=tracker, diagram_id=diagram_id)
    all_threats.extend(spoofing_threats)
 
    tampering_threats = analyze(architecture, model=model, system_prompt=TAMPERING_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED, threat_category="Tampering", tracker=tracker, diagram_id=diagram_id)
    all_threats.extend(tampering_threats)
    
    repudiation_threats = analyze(architecture, model=model, system_prompt=REPUDIATION_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED, threat_category="Repudiation", tracker=tracker, diagram_id=diagram_id)
    all_threats.extend(repudiation_threats)
    
    info_disclosure_threats = analyze(architecture, model=model, system_prompt=INFO_DISCLOSURE_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED, threat_category="Information Disclosure", tracker=tracker, diagram_id=diagram_id)
    all_threats.extend(info_disclosure_threats)
 
    dos_threats = analyze(architecture, model=model, system_prompt=DOS_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED, threat_category="Denial of Service", tracker=tracker, diagram_id=diagram_id)
    all_threats.extend(dos_threats)
    
    elevation_threats = analyze(architecture, model=model, system_prompt=ELEVATION_ANALYST_PROMPT_SPLITTER_FOCUSED_ENRICHED, threat_category="Elevation of Privilege", tracker=tracker, diagram_id=diagram_id)
    all_threats.extend(elevation_threats)
    
    # Assign unique IDs to each threat
    for i, threat in enumerate(all_threats):
        if 'id' not in threat:
            threat['id'] = f"threat-{i+1}"
    
    return all_threats


def analyze_threats_parallel(architecture: str, model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the given architecture for STRIDE threats in parallel.

    Args:
        architecture: Dictionary containing the system architecture details.
        model: Optional model name to use for the LLM

    Returns:
        List of identified threats.
    """
    all_threats = []

    # All categories currently go through the single-shot `analyze` method.
    single_shot_tasks = [
        ("Spoofing", dict(system_prompt=SPOOFING_ANALYST_PROMPT, threat_category="Spoofing")),
        ("Tampering", dict(system_prompt=TAMPERING_ANALYST_PROMPT, threat_category="Tampering")),
        ("Repudiation", dict(system_prompt=REPUDIATION_ANALYST_PROMPT, threat_category="Repudiation")),
        ("Information Disclosure", dict(system_prompt=INFO_DISCLOSURE_ANALYST_PROMPT, threat_category="Information Disclosure")),
        ("Denial of Service", dict(system_prompt=DOS_ANALYST_PROMPT, threat_category="Denial of Service")),
        ("Elevation of Privilege", dict(system_prompt=ELEVATION_ANALYST_PROMPT, threat_category="Elevation of Privilege")),
    ]

    with concurrent.futures.ThreadPoolExecutor() as executor:
        future_to_name = {}

        for name, kwargs in single_shot_tasks:
            print(f" - Analyzing for {name} threats...")
            future = executor.submit(analyze, architecture, model=model, **kwargs)
            future_to_name[future] = name

        for future in concurrent.futures.as_completed(future_to_name):
            name = future_to_name[future]
            try:
                threats = future.result()
                all_threats.extend(threats)
            except Exception as e:
                print(f" - Error during {name} analysis: {e}")

    # Assign unique IDs to each threat
    for i, threat in enumerate(all_threats):
        if 'id' not in threat:
            threat['id'] = f"threat-{i+1}"

    return all_threats