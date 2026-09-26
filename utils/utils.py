"""
Utility functions for threat modeling modules.

This module contains shared functionality used across the threat modeling modules.
"""

import json
import re
from typing import List, Dict, Any, Optional
from call_tracker import CallTracker
from llm import llmConfig


UNIFIED_FIELDS_SPOOFING = ["name", "category", "spoofedIdentity", "deceivedComponent", "description", "riskLevel", "mitigations", "diagramID"]
UNIFIED_FIELDS = ["name", "category", "target", "description", "riskLevel", "mitigations", "diagramID"]

def normalize_threat(raw: Dict, new_id: str) -> Dict:
    """
    Builds one unified-schema threat dict, preserving field order to match
    the target format (name, category, target, description, riskLevel,
    mitigations, id, diagramID), and dropping merge/source-tracking fields.
    """
    normalized = {}
    if raw["category"] == "Spoofing":
        for field in UNIFIED_FIELDS_SPOOFING:
            if field in raw:
                normalized[field] = raw[field]
            else:
                # Defensive: if a merged threat is somehow missing a field the
                # unified schema expects, fail loudly rather than silently
                # producing a malformed entry.
                raise ValueError(
                    f"Threat with original id={raw.get('id', '?')} is missing "
                    f"required field '{field}' -- cannot normalize."
                )
    else:
        for field in UNIFIED_FIELDS:
            if field in raw:
                normalized[field] = raw[field]
            else:
                # Defensive: if a merged threat is somehow missing a field the
                # unified schema expects, fail loudly rather than silently
                # producing a malformed entry.
                raise ValueError(
                    f"Threat with original id={raw.get('id', '?')} is missing "
                    f"required field '{field}' -- cannot normalize."
                )

    # id goes after mitigations, before diagramID, to match the target example's
    # field order ("mitigations" -> "id" -> "diagramID")
    if (normalized["category"] == "Spoofing"):
        ordered = {
            "name": normalized["name"],
            "category": normalized["category"],
            "spoofedIdentity": normalized["spoofedIdentity"],
            "deceivedComponent": normalized["deceivedComponent"],
            "description": normalized["description"],
            "riskLevel": normalized["riskLevel"],
            "mitigations": normalized["mitigations"],
            "id": new_id,
            "diagramID": normalized["diagramID"],
        }
    else:
        ordered = {
            "name": normalized["name"],
            "category": normalized["category"],
            "target": normalized["target"],
            "description": normalized["description"],
            "riskLevel": normalized["riskLevel"],
            "mitigations": normalized["mitigations"],
            "id": new_id,
            "diagramID": normalized["diagramID"],
        }
    return ordered

def normalize_threats(raw_threats: List[Dict]) -> List[Dict]:
    """
    Normalize a list of threat dicts to the unified schema, reassigning sequential IDs.

    Args:
        threats: List of threat dictionaries to normalize.
    """
    normalized_threats = []
    for i, raw in enumerate(raw_threats):
        new_id = f"threat-{i + 1}"
        normalized_threats.append(normalize_threat(raw, new_id))
    return normalized_threats


_REF_FIELDS = ["spoofedIdentity", "deceivedComponent"]

def normalize_threat_refs(threats: list, registry: dict) -> list:
    """Rewrites every node reference field to the canonical 'N# Name' form,
    regardless of what bracket/prefix noise the LLM wrapped it in."""
    for t in threats:
        ref_fields = _REF_FIELDS if t["category"] == "Spoofing" else ["target"]
        for field in ref_fields:
            if field not in t:
                continue
            fixed = []
            raw = t[field]
            match = re.search(r"[NF]\d+", raw)
            print(f"Normalizing threat {t.get('id')} field '{field}': raw='{raw}', match='{match.group(0) if match else None}'")
            if not match:
                fixed.append(raw)  # leave untouched, can't resolve — worth logging
                continue
            node_id = match.group(0)
            name = registry.get(node_id, "UNKNOWN")
            #print(f" - Resolved {node_id} to '{name}'")
            fixed.append(f"{node_id} [{name}]")
            if node_id not in registry:
                print(f"WARNING: threat {t.get('id')} references unknown node ID {node_id}")
            t[field] = fixed
    return threats

def extract_threats_from_response(response: str, default_category: str) -> str:
    try:        
        json_match = re.search(r'```json\s*([\s\S]*?)\s*```', response)
        json_match_2 = re.search(r'```json\s*([\s\S]*?)\s*', response)
        if json_match:
            #print("case 1")
            json_str = json_match.group(1)
            threats = json.loads(json_str)
        # If that fails, try to find a JSON array in the response
        elif json_match_2:
            #print("case 1.2")
            json_str = json_match_2.group(1)
            threats = json.loads(json_str)
        elif response.strip().startswith('[') and response.strip().endswith(']'):
            #print("case 2")
            threats = json.loads(response.strip())
        else:
            #print("case 3")
            # If no JSON found
            print(f"Warning: Could not extract JSON from {default_category} threats response.")
            threats = [response]
        
        # Add category if missing
        for threat in threats:
            if "category" not in threat:
                threat["category"] = default_category
        
        return threats
        
    except Exception as e:
        print(f"Error parsing {default_category} threats: {str(e)}")
        print(f"Warning2: Could not extract JSON from {default_category} threats response.")
        threats = [response]
        return threats
    
def analyze(architecture: Dict[str, Any], model: Optional[str] = None, system_prompt: str = None, threat_category: str = None, tracker: Optional["CallTracker"] = None,
            diagram_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for the specified threats.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        system_prompt: The system prompt to use for the LLM
        threat_category: The category of threats to identify

    Returns:
        List of identified threats for the specified threat category
    """
    prompt = f"""
System Architecture:
{architecture}

Identify all potential {threat_category.lower()} threats in this system.
"""

    #open ai call
    response = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=system_prompt,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model,
        threat_category=threat_category,
        stage="analyst",
        tracker=tracker,
        diagram_id=diagram_id,
    )
    
    # Use the utility function to extract threats
    return extract_threats_from_response(response, threat_category)

