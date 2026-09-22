"""
Utility functions for threat modeling modules.

This module contains shared functionality used across the threat modeling modules.
"""

import json
import re
from typing import List, Dict, Any, Optional
from urllib import response

from call_tracker import CallTracker
from llm import llmConfig
from llm.prompts.stride.all_prompts_1 import TAMPERING_ANALYST_PROMPT
from llm.prompts.stride.common import CONSOLIDATOR_SYSTEM_PROMPT
from llm.prompts.stride.tampering_expert import TAMPERING_CORRECTOR_SYSTEM_PROMPT

SPOOFING_SCHEMA = {
    "type": "ARRAY",
    "items": {
        "type": "OBJECT",
        "properties": {
            "name": {"type": "STRING"},
            "category": {"type": "STRING"},
            "spoofedIdentity": {"type": "STRING"},
            "deceivedComponent": {"type": "STRING"},
            "description": {"type": "STRING"},
            "riskLevel": {
                "type": "OBJECT",
                "properties": {
                    "likelihood": {"type": "STRING"},
                    "impact": {"type": "STRING"}
                },
                "required": ["likelihood", "impact"]
            },
            "mitigations": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "name": {"type": "STRING"},
                        "description": {"type": "STRING"},
                        "type": {"type": "STRING"}
                    },
                    "required": ["name", "description", "type"]
                }
            }
        },
        "required": [
            "name",
            "category",
            "spoofedIdentity",
            "deceivedComponent",
            "description",
            "riskLevel",
            "mitigations"
        ]
    }
}

THREAT_ANALYSIS_SCHEMA = {
    "type": "ARRAY",
    "items": {
        "type": "OBJECT",
        "properties": {
            "name": {"type": "STRING"},
            "category": {"type": "STRING"},
            "target": {"type": "STRING"},
            "description": {"type": "STRING"},
            "riskLevel": {
                "type": "OBJECT",
                "properties": {
                    "likelihood": {"type": "STRING"},
                    "impact": {"type": "STRING"}
                },
                "required": ["likelihood", "impact"]
            },
            "mitigations": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "name": {"type": "STRING"},
                        "description": {"type": "STRING"},
                        "type": {"type": "STRING"}
                    },
                    "required": ["name", "description", "type"]
                }
            }
        },
        "required": [
            "name",
            "category",
            "target",
            "description",
            "riskLevel",
            "mitigations"
        ]
    }
}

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

    #print(f"Raw {threat_category} threats response: {response}")
    
    # Use the utility function to extract threats
    return extract_threats_from_response(response, threat_category)


# follows 2 analysts -> consolidator pattern for collaborative threat analysis
def analyze_collaboratively_old(architecture: Dict[str, Any], model: Optional[str] = None, system_prompt_1: str = None, system_prompt_2: str = None, threat_category: str = None, output_file_1: str = None, output_file_2: str = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for tampering threats using a collaborative approach.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        system_prompt_1: The system prompt for the first analyst
        system_prompt_2: The system prompt for the second analyst
        threat_category: The category of threats to identify
        output_file_1: The file path to save the first analyst's findings
        output_file_2: The file path to save the second analyst's findings
    """
    
    prompt = f"""
            System Architecture:
            {architecture}

            Identify all potential {threat_category.lower()} threats in this system.
            """
    
    threatList1 = []
    response1 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=system_prompt_1,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    threatList1.extend(extract_threats_from_response(response1, threat_category))

    # with open("output/t_text_llm1_temp0.3_gptmini_fixed_input.json", "w") as f:
    with open(output_file_1, "w") as f:
        json.dump(threatList1, f, indent=2)


    threatList2 = []
    response2 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=system_prompt_2,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )

    threatList2.extend(extract_threats_from_response(response2, threat_category))
    #with open("output/t_text_llm2_temp0.3_gptmini_fixed_input.json", "w") as f:
    with open(output_file_2, "w") as f:
        json.dump(threatList2, f, indent=2)

    # Prepare the raw findings for the Consolidator
    raw_findings = f"""
    ANALSYT 1 FINDINGS:
    {response1}

    ANALYST 2 FINDINGS:
    {response2}
    """

    # Final Step: Consolidation
    consolidation_prompt = f"""
    System Architecture: {architecture}
    
    Review and consolidate the following raw findings into a final master list:
    {raw_findings}
    """

    final_response = llmConfig.get_llm_response(
        prompt=consolidation_prompt,
        system_message=CONSOLIDATOR_SYSTEM_PROMPT,
        temperature=0.1,  # Lower temperature for precision during consolidation
        model=model
    )

    return extract_threats_from_response(final_response, threat_category)

# follows analyst -> corrector -> replicator pattern for collaborative threat analysis
def analyze_collaboratively(architecture: Dict[str, Any], model: Optional[str] = None, system_analyst_prompt: str = None, system_corrector_prompt: str = None, system_replicator_prompt: str = None, output_file_1: str = None, output_file_2: str = None, threat_category: str = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for tampering threats using a collaborative approach.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        system_analyst_prompt: The system prompt for the analyst
        system_corrector_prompt: The system prompt for the corrector
        system_replicator_prompt: The system prompt for the replicator
        output_file_1: The file path to save analyst's findings
        output_file_2: The file path to save the corrector's findings
        threat_category: The category of threats to identify
    """
    
    prompt = f"""
            System Architecture:
            {architecture}

            Identify all potential {threat_category.lower()} threats in this system.
            """
    
    threatList1 = []
    response1 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=system_analyst_prompt,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    threatList1.extend(extract_threats_from_response(response1, threat_category))

    # with open("output/tampering_raw_gpt_text_collaborative2.json", "w") as f:
    with open(output_file_1, "w") as f:
        json.dump(threatList1, f, indent=2)

    # Prepare the raw findings for the Validator LLM
    raw_findings = f"""
    THREAT FINDINGS:
    {response1}
    """

    # Validation step
    validation_prompt = f"""
    System Architecture: {architecture}
    
    Review and validate the following threat findings into a final corrected list:
    {raw_findings}
    """

    threatList2 = []
    response2 = llmConfig.get_llm_response(
        prompt=validation_prompt,
        system_message=system_corrector_prompt,
        temperature=0.1,  # Lower temperature for precision during consolidation
        model=model
    )
    threatList2.extend(extract_threats_from_response(response2, threat_category))

    # with open("output/tampering_validated_gpt_text_collaborative2.json", "w") as f:
    with open(output_file_2, "w") as f:
        json.dump(threatList2, f, indent=2)

    # Prepare the validated findings for the Replicator LLM
    validated_findings = f"""
    THREAT FINDINGS:
    {response2}
    """

    # Validation step
    replication_prompt = f"""
    System Architecture: {architecture}
    
    Review and replicate the threats when it's necessary based on the following threat findings into a final completed list with comprehensive coverage:
    {validated_findings}
    """

    final_response = llmConfig.get_llm_response(
        prompt=replication_prompt,
        system_message=system_replicator_prompt,
        temperature=0.1,  # Lower temperature for precision during consolidation
        model=model
    )
    
    return extract_threats_from_response(final_response, threat_category)

