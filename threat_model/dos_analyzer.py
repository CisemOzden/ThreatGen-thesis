"""
Denial of Service Threat Analyzer module.

This module analyzes the system architecture for denial of service threats.
Denial of Service (DoS) involves making a system or network resource unavailable.
"""

import json
from typing import Dict, Any, List, Optional
from llm import llmConfig
from llm.prompts import DOS_EXPERT_PROMPT
from llm.prompts import DOS_EXPERT_PROMPT2
from llm.prompts import DOS_ANALYST_PROMPT
from llm.prompts import CORRECTOR_SYSTEM_PROMPT
from llm.prompts import REPLICATOR_SYSTEM_PROMPT
from utils.utils import extract_threats_from_response

def analyze(architecture: Dict[str, Any], model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for denial of service threats.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        
    Returns:
        List of identified DoS threats
    """
    prompt = f"""
System Architecture:
{architecture}

Identify all potential Denial of Service threats in this system.
"""
    
    response = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=DOS_ANALYST_PROMPT,
        #temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    
    # Use the utility function to extract threats
    return extract_threats_from_response(response, "Denial of Service")

def analyze_collaboratively(architecture: Dict[str, Any], model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for denial of service threats using a collaborative approach.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        """
    
    prompt = f"""
            System Architecture:
            {architecture}

            Identify all potential Denial of Service threats in this system.
            """
    
    threatList1 = []
    response1 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=DOS_ANALYST_PROMPT,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    threatList1.extend(extract_threats_from_response(response1, "Denial of Service"))

    with open("output/dos_raw_gpt_text_collaborative_norep2.json", "w") as f:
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
        system_message=CORRECTOR_SYSTEM_PROMPT,
        temperature=0.1,  # Lower temperature for precision during consolidation
        model=model
    )
    #threatList2.extend(extract_threats_from_response(response2, "Denial of Service"))

    # with open("output/dos_validated_gpt_text_new_collaborative3.json", "w") as f:
    #     json.dump(threatList2, f, indent=2)

    # # Prepare the validated findings for the Replicator LLM
    # validated_findings = f"""
    # THREAT FINDINGS:
    # {response2}
    # """

    # # Validation step
    # replication_prompt = f"""
    # System Architecture: {architecture}
    
    # Review and replicate the threats when it's necessary based on the following threat findings into a final completed list with comprehensive coverage:
    # {validated_findings}
    # """

    # final_response = llmConfig.get_llm_response(
    #     prompt=replication_prompt,
    #     system_message=REPLICATOR_SYSTEM_PROMPT,
    #     temperature=0.1,  # Lower temperature for precision during consolidation
    #     model=model
    # )
    
    return extract_threats_from_response(response2, "Denial of Service")