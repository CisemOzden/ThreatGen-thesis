"""
Tampering Threat Analyzer module.

This module analyzes the system architecture for tampering threats.
Tampering involves the malicious modification of data or code.
"""

from typing import Dict, Any, List, Optional
from llm import llmConfig
from llm.prompts import TAMPERING_EXPERT_PROMPT
from llm.prompts import TAMPERING_ANALYST_PROMPT
from llm.prompts import TAMPERING_ANALYST_PROMPT_3
from llm.prompts import TAMPERING_CORRECTOR_SYSTEM_PROMPT
from llm.prompts import TAMPERING_REPLICATOR_SYSTEM_PROMPT
from llm.prompts.stride.dos_expert import REPLICATOR_SYSTEM_PROMPT
from utils.utils import extract_threats_from_response
import json

CONSOLIDATOR_SYSTEM_PROMPT = """
You are a Lead Security Architect. You have been given two sets of potential TAMPERING threats identified by different analysts for the same architecture.

### YOUR TASKS:
1. DEDUPLICATE: If both analysts identified the same threat (e.g., tampering with F13), merge them into a single, high-quality entry.
2. REFINE: Choose the most specific description and the most technically accurate mitigation.
3. RESOLVE CONFLICTS: If analysts disagree on Risk Level, use your expertise to set the final Likelihood/Impact based on the architecture.
4. VALIDATE: Ensure all IDs (N#, F#, B#) match the architecture exactly. Remove any hallucinations.

### OUTPUT:
Return ONLY a final JSON array of unique, high-quality threat objects.
"""

def analyze(architecture: Dict[str, Any], model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for tampering threats.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        
    Returns:
        List of identified tampering threats
    """
    prompt = f"""
System Architecture:
{architecture}

Identify all potential tampering threats in this system.
"""
    
    response = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=TAMPERING_ANALYST_PROMPT,
        #temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    
    # Use the utility function to extract threats
    return extract_threats_from_response(response, "Tampering")

# follows 2 analysts -> consolidator pattern for collaborative threat analysis
def analyze_collaboratively_old(architecture: Dict[str, Any], model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for tampering threats using a collaborative approach.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        """
    
    prompt = f"""
            System Architecture:
            {architecture}

            Identify all potential tampering threats in this system.
            """
    
    threatList1 = []
    response1 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=TAMPERING_ANALYST_PROMPT_3,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    threatList1.extend(extract_threats_from_response(response1, "Tampering"))

    with open("output/t_text_llm1_temp0.3_gptmini_fixed_input.json", "w") as f:
        json.dump(threatList1, f, indent=2)


    threatList2 = []
    response2 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=TAMPERING_ANALYST_PROMPT,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )

    threatList2.extend(extract_threats_from_response(response2, "Tampering"))
    with open("output/t_text_llm2_temp0.3_gptmini_fixed_input.json", "w") as f:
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

    return extract_threats_from_response(final_response, "Tampering")

# follows analyst -> corrector -> replicator pattern for collaborative threat analysis
def analyze_collaboratively(architecture: Dict[str, Any], model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for tampering threats using a collaborative approach.
    
    Args:
        architecture: Dictionary containing the system architecture
        model: Optional model name to use for the LLM
        """
    
    prompt = f"""
            System Architecture:
            {architecture}

            Identify all potential Tampering threats in this system.
            """
    
    threatList1 = []
    response1 = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=TAMPERING_ANALYST_PROMPT,
        temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    threatList1.extend(extract_threats_from_response(response1, "Tampering"))

    with open("output/tampering_raw_gpt_text_collaborative2.json", "w") as f:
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
        system_message=TAMPERING_CORRECTOR_SYSTEM_PROMPT,
        temperature=0.1,  # Lower temperature for precision during consolidation
        model=model
    )
    threatList2.extend(extract_threats_from_response(response2, "Tampering"))

    with open("output/tampering_validated_gpt_text_collaborative2.json", "w") as f:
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
        system_message=TAMPERING_REPLICATOR_SYSTEM_PROMPT,
        temperature=0.1,  # Lower temperature for precision during consolidation
        model=model
    )
    
    return extract_threats_from_response(final_response, "Tampering")
