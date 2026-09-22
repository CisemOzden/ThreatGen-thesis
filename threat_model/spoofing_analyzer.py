"""
Spoofing Threat Analyzer module.

This module analyzes the system architecture for spoofing threats.
Spoofing is when an attacker pretends to be someone or something else
to gain unauthorized access.
"""

from typing import Dict, Any, List, Optional
from llm import llmConfig
from llm.prompts import SPOOFING_EXPERT_PROMPT1
from llm.prompts import SPOOFING_EXPERT_PROMPT2
from llm.prompts import SPOOFING_ANALYST_PROMPT
from utils.utils import extract_threats_from_response

def analyze(architecture: str, model: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Analyze the system architecture for spoofing threats.
    
    Args:
        architecture: Text containing the system architecture
        model: Optional model name to use for the LLM
        
    Returns:
        List of identified spoofing threats
    """
    # Prepare the prompt for the LLM
    prompt = f"""
System Architecture:
{architecture}

Identify all potential spoofing threats in this system.
"""
    
    print("analyzer is about to analyze...")
    response = llmConfig.get_llm_response(
        prompt=prompt,
        system_message=SPOOFING_ANALYST_PROMPT,
        #temperature=0.3,  # Slightly higher temperature for more variety in threats
        model=model
    )
    
    # Use the utility function to extract threats
    return extract_threats_from_response(response, "Spoofing")
