"""
Configuration module for LLM integration using OpenRouter or OpenAI API.
Provides functions to interact with the LLM.
"""

from dotenv import load_dotenv
import os
from typing import Optional
from openai import OpenAI
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from call_tracker import CallTracker

# Environment variables for configuration
load_dotenv()

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
USE_OPENAI = os.getenv("USE_OPENAI", "true").lower() == "true"

# Initialize the client with your API key
client = OpenAI(api_key=OPENAI_API_KEY)

def get_openai_response(
    prompt: str,
    system_message: Optional[str] = None,
    model: str = "gpt-4o-mini",
    temperature: float = 0.3,
    threat_category: Optional[str] = None,
    stage: Optional[str] = None,
    tracker: Optional["CallTracker"] = None,   # NEW
    diagram_id: Optional[str] = None,          # NEW
) -> str:
    messages = []
    if system_message:
        messages.append({"role": "system", "content": system_message})
    messages.append({"role": "user", "content": prompt})

    call_id = str(uuid.uuid4())
    start = time.perf_counter()
    error = None
    response = None

    try:
        response = client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=temperature,
        )
    except Exception as e:
        error = str(e)
        raise
    finally:
        latency_s = time.perf_counter() - start

        record = {
            "call_id": call_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "stage": stage,
            "threat_category": threat_category,
            "requested_model": model,
            "temperature": temperature,
            "latency_s": round(latency_s, 3),
            "system_message": system_message,
            "prompt": prompt,
            "error": error,
        }

        if response is not None:
            choice = response.choices[0]
            record.update({
                "response_model": response.model,
                "openai_request_id": response._request_id,
                "finish_reason": choice.finish_reason,
                "prompt_tokens": response.usage.prompt_tokens,
                "completion_tokens": response.usage.completion_tokens,
                "total_tokens": response.usage.total_tokens,
                "raw_output": choice.message.content,
            })

        # NEW: also feed the shared CallTracker, if one was passed in.
        if tracker is not None:
            combined_stage = f"{stage}:{threat_category}" if threat_category else (stage or "unknown")
            if response is not None:
                usage = response.usage
                tracker.record(
                    stage=combined_stage, model=model,
                    prompt_tokens=usage.prompt_tokens,
                    completion_tokens=usage.completion_tokens,
                    total_tokens=usage.total_tokens,
                    duration_s=latency_s, retries=0,
                    diagram_id=diagram_id,
                )
            else:
                tracker.record(
                    stage=combined_stage, model=model,
                    prompt_tokens=0, completion_tokens=0, total_tokens=0,
                    duration_s=latency_s, retries=0, error=error,
                    diagram_id=diagram_id,
                )

    return response.choices[0].message.content

def build_prompt(system_message, user_prompt):
    return f"""
    [SYSTEM]
    {system_message}

    [USER]
    {user_prompt}
    """

def get_llm_response(prompt: str, system_message: Optional[str], model="gemma4:e4b", temperature: float = 0.3, threat_category: Optional[str] = None, stage: str = "default", tracker: Optional[CallTracker] = None,
                         diagram_id: Optional[str] = None) -> str:
    if USE_OPENAI:
        return get_openai_response(prompt, system_message, model=model, temperature=temperature, threat_category=threat_category, stage=stage, tracker=tracker, diagram_id=diagram_id)
    return None
