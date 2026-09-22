"""
call_tracker.py

Shared LLM-call instrumentation for the pipeline. One CallTracker instance
per run (or per experiment config, if you want per-config logs) records
every LLM call made anywhere in the pipeline -- semantic annotation, each
STRIDE-category analyzer call, dedup, and validator Stage 1/2 -- as long as
they go through call_llm() below instead of hitting the OpenAI client
directly.

Usage pattern:
    tracker = CallTracker(config_tag="sem_on-split_on-struct_on-semval_on-rag_on")
    text = call_llm(system_prompt, user_prompt, model="gpt-4o-mini",
                     tracker=tracker, stage="semantic_annotation",
                     diagram_id="1")
    ...
    tracker.to_jsonl("logs/calls.jsonl")   # append raw per-call records
    print(tracker.summary())               # totals for this run
    print(tracker.by_stage())              # breakdown per pipeline stage
"""

import json
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional, Tuple

from openai import OpenAI

# Per-million-token prices (input, output), USD. Extend as you add models
# to your baseline comparison; used only for the cost estimate in summary().
MODEL_PRICES_PER_MTOK: Dict[str, Tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-5-mini": (0.25, 2.00),
    # add entries for whichever models you actually run, e.g.:
    # "gemini-3.1-flash-lite": (0.25, 1.50),
}


@dataclass
class CallRecord:
    stage: str                     # e.g. "semantic_annotation", "analyzer:Spoofing",
                                    # "dedupe:Tampering", "validator:stage1", "validator:stage2"
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    duration_s: float
    retries: int = 0
    error: Optional[str] = None    # set only if the call ultimately failed after retries
    diagram_id: Optional[str] = None
    section_id: Optional[str] = None
    config_tag: Optional[str] = None

    def estimated_cost_usd(self) -> float:
        in_price, out_price = MODEL_PRICES_PER_MTOK.get(self.model, (0.0, 0.0))
        return (self.prompt_tokens / 1_000_000) * in_price + \
               (self.completion_tokens / 1_000_000) * out_price


@dataclass
class CallTracker:
    config_tag: Optional[str] = None
    calls: List[CallRecord] = field(default_factory=list)

    def record(self, **kwargs) -> None:
        kwargs.setdefault("config_tag", self.config_tag)
        self.calls.append(CallRecord(**kwargs))

    def summary(self) -> Dict:
        n = len(self.calls)
        failed = [c for c in self.calls if c.error]
        return {
            "num_calls": n,
            "num_failed": len(failed),
            "total_retries": sum(c.retries for c in self.calls),
            "total_prompt_tokens": sum(c.prompt_tokens for c in self.calls),
            "total_completion_tokens": sum(c.completion_tokens for c in self.calls),
            "total_tokens": sum(c.total_tokens for c in self.calls),
            "total_duration_s": round(sum(c.duration_s for c in self.calls), 2),
            "estimated_cost_usd": round(sum(c.estimated_cost_usd() for c in self.calls), 4),
        }

    def by_stage(self) -> Dict[str, Dict]:
        out: Dict[str, Dict] = {}
        for c in self.calls:
            s = out.setdefault(c.stage, {
                "num_calls": 0, "total_tokens": 0,
                "total_duration_s": 0.0, "estimated_cost_usd": 0.0,
            })
            s["num_calls"] += 1
            s["total_tokens"] += c.total_tokens
            s["total_duration_s"] += c.duration_s
            s["estimated_cost_usd"] += c.estimated_cost_usd()
        for s in out.values():
            s["total_duration_s"] = round(s["total_duration_s"], 2)
            s["estimated_cost_usd"] = round(s["estimated_cost_usd"], 4)
        return out

    def to_jsonl(self, path: str) -> None:
        """Appends one JSON line per call -- safe to call repeatedly across
        many diagrams/configs in a sweep; the file accumulates the full log."""
        with open(path, "a") as f:
            for c in self.calls:
                f.write(json.dumps(asdict(c)) + "\n")


def call_llm(
    system_prompt: str,
    user_prompt: str,
    model: str,
    tracker: CallTracker,
    stage: str,
    client: Optional[OpenAI] = None,
    diagram_id: Optional[str] = None,
    section_id: Optional[str] = None,
    temperature: float = 1,
    max_retries: int = 4,
) -> str:
    """
    Single instrumented entry point for every LLM call in the pipeline.
    Retries with exponential backoff on transient server errors (the 503
    case from earlier) and always records the call -- success or eventual
    failure -- to `tracker`. Use this in place of calling
    `client.chat.completions.create` directly from annotate.py, the
    per-category analyzers, Deduper, or ThreatValidator, so every call
    site gets tracking and retry behavior for free instead of
    reimplementing both per file.

    client: pass in whichever OpenAI-compatible client you're already
        using (e.g. annotate.py's HF-router client with a custom
        base_url) so tracking doesn't silently change which provider the
        call actually goes to. Only constructs a plain `OpenAI()` client
        when none is given, for call sites that were using the default.
    """
    client = client or OpenAI()
    attempt = 0
    start = time.time()

    while True:
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=temperature,
            )
            duration = time.time() - start
            usage = response.usage
            tracker.record(
                stage=stage, model=model,
                prompt_tokens=usage.prompt_tokens,
                completion_tokens=usage.completion_tokens,
                total_tokens=usage.total_tokens,
                duration_s=duration, retries=attempt,
                diagram_id=diagram_id, section_id=section_id,
            )
            return response.choices[0].message.content

        except Exception as e:
            # NOTE: narrow this to the actual transient exception types for
            # your provider (e.g. openai.APIStatusError with status_code in
            # (500, 502, 503, 429)) rather than catching everything -- a
            # bare Exception here will also retry on errors that will never
            # succeed (bad request, auth failure), wasting the retry budget
            # and delaying the real error. Left broad here so you can see
            # the shape; tighten before running the real sweep.
            attempt += 1
            if attempt > max_retries:
                tracker.record(
                    stage=stage, model=model,
                    prompt_tokens=0, completion_tokens=0, total_tokens=0,
                    duration_s=time.time() - start, retries=attempt,
                    error=str(e), diagram_id=diagram_id, section_id=section_id,
                )
                raise
            time.sleep(min(2 ** attempt, 30))