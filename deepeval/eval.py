import os
import json
from deepeval import evaluate
from deepeval.metrics import GEval
from deepeval.test_case import LLMTestCase, SingleTurnParams
from deepeval.models import AnthropicModel, GeminiModel, OllamaModel, GPTModel
from deepeval.metrics import GEval

# Anthropic
#model = AnthropicModel("claude-3-7-sonnet-latest")

# Gemini
#model = GeminiModel("gemini-2.5-flash")

# model = GPTModel(
#     model="gpt-4.1",
#     temperature=0,
#     cost_per_input_token=0.000002,
#     cost_per_output_token=0.000008
# )

# Ollama (no API key needed)
#model = OllamaModel("deepseek-r1")

# metric = GEval(
#     name="Correctness",
#     evaluation_steps=["..."],
#     model=model  # Pass your chosen model here
# )

def _serialize_threats(threats: list) -> str:
    lines = []
    for t in threats:
        anchor = ", ".join(t.get("primaryAnchor", []))
        mitigations = "; ".join(
            m.get("description", "") for m in t.get("mitigations", []) if m.get("description")
        )
        lines.append(
            f"- {t.get('name', '')} (Anchor: {anchor})\n"
            f"  Description: {t.get('description', '')}\n"
            f"  Mitigations: {mitigations or 'None'}"
        )
    return "\n".join(lines) if lines else "No threats."


def evaluate_category(label: str, ground_truth_threats: list, llm_threats: list, threshold: float = 0.5):
    expected_output = _serialize_threats(ground_truth_threats)
    actual_output = _serialize_threats(llm_threats)

    test_case = LLMTestCase(
        input=f"Identify {label} threats in the given system architecture.",
        actual_output=actual_output,
        expected_output=expected_output
    )

    correctness_metric = GEval(
        name="Correctness",
        evaluation_steps=[
            "Ignore formatting differences between actual output and expected output.",
            "Focus only on whether the factual content in the actual output matches the expected output.",
            "Extra fields in the actual output are acceptable as long as required content is present and correct.",
            "Penalize any factual contradictions or critical omissions.",
            "Penalize threats anchored to a component/flow that doesn't make sense given its description "
            "(e.g. a threat description referring to one component but anchored to a different, unrelated one).",
            "In the reason include also how many threats were correctly identified, how many were partially correct, and how many were incorrect or missing."
        ],
        evaluation_params=[
            SingleTurnParams.ACTUAL_OUTPUT,
            SingleTurnParams.EXPECTED_OUTPUT
        ],
        threshold=threshold
    )

    correctness_metric.measure(test_case)
    print(f"[{label}] Score: {correctness_metric.score}")
    print(f"[{label}] Reason: {correctness_metric.reason}")

    return correctness_metric


def evaluate_diagram(diagram_id: str, ground_truth_dir: str, llm_output_dir: str,
                      prefix: str = "ground_truth", llm_prefix: str = "pipeline_output"):
    gt_path = os.path.join(ground_truth_dir, f"{prefix}_{diagram_id}.json")
    llm_path = os.path.join(llm_output_dir, f"{llm_prefix}_{diagram_id}.json")

    with open(gt_path) as f:
        gt_categories = json.load(f)
    with open(llm_path) as f:
        llm_categories = json.load(f)

    all_categories = sorted(set(gt_categories.keys()) | set(llm_categories.keys()))

    results = {}
    for category in all_categories:
        gt_threats = gt_categories.get(category, [])
        llm_threats = llm_categories.get(category, [])
        metric = evaluate_category(f"{diagram_id} / {category}", gt_threats, llm_threats)
        results[category] = metric.score

    return results


def evaluate_all_diagrams(ground_truth_dir: str, llm_output_dir: str,
                           diagram_ids: list, prefix: str = "ground_truth",
                           llm_prefix: str = "pipeline_output"):
    all_results = {}
    for diagram_id in diagram_ids:
        all_results[diagram_id] = evaluate_diagram(
            diagram_id, ground_truth_dir, llm_output_dir, prefix, llm_prefix
        )

    print("\n=== Summary ===")
    for diagram_id, cat_scores in all_results.items():
        print(f"\n{diagram_id}:")
        for category, score in cat_scores.items():
            print(f"  {category}: {score}")

    return all_results


if __name__ == "__main__":
    # evaluate_all_diagrams(
    #     ground_truth_dir="ground_truth/",
    #     llm_output_dir="pipeline_output/",
    #     diagram_ids=["diagram_1", "diagram_2"]
    # )


    # ---- 1. Load ground truth for diagram_1, pull out the DoS category ----
    with open("ground_truth/ground_truth_diagram_1.json") as f:
        gt_diagram_1 = json.load(f)

    gt_dos_threats = gt_diagram_1.get("Denial of Service", [])

    # ---- 2. Your LLM output (pasted directly for this test) ----
    llm_dos_threats = [
        {
            "name": "Resource Exhaustion on OCPP Client",
            "category": "Denial of Service",
            "description": "An attacker could send a large number of requests to the OCPP Client (N1) from an untrusted source, causing it to exhaust its CPU and RAM resources, leading to a denial of service for legitimate users.",
            "primaryAnchor": ["N1 [OCPP Client]"],
            "riskLevel": {"likelihood": "high", "impact": "high"},
            "mitigations": [
                {"name": "Rate Limiting", "description": "Implement rate limiting on incoming requests to the OCPP Client to prevent resource exhaustion.", "type": "preventative"}
            ]
        },
        {
            "name": "Network Congestion on Control Loop",
            "category": "Denial of Service",
            "description": "An attacker could flood the control loop communication (F1) between the Server ISO15118 (N2) and Client ISO15118 (N3) with excessive traffic, causing delays or failures in control commands.",
            "primaryAnchor": ["F1 [Control loop]"],
            "riskLevel": {"likelihood": "medium", "impact": "high"},
            "mitigations": [
                {"name": "Traffic Monitoring", "description": "Implement monitoring and alerting for unusual traffic patterns on the control loop to detect and mitigate congestion attacks.", "type": "detective"}
            ]
        },
        {
            "name": "Denial of Service via API Flooding",
            "category": "Denial of Service",
            "description": "An attacker could send a high volume of requests to the API (N5) from the Mobile App (N7), overwhelming the service and making it unavailable to legitimate users.",
            "primaryAnchor": ["N5 [API]"],
            "riskLevel": {"likelihood": "high", "impact": "high"},
            "mitigations": [
                {"name": "API Gateway with Throttling", "description": "Use an API gateway that implements throttling and rate limiting to control the number of requests to the API.", "type": "preventative"}
            ]
        },
        {
            "name": "RFID Reader Overload",
            "category": "Denial of Service",
            "description": "An attacker could continuously send fake RFID signals to the RFID reader (N9), causing it to become overloaded and unable to process legitimate scans.",
            "primaryAnchor": ["N9 [RFID]"],
            "riskLevel": {"likelihood": "medium", "impact": "medium"},
            "mitigations": [
                {"name": "Signal Filtering", "description": "Implement signal filtering techniques to distinguish between legitimate and malicious RFID signals.", "type": "preventative"}
            ]
        },
        {
            "name": "Denial of Service via Remote Start Requests",
            "category": "Denial of Service",
            "description": "An attacker could exploit the remote start feature (F3) by sending numerous requests from the Mobile App (N7) to the API (N5), leading to service unavailability.",
            "primaryAnchor": ["F3 [Remote start]"],
            "riskLevel": {"likelihood": "high", "impact": "high"},
            "mitigations": [
                {"name": "Request Validation", "description": "Implement strict validation and authentication for remote start requests to prevent abuse.", "type": "preventative"}
            ]
        }
    ]

    # ---- 3. Serialize both sides into text ----
    expected_output = _serialize_threats(gt_dos_threats)
    actual_output = _serialize_threats(llm_dos_threats)

    # ---- 4. Build the test case ----
    test_case = LLMTestCase(
        input="Identify Denial of Service threats in the given system architecture.",
        actual_output=actual_output,
        expected_output=expected_output
    )

    model = "gpt-4o-mini"  # Replace with your chosen model
    
    # ---- 5. Define the GEval metric ----
    correctness_metric = GEval(
        name="Correctness",
        evaluation_steps=[
            "Ignore formatting differences between actual output and expected output.",
            "Focus only on whether the factual content in the actual output matches the expected output.",
            "Extra fields in the actual output are acceptable as long as required content is present and correct.",
            "Penalize any factual contradictions or critical omissions.",
            "Penalize threats anchored to a component/flow that doesn't make sense given its description "
            "(e.g. a threat description referring to one component but anchored to a different, unrelated one)."
        ],
        evaluation_params=[
            SingleTurnParams.ACTUAL_OUTPUT,
            SingleTurnParams.EXPECTED_OUTPUT
        ],
        threshold=0.5,
        model=model  # Use the same model for evaluation
    )

    # ---- 6. Run the evaluation ----
    evaluate(test_cases=[test_case], metrics=[correctness_metric])

    # ---- 7. Access score and reason directly ----
    correctness_metric.measure(test_case)
    print("Score:", correctness_metric.score)
    print("Reason:", correctness_metric.reason)