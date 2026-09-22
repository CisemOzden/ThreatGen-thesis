import json

from annotate import annotate_nodes
from deduper import Deduper
from main import normalize_threat_refs
from normalize_merged import normalize_threats, normalize_threats_file
from parser import ThreatDragonParser
from threat_model import stride_analyzer
from threat_validator_mix_v3 import EmbeddingCorpusIndex, ThreatValidator, TokenTracker, make_openai_call_fn, prune_invalid_deceived_components, retrieve_threats_from_json, save_validated_output
import time

def run_pipeline(input_json_path: str, diagram_index: int, model: str = "gpt-4o-mini"):
    start_time = time.time()
    # 1. Parse
    parser = ThreatDragonParser(input_json_path)
    parser.load()
    parser.save_ground_truth_threats("ground_truth/auth/")
    parser.parse()

    num_diagrams = len(parser.diagrams)
    print(f"Found {num_diagrams} diagram(s) in the input file.")

    model = "gpt-4o-mini"  # or "gpt-4o" for more expensive but potentially better results
    model_validator = "gpt-5-mini"

    capec_index = EmbeddingCorpusIndex.from_json("corpus/capec.json")
    cwe_index = EmbeddingCorpusIndex.from_json("corpus/cwe.json")

    llm_call_fn = make_openai_call_fn(model=model_validator)
    tracker = TokenTracker()

    # num_diagrams = 1  # Limit to the first diagram for testing purposes
    for d_index in range(num_diagrams):
        diagram_number = d_index + 1
        flow_endpoints = parser.get_flow_endpoints(diagram_index)

        print(f"\n--- Analyzing diagram {diagram_number} ---")

        print("Semantics generation (annotation)...")
        # 2. Semantics generation (annotation)
        raw_annotations = annotate_nodes(parser, diagram_index=d_index, model="gpt-4o-mini")
        annotations = {**raw_annotations.get("nodes", {}), **raw_annotations.get("flows", {})}
        print(annotations)
        #annotations = load_annotations(f"input_jsons/annotations/auth/annotations_d{diagram_number}.json")

        print("Analyzing threats with Splitter...")
        # 3. Analyze the threats with Splitter
        threats = stride_analyzer.analyze_threats_split(parser, diagram_index=d_index, model="gpt-4o-mini", annotations=annotations)

        # normalize entity references in the threats

        node_registry = parser.get_node_registry(diagram_index=d_index)
        flow_registry = parser.get_flow_registry(diagram_index=d_index)
        registry = {**node_registry, **flow_registry}
        threats = normalize_threat_refs(threats, registry)

        # Safety net: force diagramID to the actual diagram number rather than
        # trusting the model to always infer it correctly from the "=== DIAGRAM N ==="
        # label in the input text.

        for threat in threats:
            threat["diagramID"] = str(diagram_number)

        output_path = f"output/auth/threats_final_d{diagram_number}_temp.json"
        with open(output_path, "w") as f:
            json.dump(threats, f, indent=2)

        print(f"Analyzed {len(threats)} threats in diagram {diagram_number}.")

        print("Deduplicating threats...")

        # input_path = f"output/auth/all_threats_d{diagram_number}_test_temp.json"
        # with open(input_path, "r") as f:
        #     threats = json.load(f)

        # Spoofing only structural check for deceivedComponent
        threats = prune_invalid_deceived_components(threats, annotations, flow_endpoints)

        print(f"Pruned to {len(threats)} threats in diagram {diagram_number} after removing invalid deceivedComponent references.")
        
        # 4. Dedupe (per category)

        deduper = Deduper(model=model)
        deduped_threats = deduper.dedupe_all_categories(threats)

        print(f"Deduplicated to {len(deduped_threats)} threats in diagram {diagram_number}.")
        
        print("Normalizing threats...")

        # Normalize to unified schema, sequential ids
        normalized_threats = normalize_threats(deduped_threats)  # in-memory version of normalize_threats_file's logic

        output_path_2 = f"output/auth/threats_final_d{diagram_number}_temp_2.json"
        with open(output_path_2, "w") as f:
            json.dump(normalized_threats, f, indent=2)


        # input_path_2 = f"output/fw_update/all_threats_d{diagram_number}_test_temp_2.json"
        # with open(input_path_2, "r") as f:
        #     normalized_threats = json.load(f)

        threatEntities = retrieve_threats_from_json(normalized_threats)

        print("Validating threats...")
        # # 5. Validate (two-stage, structural gate + Stage 1 + Stage 2)
        validator = ThreatValidator(capec_index, cwe_index, llm_call_fn, tracker=tracker, annotations=annotations, flow_endpoints=flow_endpoints)
        results = validator.validate_all(threatEntities)

        print(f"Validated {len(results)} threats in diagram {diagram_number}.")
        print("Saving validated output...")
        # # 6. Save validated output
        save_validated_output(
            threatEntities, results,
            final_output_path=f"output/auth/threats_final_d{diagram_number}.json",
            audit_output_path=f"output/auth/threats_final_d{diagram_number}_audit.json",
            )

    end_time = time.time()
    print(f"Total execution time: {end_time - start_time:.2f} seconds")

if __name__ == "__main__":
    run_pipeline("input_jsons/auth.json", diagram_index=0)