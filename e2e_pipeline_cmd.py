import json
import argparse
import time

from annotate import annotate_nodes
from call_tracker import CallTracker
from deduper import Deduper
from dfd_splitter import DFDSplitter
from main import normalize_threat_refs
from normalize_merged import normalize_threats, normalize_threats_file
from parser import ThreatDragonParser
from threat_model import stride_analyzer
from threat_validator_mix_v3 import (
    EmbeddingCorpusIndex, ThreatValidator, TokenTracker,
    make_openai_call_fn, prune_invalid_deceived_components,
    retrieve_threats_from_json, save_validated_output
)


def run_pipeline(
    input_json_path: str,
    dataset: str,
    experiment: str = "default",
    model: str = "gpt-4o-mini",
    model_validator: str = "gpt-5-mini",
    ground_truth_dir: str = None,
    output_dir: str = None,
    # --- ablation switches ---
    use_semantic_analyzer: bool = True,   # semantic enrichment fed to the Threat Analyzer
    use_dfd_splitting: bool = True,       # split diagram into sections vs. analyze whole diagram
    use_structural_validation: bool = True,   # structural branch of deterministic validation
    use_semantic_validation: bool = True,     # semantic branch of deterministic validation
    use_rag_validation: bool = True,          # RAG-based validation stage
):
    start_time = time.time()

    ground_truth_dir = ground_truth_dir or f"ground_truth/{dataset}/"
    output_dir = output_dir or f"output/experiments/{dataset}"

    # 1. Parse
    parser = ThreatDragonParser(input_json_path)
    parser.load()
    parser.save_ground_truth_threats(ground_truth_dir)
    parser.parse()

    num_diagrams = len(parser.diagrams)
    print(f"Found {num_diagrams} diagram(s) in the input file.")

    # Only build the RAG corpus indices if a validation branch that uses RAG is
    # actually enabled — skips a load you don't need when use_rag_validation=False.
    capec_index = EmbeddingCorpusIndex.from_json("corpus/capec.json") if use_rag_validation else None
    cwe_index = EmbeddingCorpusIndex.from_json("corpus/cwe.json") if use_rag_validation else None

    #tracker = TokenTracker()

    config_tag = (
        f"model={model}"
        f"_semAnalyzer={use_semantic_analyzer}"
        f"_dfdSplit={use_dfd_splitting}"
        f"_structVal={use_structural_validation}"
        f"_semVal={use_semantic_validation}"
        f"_rag={use_rag_validation}"
    )
    call_tracker = CallTracker(config_tag=config_tag)

    diagram_timings = {}

    #llm_call_fn = make_openai_call_fn(model=model_validator)


    num_diagrams = 1 #to test only first diagram
    for d_index in range(num_diagrams):
        diagram_number = d_index + 1
        diagram_start_time = time.time()
        llm_call_fn = make_openai_call_fn(model=model_validator, tracker=call_tracker, diagram_id=str(diagram_number))

        flow_endpoints = parser.get_flow_endpoints(diagram_index=d_index)

        print(f"\n--- Analyzing diagram {diagram_number} ---")
        arch_json = parser.prepareDFDJSONInput(diagram_index=d_index)
        #print(arch_json)

        # 2. Semantics generation (annotation)
        annotations_cache_path = f"{output_dir}/annotations_d{diagram_number}.json"

        if use_semantic_analyzer or use_semantic_validation:
            try:
                with open(annotations_cache_path, "r") as f:
                    raw_annotations = json.load(f)
                print(f"Loaded cached annotations from {annotations_cache_path}")
            except FileNotFoundError:
                print("Semantics generation (annotation)...")
                raw_annotations = annotate_nodes(parser, arch_json, diagram_index=d_index, model=model_validator, tracker=call_tracker)
                with open(annotations_cache_path, "w") as f:
                    json.dump(raw_annotations, f, indent=2)
                print(f"Saved annotations to {annotations_cache_path}")

            annotations = raw_annotations
            flat_annotations = {**raw_annotations.get("nodes", {}), **raw_annotations.get("flows", {})}
            print(annotations)
        else:
            print("Semantics generation skipped (use_semantic_analyzer=False).")
            annotations = {}
            flat_annotations = {}

        print("Analyzing threats with Splitter...")
        # 3. Analyze the threats with Splitter
        # Split the diagram into sections
        if use_dfd_splitting:
            splitter = DFDSplitter()
            sections = splitter.split_diagram(arch_json, diagram_index=d_index)
        else:
            # NOTE: confirm this matches the shape DFDSplitter.split_diagram()
            # actually returns (e.g. does each section need an id/label field
            # the analyzer or downstream code reads?). Wrapping arch_json as a
            # single section assumes analyze_threats_section() only needs the
            # same keys a split section would have.
            sections = [arch_json]

        splitter = DFDSplitter()
        sections = splitter.split_diagram(arch_json, diagram_index=d_index, use_splitting=use_dfd_splitting)

        all_threats = []

        for section in sections:
            if use_semantic_analyzer:
                annotations_for_section = annotations
            else:
                annotations_for_section = None
            print(section)
            section_threats = stride_analyzer.analyze_threats_section(section=section, model=model, annotations=annotations_for_section, tracker=call_tracker, diagram_id=str(diagram_number))
            all_threats.extend(section_threats)
        exit(0)


        json_output_path = f"{output_dir}/threats_{experiment}_d{diagram_number}_temp.json"
        with open(json_output_path, "w") as f:
            json.dump(all_threats, f, indent=2)

        # input_path = f"{output_dir}/gemini_threats_raw_d{diagram_number}_temp.json"
        # with open(input_path, "r") as f:
        #     all_threats = json.load(f)

        # analyze_threats assigns id='threat-1', 'threat-2'... *within* each call,
        # so IDs collide across sections. Reassign globally; sourceSection above
        # still tells you which section each threat came from either way.
        for i, threat in enumerate(all_threats):
            threat['id'] = f"threat-{i+1}"
    
        # normalize entity references in the threats
        node_registry = parser.get_node_registry(diagram_index=d_index)
        flow_registry = parser.get_flow_registry(diagram_index=d_index)
        registry = {**node_registry, **flow_registry}
        threats = normalize_threat_refs(all_threats, registry)

        # Safety net: force diagramID to the actual diagram number rather than
        # trusting the model to always infer it correctly from the
        # "=== DIAGRAM N ===" label in the input text.
        for threat in threats:
            threat["diagramID"] = str(diagram_number)

        output_path = f"{output_dir}/threats_{experiment}_d{diagram_number}_temp.json"
        with open(output_path, "w") as f:
            json.dump(threats, f, indent=2)
        # input_path = f"{output_dir}/threats_det_off_d{diagram_number}_temp.json"
        # with open(input_path, "r") as f:
        #     threats = json.load(f)

        print(f"Analyzed {len(threats)} threats in diagram {diagram_number}.")

        print("Deduplicating threats...")

        # Spoofing only structural check for deceivedComponent.
        # NOTE: this consumes `annotations` too, separately from the analyzer
        # and the Validator. If use_semantic_analyzer=False this runs with an
        # empty annotations dict — confirm prune_invalid_deceived_components
        # degrades sensibly on that (e.g. skips what it can't check) rather
        # than silently mis-pruning. If this is the *same* structural check as
        # the Validator's structural branch, consider gating it with
        # use_structural_validation instead of always running it.

        if use_semantic_validation:
            threats = prune_invalid_deceived_components(threats, flat_annotations, flow_endpoints)

        print(f"Pruned to {len(threats)} threats in diagram {diagram_number} after removing invalid deceivedComponent references.")

        # 4. Dedupe (per category)
        deduper = Deduper(model=model, tracker=call_tracker, diagram_id=str(diagram_number))
        deduped_threats = deduper.dedupe_all_categories(threats)

        print(f"Deduplicated to {len(deduped_threats)} threats in diagram {diagram_number}.")

        print("Normalizing threats...")
        # Normalize to unified schema, sequential ids
        normalized_threats = normalize_threats(deduped_threats)

        output_path_2 = f"{output_dir}/threats_{experiment}_d{diagram_number}_temp2.json"
        with open(output_path_2, "w") as f:
            json.dump(normalized_threats, f, indent=2)

        #input_path = f"{output_dir}/threats_{experiment}_d{diagram_number}_temp2.json"
        # input_path = f"{output_dir}/threats_rag_on_d{diagram_number}_temp2.json"
        # with open(input_path, "r") as f:
        #     normalized_threats = json.load(f)

        threatEntities = retrieve_threats_from_json(normalized_threats)

        print("Validating threats...")
        # 5. Validate (structural branch / semantic branch / RAG stage — each
        # independently switchable). ThreatValidator itself needs to accept
        # and branch on these three flags internally; see note below.
        validator = ThreatValidator(
            capec_index, cwe_index, llm_call_fn,
            tracker=call_tracker, annotations=flat_annotations, flow_endpoints=flow_endpoints,
            use_structural_validation=use_structural_validation,
            use_semantic_validation=use_semantic_validation,
            use_rag_validation=use_rag_validation,
        )
        results = validator.validate_all(threatEntities)

        print(f"Validated {len(results)} threats in diagram {diagram_number}.")
        print("Saving validated output...")

        # 6. Save validated output
        save_validated_output(
            threatEntities, results,
            final_output_path=f"{output_dir}/threats_{experiment}_final_d{diagram_number}.json",
            audit_output_path=f"{output_dir}/threats_{experiment}_final_d{diagram_number}_audit.json",
        )

        diagram_elapsed = time.time() - diagram_start_time
        diagram_timings[diagram_number] = diagram_elapsed
        print(f"Diagram {diagram_number} execution time: {diagram_elapsed:.2f} seconds")

        timings_path = f"{output_dir}/timings_{experiment}.json"
        with open(timings_path, "w") as f:
            json.dump(diagram_timings, f, indent=2)


    end_time = time.time()
    total_elapsed = end_time - start_time
    diagram_timings["total"] = total_elapsed
    with open(f"{output_dir}/timings_{experiment}.json", "w") as f:
        json.dump(diagram_timings, f, indent=2)
    print(f"Total execution time: {total_elapsed:.2f} seconds")
    print(f"Per-diagram timings: {diagram_timings}")

    call_tracker.to_jsonl(f"{output_dir}/calls_{experiment}.jsonl")
    print(f"LLM call summary: {call_tracker.summary()}")
    print(f"By stage: {call_tracker.by_stage()}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True,
                         help="e.g. input_jsons/auth.json")
    parser.add_argument("--dataset", required=True,
                         help="Short name used to derive default ground_truth/output dirs, e.g. 'auth'")
    parser.add_argument("--experiment", default="default",
                    help="Experiment name used in output filenames")
    parser.add_argument("--diagram-index", type=int, default=0)
    parser.add_argument("--model", default="gpt-4o-mini")
    parser.add_argument("--model-validator", default="gpt-5-mini")
    parser.add_argument("--ground-truth-dir", default=None,
                         help="Overrides the ground_truth/{dataset}/ default")
    parser.add_argument("--output-dir", default=None,
                         help="Overrides the output/{dataset} default")
 
    # --- ablation switches (default: everything on, i.e. full pipeline) ---
    parser.add_argument("--semantic-analyzer", dest="use_semantic_analyzer",
                         action=argparse.BooleanOptionalAction, default=True,
                         help="Feed semantic annotations to the Threat Analyzer")
    parser.add_argument("--dfd-splitting", dest="use_dfd_splitting",
                         action=argparse.BooleanOptionalAction, default=True,
                         help="Split diagram into sections before analysis")
    parser.add_argument("--structural-validation", dest="use_structural_validation",
                         action=argparse.BooleanOptionalAction, default=True,
                         help="Run the structural branch of deterministic validation")
    parser.add_argument("--semantic-validation", dest="use_semantic_validation",
                         action=argparse.BooleanOptionalAction, default=True,
                         help="Run the semantic branch of deterministic validation")
    parser.add_argument("--rag-validation", dest="use_rag_validation",
                         action=argparse.BooleanOptionalAction, default=True,
                         help="Run RAG-based validation")
 
    args = parser.parse_args()
 
    run_pipeline(
        input_json_path=args.input,
        dataset=args.dataset,
        experiment=args.experiment,
        model=args.model,
        model_validator=args.model_validator,
        ground_truth_dir=args.ground_truth_dir,
        output_dir=args.output_dir,
        use_semantic_analyzer=args.use_semantic_analyzer,
        use_dfd_splitting=args.use_dfd_splitting,
        use_structural_validation=args.use_structural_validation,
        use_semantic_validation=args.use_semantic_validation,
        use_rag_validation=args.use_rag_validation,
    )


if __name__ == "__main__":
    main()