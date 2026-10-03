# LLM Threat Modeling Pipeline

## Running the pipeline

```bash
python run_pipeline.py \
    --input input_jsons/auth.json \
    --dataset auth \
    --experiment default
```

**Required arguments:**
- `--input` — path to the Threat Dragon JSON file to analyze.
- `--dataset` — short name used to derive default `ground_truth/{dataset}/` and `output/experiments/{dataset}/` directories.

**Optional arguments:**
- `--experiment` — label used in output filenames (default: `default`).
- `--model` — model for threat analysis and deduplication (default: `gpt-4o-mini`).
- `--model-validator` — model for semantic generation and validation (default: `gpt-5-mini`).
- `--ground-truth-dir`, `--output-dir` — override the default directories.

**Ablation switches** (all default to `True`; use `--no-<flag>` to disable, e.g. `--no-dfd-splitting`):
- `--semantic-analyzer` — feed semantic annotations to the Threat Analyzer.
- `--dfd-splitting` — split the diagram into sections before analysis.
- `--structural-validation` — structural branch of deterministic validation.
- `--semantic-validation` — semantic branch of deterministic validation (also prunes invalid `deceivedComponent` references pre-dedup).
- `--rag-validation` — RAG-based validation stage.

## Output files

All written under `{output_dir}` (default `output/experiments/{dataset}/`), per diagram `N`:

| File | Stage | Contents |
|---|---|---|
| `ground_truth/{dataset}/ground_truth_diagram_N.json` | Parser | Ground-truth threats extracted from the input file, grouped by STRIDE category |
| `annotations_dN.json` | Semantic Generator | Cached node/flow semantic annotations (`role`, `interaction_mode`, `confidence`, `flow_kind`, `description`); reused on reruns if present |
| `threats_{experiment}_dN_temp.json` | Per-Category Analyzer | Raw generated threats, pre-dedup, pre-validation |
| `threats_{experiment}_dN_temp2.json` | Deduper | Deduplicated threats, normalized to the unified output schema |
| `threats_{experiment}_final_dN.json` | Validator | **Final** validated threat list — this is the file to feed into `merge_threats_into_threatdragon.py` |
| `threats_{experiment}_final_dN_audit.json` | Validator | Audit trail: validation verdicts, reasons, matched CAPEC/CWE references, mitigation changes |
| `timings_{experiment}.json` | — | Per-diagram and total execution time |
| `calls_{experiment}.jsonl` | — | Per-call LLM log (used for the cost/call-count tables) |

## Merging generated threats back into Threat Dragon

`merge_threats_into_threatdragon.py` takes a final threat list (`threats_{experiment}_final_dN.json`) and writes it into the matching diagram of the original Threat Dragon file, so the result can be reopened in the Threat Dragon UI.

```bash
python merge_threats_into_threatdragon.py \
    --pipeline-threats output/experiments/auth/threats_default_final_d1.json \
    --threat-dragon-in input_jsons/auth.json \
    --threat-dragon-out input_jsons/auth_enriched.json
```

- `--pipeline-threats` must be a **JSON array** of threat objects in the pipeline's final output format.
- `--threat-dragon-in` is the original (unmodified) Threat Dragon file — `diagramID` in the pipeline threats is matched to `detail.diagrams[diagramID - 1]`.
- `--threat-dragon-out` is where the enriched file is written; the input file is never modified in place.

The script reconstructs the same `N#`/`F#` id scheme the Parser uses, resolves each threat's target(s) (`spoofedIdentity` for Spoofing, `target` otherwise) back to the corresponding Threat Dragon cell(s), strips any parser-internal `(N#)`-style references from the threat text, computes severity from the impact/likelihood matrix, and appends a Threat Dragon-format threat entry to each resolved cell. It prints a warning (and skips, rather than failing) for any threat whose target can't be resolved. Running it twice on the same output file will duplicate entries — always merge into a fresh copy of the original. To fully enrich a Threat Dragon file for each diagram, separate run is needed for each diagram.
