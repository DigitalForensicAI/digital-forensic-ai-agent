# Phase 2 agent interfaces (draft for team review)

**Status:** Proposed by Shahal. Shikha and Nahal must review the message contract before this is treated as agreed. The five agent wrappers and coordinator now implement this draft; team approval is still pending.

## Shared message

Every stage implements `Agent.run(state: AgentState) -> AgentState`, where
`AgentState` is a Python dictionary containing JSON-compatible data. For
a collected or correlated case, keep the existing top-level schema:

```json
{
  "case_id": "incident_01",
  "events": []
}
```

An input path may be supplied as `input_path` before collection. Only the
collector may create a new artifact identifier. Preserve existing artifact
IDs and the event fields (including raw evidence, timestamps, MITRE
technique IDs/names and any retrieval metadata). Do not discard state keys
belonging to other stages. Each agent returns the complete state, not just
its stage-specific output. The coordinator passes that result to the next
agent; it does not merge results or deep-copy state. If an agent fails, the
coordinator stops the chain and raises an error naming the failed agent.

## Proposed hand-offs

| Agent | Reads | Writes | Existing implementation to wrap |
| --- | --- | --- | --- |
| CollectorAgent | case_id, input_path (or existing events) | case_id, events | src/collector/parse.py, canonical schema, timeline |
| CorrelationAgent | case_id, events | events with correlation fields and optional RAG metadata | src/detect/detect.py (the module used by the existing RAG and correlation tests) |
| GraphAgent | events | graph_path, graph_text, graph_node_count, graph_edge_count | src/graph/provenance.py |
| HypothesisAgent | events, graph_text if needed | hypothesis, claims | src/hypothesis_agent.py and the adapters in main.py |
| VerificationAgent | events, hypothesis, claims | verification, verified | src/verifier.py, src/ai/verify_semantic.py and existing report adapter |

Keep NetworkX graph objects, retrievers, and model objects outside the
shared message. Pass those objects through agent constructors when
necessary; put JSON-compatible results or output path strings in state.

## Compatibility and offline options

Start with the exact Review 2 hypothesis and verifier paths used by main.py
so the validated incident can be compared against the existing output.
Enable retrieval and semantic verification explicitly after compatibility
is checked, retaining the retrieval source, confidence and verification
mode/availability details. The semantic verifier consumes a reconstruction
with stages while the current Review 2 verifier consumes claims; agree on
the output adapter with Shikha before implementation. Reports should retain
the existing output contract.

Both the uploaded `src/ai/embed_provider.py` and
`src/rag/technique_index.py` currently specify `nomic-embed-text` as the
default local embedding model. Propose keeping this common model, using
local Ollama only. No cloud APIs.

## Decisions requiring team confirmation

- Agree on the field names and stage input/output table.
- Nahal: confirm the correlation module and parameter used to enable RAG.
- Shikha: confirm the semantic verifier mode and mapping of verification
  statuses into Review 2 report verdicts.
- Confirm the shared local embedding model.


## Running the implemented multi-agent pipeline

From the repository root, with the existing requirements installed:

```bash
python multi_agent_main.py --input data/samples/incident_01.csv
```

This keeps the original main.py unchanged. The default uses rule-based
correlation and Review 2 legacy verification. Results go to
`output/multi_agent/`: the graph, correlations, hypothesis, verification,
verified reconstruction, Markdown/DOCX/PDF report, report JSON, hand-off
log and run status.

To repeat the validated case from already-correlated evidence:

```bash
python multi_agent_main.py --input data/samples/correlations_incident_01.json --output-dir output/multi_agent_replay
```

Optional local retrieval (use CSV or canonical JSON; rule matches still win):

```bash
python multi_agent_main.py --input data/samples/incident_01.csv --rag --rag-backend tfidf --output-dir output/multi_agent_rag
```

Optional semantic verification with Ollama and nomic-embed-text:

```bash
ollama pull nomic-embed-text
python multi_agent_main.py --input data/samples/incident_01.csv --rag --rag-backend hybrid --verification-mode semantic --output-dir output/multi_agent_semantic
```

Use `--verification-mode legacy|lexical|semantic|hybrid`. The legacy
mode is the original verifier; lexical is the Phase 2 verifier without
embeddings. A failed embedding call triggers a complete Phase 2 lexical
re-check; the requested and effective modes and semantic availability are
recorded in the verification output and run status. Retrieval-backed
assignments remain suggestions, not proven malicious activity.

The coordinator saves an ordered `handoff_log.json` with agent names,
success/failure, event counts, next agent, UTC start times and durations.
No raw evidence is copied into the hand-off log. `run_status.json`
distinguishes completed and failed runs. Use different output directories
for different cases or configurations so prior reports are not confused
with the current run. Do not commit generated reports or raw evidence.

Run the agent tests:

```bash
python -m unittest discover -s tests -p "test*agent*.py" -v
python -m unittest discover -s tests -p "test_multi_agent_pipeline.py" -v
```
