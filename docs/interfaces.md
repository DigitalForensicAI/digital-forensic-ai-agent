# Phase 2 agent interfaces (draft for team review)

**Status:** Proposed by Shahal. Shikha and Nahal must review the message contract before this is treated as agreed. The skeleton does not implement the stages below yet.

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
| CorrelationAgent | case_id, events | events with correlation fields and optional RAG metadata | src/detect/detect.py or src/correlation/detect.py; confirm canonical import with Nahal |
| GraphAgent | events | graph_path, graph_text | src/graph/provenance.py |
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
