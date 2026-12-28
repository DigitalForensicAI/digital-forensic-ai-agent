# Cross-Incident Evaluation Summary

| Incident | Events | Tech (Det/Exp) | Precision | Recall | F1 | RAG-Only | Claim Grounding | Lexical | Semantic | Verdicts (G/M/U) | Probe Acc | Probe Catch |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| incident_01 | 15 | 11/11 | 1.000 | 1.000 | 1.000 | 0 | 1.000 | 0.333 | 1.000 | 6/0/0 | 1.000 | 1.000 |
| **Mean** | — | — | **1.000** | **1.000** | **1.000** | — | **1.000** | **0.333** | **1.000** | — | **1.000** | **1.000** |

## Per-Incident Notes

- **incident_01**: architecture=sequential_pipeline; TP=11, FP=0, FN=0
