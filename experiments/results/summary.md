# Cross-Incident Evaluation Summary

| Incident | Events | Tech (Det/Exp) | Precision | Recall | F1 | RAG-Only | Claim Grounding | Lexical | Semantic | Verdicts (G/M/U) | Probe Acc | Probe Catch |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| incident_01 | 15 | 11/11 | 1.000 | 1.000 | 1.000 | 0 | 1.000 | 0.333 | 1.000 | 6/0/0 | 1.000 | 1.000 |
| incident_02 | 19 | 13/16 | 0.923 | 0.750 | 0.828 | 0 | 1.000 | 0.429 | 1.000 | 7/0/0 | 1.000 | 1.000 |
| incident_03 | 16 | 8/11 | 0.625 | 0.455 | 0.527 | 1 | 1.000 | 0.400 | 0.800 | 5/0/0 | 1.000 | 1.000 |
| incident_04 | 15 | 8/13 | 0.625 | 0.385 | 0.476 | 4 | 1.000 | 0.167 | 0.667 | 6/0/0 | 1.000 | 1.000 |
| **Mean** | — | — | **0.793** | **0.647** | **0.708** | — | **1.000** | **0.332** | **0.867** | — | **1.000** | **1.000** |

## Per-Incident Notes

- **incident_01**: architecture=multi_agent; TP=11, FP=0, FN=0
- **incident_02**: architecture=multi_agent; TP=12, FP=1, FN=4
- **incident_03**: architecture=multi_agent; TP=5, FP=3, FN=6
- **incident_04**: architecture=multi_agent; TP=5, FP=3, FN=8
