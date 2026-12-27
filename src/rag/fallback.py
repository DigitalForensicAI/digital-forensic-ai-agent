"""
fallback.py

The retrieval-augmented path of the correlation stage. The correlation engine
(src/detect/detect.py) calls apply_retrieval_fallback() for every event when
retrieval is switched on (--rag); it is never used otherwise, so the default
correlation output is unchanged.

Behaviour, per event:

  * A fixed rule matched     -> rules win. The event is tagged
                                technique_source="rule"; retrieval is not run.
  * No fixed rule matched    -> retrieval runs and its top-k candidates are
                                attached under "retrieval" for audit.
      - top-1 score >= threshold -> the technique is ASSIGNED: technique_id,
                                technique_name and tactic are set,
                                suspicious=True, technique_source="retrieval",
                                and a mitre entry with source="retrieval".
                                Confidence is capped below rule confidence.
      - otherwise            -> nothing is assigned (technique_source="").

Why a threshold, and why a high one: retrieval always returns a nearest
technique, even for notepad.exe. Its score says how close the event text is to
a technique description, not whether the event is malicious. The defaults were
set above the highest score any benign probe event reached
(data/samples/rag_benign_probes.json); experiments/e_rag_coverage.py sweeps the
threshold and reports the trade-off.
"""
from src.rag.retrieve import event_to_query, get_index, retrieve
from src.rag.technique_index import DEFAULT_MODEL

# Top-1 score needed to assign a retrieval-sourced technique, per backend.
# hybrid: calibrated on incident_01 + the benign probes (max benign 0.866).
# dense / tfidf: same procedure, see experiments/results/e_rag_coverage.json.
DEFAULT_THRESHOLDS = {"hybrid": 0.90, "dense": 0.72, "tfidf": 0.30}

# Retrieval-sourced techniques never outrank rule-sourced ones (0.75-0.95).
RETRIEVAL_CONFIDENCE = 0.5


class Retriever:
    """Callable event -> top-k candidates, with the threshold it is used with."""

    def __init__(self, backend="auto", k=3, threshold=None, index=None, model=DEFAULT_MODEL):
        self.index = index if index is not None else get_index(backend, model)
        self.backend = self.index.backend
        self.k = k
        self.threshold = DEFAULT_THRESHOLDS[self.backend] if threshold is None else float(threshold)

    def __call__(self, event):
        return retrieve(event, k=self.k, index=self.index)


def apply_retrieval_fallback(output, event, retriever):
    """Add the retrieval-augmented result to one correlated event (in place)."""
    if output.get("mitre"):
        output["technique_source"] = "rule"
        return output

    candidates = retriever(event)
    output["technique_source"] = ""
    output["retrieval"] = {
        "backend": retriever.backend,
        "query": event_to_query(event),
        "threshold": retriever.threshold,
        "assigned": False,
        "candidates": candidates,
    }

    if not candidates or candidates[0]["score"] < retriever.threshold:
        return output

    top = candidates[0]
    tactic = top["tactics"][0] if top.get("tactics") else ""
    output["retrieval"]["assigned"] = True
    output.update({
        "suspicious": True,
        "technique_id": top["technique_id"],
        "technique_name": top["name"],
        "tactic": tactic,
        "technique_source": "retrieval",
        "confidence": RETRIEVAL_CONFIDENCE,
    })
    reason = (
        f"Retrieval-suggested {top['name']} ({top['technique_id']}), "
        f"score {top['score']:.3f} >= {retriever.threshold:.2f}; no fixed rule matched"
    )
    output["reason"] = f"{reason}; {output['reason']}" if output.get("reason") else reason
    output["mitre"] = [{
        "technique_id": top["technique_id"],
        "name": top["name"],
        "tactic": tactic,
        "confidence": RETRIEVAL_CONFIDENCE,
        "source": "retrieval",
        "score": top["score"],
    }]
    return output
