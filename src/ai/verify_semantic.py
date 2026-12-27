import json
import sys
import os
import re

from src.graph.provenance import load_events
# Phase 2: local, offline embeddings for semantic relevance (same Ollama stack).
try:
    from src.ai.embed_provider import semantic_similarity, EmbeddingUnavailable
except ImportError:
    from embed_provider import semantic_similarity, EmbeddingUnavailable


# Words too common to count as evidence of relevance
STOP = {
    "the", "a", "an", "to", "of", "and", "or", "on", "in", "for", "with", "was",
    "were", "ran", "a", "via", "using", "used", "that", "this", "at", "by",
    "from", "is", "are", "actor", "adversary", "performed", "executed",
}

# Phase 2: semantic relevance threshold. A cited event supports a claim
# semantically when the cosine similarity of their embeddings is >= this.
#
# This value is NOT arbitrary. On incident_01 with nomic-embed-text, the
# separation experiment (experiments/e_semantic_separation.py) measured:
#     true kill-chain stages:  semantic similarity 0.63 - 0.75
#     fabricated stages:       semantic similarity 0.00 - 0.52
# a clean gap between 0.52 and 0.63. The threshold is chosen inside that gap,
# so true stages ground and fabrications (fake id, mismatched evidence, and the
# quantitative overclaim) are rejected. Re-measure the gap if the embedding
# model or the data changes.
SEMANTIC_THRESHOLD = 0.60


def tokenize(text):
    """Lowercase words, split technical paths, drop stopwords and short tokens."""
    text = str(text).lower()

    # Treat technical separators as word boundaries.
    # Example:
    # HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater
    # becomes:
    # hkcu software microsoft windows currentversion run updater
    text = re.sub(r"[\\/:._-]+", " ", text)

    words = re.findall(r"[a-zA-Z0-9]+", text)

    return {
        w for w in words
        if len(w) > 2 and w not in STOP
    }


def event_text_tokens(e):
    """The words that describe an event: what it did, to what, with what.

    (Renamed from event_text to event_text_tokens to avoid the name clash the
    old file had; event_text_str below returns the raw string for embeddings.)
    """
    return tokenize(event_text_str(e))


def event_text_str(e):
    """The event's descriptive text as a single string (used for embeddings)."""
    parts = [
        e.get("actor", ""),
        e.get("object", ""),
        e.get("event_type", ""),
        e.get("command", ""),
        e.get("src_ip", ""),
        e.get("dst_ip", ""),
        e.get("technique_name", ""),
        e.get("reason", ""),
    ]
    return " ".join(str(p) for p in parts)


def build_event_index(events):
    """artifact_id -> (word set, raw text), plus the set of all real IDs."""
    index = {
        e["artifact_id"]: (event_text_tokens(e), event_text_str(e))
        for e in events
    }
    real_ids = set(index.keys())
    return index, real_ids


def relevance(claim_words, cited_event_words):
    """Lexical relevance: fraction of claim words supported by the event (0..1)."""
    if not claim_words:
        return 0.0

    overlap = claim_words & cited_event_words

    # Strong forensic command patterns.
    if {"whoami", "all"}.issubset(cited_event_words):
        if {"whoami", "all"}.issubset(claim_words):
            return max(len(overlap) / len(claim_words), 0.30)

    return len(overlap) / len(claim_words)

try:
    from src.ai.parameter_verifier import check_parameter_consistency
except ImportError:
    from parameter_verifier import check_parameter_consistency

def semantic_relevance(claim_text, cited_event_str):
    """Phase 2: semantic relevance in [0,1] via local embeddings.

    Cosine similarity is in [-1, 1]; we clamp negatives to 0 so it reads like
    the lexical score. Raises EmbeddingUnavailable if Ollama is unreachable, so
    verify() can fall back to lexical.
    """
    sim = semantic_similarity(claim_text, cited_event_str)
    return max(0.0, sim)


def verify(reconstruction, events, relevance_threshold=0.30,
           mode="lexical", semantic_threshold=SEMANTIC_THRESHOLD):
    """Verify every claim in a reconstruction.

    mode:
      "lexical"  -> Review 2 behaviour (keyword overlap). Default; unchanged.
      "semantic" -> Phase 2: a claim is grounded only if its best cited event
                    supports it SEMANTICALLY (embedding cosine >= semantic_threshold).
                    This catches topically-correct overclaims that lexical passes.
      "hybrid"   -> grounded if EITHER lexical >= relevance_threshold OR semantic
                    >= semantic_threshold (most permissive).

    If embeddings are unavailable, semantic/hybrid fall back to lexical and the
    result records semantic_available=False so the run stays honest.
    """
    index, real_ids = build_event_index(events)
    events_by_id = {
        e["artifact_id"]: e
        for e in events
        if isinstance(e, dict) and "artifact_id" in e
    }
    stages = reconstruction.get("stages", [])

    use_semantic = mode in ("semantic", "hybrid")
    semantic_available = True

    checked = []
    grounded = 0

    for s in stages:
        # Read the real reconstruction shape, with fallbacks so either schema works:
        #   claim text:   "narrative"  (real)  or "claim"
        #   cited ids:    "supporting_artifact_ids" (real) or "artifact_ids"
        cited = s.get("supporting_artifact_ids")
        if cited is None:
            cited = s.get("artifact_ids") or []
        claim_text = s.get("narrative") or s.get("claim") or ""
        claim_words = tokenize(claim_text)

        # 1. Existence check
        missing = [aid for aid in cited if aid not in real_ids]

        # --- lexical relevance (combined event words, as before) ---
        combined_event_words = set()
        for aid in cited:
            if aid in index:
                combined_event_words.update(index[aid][0])
        best_rel = relevance(claim_words, combined_event_words)

        # --- semantic relevance (best over cited events) ---
        best_sem = None
        if use_semantic and semantic_available:
            sems = []
            for aid in cited:
                if aid in index:
                    try:
                        sems.append(semantic_relevance(claim_text, index[aid][1]))
                    except EmbeddingUnavailable:
                        semantic_available = False
                        break
            if semantic_available:
                best_sem = max(sems) if sems else 0.0

        # 2. Relevance + 3. Parameter / Factual Consistency Classification
        if missing or not cited:
            status = "unsupported"
            param_res = {
                "passed": False,
                "unsupported_parameters": [
                    f"Missing artifact ID(s): {missing}" if missing else "No artifact IDs cited"
                ],
            }
        else:
            if mode == "lexical" or not semantic_available:
                is_relevant = best_rel >= relevance_threshold
            elif mode == "semantic":
                is_relevant = (best_sem is not None and best_sem >= semantic_threshold)
            else:  # hybrid
                is_relevant = (best_rel >= relevance_threshold) or (
                    best_sem is not None and best_sem >= semantic_threshold
                )

            if not is_relevant:
                status = "weak"
                param_res = {
                    "passed": False,
                    "unsupported_parameters": ["Claim not semantically relevant to evidence"],
                }
            else:
                cited_events = [events_by_id[aid] for aid in cited if aid in events_by_id]
                param_res = check_parameter_consistency(claim_text, cited_events)
                if not param_res["passed"]:
                    status = "unsupported"
                else:
                    status = "grounded"
                    grounded += 1

        checked.append({
            **s,
            "status": status,
            "classification": status,
            "grounded": (status == "grounded"),
            "artifact_exists": len(missing) == 0 and bool(cited),
            "missing_ids": missing,
            "relevance": round(best_rel, 2),
            "relevance_score": round(best_rel, 2),
            "semantic": round(best_sem, 2) if best_sem is not None else None,
            "parameter_check": {
                "passed": param_res["passed"],
                "unsupported_parameters": param_res.get("unsupported_parameters", []),
                "supported_parameters": param_res.get("supported_parameters", []),
            },
        })

    total = len(stages)
    score = round(grounded / total, 3) if total else 0.0

    return {
        **reconstruction,
        "stages": checked,
        "grounding_score": score,
        "grounded_claims": grounded,
        "total_claims": total,
        "mode": mode,
        "semantic_available": semantic_available if use_semantic else None,
        "flagged": [
            c.get("narrative") or c.get("claim") or c.get("tactic", "")
            for c in checked
            if c["status"] != "grounded"
        ],
    }


def run(correlations_path, reconstruction_path, mode="lexical"):
    _, events = load_events(correlations_path)

    with open(reconstruction_path) as f:
        reconstruction = json.load(f)

    result = verify(reconstruction, events, mode=mode)

    os.makedirs("output", exist_ok=True)
    with open("output/verified.json", "w") as f:
        json.dump(result, f, indent=2)

    return result


if __name__ == "__main__":
    corr = sys.argv[1] if len(sys.argv) > 1 else "data/samples/correlations.json"
    rec = sys.argv[2] if len(sys.argv) > 2 else "output/hypothesis.json"
    # optional 3rd arg: mode (lexical | semantic | hybrid)
    mode = sys.argv[3] if len(sys.argv) > 3 else "lexical"

    result = run(corr, rec, mode=mode)

    sem_note = "" if result.get("semantic_available") in (None, True) \
        else "  [semantic unavailable -> lexical fallback]"
    print(
        f"grounding score: {result['grounding_score']} "
        f"({result['grounded_claims']}/{result['total_claims']} grounded) "
        f"[mode={result['mode']}]{sem_note}"
    )

    for s in result["stages"]:
        sem = s.get("semantic")
        sem_str = f" sem={sem}" if sem is not None else ""
        print(
            f"  [{s['status']:>11}] "
            f"rel={s['relevance']}{sem_str} "
            f"{s.get('tactic', s.get('stage', ''))}: "
            f"{s.get('narrative', s.get('claim', ''))[:60]}"
        )
        if s["missing_ids"]:
            print(f"                cited non-existent: {s['missing_ids']}")

    print("--- saved output/verified.json ---")
