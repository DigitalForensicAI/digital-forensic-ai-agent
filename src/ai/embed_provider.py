"""
embed_provider.py

Phase 2 (Review 3) -- owned by Shikha.

A thin, offline embedding provider for the semantic verifier. It calls the
LOCAL Ollama server (the same one the project already uses for the LLM), so no
cloud service and no new heavyweight Python dependency are introduced -- which
keeps the project's privacy guarantee intact (forensic evidence never leaves
the machine).

Default model: "nomic-embed-text" (a small, fast local embedding model).
Pull it once on the machine with:   ollama pull nomic-embed-text

Design notes:
  * Embeddings are cached in-process (same text -> same vector) so re-verifying
    a claim set does not re-hit Ollama for every call.
  * If Ollama is unreachable, get_embedding() raises EmbeddingUnavailable so the
    verifier can fall back to the deterministic lexical check instead of crashing.
  * Pure standard library (urllib + json). No external packages.
"""
import json
import math
import urllib.request
import urllib.error

OLLAMA_URL = "http://localhost:11434/api/embeddings"
DEFAULT_MODEL = "nomic-embed-text"
_TIMEOUT_S = 30

# simple in-process cache: {(model, text): vector}
_CACHE = {}


class EmbeddingUnavailable(RuntimeError):
    """Raised when the local embedding service cannot be reached."""


def get_embedding(text, model=DEFAULT_MODEL):
    """Return the embedding vector (list[float]) for `text` from local Ollama.

    Raises EmbeddingUnavailable if the local service cannot be reached.
    """
    text = (text or "").strip()
    if not text:
        # Embedding of empty text is not meaningful; return a zero-length signal.
        return None

    key = (model, text)
    if key in _CACHE:
        return _CACHE[key]

    payload = json.dumps({"model": model, "prompt": text}).encode("utf-8")
    req = urllib.request.Request(
        OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as resp:
            data = json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise EmbeddingUnavailable(
            f"Could not reach local Ollama at {OLLAMA_URL} for embeddings. "
            f"Is 'ollama serve' running and has '{model}' been pulled? "
            f"Original error: {e}"
        )

    vec = data.get("embedding")
    if not vec:
        raise EmbeddingUnavailable(
            f"Ollama returned no embedding for model '{model}'. "
            f"Run: ollama pull {model}"
        )
    _CACHE[key] = vec
    return vec


def cosine_similarity(a, b):
    """Cosine similarity between two equal-length vectors, in [-1, 1]."""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def semantic_similarity(text_a, text_b, model=DEFAULT_MODEL):
    """Cosine similarity between the embeddings of two texts, in [-1, 1].

    Raises EmbeddingUnavailable if the local service cannot be reached.
    """
    va = get_embedding(text_a, model=model)
    vb = get_embedding(text_b, model=model)
    if va is None or vb is None:
        return 0.0
    return cosine_similarity(va, vb)


def is_available(model=DEFAULT_MODEL):
    """Quick check: can we get an embedding right now? Returns True/False."""
    try:
        return get_embedding("availability check", model=model) is not None
    except EmbeddingUnavailable:
        return False


if __name__ == "__main__":
    # Smoke test on the local machine (needs Ollama running + model pulled).
    print(f"Embedding service available: {is_available()}")
    if is_available():
        s1 = semantic_similarity(
            "files were encrypted by ransomware",
            "an executable was transferred and dropped to disk",
        )
        s2 = semantic_similarity(
            "credentials were dumped from LSASS memory",
            "the process accessed lsass.exe to read credential material",
        )
        print(f"unrelated (ransomware vs tool-drop): {s1:.3f}")
        print(f"related   (LSASS dump vs LSASS read): {s2:.3f}")
