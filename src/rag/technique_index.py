"""
technique_index.py

A local retrieval index over the MITRE ATT&CK technique base
(data/mitre/techniques.json). Each technique's text (name, tactics,
description) is embedded once and the vectors are stored on disk, so later
runs load the index offline without re-embedding.

Two backends, both fully local:

  * "ollama" -- dense embeddings from the local Ollama server via
    src/ai/embed_provider.py (nomic-embed-text by default, the same model the
    semantic verifier uses). Vectors are cached in
    data/mitre/index/techniques.<model>.json, keyed by a hash of
    techniques.json so a changed technique base triggers a rebuild.
  * "tfidf"  -- a pure-Python TF-IDF model. No service needed; used when
    Ollama is not running, and in unit tests. Cheap enough to build in memory.

"auto" picks ollama when it answers, otherwise tfidf.

Build (or refresh) the dense index from the command line:

    python -m src.rag.technique_index --backend ollama
"""
import argparse
import hashlib
import json
import math
import re
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TECHNIQUES_PATH = ROOT / "data" / "mitre" / "techniques.json"
DEFAULT_INDEX_DIR = ROOT / "data" / "mitre" / "index"
DEFAULT_MODEL = "nomic-embed-text"

# nomic-embed-text is trained with task prefixes; using them measurably
# improves query->document retrieval. Other models simply see a short prefix.
DOC_PREFIX = "search_document: "
QUERY_PREFIX = "search_query: "

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    """a an and are as at be been being by can could do does for from had has have
    how if in into is it its may might more most no not of on or other such than
    that the their them then there these they this those through to under use used
    using via was were what when where which while who will with within would""".split()
)


def tokenize(text):
    return [t for t in _TOKEN_RE.findall((text or "").lower()) if t not in _STOPWORDS and len(t) > 1]


def technique_text(t):
    """The text that represents a technique in the index."""
    tactics = ", ".join(t.get("tactics", []))
    return f"{t['name']} ({t['technique_id']}). Tactics: {tactics}. {t.get('description', '')}".strip()


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_techniques(path=DEFAULT_TECHNIQUES_PATH):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["techniques"] if isinstance(data, dict) else data


def _l2_normalise(vec):
    n = math.sqrt(sum(x * x for x in vec))
    return [x / n for x in vec] if n else vec


class TechniqueIndex:
    """In-memory index: techniques + one vector per technique."""

    def __init__(self, techniques, backend, model=None, vectors=None, idf=None):
        self.techniques = techniques
        self.backend = backend
        self.model = model
        self.vectors = vectors or []
        self.idf = idf or {}

    def __len__(self):
        return len(self.techniques)

    # ---- query side ---------------------------------------------------
    def embed_query(self, text):
        if self.backend == "ollama":
            from src.ai.embed_provider import get_embedding

            vec = get_embedding(QUERY_PREFIX + text, model=self.model)
            return _l2_normalise(vec) if vec else []
        return _tfidf_vector(tokenize(text), self.idf)

    def search(self, text, k=5):
        """Top-k techniques for free text: list of (technique_dict, score)."""
        q = self.embed_query(text)
        if not q:
            return []
        if self.backend == "ollama":
            scores = [sum(a * b for a, b in zip(q, v)) for v in self.vectors]
        else:
            scores = [sum(w * v.get(term, 0.0) for term, w in q.items()) for v in self.vectors]
        order = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)[:k]
        return [(self.techniques[i], round(scores[i], 4)) for i in order]


# ---- TF-IDF backend ------------------------------------------------------

def _tfidf_vector(tokens, idf):
    tf = Counter(t for t in tokens if t in idf)
    vec = {t: (1.0 + math.log(c)) * idf[t] for t, c in tf.items()}
    n = math.sqrt(sum(w * w for w in vec.values()))
    return {t: w / n for t, w in vec.items()} if n else {}


def build_tfidf(techniques):
    docs = [tokenize(technique_text(t)) for t in techniques]
    df = Counter(term for d in docs for term in set(d))
    n = len(docs)
    idf = {term: math.log((1 + n) / (1 + c)) + 1.0 for term, c in df.items()}
    vectors = [_tfidf_vector(d, idf) for d in docs]
    return TechniqueIndex(techniques, "tfidf", vectors=vectors, idf=idf)


# ---- Ollama backend ------------------------------------------------------

def _index_path(model, index_dir=DEFAULT_INDEX_DIR):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", model)
    return Path(index_dir) / f"techniques.{safe}.json"


def build_ollama(techniques, model=DEFAULT_MODEL, techniques_hash="", index_dir=DEFAULT_INDEX_DIR, verbose=True):
    from src.ai.embed_provider import get_embedding

    vectors = []
    start = time.time()
    for i, t in enumerate(techniques, 1):
        vec = get_embedding(DOC_PREFIX + technique_text(t), model=model)
        vectors.append([round(x, 6) for x in _l2_normalise(vec)])
        if verbose and (i % 100 == 0 or i == len(techniques)):
            print(f"      embedded {i}/{len(techniques)} ({time.time() - start:.0f}s)")

    path = _index_path(model, index_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({
            "backend": "ollama",
            "model": model,
            "techniques_sha256": techniques_hash,
            "dim": len(vectors[0]) if vectors else 0,
            "technique_ids": [t["technique_id"] for t in techniques],
            "vectors": vectors,
        }, f)
    return TechniqueIndex(techniques, "ollama", model=model, vectors=vectors)


def _load_ollama_cache(techniques, model, techniques_hash, index_dir=DEFAULT_INDEX_DIR):
    path = _index_path(model, index_dir)
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as f:
        cached = json.load(f)
    if cached.get("techniques_sha256") != techniques_hash:
        return None  # technique base changed -> stale
    if cached.get("technique_ids") != [t["technique_id"] for t in techniques]:
        return None
    return TechniqueIndex(techniques, "ollama", model=model, vectors=cached["vectors"])


# ---- public entry point --------------------------------------------------

def load_index(backend="auto", model=DEFAULT_MODEL, techniques_path=DEFAULT_TECHNIQUES_PATH,
               index_dir=DEFAULT_INDEX_DIR, rebuild=False, verbose=False):
    """Load the technique index, building and caching it if needed.

    backend: "ollama", "tfidf" or "auto" (ollama if reachable, else tfidf).
    Raises EmbeddingUnavailable when backend="ollama" and Ollama is down.
    """
    techniques = load_techniques(techniques_path)

    if backend == "auto":
        from src.ai.embed_provider import is_available

        backend = "ollama" if is_available(model) else "tfidf"
        if verbose:
            print(f"[rag] backend=auto -> {backend}")

    if backend == "tfidf":
        return build_tfidf(techniques)

    if backend != "ollama":
        raise ValueError(f"unknown backend {backend!r} (use ollama, tfidf or auto)")

    techniques_hash = _sha256(techniques_path)
    if not rebuild:
        cached = _load_ollama_cache(techniques, model, techniques_hash, index_dir)
        if cached is not None:
            return cached
    if verbose:
        print(f"[rag] embedding {len(techniques)} techniques with {model} (one-off, cached afterwards)...")
    return build_ollama(techniques, model, techniques_hash, index_dir, verbose=verbose)


def main():
    ap = argparse.ArgumentParser(description="Build the local MITRE technique retrieval index.")
    ap.add_argument("--backend", default="auto", choices=["auto", "ollama", "tfidf"])
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--techniques", default=str(DEFAULT_TECHNIQUES_PATH))
    ap.add_argument("--rebuild", action="store_true", help="re-embed even if a valid cache exists")
    args = ap.parse_args()

    idx = load_index(args.backend, args.model, Path(args.techniques), rebuild=args.rebuild, verbose=True)
    where = f" -> {_index_path(idx.model)}" if idx.backend == "ollama" else " (in memory)"
    print(f"[+] index ready: {len(idx)} techniques, backend={idx.backend}{where}")


if __name__ == "__main__":
    main()
