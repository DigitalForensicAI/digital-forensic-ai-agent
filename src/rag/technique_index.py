"""
technique_index.py

A local retrieval index over the MITRE ATT&CK technique base
(data/mitre/techniques.json). Each technique is embedded once and the vectors
are stored on disk, so later runs load the index offline without re-embedding.

Backends (all fully local):

  * "tfidf"  -- pure-Python TF-IDF over the full technique text (name,
                tactics, tools, description). No service needed; built in
                memory in well under a second.
  * "dense"  -- embeddings from the local Ollama server via
                src/ai/embed_provider.py (nomic-embed-text by default, the same
                model the semantic verifier uses). Cached in
                data/mitre/index/techniques.<model>.json, keyed by a hash of
                techniques.json and the text format so changes trigger a rebuild.
  * "hybrid" -- dense cosine + TF-IDF cosine. Dense captures paraphrase
                ("read credential material" ~ "LSASS memory"), TF-IDF captures
                exact artefact names (powershell, lsass, dcsync). On the
                labelled incident_01 events this beat either alone (see
                experiments/e_rag_coverage.py).
  * "auto"   -- hybrid when Ollama answers, otherwise tfidf.

Build (or refresh) the dense cache from the command line:

    python -m src.rag.technique_index --backend hybrid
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
BACKENDS = ("auto", "hybrid", "dense", "tfidf")

# nomic-embed-text is trained with task prefixes; using them improves
# query->document retrieval. Other models simply see a short prefix.
DOC_PREFIX = "search_document: "
QUERY_PREFIX = "search_query: "

# Bump when dense_text() changes so cached vectors are rebuilt.
DENSE_TEXT_VERSION = 2

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    """a an and are as at be been being by can could do does for from had has have
    how if in into is it its may might more most no not of on or other such than
    that the their them then there these they this those through to under use used
    using via was were what when where which while who will with within would""".split()
)


def tokenize(text):
    return [t for t in _TOKEN_RE.findall((text or "").lower()) if t not in _STOPWORDS and len(t) > 1]


def _header(t):
    text = f"{t['name']} ({t['technique_id']}). Tactics: {', '.join(t.get('tactics', []))}."
    if t.get("tools"):
        text += f" Tools: {', '.join(t['tools'])}."
    return text


def technique_text(t):
    """Full technique text (TF-IDF side): header + description paragraph."""
    return f"{_header(t)} {t.get('description', '')}".strip()


def dense_text(t):
    """Shorter text for embeddings: header + first sentence of the description.

    The rest of a MITRE description is mostly generic prose ("Adversaries may
    ...") that pulls unrelated techniques together in embedding space.
    """
    first = (t.get("description", "") or "").split(". ")[0].strip()
    return f"{_header(t)} {first}".strip()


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
    return [x / n for x in vec] if n else list(vec)


def _tfidf_vector(tokens, idf):
    tf = Counter(t for t in tokens if t in idf)
    vec = {t: (1.0 + math.log(c)) * idf[t] for t, c in tf.items()}
    n = math.sqrt(sum(w * w for w in vec.values()))
    return {t: w / n for t, w in vec.items()} if n else {}


class TechniqueIndex:
    """Techniques plus their TF-IDF vectors and (optionally) dense vectors."""

    def __init__(self, techniques, backend, idf, tfidf_vectors, dense_vectors=None, model=None):
        if backend in ("dense", "hybrid") and not dense_vectors:
            raise ValueError(f"backend {backend!r} needs dense vectors")
        self.techniques = techniques
        self.backend = backend
        self.idf = idf
        self.tfidf_vectors = tfidf_vectors
        self.dense_vectors = dense_vectors or []
        self.model = model

    def __len__(self):
        return len(self.techniques)

    def _tfidf_scores(self, text):
        q = _tfidf_vector(tokenize(text), self.idf)
        return [sum(w * v.get(term, 0.0) for term, w in q.items()) for v in self.tfidf_vectors]

    def _dense_scores(self, text):
        from src.ai.embed_provider import get_embedding

        vec = get_embedding(QUERY_PREFIX + text, model=self.model)
        if not vec:
            return [0.0] * len(self.techniques)
        q = _l2_normalise(vec)
        return [sum(a * b for a, b in zip(q, v)) for v in self.dense_vectors]

    def scores(self, text):
        if self.backend == "tfidf":
            return self._tfidf_scores(text)
        if self.backend == "dense":
            return self._dense_scores(text)
        return [d + t for d, t in zip(self._dense_scores(text), self._tfidf_scores(text))]

    def search(self, text, k=5):
        """Top-k techniques for free text: list of (technique_dict, score)."""
        if not (text or "").strip():
            return []
        s = self.scores(text)
        order = sorted(range(len(s)), key=lambda i: s[i], reverse=True)[:k]
        return [(self.techniques[i], round(s[i], 4)) for i in order]


# ---- dense vectors (Ollama) ----------------------------------------------

def _index_path(model, index_dir=DEFAULT_INDEX_DIR):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", model)
    return Path(index_dir) / f"techniques.{safe}.json"


def _embed_techniques(techniques, model, verbose):
    from src.ai.embed_provider import get_embedding

    vectors, start = [], time.time()
    for i, t in enumerate(techniques, 1):
        vec = get_embedding(DOC_PREFIX + dense_text(t), model=model)
        vectors.append([round(x, 6) for x in _l2_normalise(vec)])
        if verbose and (i % 100 == 0 or i == len(techniques)):
            print(f"      embedded {i}/{len(techniques)} ({time.time() - start:.0f}s)")
    return vectors


def load_dense_vectors(techniques, model, techniques_hash, index_dir=DEFAULT_INDEX_DIR,
                       rebuild=False, verbose=False):
    """Cached dense vectors, embedding (and caching) them first if needed."""
    path = _index_path(model, index_dir)
    ids = [t["technique_id"] for t in techniques]
    if path.exists() and not rebuild:
        with open(path, "r", encoding="utf-8") as f:
            cached = json.load(f)
        if (cached.get("techniques_sha256") == techniques_hash
                and cached.get("text_version") == DENSE_TEXT_VERSION
                and cached.get("technique_ids") == ids):
            return cached["vectors"]

    if verbose:
        print(f"[rag] embedding {len(techniques)} techniques with {model} (one-off, cached afterwards)...")
    vectors = _embed_techniques(techniques, model, verbose)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({
            "model": model,
            "techniques_sha256": techniques_hash,
            "text_version": DENSE_TEXT_VERSION,
            "dim": len(vectors[0]) if vectors else 0,
            "technique_ids": ids,
            "vectors": vectors,
        }, f)
    return vectors


# ---- public entry point --------------------------------------------------

def load_index(backend="auto", model=DEFAULT_MODEL, techniques_path=DEFAULT_TECHNIQUES_PATH,
               index_dir=DEFAULT_INDEX_DIR, rebuild=False, verbose=False):
    """Load the technique index, building and caching dense vectors if needed.

    Raises EmbeddingUnavailable for backend "dense"/"hybrid" when Ollama is down.
    """
    if backend not in BACKENDS:
        raise ValueError(f"unknown backend {backend!r} (use one of {', '.join(BACKENDS)})")
    techniques = load_techniques(techniques_path)

    if backend == "auto":
        from src.ai.embed_provider import is_available

        backend = "hybrid" if is_available(model) else "tfidf"
        if verbose:
            print(f"[rag] backend=auto -> {backend}")

    docs = [tokenize(technique_text(t)) for t in techniques]
    df = Counter(term for d in docs for term in set(d))
    idf = {term: math.log((1 + len(docs)) / (1 + c)) + 1.0 for term, c in df.items()}
    tfidf_vectors = [_tfidf_vector(d, idf) for d in docs]

    dense_vectors = None
    if backend in ("dense", "hybrid"):
        dense_vectors = load_dense_vectors(
            techniques, model, _sha256(techniques_path), index_dir, rebuild, verbose
        )
    return TechniqueIndex(techniques, backend, idf, tfidf_vectors, dense_vectors, model)


def main():
    ap = argparse.ArgumentParser(description="Build the local MITRE technique retrieval index.")
    ap.add_argument("--backend", default="auto", choices=BACKENDS)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--techniques", default=str(DEFAULT_TECHNIQUES_PATH))
    ap.add_argument("--rebuild", action="store_true", help="re-embed even if a valid cache exists")
    args = ap.parse_args()

    idx = load_index(args.backend, args.model, Path(args.techniques), rebuild=args.rebuild, verbose=True)
    where = f", dense cache {_index_path(idx.model)}" if idx.dense_vectors else ""
    print(f"[+] index ready: {len(idx)} techniques, backend={idx.backend}{where}")


if __name__ == "__main__":
    main()
