"""Phase 2 -- retrieval-augmented MITRE ATT&CK correlation (owned by Mohamad Nahal).

Modules:
  build_techniques  -- converts MITRE's STIX bundle into data/mitre/techniques.json
  technique_index   -- builds / loads a local vector index over technique descriptions
  retrieve          -- top-k technique retrieval for a canonical event
  fallback          -- the hook the correlation engine calls when no fixed rule matches

Everything runs locally: embeddings come from the local Ollama server
(nomic-embed-text, the same model as the semantic verifier) or, when Ollama is
not available, from a pure-Python TF-IDF backend.
"""
