"""
retrieve.py

Given a canonical event, return the top-k most similar MITRE ATT&CK techniques
from the local technique index, with scores.

The event is turned into a short natural-language query from its observable
fields (event type, object, command, network endpoints, ...). Two kinds of
field are deliberately left OUT of the query:

  * raw               -- in the sample incidents the raw CSV line carries the
                         labelled technique ID and tactic; using it would leak
                         the ground truth into retrieval.
  * technique_* / mitre / reason / confidence
                      -- outputs of earlier correlation, not evidence.

Usage:
    python -m src.rag.retrieve --text "process read lsass.exe memory"
    python -m src.rag.retrieve --events data/samples/canonical_events_incident_01.json --k 3
"""
import argparse
import json
from functools import lru_cache

from src.detect.detect import is_external_ip
from src.rag.technique_index import BACKENDS, DEFAULT_MODEL, load_index

# Extra observable fields that some datasets carry; used when present.
_OPTIONAL_FIELDS = (
    "process", "image", "parent", "parent_image", "parent_process", "target",
    "target_image", "registry_key", "registry_value", "service", "service_name",
    "task_name", "url", "domain", "query", "file_hash", "share", "logon_type",
)


def event_to_query(event):
    """Compact description of an event's observable behaviour.

    A short "<event type> <object> <command> ..." string retrieved better than
    a verbose templated sentence: template words ("event", "logged by") are
    identical across events and only add noise to the embedding.
    """
    parts = []
    etype = str(event.get("event_type", "")).replace("_", " ").strip()
    if etype:
        parts.append(etype)
    for key in ("object", "command") + _OPTIONAL_FIELDS:
        val = event.get(key)
        if val not in (None, "", [], {}):
            parts.append(str(val).strip())

    dst = str(event.get("dst_ip", "")).strip()
    if dst:
        # Same notion of "external" as the rule engine, so both agree.
        where = "external internet" if is_external_ip(dst) else "internal"
        parts.append(f"network connection to {where} host")

    return " ".join(p for p in parts if p)


@lru_cache(maxsize=4)
def get_index(backend="auto", model=DEFAULT_MODEL):
    """Process-wide cached index (building it takes well under a second once
    the dense vectors are cached)."""
    return load_index(backend=backend, model=model)


def retrieve_text(text, k=5, index=None, backend="auto", model=DEFAULT_MODEL):
    index = index or get_index(backend, model)
    return [
        {
            "rank": rank,
            "technique_id": t["technique_id"],
            "name": t["name"],
            "tactics": t.get("tactics", []),
            "score": score,
        }
        for rank, (t, score) in enumerate(index.search(text, k=k), 1)
    ]


def retrieve(event, k=5, index=None, backend="auto", model=DEFAULT_MODEL):
    """Top-k MITRE techniques for one canonical event.

    Returns a list of {rank, technique_id, name, tactics, score}, best first.
    An event with no observable fields returns [].
    """
    query = event_to_query(event)
    if not query:
        return []
    return retrieve_text(query, k=k, index=index, backend=backend, model=model)


def main():
    ap = argparse.ArgumentParser(description="Top-k MITRE technique retrieval for events or free text.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="free-text query")
    src.add_argument("--events", help="canonical events JSON ({case_id, events} or a list)")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--backend", default="auto", choices=BACKENDS)
    args = ap.parse_args()

    index = get_index(args.backend)
    print(f"[rag] backend={index.backend} techniques={len(index)}")

    if args.text:
        for r in retrieve_text(args.text, k=args.k, index=index):
            print(f"  {r['rank']}. {r['technique_id']:<10} {r['score']:.3f}  {r['name']}")
        return

    with open(args.events, "r", encoding="utf-8") as f:
        data = json.load(f)
    events = data.get("events", []) if isinstance(data, dict) else data
    for ev in events:
        print(f"\n{ev.get('artifact_id')}: {event_to_query(ev)}")
        for r in retrieve(ev, k=args.k, index=index):
            print(f"  {r['rank']}. {r['technique_id']:<10} {r['score']:.3f}  {r['name']}")


if __name__ == "__main__":
    main()
