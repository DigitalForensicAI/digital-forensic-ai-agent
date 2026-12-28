"""Structural checks for incident files. Run from the repo root: python tests/test_incident_schema.py"""
import glob, json, os, sys

REQUIRED = ["artifact_id", "timestamp", "event_type", "actor", "object", "command", "src_ip",
            "dst_ip", "raw", "suspicious", "technique_id", "technique_name", "reason", "confidence"]
STAGE_KEYS = ["tactic", "narrative", "supporting_artifact_ids", "techniques"]

def check(n):
    ev = json.load(open(f"data/samples/correlations_incident_{n}.json"))
    gt = json.load(open(f"data/samples/incident_{n}_ground_truth.json"))
    ids = [e["artifact_id"] for e in ev]
    assert len(ids) == len(set(ids)), "duplicate artifact_id"
    for e in ev:
        missing = [k for k in REQUIRED if k not in e]
        assert not missing, f"{e.get('artifact_id')} missing {missing}"
    assert [e["timestamp"] for e in ev] == sorted(e["timestamp"] for e in ev), "timestamps out of order"
    covered = []
    for s in gt["stages"]:
        assert all(k in s for k in STAGE_KEYS), f"stage missing keys: {s.get('tactic')}"
        for a in s["supporting_artifact_ids"]:
            assert a in ids, f"{a} cited but not in events"
        covered += s["supporting_artifact_ids"]
    assert sorted(covered) == sorted(ids), "each event must be in exactly one stage"
    return len(ev), len(gt["stages"]), len({e["technique_id"] for e in ev})

if __name__ == "__main__":
    ok = True
    for p in sorted(glob.glob("data/samples/correlations_incident_*.json")):
        n = os.path.basename(p).split("_")[-1].split(".")[0]
        try:
            ne, ns, nt = check(n)
            print(f"incident_{n}: OK  events={ne} stages={ns} techniques={nt}")
        except AssertionError as err:
            ok = False
            print(f"incident_{n}: FAIL - {err}")
    sys.exit(0 if ok else 1)
