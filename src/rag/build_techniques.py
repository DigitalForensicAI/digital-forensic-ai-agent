"""
build_techniques.py

Converts MITRE's official Enterprise ATT&CK STIX 2.1 bundle into the compact
technique base the retrieval index is built from: data/mitre/techniques.json.

The raw bundle (~50 MB) is NOT committed. Fetch it once with:

    curl -L -o data/mitre/raw/enterprise-attack.json \
      https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json

then run:

    python -m src.rag.build_techniques

Each technique also lists the ATT&CK tools recorded as using it. Only active techniques are kept (revoked and deprecated ones are dropped). Each
description is trimmed to its first paragraph with citations and markdown links
removed, which keeps the committed file small and the embedded text focused.

MITRE ATT&CK(R) content is (c) The MITRE Corporation, used under the ATT&CK
Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
"""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BUNDLE = ROOT / "data" / "mitre" / "raw" / "enterprise-attack.json"
DEFAULT_OUT = ROOT / "data" / "mitre" / "techniques.json"

MAX_DESCRIPTION_CHARS = 900

_CITATION_RE = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_CODE_RE = re.compile(r"</?code>")
_WS_RE = re.compile(r"\s+")


def clean_description(text):
    """First paragraph of a MITRE description, without citations or links."""
    text = (text or "").strip()
    first = text.split("\n\n", 1)[0]
    first = _CITATION_RE.sub("", first)
    first = _MD_LINK_RE.sub(r"\1", first)
    first = _CODE_RE.sub("", first)
    first = _WS_RE.sub(" ", first).strip()
    if len(first) > MAX_DESCRIPTION_CHARS:
        cut = first[:MAX_DESCRIPTION_CHARS]
        # end on a sentence boundary when one is reasonably close
        dot = cut.rfind(". ")
        first = cut[: dot + 1] if dot > MAX_DESCRIPTION_CHARS // 2 else cut.rstrip() + "..."
    return first


def _tactic_name(phase_name):
    return " ".join(w.capitalize() if w not in ("and",) else w for w in phase_name.split("-"))


def _attack_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def build(bundle_path=DEFAULT_BUNDLE):
    with open(bundle_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    objects = bundle.get("objects", [])
    # The bundle carries no release number; the newest "modified" timestamp
    # pins which snapshot the technique base was built from.
    snapshot = max((o.get("modified", "") for o in objects), default="")[:10]

    patterns = [
        o for o in objects
        if o.get("type") == "attack-pattern"
        and not o.get("revoked", False)
        and not o.get("x_mitre_deprecated", False)
    ]

    # Tools (not malware or groups) that ATT&CK records as using each technique,
    # e.g. Mimikatz -> T1003.001 / T1003.006. Command lines often name the tool,
    # so this gives retrieval a link from observed artefacts to the technique.
    by_stix_id = {o["id"]: o for o in objects if "id" in o}
    tools_by_pattern = {}
    for o in objects:
        if (o.get("type") == "relationship" and o.get("relationship_type") == "uses"
                and not o.get("revoked", False)
                and o.get("source_ref", "").startswith("tool--")
                and o.get("target_ref", "").startswith("attack-pattern--")):
            tool = by_stix_id.get(o["source_ref"])
            if tool and not tool.get("revoked") and not tool.get("x_mitre_deprecated"):
                tools_by_pattern.setdefault(o["target_ref"], set()).add(tool["name"])

    names_by_id = {}
    techniques = []
    for o in patterns:
        tid = _attack_id(o)
        if not tid:
            continue
        names_by_id[tid] = o.get("name", "")
        techniques.append({
            "technique_id": tid,
            "name": o.get("name", ""),
            "tactics": [
                _tactic_name(p["phase_name"])
                for p in o.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ],
            "platforms": o.get("x_mitre_platforms", []),
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique", False)),
            "tools": sorted(tools_by_pattern.get(o["id"], ())),
            "description": clean_description(o.get("description", "")),
        })

    # Sub-techniques are named "<Parent>: <Sub>" in ATT&CK's own UI; do the same
    # so the embedded text carries the parent context (e.g. "OS Credential
    # Dumping: LSASS Memory" rather than just "LSASS Memory").
    for t in techniques:
        if t["is_subtechnique"]:
            parent = names_by_id.get(t["technique_id"].split(".")[0])
            if parent and not t["name"].startswith(parent):
                t["name"] = f"{parent}: {t['name']}"

    techniques.sort(key=lambda t: [int(p) if p.isdigit() else p for p in re.split(r"[T.]", t["technique_id"]) if p])

    return {
        "source": "MITRE ATT&CK Enterprise (STIX 2.1, github.com/mitre/cti)",
        "bundle_snapshot": snapshot,
        "license": "MITRE ATT&CK Terms of Use - https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "count": len(techniques),
        "techniques": techniques,
    }


def main():
    ap = argparse.ArgumentParser(description="Build data/mitre/techniques.json from the ATT&CK STIX bundle.")
    ap.add_argument("--bundle", default=str(DEFAULT_BUNDLE))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()

    base = build(args.bundle)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(base, f, indent=1, ensure_ascii=False)
    print(f"[+] {base['count']} techniques (ATT&CK snapshot {base['bundle_snapshot']}) -> {out}")


if __name__ == "__main__":
    main()
