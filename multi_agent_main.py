"""Phase 2 CLI: run all five forensic agents and export the investigation."""

import argparse
import json
import logging
from pathlib import Path
import sys
from xml.sax.saxutils import escape

from src.agents.collector_agent import CollectorAgent
from src.agents.coordinator import Coordinator
from src.agents.correlation_agent import CorrelationAgent
from src.agents.graph_agent import GraphAgent
from src.agents.hypothesis_agent import HypothesisAgent
from src.agents.verification_agent import VerificationAgent
from src.report.build import build_report
from src.report.render import render
from src.report.export_docx import export_docx
from src.report.export_pdf import export_pdf


OUTPUT_FILES = (
    "graph.png", "graph.txt", "correlations.json", "hypothesis.json",
    "verification.json", "verified.json", "report.json", "report.md",
    "report.docx", "report.pdf", "handoff_log.json", "run_status.json",
)


def _write_json(path, data):
    with Path(path).open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")



def _export_view(report):
    """Existing document exporters expect flagged claims as strings.

    Keep the structured report JSON intact for evaluation and audit, and
    provide a readable string view only to the document exporters.
    """
    flagged = []
    for item in report.get("unsupported_claims", []):
        if not isinstance(item, dict):
            flagged.append(str(item))
            continue
        status = str(item.get("status", "unsupported")).upper()
        stage = item.get("stage", "Unknown")
        claim = item.get("claim", "")
        cited = ", ".join(item.get("artifact_ids", [])) or "none"
        missing = ", ".join(item.get("missing_ids", [])) or "none"
        flagged.append(
            f"[{status}] {stage}: {claim} | cited IDs: {cited} | missing IDs: {missing}"
        )
    return {**report, "unsupported_claims": flagged}


def run_pipeline(
    input_path,
    case_id=None,
    output_dir="output/multi_agent",
    use_rag=False,
    rag_backend="auto",
    rag_k=3,
    rag_threshold=None,
    verification_mode="legacy",
    logger=None,
):
    """Run the coordinated pipeline and return its state plus the final report.

    Every output is stored under output_dir. Separate directories are recommended
    for separate incidents or verification modes.
    """
    source = Path(input_path)
    out = Path(output_dir)

    # Never overwrite the evidence file, including when it is a prior output.
    if any(source.resolve() == (out / name).resolve() for name in OUTPUT_FILES):
        raise ValueError("Choose an output directory separate from the input file")

    agents = [
        CollectorAgent(),
        CorrelationAgent(
            use_rag=use_rag,
            rag_backend=rag_backend,
            rag_k=rag_k,
            rag_threshold=rag_threshold,
        ),
        GraphAgent(graph_path=(out / "graph.png").as_posix()),
        HypothesisAgent(),
        VerificationAgent(mode=verification_mode),
    ]
    coordinator = Coordinator(agents, logger=logger)

    out.mkdir(parents=True, exist_ok=True)
    state = {"input_path": str(source)}
    if case_id is not None:
        state["case_id"] = case_id

    status = {
        "status": "running",
        "case_id": case_id,
        "rag_requested": use_rag,
        "rag_backend_requested": rag_backend if use_rag else None,
        "verification_mode_requested": verification_mode,
    }
    _write_json(out / "run_status.json", status)

    try:
        state = coordinator.run(state)

        report = build_report(
            state["verified"], state["events"], graph_path=state["graph_path"]
        )

        # Preserve the existing case/event shape and legacy output formats.
        _write_json(out / "correlations.json", {
            "case_id": state["case_id"],
            "events": state["events"],
        })
        _write_json(out / "hypothesis.json", state["hypothesis"])
        _write_json(out / "verification.json", state["verification"])
        _write_json(out / "verified.json", state["verified"])
        _write_json(out / "report.json", report)
        (out / "graph.txt").write_text(state["graph_text"], encoding="utf-8")
        document_report = _export_view(report)
        # Markdown links resolve relative to report.md, which is beside graph.png.
        (out / "report.md").write_text(
            render(document_report, graph_path="graph.png"), encoding="utf-8"
        )
        export_docx(document_report, out_path=str(out / "report.docx"))
        # ReportLab Paragraph interprets markup in strings.
        pdf_report = {
            **document_report,
            "unsupported_claims": [
                escape(item) for item in document_report["unsupported_claims"]
            ],
        }
        export_pdf(pdf_report, out_path=str(out / "report.pdf"))

        verification = state["verification"]
        status.update({
            "status": "completed",
            "case_id": state["case_id"],
            "event_count": len(state["events"]),
            "graph_node_count": state["graph_node_count"],
            "graph_edge_count": state["graph_edge_count"],
            "grounding_score": state["verified"]["grounding_score"],
            "grounded_claims": state["verified"]["grounded_claims"],
            "total_claims": state["verified"]["total_claims"],
            "verification_mode_effective": verification.get(
                "effective_mode", "legacy"
            ),
            "semantic_available": verification.get("semantic_available"),
            "retrieval_assigned_events": sum(
                e.get("technique_source") == "retrieval" for e in state["events"]
            ),
            "retrieval_candidate_events": sum(
                isinstance(e.get("retrieval"), dict) and bool(e["retrieval"].get("candidates"))
                for e in state["events"]
            ),
        })
        return {
            **state,
            "report": report,
            "handoff_log": coordinator.handoff_log,
            "run_status": status,
        }
    except Exception as exc:
        status["status"] = "failed"
        status["error_type"] = type(exc).__name__
        if coordinator.handoff_log and coordinator.handoff_log[-1]["status"] == "failed":
            status["failed_agent"] = coordinator.handoff_log[-1]["agent"]
        raise
    finally:
        # A failed run must be distinguishable from older outputs in this folder.
        _write_json(out / "handoff_log.json", coordinator.handoff_log)
        _write_json(out / "run_status.json", status)


def main():
    parser = argparse.ArgumentParser(
        description="Run the Phase 2 multi-agent forensic investigation pipeline."
    )
    parser.add_argument("--input", default="data/samples/incident_01.csv",
                        help="Raw CSV, canonical JSON, or correlated JSON")
    parser.add_argument("--case-id", default=None)
    parser.add_argument("--output-dir", default="output/multi_agent")
    parser.add_argument("--rag", action="store_true",
                        help="Enable local retrieval on uncorrelated input")
    parser.add_argument("--rag-backend", default="auto",
                        choices=("auto", "tfidf", "dense", "hybrid"))
    parser.add_argument("--rag-k", type=int, default=3)
    parser.add_argument("--rag-threshold", type=float, default=None)
    parser.add_argument("--verification-mode", default="legacy",
                        choices=VerificationAgent.MODES)
    args = parser.parse_args()

    if args.rag_k <= 0:
        parser.error("--rag-k must be a positive integer")

    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    logger = logging.getLogger("forensic_agents")

    try:
        state = run_pipeline(
            args.input,
            case_id=args.case_id,
            output_dir=args.output_dir,
            use_rag=args.rag,
            rag_backend=args.rag_backend,
            rag_k=args.rag_k,
            rag_threshold=args.rag_threshold,
            verification_mode=args.verification_mode,
            logger=logger,
        )
    except Exception as exc:
        logger.error("Pipeline failed: %s", exc)
        if exc.__cause__ is not None:
            logger.error("Cause: %s", exc.__cause__)
        logger.error(
            "Check run_status.json and handoff_log.json if created. "
            "Any reports left by an earlier run may be stale."
        )
        return 1

    status = state["run_status"]
    print(f"\nCase: {status['case_id']}")
    print(f"Events: {status['event_count']}")
    print(f"Graph: {status['graph_node_count']} nodes, {status['graph_edge_count']} edges")
    print(f"Grounding: {status['grounding_score']} "
          f"({status['grounded_claims']}/{status['total_claims']})")
    print(f"Verification mode: {status['verification_mode_effective']}")

    if status["semantic_available"] is False:
        print("Local embeddings unavailable; all stages re-verified lexically.")

    if args.rag:
        print(f"Retrieval-assigned events: {status['retrieval_assigned_events']}")
        print(f"Events with retrieval candidates: {status['retrieval_candidate_events']}")

    print(f"Reports and hand-off log: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
