"""Command-line interface for threat hunting workbench."""

from __future__ import annotations

import argparse
import json
import sys

from threat_hunting.demo import run_demo
from threat_hunting.hypotheses.generator import suggest_hypotheses, generate_hypothesis_report
from threat_hunting.hypotheses.templates import HYPOTHESIS_TEMPLATES
from threat_hunting.queries.kql import get_kql_by_technique, format_kql_query
from threat_hunting.queries.spl import get_spl_by_technique, format_spl_query
from threat_hunting.reporter import generate_report
from threat_hunting.workbench import HuntingWorkbench


def main(argv: list[str] | None = None) -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="threat-hunt",
        description="Structured threat hunting workbench with MITRE ATT&CK mapping",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  threat-hunt new --hypothesis 'RDP lateral movement' --tactic lateral-movement\n"
            "  threat-hunt list\n"
            "  threat-hunt evidence --hunt-id 1 --file rdp_logs.csv --tag rdp\n"
            "  threat-hunt queries --hunt-id 1 --format kql\n"
            "  threat-hunt close --hunt-id 1 --outcome confirmed --findings 3\n"
            "  threat-hunt report --hunt-id 1 -o report.html\n"
            "  threat-hunt demo -o demo_report.html\n"
            "  threat-hunt suggest --coverage-file coverage.json\n"
            "  threat-hunt templates --tactic credential-access\n"
        ),
    )
    parser.add_argument("--db", default="hunts.db", help="Database file path")

    sub = parser.add_subparsers(dest="command")

    # new
    new_p = sub.add_parser("new", help="Start a new threat hunt")
    new_p.add_argument("--hypothesis", required=True, help="Hunt hypothesis statement")
    new_p.add_argument("--tactic", required=True, help="MITRE ATT&CK tactic")
    new_p.add_argument("--name", default="", help="Hunt name")
    new_p.add_argument("--analyst", default="", help="Analyst name")
    new_p.add_argument("--techniques", nargs="*", default=[], help="Technique IDs")
    new_p.add_argument("--tags", nargs="*", default=[], help="Hunt tags")

    # list
    list_p = sub.add_parser("list", help="List active hunts")
    list_p.add_argument("--status", choices=["planning", "active", "completed", "abandoned"])

    # evidence
    ev_p = sub.add_parser("evidence", help="Add evidence to a hunt")
    ev_p.add_argument("--hunt-id", type=int, required=True)
    ev_p.add_argument("--file", help="Evidence file path")
    ev_p.add_argument("--note", help="Text note")
    ev_p.add_argument("--tag", action="append", default=[], help="Evidence tag")
    ev_p.add_argument("--description", default="", help="Evidence description")

    # queries
    q_p = sub.add_parser("queries", help="Generate hunting queries")
    q_p.add_argument("--hunt-id", type=int, help="Hunt ID")
    q_p.add_argument("--technique", help="Single technique ID")
    q_p.add_argument("--format", choices=["kql", "spl"], default="kql", dest="fmt")

    # close
    cl_p = sub.add_parser("close", help="Close a hunt with outcome")
    cl_p.add_argument("--hunt-id", type=int, required=True)
    cl_p.add_argument("--outcome", required=True, choices=["confirmed", "refuted", "inconclusive"])
    cl_p.add_argument("--findings", type=int, default=0, help="Number of findings")

    # report
    rp_p = sub.add_parser("report", help="Generate HTML hunt report")
    rp_p.add_argument("--hunt-id", type=int, required=True)
    rp_p.add_argument("-o", "--output", default="hunt_report.html")

    # demo
    dm_p = sub.add_parser("demo", help="Generate demo report with synthetic data")
    dm_p.add_argument("-o", "--output", default="demo_report.html")

    # suggest
    sg_p = sub.add_parser("suggest", help="Suggest hunt hypotheses from coverage gaps")
    sg_p.add_argument("--coverage-file", help="Coverage JSON file")
    sg_p.add_argument("--max", type=int, default=10, help="Max suggestions")

    # templates
    tp_p = sub.add_parser("templates", help="List hypothesis templates")
    tp_p.add_argument("--tactic", help="Filter by tactic")

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return

    if args.command == "demo":
        path = run_demo(args.output)
        print(f"Demo report generated: {path}")
        return

    if args.command == "suggest":
        suggestions = suggest_hypotheses(
            coverage_path=args.coverage_file,
            max_results=args.max,
        )
        print(generate_hypothesis_report(suggestions))
        return

    if args.command == "templates":
        from threat_hunting.hypotheses.templates import get_templates_by_tactic
        if args.tactic:
            templates = get_templates_by_tactic(args.tactic)
        else:
            templates = HYPOTHESIS_TEMPLATES
        for t in templates:
            print(f"[{t.id}] {t.technique_id} - {t.technique_name}")
            print(f"  Hypothesis: {t.hypothesis}")
            print(f"  Data Sources: {', '.join(t.data_sources)}")
            print()
        print(f"Total: {len(templates)} templates")
        return

    if args.command == "queries" and args.technique:
        if args.fmt == "kql":
            templates = get_kql_by_technique(args.technique)
            for t in templates:
                print(format_kql_query(t))
                print()
        else:
            templates = get_spl_by_technique(args.technique)
            for t in templates:
                print(format_spl_query(t))
                print()
        return

    wb = HuntingWorkbench(db_path=args.db)

    try:
        if args.command == "new":
            hunt = wb.new_hunt(
                hypothesis=args.hypothesis,
                tactic=args.tactic,
                name=args.name,
                analyst=args.analyst,
                technique_ids=args.techniques,
                tags=args.tags,
            )
            print(f"Hunt created: ID={hunt.id}")
            print(f"  Hypothesis: {hunt.hypothesis}")
            print(f"  Tactic: {hunt.tactic}")
            print(f"  Status: {hunt.status.value}")

        elif args.command == "list":
            hunts = wb.list_hunts(args.status)
            if not hunts:
                print("No hunts found.")
                return
            print(f"{'ID':<5} {'Status':<12} {'Tactic':<20} {'Hypothesis':<50}")
            print("-" * 90)
            for h in hunts:
                hyp = h.hypothesis[:47] + "..." if len(h.hypothesis) > 50 else h.hypothesis
                print(f"{h.id:<5} {h.status.value:<12} {h.tactic:<20} {hyp:<50}")

        elif args.command == "evidence":
            if args.file:
                ev = wb.add_evidence_file(args.hunt_id, args.file, args.tag, args.description)
            elif args.note:
                ev = wb.add_evidence_note(args.hunt_id, args.note, args.tag)
            else:
                print("Error: provide --file or --note")
                sys.exit(1)
            print(f"Evidence added: ID={ev.id} Type={ev.evidence_type.value}")

        elif args.command == "queries":
            if not args.hunt_id:
                print("Error: --hunt-id required")
                sys.exit(1)
            queries = wb.generate_queries(args.hunt_id, args.fmt)
            if not queries:
                print("No queries generated. Add technique IDs to the hunt.")
                return
            for tid, q_list in queries.items():
                print(f"\n--- {tid} ---")
                for q in q_list:
                    print(q)
                    print()

        elif args.command == "close":
            wb.close_hunt(args.hunt_id, args.outcome)
            print(f"Hunt {args.hunt_id} closed with outcome: {args.outcome}")

        elif args.command == "report":
            hunt = wb.get_hunt(args.hunt_id)
            if not hunt:
                print(f"Hunt {args.hunt_id} not found.")
                sys.exit(1)
            html = generate_report(hunt)
            with open(args.output, "w") as f:
                f.write(html)
            print(f"Report generated: {args.output}")

    finally:
        wb.close()


if __name__ == "__main__":
    main()
