"""Command line entry point: ``python -m triage_layer.cli --report <cragent.json> --target <repo>``.

Exit codes: 0 = PASS (or gate not enforced), 1 = quality gate FAIL on confirmed findings (with --fail-on-gate),
2 = invalid input or configuration.
"""
from __future__ import annotations

import argparse
import getpass
import logging
import sys
from pathlib import Path
from typing import Callable, Optional, Sequence

from triage_layer import __version__
from triage_layer.fp_segregator import (
    DEFAULT_IGNORE_PATTERNS,
    MAX_SUPPRESSION_DAYS,
    FindingSegregator,
    TriageInputError,
    TriageOptions,
    load_report,
    load_scanner_config,
    record_false_positive,
    to_sarif,
    write_json_atomic,
)
from triage_layer.models import FALSE_POSITIVE, NEEDS_REVIEW, TRUE_POSITIVE

EXIT_PASS, EXIT_GATE_FAILED, EXIT_INVALID = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m triage_layer.cli",
        description="Verify cragent findings and filter non-exploitable noise before quality gates and PR annotations.",
        epilog="Exit codes: 0 = PASS, 1 = quality gate failed on TRUE_POSITIVE findings (with --fail-on-gate), "
               "2 = invalid input or configuration.",
    )
    parser.add_argument("--report", help="cragent JSON report (schema_version 3.x)")
    parser.add_argument("--target", help="checkout of the scanned repository; omit for report-only (degraded) mode")
    parser.add_argument("--out", help="triaged JSON output (default: <report>.triaged.json)")
    parser.add_argument("--sarif-out", help="write SARIF v2.1.0 with suppressions for filtered findings")
    parser.add_argument("--kb-path", help="knowledge_base.json with governance suppressions")
    parser.add_argument("--config", help="cragent scanner.yaml (ignore patterns and scorecard settings)")
    parser.add_argument("--rules", help="custom CVE reachability rules YAML (default: bundled rules)")
    parser.add_argument("--max-cached-files", type=int, default=2000, help="LRU source cache size (default: 2000)")
    parser.add_argument("--fail-on-gate", action="store_true", help="exit 1 when the triaged quality gate fails")
    parser.add_argument("--review", action="store_true",
                        help="interactively review findings in --report and record false positives to --kb-path")
    parser.add_argument("--record-fp", metavar="FINGERPRINT", help="append an auditable suppression to --kb-path")
    parser.add_argument("--reason", help="justification for --record-fp")
    parser.add_argument("--approver", help="person approving --record-fp")
    parser.add_argument("--expires-days", type=int, default=90,
                        help=f"suppression lifetime for --record-fp (1-{MAX_SUPPRESSION_DAYS}, default: 90)")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging to stderr")
    parser.add_argument("--version", action="version", version=f"cragent-triage {__version__}")
    return parser


def _record(args: argparse.Namespace) -> int:
    if not args.kb_path:
        raise TriageInputError("--record-fp requires --kb-path")
    rule_id = file = None
    if args.report:
        report, _ = load_report(args.report)
        match = next((item for item in report["findings"]
                      if str(item.get("fingerprint") or "").lower() == args.record_fp.strip().lower()), None)
        if match is None:
            raise TriageInputError(f"fingerprint {args.record_fp} not found in {args.report}")
        rule_id, file = match.get("rule_id"), match.get("file")
    entry = record_false_positive(args.kb_path, args.record_fp, args.reason or "", args.approver or "",
                                  args.expires_days, rule_id=rule_id, file=file)
    print(f"Recorded suppression {entry['id']} for {entry['fingerprint']} (approved by {entry['approver']}, "
          f"expires {entry['expires_at']}) in {args.kb_path}")
    return EXIT_PASS


def _review(
    args: argparse.Namespace,
    *,
    input_fn: Callable[[str], str] = input,
) -> int:
    if not args.report:
        raise TriageInputError("--review requires --report")
    if not args.kb_path:
        raise TriageInputError("--review requires --kb-path")
    report, _ = load_report(args.report)
    findings = report.get("findings") or []
    if not findings:
        print("No findings to review.")
        return EXIT_PASS

    suppressed_count = 0
    kept_count = 0
    default_approver = (args.approver or getpass.getuser() or "reviewer").strip()
    print(f"Reviewing {len(findings)} finding(s) from {args.report}...")

    for idx, item in enumerate(findings, start=1):
        loc = f"{item.get('file', '')}:{item['line']}" if item.get("line") else item.get("file", "")
        fp = str(item.get("fingerprint") or "").strip()
        print(f"\n[{idx}/{len(findings)}] {item.get('severity')} | {item.get('rule_id')} | {loc}")
        print(f"  {item.get('title')}")
        if fp:
            print(f"  fingerprint: {fp}")
        while True:
            choice = input_fn("Action ([k]eep / [s]uppress as FP / [q]uit): ").strip().lower()
            if choice in ("k", "s", "q", ""):
                break
        if choice == "q":
            break
        if choice == "s":
            if not fp:
                print("  Cannot suppress: finding has no fingerprint.")
                kept_count += 1
                continue
            reason = (args.reason or input_fn("  Suppression reason: ").strip() or "Accepted false positive")
            approver = input_fn(f"  Approver [{default_approver}]: ").strip() or default_approver
            entry = record_false_positive(
                args.kb_path, fp, reason, approver, args.expires_days,
                rule_id=item.get("rule_id"), file=item.get("file"),
            )
            print(f"  Recorded suppression {entry['id']} (expires {entry['expires_at']}).")
            suppressed_count += 1
        else:
            kept_count += 1

    print(f"\nReview complete: {kept_count} kept, {suppressed_count} suppressed in {args.kb_path}.")
    return EXIT_PASS


def _triage(args: argparse.Namespace) -> int:
    if not args.report:
        raise TriageInputError("--report is required")
    if args.max_cached_files < 1:
        raise TriageInputError("--max-cached-files must be at least 1")
    config = load_scanner_config(args.config) if args.config else {}
    report, digest = load_report(args.report)
    options = TriageOptions(
        max_cached_files=args.max_cached_files,
        rules_path=args.rules,
        ignore_patterns=config.get("ignore_patterns") or list(DEFAULT_IGNORE_PATTERNS),
        scorecard=config.get("scorecard"),
    )
    triaged = FindingSegregator(args.target, kb_path=args.kb_path, options=options).triage(report, digest)

    out = Path(args.out) if args.out else Path(args.report).with_suffix(".triaged.json")
    write_json_atomic(str(out), triaged.to_dict())
    if args.sarif_out:
        write_json_atomic(args.sarif_out, to_sarif(triaged))

    metrics, scorecard = triaged.metrics, triaged.scorecard
    if metrics.degraded_mode:
        print(f"warning: degraded mode - {metrics.degraded_reason}", file=sys.stderr)
    for warning in triaged.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"Triaged {metrics.total_findings} finding(s) in {metrics.triage_duration_ms:.1f} ms: "
          f"{metrics.by_verdict[TRUE_POSITIVE]} true positive, {metrics.by_verdict[NEEDS_REVIEW]} needs review, "
          f"{metrics.by_verdict[FALSE_POSITIVE]} false positive; {metrics.package_upgrade_groups} package group(s).")
    overall = scorecard.get("overall_score")
    print(f"Triaged quality gate: {scorecard['gate']} (overall {'N/A' if overall is None else overall}, "
          f"was {scorecard['original'].get('gate')} / {scorecard['original'].get('overall_score')})")
    for reason in scorecard["gate_reasons"]:
        print(f"  - {reason}")
    print(f"Report: {out.resolve()}")
    if args.sarif_out:
        print(f"SARIF:  {Path(args.sarif_out).resolve()}")
    return EXIT_GATE_FAILED if args.fail_on_gate and scorecard["gate"] != "PASS" else EXIT_PASS


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        if args.record_fp:
            return _record(args)
        if args.review:
            return _review(args)
        return _triage(args)
    except TriageInputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INVALID
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INVALID


if __name__ == "__main__":
    sys.exit(main())
