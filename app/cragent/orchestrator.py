"""Single entry point: clone a GitHub repository, run every analysis agent in parallel and emit one scored report."""
from __future__ import annotations

import argparse
import shutil
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from cragent.agents import Agent, ScanContext, default_agents
from cragent.agents import triage
from cragent.agents.base import find_executable, has_python_module
from cragent.engine.config import Config, ConfigError
from cragent.engine.discovery import discover_files, is_test_path
from cragent.engine.languages import language_label
from cragent.engine.logging_setup import get_logger, setup_logging
from cragent.engine.report_render import SUPPORTED_FORMATS, write_reports
from cragent.engine.repo_source import SourceError, open_source
from cragent.engine.response_model import (
    DISABLED,
    EVALUATED_STATUSES,
    PERFORMANCE,
    THREAD_SAFETY,
    AgentRun,
    ScanReport,
    StandardFinding,
)
from cragent.engine.scorecard import evaluate_gate, grade, overall_score, score_categories, scorecard_settings

LOGGER = get_logger("orchestrator")
DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "scanner.yaml"

ProgressCallback = Callable[[AgentRun], None]


def select_agents(only: Optional[Iterable[str]] = None, skip: Optional[Iterable[str]] = None) -> List[Agent]:
    """Return every known agent; raises ValueError for unknown names so typos never silently drop a check."""
    agents = default_agents()
    known = {agent.name for agent in agents}
    requested = {name.strip() for name in (only or []) if name.strip()}
    skipped = {name.strip() for name in (skip or []) if name.strip()}
    unknown = (requested | skipped) - known
    if unknown:
        raise ValueError(f"unknown agent(s): {', '.join(sorted(unknown))}; known: {', '.join(sorted(known))}")
    for agent in agents:
        agent.selected = (not requested or agent.name in requested) and agent.name not in skipped
    return agents


def detect_tools(config: Config) -> Dict[str, Optional[str]]:
    settings = config.data.get("vulnerability_scan", {}) or {}
    dependency_check = str(settings.get("dependency_check_command", "dependency-check"))
    return {
        "git": shutil.which("git"),
        "java": shutil.which("java"),
        "gitleaks": find_executable(str(settings.get("gitleaks_command", "gitleaks"))),
        "semgrep": find_executable(str(settings.get("semgrep_command", "semgrep"))),
        "bandit": find_executable(str(settings.get("bandit_command", "bandit"))),
        "pip-audit": f"{sys.executable} -m pip_audit" if has_python_module("pip_audit") else None,
        "dependency-check": find_executable(dependency_check)
        or shutil.which("dependency-check.sh") or shutil.which("dependency-check.bat"),
    }


def run_scan(
    target: str,
    *,
    config_path: Optional[str] = None,
    branch: Optional[str] = None,
    only: Optional[Sequence[str]] = None,
    skip: Optional[Sequence[str]] = None,
    strict: bool = False,
    max_parallel: int = 4,
    clone_timeout: int = 300,
    progress: Optional[ProgressCallback] = None,
) -> ScanReport:
    started = time.perf_counter()
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    config = Config.load(str(config_path or DEFAULT_CONFIG))
    agents = select_agents(only, skip)

    source = open_source(target, branch=branch, clone_timeout=clone_timeout)
    try:
        files, _, discovery_warnings = discover_files(source.root, config)
        if not (config.data.get("analysis") or {}).get("include_tests", False):
            files = [ref for ref in files if not is_test_path(ref.rel_path, config)]
        ctx = ScanContext(root=source.root, config=config, files=files)
        kloc = {THREAD_SAFETY: ctx.kloc(), PERFORMANCE: ctx.kloc("java")}
        runs, findings = _run_agents(agents, ctx, max_parallel, progress)
        rules, warnings = triage.load_suppressions(config.data, source.root)
        findings, suppressed = triage.apply_suppressions(findings, source.root, rules)
    finally:
        source.cleanup()
    warnings = list(discovery_warnings) + warnings

    findings = triage.deduplicate(findings)
    settings = scorecard_settings(config.data)
    categories = score_categories(findings, runs, kloc, settings)
    overall = overall_score(categories)
    gate, reasons = evaluate_gate(overall, categories, findings, runs, settings, strict=strict)

    selected = [run for run in runs if run.status != DISABLED]
    coverage = sum(run.status in EVALUATED_STATUSES for run in selected) / len(selected) if selected else 0.0
    summary = triage.summarize(findings)
    summary["headline"] = _headline(gate, overall, findings, runs)

    languages: Dict[str, int] = {}
    for ref in files:
        label = language_label(ref.language)
        languages[label] = languages.get(label, 0) + 1

    report = ScanReport(
        scan_id=uuid.uuid4().hex[:12],
        generated_at=generated_at,
        duration_seconds=round(time.perf_counter() - started, 2),
        target=source.describe(),
        gate=gate,
        gate_reasons=reasons,
        overall_score=overall,
        grade=grade(overall),
        coverage=round(coverage, 3),
        categories=categories,
        agents=runs,
        findings=findings,
        summary=summary,
        inventory={"files_scanned": len(files), "kloc": kloc[THREAD_SAFETY], "languages": languages},
        tools=detect_tools(config),
        suppressed=suppressed,
        warnings=warnings,
    )
    LOGGER.info("scan %s finished gate=%s score=%s findings=%d", report.scan_id, gate, overall, len(findings))
    return report


def _run_agents(
    agents: List[Agent], ctx: ScanContext, max_parallel: int, progress: Optional[ProgressCallback],
) -> tuple[List[AgentRun], List[StandardFinding]]:
    runs: Dict[str, AgentRun] = {}
    runnable: List[Agent] = []
    for agent in agents:
        if not agent.selected:
            runs[agent.name] = AgentRun(agent.name, agent.category, agent.tool, DISABLED, detail="excluded by --only/--skip")
        elif not agent.enabled(ctx):
            runs[agent.name] = AgentRun(agent.name, agent.category, agent.tool, DISABLED, detail="disabled in configuration")
        else:
            runnable.append(agent)

    findings: List[StandardFinding] = []
    with ThreadPoolExecutor(max_workers=max(1, max_parallel), thread_name_prefix="agent") as pool:
        futures = {pool.submit(agent.run, ctx): agent for agent in runnable}
        for future in as_completed(futures):
            run, agent_findings = future.result()
            runs[run.name] = run
            findings.extend(agent_findings)
            if progress:
                progress(run)
    return [runs[agent.name] for agent in agents], findings


def _headline(gate: str, overall: Optional[float], findings: List[StandardFinding], runs: List[AgentRun]) -> str:
    critical = sum(item.severity == "Critical" for item in findings)
    high = sum(item.severity == "High" for item in findings)
    files = len({item.file for item in findings if item.file})
    score = "N/A" if overall is None else f"{overall:g}/100 (grade {grade(overall)})"
    headline = (f"Quality gate {gate}: overall {score}. {len(findings)} finding(s) - "
                f"{critical} critical, {high} high - across {files} file(s)/package(s).")
    missing = [run.name for run in runs if run.status not in EVALUATED_STATUSES and run.status != DISABLED]
    if missing:
        headline += f" Reduced coverage: {', '.join(missing)} did not run."
    return headline


# -- command line ------------------------------------------------------------

def _split(value: Optional[str]) -> List[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="orchestrator",
        description="Scan a GitHub repository for thread-safety, performance and security risks "
                    "and produce one scored report.",
        epilog="Private repositories: set GITHUB_TOKEN (or GH_TOKEN) to a token with read access. "
               "Exit codes: 0 = done, 1 = quality gate failed (with --fail-on-gate), 2 = usage or clone error.",
    )
    parser.add_argument("target", nargs="?", help="https://github.com/<owner>/<repo> (a local checkout directory also works)")
    parser.add_argument("--branch", help="branch or tag to scan (default: repository default branch)")
    parser.add_argument("--config", help=f"scanner configuration (default: {DEFAULT_CONFIG.name})")
    parser.add_argument("--out-dir", default="reports", help="directory for report files (default: reports)")
    parser.add_argument("--format", default="html,json", help="comma-separated report formats: html,json,md,sarif")
    parser.add_argument("--only", help="comma-separated agents to run (see --list-agents)")
    parser.add_argument("--skip", help="comma-separated agents to skip, e.g. owasp_dependency_check")
    parser.add_argument("--max-parallel", type=int, default=4, help="agents run concurrently (default: 4)")
    parser.add_argument("--clone-timeout", type=int, default=300, help="seconds allowed for git clone")
    parser.add_argument("--strict", action="store_true", help="fail the gate if any agent is unavailable or errors")
    parser.add_argument("--fail-on-gate", action="store_true", help="exit 1 when the quality gate fails (CI mode)")
    parser.add_argument("--list-agents", action="store_true", help="list agents and exit")
    parser.add_argument("--doctor", action="store_true", help="check which external tools are installed and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="log to the console")
    return parser


def _print_agents() -> None:
    for agent in default_agents():
        print(f"  {agent.name:<24} {agent.category:<14} {agent.tool:<24} {agent.description}")


def _print_doctor(config: Config) -> int:
    tools = detect_tools(config)
    for name, path in tools.items():
        print(f"  {'OK     ' if path else 'MISSING'} {name:<17} {path or ''}")
    missing = [name for name, path in tools.items() if not path]
    if missing:
        print(f"\nAgents depending on {', '.join(missing)} will report 'unavailable' and reduce coverage.")
    return 0


def _print_progress(run: AgentRun) -> None:
    print(f"  [{run.status:<11}] {run.name:<24} {run.findings_count:>4} finding(s) "
          f"{run.duration_seconds:7.1f}s  {run.detail}", file=sys.stderr)


def _print_summary(report: ScanReport, paths: List[Path]) -> None:
    print()
    print(report.summary["headline"])
    for reason in report.gate_reasons:
        print(f"  - {reason}")
    print()
    print(f"  {'Category':<15}{'Score':>7}  Grade  Findings")
    for category in report.categories:
        score = "N/A" if category.score is None else f"{category.score:g}"
        print(f"  {category.name:<15}{score:>7}  {category.grade:^5}  {category.findings_count}")
    overall = "N/A" if report.overall_score is None else f"{report.overall_score:g}"
    print(f"  {'Overall':<15}{overall:>7}  {report.grade:^5}  {len(report.findings)}   coverage {report.coverage:.0%}")
    if report.suppressed:
        print(f"  ({len(report.suppressed)} finding(s) suppressed)")
    for warning in report.warnings:
        print(f"  warning: {warning}")
    if report.summary["top_risks"]:
        print("\nTop risks:")
        for item in report.summary["top_risks"][:5]:
            print(f"  {item['id']} [{item['severity']}] {item['location']} - {item['title']}")
    print("\nReports:")
    for path in paths:
        print(f"  {path.resolve()}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging("code-review-agent.log", "INFO", args.verbose)

    if args.list_agents:
        _print_agents()
        return 0
    try:
        config = Config.load(str(args.config or DEFAULT_CONFIG))
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.doctor:
        return _print_doctor(config)
    if not args.target:
        build_parser().print_usage(sys.stderr)
        print("error: a GitHub repository URL is required", file=sys.stderr)
        return 2

    formats = _split(args.format.lower())
    unsupported = [fmt for fmt in formats if fmt not in SUPPORTED_FORMATS]
    if not formats or unsupported:
        print(f"error: --format must be a comma-separated subset of {','.join(SUPPORTED_FORMATS)}", file=sys.stderr)
        return 2

    print(f"Scanning {args.target} ...", file=sys.stderr)
    try:
        report = run_scan(
            args.target,
            config_path=args.config,
            branch=args.branch,
            only=_split(args.only),
            skip=_split(args.skip),
            strict=args.strict,
            max_parallel=args.max_parallel,
            clone_timeout=args.clone_timeout,
            progress=_print_progress,
        )
    except (SourceError, ValueError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    paths = write_reports(report, args.out_dir, formats)
    _print_summary(report, paths)
    return 1 if args.fail_on_gate and report.gate != "PASS" else 0


if __name__ == "__main__":
    sys.exit(main())
