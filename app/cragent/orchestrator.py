"""Single entry point: clone a GitHub repository, run every analysis agent in parallel and emit one scored report."""
from __future__ import annotations

import argparse
import dataclasses
import logging
import os
import pickle
import sys
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from cragent.agents import Agent, ScanContext, default_agents
from cragent.agents import triage
from cragent.agents.base import find_executable, has_python_module
from cragent.engine.config import Config, ConfigError
from cragent.engine.discovery import discover_files, git_diff_files, is_test_path
from cragent.engine import fix_advisor
from cragent.engine.languages import language_label
from cragent.engine.logging_setup import get_logger, setup_logging
from cragent.engine.report_render import SUPPORTED_FORMATS, write_reports
from cragent.engine.repo_source import SourceError, open_source
from cragent.engine.response_model import (
    DISABLED,
    ERROR,
    EVALUATED_STATUSES,
    PERFORMANCE,
    SCHEMA_VERSION,
    THREAD_SAFETY,
    AgentRun,
    ScanReport,
    StandardFinding,
)
from cragent.engine.scorecard import (
    evaluate_gate,
    grade,
    overall_score,
    score_categories,
    scored_findings,
    scorecard_settings,
)
from cragent.engine.taxonomy import SecurityTaxonomy
from cragent.scanner import code_annotation
from cragent.scanner.dependency_policy import DependencyPolicy, apply_advisory_escalations

LOGGER = get_logger("orchestrator")
DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "scanner.yaml"
# Set when a timed-out agent thread is still running; Python cannot kill threads, so the CLI hard-exits.
_ABANDONED_THREADS = False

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
        "git": find_executable("git"),
        "java": find_executable("java"),
        "gitleaks": find_executable(str(settings.get("gitleaks_command", "gitleaks"))),
        "semgrep": find_executable(str(settings.get("semgrep_command", "semgrep"))),
        "bandit": find_executable(str(settings.get("bandit_command", "bandit"))),
        "pip-audit": f"{sys.executable} -m pip_audit" if has_python_module("pip_audit") else None,
        "osv-scanner": find_executable(str(settings.get("osv_scanner_command", "osv-scanner"))),
        "scorecard": find_executable(str(settings.get("openssf_scorecard_command", "scorecard"))),
        "dependency-check": find_executable(dependency_check)
        or find_executable("dependency-check.sh") or find_executable("dependency-check.bat"),
    }


def _safe_stage(name: str, warnings: List[str], fn: Callable[[], Any], fallback: Any = None) -> Any:
    """Run an optional post-scan stage; a failure degrades the report instead of aborting the scan."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        LOGGER.exception("stage %s failed", name)
        warnings.append(f"{name} failed ({type(exc).__name__}: {exc}); results reported without it")
        return fallback


def _segregate_findings(
    root: str,
    config: Config,
    findings: List[StandardFinding],
    runs: List[AgentRun],
    kloc: Dict[str, float],
    kb_path: Optional[str],
    confirmed_only: bool,
) -> Tuple[List[StandardFinding], List[Dict[str, Any]], Optional[Dict[str, Any]], List[str]]:
    if not findings:
        return findings, [], {"total": 0, "true_positive": 0, "needs_review": 0, "false_positive": 0}, []
    repo_root = str(Path(__file__).resolve().parents[2])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from triage_layer.fp_segregator import FindingSegregator, TriageOptions
    from triage_layer.models import FALSE_POSITIVE, NEEDS_REVIEW, TRUE_POSITIVE

    payload = {
        "schema_version": SCHEMA_VERSION,
        "findings": [f.to_dict() for f in findings],
        "inventory": {"kloc": kloc.get(THREAD_SAFETY, 0.0)},
        "agents": [dataclasses.asdict(r) for r in runs],
    }
    options = TriageOptions(
        ignore_patterns=config.ignore_patterns,
        scorecard=scorecard_settings(config.data),
    )
    triaged = FindingSegregator(root, kb_path=kb_path, options=options).triage(payload)
    kept: List[StandardFinding] = []
    filtered: List[Dict[str, Any]] = []
    for finding, tf in zip(findings, triaged.findings):
        finding.metadata["triage"] = {
            "verdict": tf.verdict,
            "confidence": tf.confidence,
            "reason_code": tf.reason_code,
            "reason": tf.segregation_reason,
        }
        drop = tf.verdict == FALSE_POSITIVE or (confirmed_only and tf.verdict != TRUE_POSITIVE)
        if drop:
            filtered.append({
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "category": finding.category,
                "location": finding.location,
                "title": finding.title,
                "agent": finding.agent,
                "fingerprint": finding.fingerprint,
                "file": finding.file,
                "line": finding.line,
                "tool": finding.tool,
                "verdict": tf.verdict,
                "reason_code": tf.reason_code,
                "reason": tf.segregation_reason,
                "confidence": tf.confidence,
            })
        else:
            kept.append(finding)
    triage_summary = {
        "total": triaged.metrics.total_findings,
        "true_positive": triaged.metrics.by_verdict.get(TRUE_POSITIVE, 0),
        "needs_review": triaged.metrics.by_verdict.get(NEEDS_REVIEW, 0),
        "false_positive": triaged.metrics.by_verdict.get(FALSE_POSITIVE, 0),
        "confirmed_only": confirmed_only,
    }
    return kept, filtered, triage_summary, list(triaged.warnings)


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
    diff_base: Optional[str] = None,
    kb_path: Optional[str] = None,
    confirmed_only: bool = False,
    agent_timeout_sec: Optional[int] = None,
    progress: Optional[ProgressCallback] = None,
) -> ScanReport:
    started = time.perf_counter()
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    config = Config.load(str(config_path or DEFAULT_CONFIG))
    agents = select_agents(only, skip)
    timeout_sec = int(
        agent_timeout_sec
        if agent_timeout_sec is not None
        else (config.data.get("agent_timeout_sec") or config.limits.get("agent_timeout_sec") or 300)
    )

    source = open_source(target, branch=branch, clone_timeout=clone_timeout)
    try:
        explicit_files: Optional[List[str]] = None
        changed_rel: Optional[List[str]] = None
        diff_warnings: List[str] = []
        if diff_base:
            diff_abs, diff_warnings = git_diff_files(source.root, diff_base)
            if diff_abs is not None:
                explicit_files = diff_abs
                root_resolved = Path(source.root).resolve()
                changed_rel = []
                for p in diff_abs:
                    try:
                        changed_rel.append(Path(p).resolve().relative_to(root_resolved).as_posix())
                    except ValueError:
                        pass

        files, _, discovery_warnings = discover_files(source.root, config, explicit_files=explicit_files)
        if not (config.data.get("analysis") or {}).get("include_tests", False):
            files = [ref for ref in files if not is_test_path(ref.rel_path, config)]
        ctx = ScanContext(root=source.root, config=config, files=files, changed_files=changed_rel)
        kloc = {THREAD_SAFETY: ctx.kloc(), PERFORMANCE: ctx.kloc("java")}
        runs, findings = _run_agents(agents, ctx, max_parallel, progress, agent_timeout_sec=timeout_sec)
        rules, warnings = triage.load_suppressions(config.data, source.root)
        if kb_path:
            kb_rules, kb_warnings = triage.load_kb_suppressions(kb_path)
            rules.extend(kb_rules)
            warnings.extend(kb_warnings)
        findings, suppressed = triage.apply_suppressions(findings, source.root, rules)
        triage.classify(findings)
        findings = triage.deduplicate(findings)
        unfiltered = findings
        findings, seg_suppressed, triage_summary, seg_warnings = _safe_stage(
            "triage layer", warnings,
            lambda: _segregate_findings(source.root, config, unfiltered, runs, kloc, kb_path,
                                        confirmed_only=confirmed_only),
            fallback=(unfiltered, [], None, []),
        )
        suppressed.extend(seg_suppressed)
        warnings.extend(seg_warnings)
        annotation_summary = _safe_stage("code annotation", warnings, lambda: code_annotation.annotate_files(files))
    finally:
        source.cleanup()
    warnings = list(diff_warnings) + list(discovery_warnings) + warnings

    dep_policy = _safe_stage("dependency policy", warnings, lambda: DependencyPolicy.from_config(config))
    if dep_policy is not None:
        _safe_stage("advisory escalation", warnings, lambda: apply_advisory_escalations(findings, dep_policy))
    taxonomy = _safe_stage("security taxonomy", warnings, lambda: SecurityTaxonomy.from_config(config))
    if taxonomy is not None:
        _safe_stage("taxonomy tagging", warnings, lambda: taxonomy.apply(findings))
    target_info = source.describe()
    _safe_stage("fix advisor", warnings, lambda: fix_advisor.enrich(findings, target_info))
    settings = scorecard_settings(config.data)
    categories = score_categories(findings, runs, kloc, settings)
    overall = overall_score(categories)
    gate, reasons = evaluate_gate(overall, categories, findings, runs, settings, strict=strict)

    selected = [run for run in runs if run.status != DISABLED]
    coverage = sum(run.status in EVALUATED_STATUSES for run in selected) / len(selected) if selected else 0.0
    summary = triage.summarize(findings)
    summary["headline"] = _headline(gate, overall, findings, runs, settings)
    if taxonomy is not None:
        owasp = _safe_stage("OWASP coverage", warnings, lambda: taxonomy.coverage(findings, runs))
        if owasp is not None:
            summary["owasp_top_10"] = owasp
    if triage_summary is not None:
        summary["triage"] = triage_summary
    if annotation_summary is not None:
        summary["code_annotation"] = annotation_summary

    languages: Dict[str, int] = {}
    for ref in files:
        label = language_label(ref.language)
        languages[label] = languages.get(label, 0) + 1

    report = ScanReport(
        scan_id=uuid.uuid4().hex[:12],
        generated_at=generated_at,
        duration_seconds=round(time.perf_counter() - started, 2),
        target=target_info,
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


def _run_agent_worker(agent: Agent, ctx: ScanContext) -> Tuple[AgentRun, List[StandardFinding]]:
    """Top-level worker function for ProcessPoolExecutor / ThreadPoolExecutor."""
    return agent.run(ctx)


def _execute_agent_pool(
    pool_cls,
    pool_agents: List[Agent],
    ctx: ScanContext,
    max_workers: int,
    agent_timeout_sec: int,
    runs: Dict[str, AgentRun],
    findings: List[StandardFinding],
    progress: Optional[ProgressCallback],
) -> None:
    if not pool_agents:
        return
    timed_out = False
    kwargs = {"max_workers": max(1, min(max_workers, len(pool_agents)))}
    if pool_cls is ThreadPoolExecutor:
        kwargs["thread_name_prefix"] = "agent"
    pool = pool_cls(**kwargs)
    try:
        future_meta: Dict[object, Tuple[Agent, float]] = {}
        for agent in pool_agents:
            try:
                fut = pool.submit(_run_agent_worker, agent, ctx)
                future_meta[fut] = (agent, time.monotonic())
            except (pickle.PicklingError, TypeError) as exc:
                if pool_cls is ProcessPoolExecutor:
                    LOGGER.warning("agent %s could not be pickled for process pool (%s); running inline", agent.name, exc)
                    try:
                        run, agent_findings = agent.run(ctx)
                    except Exception as inner_exc:  # noqa: BLE001
                        run = AgentRun(agent.name, agent.category, agent.tool, ERROR,
                                       detail=f"{type(inner_exc).__name__}: {inner_exc}"[:500])
                        agent_findings = []
                    runs[run.name] = run
                    findings.extend(agent_findings)
                    if progress:
                        progress(run)
                else:
                    run = AgentRun(agent.name, agent.category, agent.tool, ERROR,
                                   detail=f"{type(exc).__name__}: {exc}"[:500])
                    runs[run.name] = run
                    if progress:
                        progress(run)

        pending = set(future_meta.keys())
        while pending:
            now = time.monotonic()
            next_deadline = min(start + agent_timeout_sec for (_, start) in (future_meta[f] for f in pending))
            wait_sec = max(0.05, min(0.5, next_deadline - now))
            done, pending = wait(pending, timeout=wait_sec, return_when=FIRST_COMPLETED)

            for fut in done:
                agent, start_t = future_meta[fut]
                try:
                    run, agent_findings = fut.result()
                except Exception as exc:  # noqa: BLE001
                    LOGGER.exception("agent %s crashed", agent.name)
                    run = AgentRun(
                        agent.name, agent.category, agent.tool, ERROR,
                        duration_seconds=round(time.monotonic() - start_t, 2),
                        detail=f"{type(exc).__name__}: {exc}"[:500],
                    )
                    agent_findings = []
                runs[run.name] = run
                findings.extend(agent_findings)
                if progress:
                    progress(run)

            now = time.monotonic()
            expired = [f for f in pending if now - future_meta[f][1] >= agent_timeout_sec]
            for fut in expired:
                pending.remove(fut)
                fut.cancel()
                timed_out = True
                agent, start_t = future_meta[fut]
                LOGGER.error("agent %s timed out after %ss", agent.name, agent_timeout_sec)
                run = AgentRun(
                    agent.name, agent.category, agent.tool, ERROR,
                    duration_seconds=round(now - start_t, 2),
                    detail=f"agent timed out after {agent_timeout_sec}s",
                )
                runs[run.name] = run
                if progress:
                    progress(run)
    finally:
        if timed_out and pool_cls is ProcessPoolExecutor:
            _terminate_workers(pool)
        elif timed_out:
            global _ABANDONED_THREADS
            _ABANDONED_THREADS = True
        pool.shutdown(wait=not timed_out, cancel_futures=timed_out)


def _terminate_workers(pool: ProcessPoolExecutor) -> None:
    """Kill worker processes still running a timed-out agent (cancel() cannot stop a running task)."""
    terminate = getattr(pool, "terminate_workers", None)  # Python 3.14+
    if callable(terminate):
        terminate()
        return
    for process in list((getattr(pool, "_processes", None) or {}).values()):
        if process.is_alive():
            process.terminate()


def _run_agents(
    agents: List[Agent],
    ctx: ScanContext,
    max_parallel: int,
    progress: Optional[ProgressCallback],
    agent_timeout_sec: int = 300,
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

    cpu_agents = [agent for agent in runnable if getattr(agent, "cpu_bound", False)]
    io_agents = [agent for agent in runnable if not getattr(agent, "cpu_bound", False)]

    findings: List[StandardFinding] = []
    _execute_agent_pool(ProcessPoolExecutor, cpu_agents, ctx, max_parallel, agent_timeout_sec, runs, findings, progress)
    _execute_agent_pool(ThreadPoolExecutor, io_agents, ctx, max_parallel, agent_timeout_sec, runs, findings, progress)
    return [runs[agent.name] for agent in agents], findings


def _headline(gate: str, overall: Optional[float], findings: List[StandardFinding], runs: List[AgentRun],
              settings: Dict[str, Any]) -> str:
    critical = sum(item.severity == "Critical" for item in findings)
    high = sum(item.severity == "High" for item in findings)
    files = len({item.file for item in findings if item.file})
    score = "N/A" if overall is None else f"{overall:g}/100 (grade {grade(overall)})"
    unscored = len(findings) - len(scored_findings(findings, settings))
    headline = (f"Quality gate {gate}: overall {score}. {len(findings)} finding(s) - "
                f"{critical} critical, {high} high - across {files} file(s)/package(s).")
    if unscored:
        headline += f" {unscored} low-confidence or informational finding(s) are reported but not scored."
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
    parser.add_argument("--diff-base", help="git ref to diff against (e.g. origin/main); scan only modified/added files")
    parser.add_argument("--kb-path", help="path to knowledge_base.json with suppressed fingerprints")
    parser.add_argument("--config", help=f"scanner configuration (default: {DEFAULT_CONFIG.name})")
    parser.add_argument("--out-dir", default="reports", help="directory for report files (default: reports)")
    parser.add_argument("--confirmed-only", action="store_true",
                        help="include only TRUE_POSITIVE findings in the final report (exclude NEEDS_REVIEW)")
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
    global _ABANDONED_THREADS
    _ABANDONED_THREADS = False
    args = build_parser().parse_args(argv)

    if args.list_agents:
        _print_agents()
        return 0
    try:
        config = Config.load(str(args.config or DEFAULT_CONFIG))
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    log_settings = config.data.get("logging") or {}
    setup_logging(log_settings.get("file", "code-review-agent.log"), log_settings.get("level", "INFO"), args.verbose)
    if args.doctor:
        return _print_doctor(config)
    if not args.target:
        build_parser().print_usage(sys.stderr)
        print("error: a GitHub repository URL or local directory is required", file=sys.stderr)
        return 2

    formats = _split(args.format.lower())
    unsupported = [fmt for fmt in formats if fmt not in SUPPORTED_FORMATS]
    if not formats or unsupported:
        print(f"error: --format must be a comma-separated subset of {','.join(SUPPORTED_FORMATS)}", file=sys.stderr)
        return 2
    if args.max_parallel < 1:
        print("error: --max-parallel must be at least 1", file=sys.stderr)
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
            diff_base=args.diff_base,
            kb_path=args.kb_path,
            confirmed_only=args.confirmed_only,
            progress=_print_progress,
        )
    except (SourceError, ValueError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    paths = write_reports(report, args.out_dir, formats)
    try:
        _print_summary(report, paths)
    except Exception as exc:  # noqa: BLE001
        print(f"warning: could not print summary: {exc}", file=sys.stderr)
    code = 1 if args.fail_on_gate and report.gate != "PASS" else 0
    if _ABANDONED_THREADS:
        _hard_exit(code)
    return code


def _hard_exit(code: int) -> None:
    """Exit without joining agent threads that ignored their timeout; reports are already on disk."""
    sys.stdout.flush()
    sys.stderr.flush()
    logging.shutdown()
    os._exit(code)


if __name__ == "__main__":
    sys.exit(main())
