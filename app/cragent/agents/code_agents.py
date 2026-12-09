"""Agents that review source code for concurrency and performance defects."""
from __future__ import annotations

from typing import List

from cragent.agents.base import Agent, AgentOutcome, ScanContext
from cragent.engine.response_model import (
    COMPLETE,
    PARTIAL,
    PERFORMANCE,
    SKIPPED,
    THREAD_SAFETY,
    StandardFinding,
)
from cragent.engine.runner import scan
from cragent.scanner import ai_quality, hot_path, java_performance


class ThreadSafetyAgent(Agent):
    name = "thread_safety"
    category = THREAD_SAFETY
    tool = "cragent engine"
    cpu_bound = True
    description = (
        "Java shared mutable state, unsafe lazy init, blocking in async code, executor lifecycle, "
        "lock ordering; Python/JS shared-state and event-loop blocking."
    )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        if not ctx.files:
            return AgentOutcome(SKIPPED, detail="no supported source files")
        report = scan(path=ctx.root, config=ctx.config, explicit_files=ctx.paths())
        findings = [
            StandardFinding(
                agent=self.name,
                tool=self.tool,
                category=THREAD_SAFETY,
                severity=raw.get("severity"),
                rule_id=str(raw.get("rule") or "concurrency_issue"),
                title=str(raw.get("issue") or "Potential concurrency issue"),
                file=raw.get("file"),
                line=raw.get("line"),
                remediation=str(raw.get("fix") or ""),
                code_snippet=raw.get("snippet") or "",
                metadata={"language": raw.get("language")},
            )
            for dimension in report.get("dimensions", [])
            for raw in dimension.get("findings", [])
        ]
        errors = report.get("errors") or []
        detail = f"{report.get('files_scanned', 0)} file(s) analysed"
        if errors:
            detail += f"; {len(errors)} file(s) could not be analysed"
        return AgentOutcome(PARTIAL if errors else COMPLETE, findings, detail)


class PerformanceAgent(Agent):
    name = "java_performance"
    category = PERFORMANCE
    tool = "cragent performance rules"
    cpu_bound = True
    description = (
        "N+1 repository/remote calls, regex/string work and polling in loops, per-call HTTP clients and "
        "ObjectMappers, unbounded pools, findAll-then-filter, EAGER fetching, eager debug logging (Java)."
    )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        java_files = ctx.paths("java")
        if not java_files:
            return AgentOutcome(SKIPPED, detail="no Java sources")
        findings: List[StandardFinding] = []
        failed = 0
        for path in java_files:
            try:
                raw_findings = hot_path.scan_file(path) + java_performance.scan_file(path)
            except Exception:  # noqa: BLE001 - one unreadable file must not hide the rest
                failed += 1
                continue
            for raw in raw_findings:
                findings.append(self._to_finding(ctx, raw))
        detail = f"{len(java_files)} Java file(s) analysed"
        if failed:
            detail += f"; {failed} file(s) could not be read"
        return AgentOutcome(PARTIAL if failed else COMPLETE, findings, detail)

    def _to_finding(self, ctx: ScanContext, raw: dict) -> StandardFinding:
        reason = str(raw.get("reason") or "Potential performance issue")
        rule = raw.get("rule")
        remediation = raw.get("recommendation")
        if not rule:
            n_plus_one = "N+1" in reason
            rule = "n_plus_one_call" if n_plus_one else "hot_path_allocation"
            remediation = (
                "Batch the DB/API call outside the loop (bulk fetch, IN clause or cache)." if n_plus_one else
                "Hoist expensive objects (Pattern, formatters, builders) out of the loop and reuse them."
            )
        return StandardFinding(
            agent=self.name,
            tool=self.tool,
            category=PERFORMANCE,
            severity=raw.get("severity"),
            rule_id=str(rule),
            title=reason,
            file=ctx.relpath(raw.get("file")),
            line=raw.get("line"),
            remediation=str(remediation),
            code_snippet=raw.get("code_snippet") or "",
        )


class AiQualityAgent(Agent):
    name = "ai_quality"
    category = PERFORMANCE
    tool = "cragent ai-quality rules"
    cpu_bound = True
    description = (
        "AI-generated code quality checks: silent empty error handlers, stub/unimplemented functions, "
        "and unfinished placeholder comments across Java, Python, and JS/TS."
    )

    def execute(self, ctx: ScanContext) -> AgentOutcome:
        if not ctx.files:
            return AgentOutcome(SKIPPED, detail="no supported source files")
        findings: List[StandardFinding] = []
        failed = 0
        for ref in ctx.files:
            try:
                raw_findings = ai_quality.scan_file(ref.path, language=ref.language)
            except Exception:  # noqa: BLE001 - one unreadable file must not hide the rest
                failed += 1
                continue
            for raw in raw_findings:
                findings.append(
                    StandardFinding(
                        agent=self.name,
                        tool=self.tool,
                        category=PERFORMANCE,
                        severity=raw.get("severity"),
                        rule_id=str(raw.get("rule") or "AI-QUALITY"),
                        title=str(raw.get("title") or "AI code quality issue"),
                        file=ctx.relpath(raw.get("file")),
                        line=raw.get("line"),
                        remediation=str(raw.get("remediation") or ""),
                        code_snippet=str(raw.get("snippet") or ""),
                        metadata={"language": ref.language},
                    )
                )
        detail = f"{len(ctx.files)} file(s) analysed"
        if failed:
            detail += f"; {failed} file(s) could not be read"
        return AgentOutcome(PARTIAL if failed else COMPLETE, findings, detail)
