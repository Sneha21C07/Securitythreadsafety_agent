# Code Risk Scanner

Scans a GitHub repository for **thread-safety**, **performance** and **security** risks with a set of
parallel agents, and produces **one scored report** (HTML, JSON, Markdown) with a quality-gate decision.

```powershell
python scripts/orchestrator.py https://github.com/<owner>/<repo>
```

## Agents

| Agent | Category | Tool | Checks |
| --- | --- | --- | --- |
| `thread_safety` | Thread-Safety | built-in engine | Shared mutable state, unsafe lazy init, blocking in async code, executor lifecycle, lock ordering (Java); shared state and event-loop blocking (Python, JS/TS) |
| `java_performance` | Performance | built-in | N+1 DB/API calls, expensive allocations in loops, unbounded pools, EAGER fetching (Java) |
| `ai_quality` | Performance | built-in | Silent error handlers, stub functions, placeholder comments |
| `secure_code_patterns` | Security | built-in | Hardcoded credentials, SQL injection, unsafe deserialization / code execution, XXE, weak crypto, TLS bypass |
| `config_security` | Security | built-in | Spring `application.yml`/properties and Dockerfile hardening |
| `access_control` | Security | built-in | Missing endpoint authorization, public state-changing routes, IDOR |
| `source_ip` | Security | built-in | Copyleft SPDX identifiers, GPL headers, third-party copyright notices |
| `bandit` | Security | Bandit | Python static security analysis |
| `semgrep` | Security | Semgrep | Rule packs in [config/semgrep](config/semgrep) and [config/semgrep-security.yaml](config/semgrep-security.yaml) |
| `gitleaks` | Security | Gitleaks | Secrets in repository files (values redacted) |
| `osv_dependencies` | Security | OSV.dev + pip-audit | Known CVEs in pinned Maven, npm and Python dependencies |
| `osv_scanner` | Security | osv-scanner | Polyglot lockfile scan; temporary npm resolution for projects without a lockfile |
| `owasp_dependency_check` | Security | OWASP Dependency-Check | NVD-backed dependency analysis |
| `dependency_lifecycle` | Security | registries + endoflife.date | Deprecated / yanked / EOL packages and runtimes |
| `dependency_policy` | Security | dependency-policy.yaml | Banned packages and license compliance |
| `openssf_scorecard` | Security | OpenSSF Scorecard | Repository supply-chain posture (requires GitHub access) |

After the agents run, findings flow through one pipeline:

```text
discover files -> agents (process pool for CPU-bound, thread pool for I/O) -> suppressions (config,
.cragent-suppressions.yml, inline cragent:ignore, knowledge base) -> de-duplication across tools ->
FP segregator (triage_layer: TRUE_POSITIVE / NEEDS_REVIEW / FALSE_POSITIVE) -> dependency policy escalation ->
OWASP/CWE taxonomy -> fix advisor (where + suggestion) -> scorecard -> quality gate -> HTML/JSON/MD/SARIF
```

## Setup

```powershell
python -m pip install -r requirements.txt
python scripts/orchestrator.py --doctor
```

`--doctor` shows which external tools were found. Missing tools don't stop a scan: their agents report
`unavailable` and the report shows reduced coverage. For full coverage, also install
[Gitleaks](https://github.com/gitleaks/gitleaks) and
[OWASP Dependency-Check](https://github.com/jeremylong/DependencyCheck) (requires Java) and put them on `PATH`.
Setting `NVD_API_KEY` speeds up Dependency-Check database updates.

GitHub Actions installs and caches OSV Scanner, OpenSSF Scorecard, and OWASP Dependency-Check automatically.
Dependency-Check's NVD database is updated without a key by a separate background job; scans use only a cache
updated within the last three days. The first scan may report OWASP as unavailable while this slow initial update
runs; retry after the background job succeeds. For supported npm lockfiles, Dependency-Check's npm audit submits
dependency information to the public npm audit API. Set `dependency_check_npm_audit_enabled: false` to disable it;
offline scans also disable it. Projects without supported lockfiles or with audit errors remain partial, not clean.
No NVD key is required for these checks.

Scorecard needs a GitHub token with access to the target repository. Locally, OSV Scanner and npm
must be on `PATH`. When an npm project has no lockfile, the scanner resolves supported public-registry version ranges
in a temporary directory, without project scripts or project npm configuration. At most three manifests are resolved,
subject to a time limit. Unsupported dependencies and failed resolutions are reported as partial coverage. Resolved
versions may differ from deployed versions: their findings require review and do not affect the score or gate.

## Usage

```powershell
# Public repository
python scripts/orchestrator.py https://github.com/spring-guides/gs-rest-service

# Private repository: token is read from the environment, never from the command line
$env:GITHUB_TOKEN = "<token with read access>"
python scripts/orchestrator.py https://github.com/my-org/my-service --branch develop

# CI: fail the job when the gate fails or a tool is missing
python scripts/orchestrator.py https://github.com/my-org/my-service --strict --fail-on-gate --format json,md

# Faster run without the long-running Dependency-Check
python scripts/orchestrator.py https://github.com/my-org/my-service --skip owasp_dependency_check
```

| Option | Purpose |
| --- | --- |
| `--branch` | Branch or tag to scan (default branch otherwise) |
| `--format` | Any of `html,json,md,sarif` (default `html,json`) |
| `--out-dir` | Output directory (default `reports`) |
| `--only` / `--skip` | Comma-separated agent names (`--list-agents`) |
| `--diff-base` | Scan only files changed against a git ref (e.g. `origin/main`) |
| `--kb-path` | `knowledge_base.json` with approved suppressions |
| `--confirmed-only` | Keep only `TRUE_POSITIVE` findings (drop `NEEDS_REVIEW`) |
| `--strict` | Gate fails if any agent is unavailable or errors |
| `--fail-on-gate` | Exit code 1 when the gate fails |
| `--config` | Alternative configuration (default [config/scanner.yaml](config/scanner.yaml)) |

Exit codes: `0` scan done, `1` gate failed (with `--fail-on-gate`), `2` usage, configuration or clone error.
A local checkout directory is also accepted as the target, which is useful in CI after `actions/checkout`.

## Where + suggestion for every finding

The fix advisor ([app/cragent/engine/fix_advisor.py](app/cragent/engine/fix_advisor.py)) runs on every scan:

- `metadata.where` = `file`, `line`, `location`, `url` (GitHub permalink at the scanned commit) and, for
  dependency findings, `package` with `file` pointing at the manifest.
- `remediation` is always an actionable suggestion, ordered: a direct code-level fix (the scanner's advice or a
  rule/CWE/category-specific fix), then a configuration/mitigation workaround, and a package/version update
  only at the very end. The parts are also in `metadata.fix` (`code_fix`, `mitigation`, `upgrade`).
- `metadata.type` groups the finding: Secret exposure, OWASP vulnerability, Dependency CVE, Dependency policy,
  Thread-safety issue, Performance issue, Dependency lifecycle, License & IP compliance, Supply-chain posture,
  Code quality. Every report (HTML, Markdown, SARIF tags, Copilot Studio `type`/`counts_by_type`) groups by it.

Severity is impact-based, never count-based: Critical is kept only for findings that will crash/hang the
application or leak data (secrets, injection, deserialization, XXE, traversal, deadlocks, ...). Other findings
are capped per type (High for OWASP/thread-safety, Medium for performance and governance) and the original
severity is kept in `metadata.severity_adjusted`. The same finding reported by several tools, rule ids or
advisory aliases is merged into one entry (`metadata.detected_by`, `metadata.also_reported_as`).

The Markdown report lists `File | Line | Issue | Suggestion`, the HTML report links each finding to its
source line, and the Copilot Studio result adds `location`, `url`, `code` and `suggestion` to each finding.
For interactive fixes, pick the **Finding Fixer** agent ([.github/agents/finding-fixer.agent.md](.github/agents/finding-fixer.agent.md))
in Copilot Chat.

## GitHub Actions / Copilot Studio

One workflow, [.github/workflows/run-from-app.yml](.github/workflows/run-from-app.yml), covers every entry point:

| Trigger | Job | Result |
| --- | --- | --- |
| `repository_dispatch` type `run-from-app` (Copilot Studio) | `scan-remote` | Closed issue `Scan result <request_id>` labelled `workflow-result`, body holds `<!-- run-result-json {...} run-result-json -->` (`code-risk-scan/v1`) |
| `workflow_dispatch` | `scan-remote` | Same scan; issue only with `post_result_issue: true` |
| `workflow_call` | `scan-checkout` | Scans the caller's checkout, triages, uploads SARIF, enforces the triaged gate |
| `push` / `pull_request` | `tests` | Unit tests on Python 3.11 and 3.12 |

Copilot Studio payload: `{"event_type": "run-from-app", "client_payload": {"request_id": "...", "target_url": "https://github.com/<owner>/<repo>", "ref": "main"}}`
(`skip_agents` optional). Private targets need the `SCAN_REPO_TOKEN` secret.

Reusable call from another repository (the caller must grant every permission used by the workflow's jobs):

```yaml
jobs:
  code-risk:
    permissions: {contents: read, security-events: write, actions: read, issues: write}
    uses: <org>/<tooling-repo>/.github/workflows/run-from-app.yml@main
    with:
      tooling_repository: <org>/<tooling-repo>
```

## Scoring

Each category gets a 0-100 score from its findings' severity penalties (configured under `scorecard` in
[config/scanner.yaml](config/scanner.yaml)):

- **Thread-Safety** and **Performance** penalties are divided by a budget that scales with code size
  (30 points per KLOC), so large codebases aren't punished for size alone.
- **Security** penalties are absolute (Critical 40, High 15, Medium 5, Low 1): one leaked secret is
  equally serious in any repository.
- Penalties up to half the category budget are deducted linearly; above that, scores decrease gradually
  toward a minimum of 0.1 instead of reaching zero.
- Only real risk costs points: false positives, low-confidence noise (triage confidence below
  `min_triage_confidence`), Low/informational severities and governance types (`non_scoring_types`) stay in the
  report, marked `metadata.scored: false`, but never lower a score or fail the gate.

The overall score is the weighted average (Thread-Safety 40, Security 40, Performance 20) of the categories
that could be evaluated. The quality gate fails when the overall score is below 80, any category is below 60,
or any scored Critical finding exists.

The final category results use the category score and blocking-severity thresholds. Agent results show FAIL
when retained findings are reported, PASS when a completed scan has none, and NOT AVAILABLE TO SCAN
when coverage is incomplete. The scan status and detail explain partial or unavailable runs. A PASS is not a
guarantee that the repository is secure.

## Layout

```text
scripts/orchestrator.py          single entry point
app/cragent/orchestrator.py      coordinator and CLI
app/cragent/agents/              analysis agents and triage
app/cragent/engine/              config, discovery, repo checkout, common model, scorecard, renderers,
                                 fix advisor, Copilot Studio result builder (scan_result.py)
app/cragent/scanner/             Java concurrency/performance scanners and security tool adapters
triage_layer/                    false-positive segregator, triaged gate and SARIF (python -m triage_layer.cli)
config/                          scanner.yaml, semgrep rule packs, taxonomy and policy files
.github/workflows/run-from-app.yml  single CI / Copilot Studio workflow
.github/agents/                  Finding Fixer Copilot agent
tests/                           python -m unittest discover -s tests -t .
```

## Limitations

- Findings are static heuristics and need human review; a clean report is not proof of safety.
- Maven versions managed by a parent BOM can't be resolved by the OSV agent; Dependency-Check covers these.
- Deprecated package checks require resolved package versions. Source IP checks flag selected copyleft and copyright
  headers; they cannot establish whether all code is authorized or detect every unlicensed copy.
- Private repository cloning requires Git 2.31+ (the token is passed through Git's environment config).
