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
| `hot_path_performance` | Performance | built-in | N+1 DB/API calls and expensive allocations in Java loops |
| `secure_code_patterns` | Security | built-in | Hardcoded credentials, SQL injection, unsafe deserialization / code execution, XXE |
| `bandit` | Security | Bandit | Python static security analysis |
| `semgrep` | Security | Semgrep | Rules in [config/semgrep-security.yaml](config/semgrep-security.yaml) |
| `gitleaks` | Security | Gitleaks | Secrets in repository files (values redacted) |
| `osv_dependencies` | Security | OSV.dev + pip-audit | Known CVEs in pinned Maven, npm and Python dependencies |
| `owasp_dependency_check` | Security | OWASP Dependency-Check | NVD-backed dependency analysis, including transitive dependencies |

A **triage** step then merges duplicates reported by several tools, ranks the top risks and hotspot files,
and lists recommended actions.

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
| `--format` | Any of `html,json,md` (default `html,json`) |
| `--out-dir` | Output directory (default `reports`) |
| `--only` / `--skip` | Comma-separated agent names (`--list-agents`) |
| `--strict` | Gate fails if any agent is unavailable or errors |
| `--fail-on-gate` | Exit code 1 when the gate fails |
| `--config` | Alternative configuration (default [config/scanner.yaml](config/scanner.yaml)) |

Exit codes: `0` scan done, `1` gate failed (with `--fail-on-gate`), `2` usage, configuration or clone error.
A local checkout directory is also accepted as the target, which is useful in CI after `actions/checkout`.

## Scoring

Each category gets a 0-100 score from its findings' severity penalties (configured under `scorecard` in
[config/scanner.yaml](config/scanner.yaml)):

- **Thread-Safety** and **Performance** penalties are divided by a budget that scales with code size
  (30 points per KLOC), so large codebases aren't punished for size alone.
- **Security** penalties are absolute (Critical 40, High 15, Medium 5, Low 1): one leaked secret is
  equally serious in any repository.

The overall score is the weighted average (Thread-Safety 40, Security 40, Performance 20) of the categories
that could be evaluated. The quality gate fails when the overall score is below 80, any category is below 60,
or any Critical finding exists.

## Layout

```text
scripts/orchestrator.py          single entry point
app/cragent/orchestrator.py      coordinator and CLI
app/cragent/agents/              analysis agents and triage
app/cragent/engine/              config, discovery, repo checkout, common model, scorecard, renderers
app/cragent/scanner/             Java concurrency/performance scanners and security tool adapters
config/                          scanner.yaml, semgrep-security.yaml
tests/                           python -m unittest discover -s tests -t .
```

## Limitations

- Findings are static heuristics and need human review; a clean report is not proof of safety.
- Maven versions managed by a parent BOM can't be resolved by the OSV agent; Dependency-Check covers these.
- Private repository cloning requires Git 2.31+ (the token is passed through Git's environment config).
