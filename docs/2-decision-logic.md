# Decision logic and algorithm per file

```mermaid
flowchart TB
    subgraph W["run-from-app.yml"]
        W1{"URL / ref / skip / token valid?"} -- no --> W2["status failed"]
        W1 -- yes --> W3["run scan"] --> W4{"exit code"}
        W4 -- "0" --> W5["PASS"]
        W4 -- "1" --> W6["FAIL, job still green"]
        W4 -- "2 / 124 / 137" --> W7["error / timeout"]
    end

    subgraph O["orchestrator.py"]
        O1["Config.load + select_agents<br/>unknown agent name = error"] --> O2["open_source"] --> O3["discover_files"]
        O3 --> O4["_run_agents"]
        O4 --> O5{"cpu_bound?"}
        O5 -- yes --> O6["ProcessPool<br/>thread_safety, java_performance, ai_quality"]
        O5 -- no --> O7["ThreadPool<br/>13 security agents"]
        O6 & O7 --> O8{"agent over timeout?"} -- yes --> O9["mark ERROR, continue"]
        O8 -- no --> O10["collect findings"]
        O10 --> O11["_safe_stage: each later step<br/>fails = warning, scan continues"]
    end

    subgraph RS["repo_source.py"]
        RS1{"https://github.com/owner/repo?"} -- no --> RS2["SourceError, exit 2"]
        RS1 -- yes --> RS3["git clone --depth 1<br/>token via git config"] --> RS4["cleanup temp dir"]
    end

    subgraph DS["discovery.py"]
        DS1{"ignored path / > 1 MB /<br/>binary / unsupported?"} -- yes --> DS2["skip"]
        DS1 -- no --> DS3{"test path and include_tests false?"} -- yes --> DS2
        DS3 -- no --> DS4["keep, max 5000 files"]
    end

    subgraph AB["agents/base.py"]
        AB1{"selected?"} -- no --> AB2["DISABLED"]
        AB1 -- yes --> AB3{"enabled in config?"} -- no --> AB2
        AB3 -- yes --> AB4{"tool installed?"} -- no --> AB5["UNAVAILABLE"]
        AB4 -- yes --> AB6["execute"] --> AB7{"result"}
        AB7 -- "nothing to scan" --> AB8["SKIPPED"]
        AB7 -- "some errors" --> AB9["PARTIAL"]
        AB7 -- ok --> AB10["COMPLETE"]
        AB7 -- exception --> AB11["ERROR"]
    end

    subgraph SC["scanner/*"]
        SC1["thread-safety rules: shared state, lazy init,<br/>lock order, executors, async blocking"]
        SC2["performance: N+1, loop work, HTTP clients"]
        SC3["security: regex rules, bandit, semgrep,<br/>gitleaks minus ignored paths"]
        SC4["dependencies: OSV, lifecycle EOL,<br/>licence / banned policy"]
    end

    subgraph TR["agents/triage.py"]
        TR1{"suppressed by cragent:ignore,<br/>config or KB?"} -- yes --> TR2["move to suppressed"]
        TR1 -- no --> TR3["deduplicate same location + issue<br/>keep worst severity, number F-0001.."]
    end

    subgraph FP["triage_layer/fp_segregator.py"]
        FP1{"governance suppression?"} -- active --> FPX["FALSE_POSITIVE"]
        FP1 -- expired --> FPN["NEEDS_REVIEW"]
        FP1 -- none --> FP2{"dependency finding?"}
        FP2 -- yes --> FP3{"CVE subsystem unreferenced?"} -- yes --> FPN
        FP3 -- no --> FP8
        FP2 -- no --> FP4{"test path / comment /<br/>docstring / dead branch?<br/>(not for secrets)"} -- yes --> FPX
        FP4 -- no --> FP5{"proof: sanitizer, static input,<br/>lock, synchronized, immutable,<br/>outside loop, placeholder secret?"} -- yes --> FPX
        FP5 -- no --> FP8["confidence = scanner baseline<br/>+0.18 attack surface<br/>+0.10 core package<br/>-0.12 internal utility"]
        FP8 --> FP9{"confidence"}
        FP9 -- ">= 0.75" --> FPT["TRUE_POSITIVE"]
        FP9 -- "<= 0.40" --> FPX
        FP9 -- between --> FPN
    end

    subgraph SCR["scorecard.py"]
        S1["penalties<br/>code: C15 H7 M3 L1<br/>security: C40 H15 M5 L1"] --> S2{"category"}
        S2 -- "Thread-Safety / Performance" --> S3["budget = max(1, KLOC) x 30"]
        S2 -- Security --> S4["budget = 100"]
        S3 & S4 --> S5["score = 100 x (1 - penalty / budget)"]
        S5 --> S6["overall = 40% TS + 40% SEC + 20% PERF"]
        S6 --> S7{"overall >= 80 and every category >= 60<br/>and no Critical?"}
        S7 -- yes --> S8["PASS"]
        S7 -- no --> S9["FAIL"]
    end

    subgraph RR["report_render.py + scan_result.py"]
        R1["render each format separately"] --> R2{"at least one written?"}
        R2 -- no --> R3["error, exit 2"]
        R2 -- yes --> R4["result.json: completed / failed<br/>trim findings if body > 60k"]
    end

    W3 --> O1
    O2 --> RS1
    O3 --> DS1
    O4 --> AB1
    AB6 --> SC
    O11 --> TR1
    TR3 --> FP1
    FPT & FPN --> S1
    S8 & S9 --> R1
```
