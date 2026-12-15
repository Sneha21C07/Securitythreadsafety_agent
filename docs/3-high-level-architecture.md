# High-level architecture

```mermaid
flowchart LR
    subgraph Clients
        CS["Copilot Studio"]
        CI["Other repo CI<br/>workflow_call"]
        DEV["Developer CLI"]
    end

    subgraph Pipeline["GitHub Actions: run-from-app.yml"]
        J1["scan-remote"]
        J2["scan-checkout"]
        J3["tests"]
    end

    subgraph Core["cragent engine"]
        SRC["Source<br/>clone / local"]
        DISC["Discovery"]
        AG["Agents x16<br/>Thread-Safety · Performance · Security"]
        POST["Post-processing<br/>suppress · dedupe · enrich"]
        SCORE["Scorecard + Gate"]
        OUT["Reports<br/>HTML · JSON · MD · SARIF"]
    end

    TL["Triage layer<br/>false-positive filter"]
    CFG["config/*.yaml<br/>rules · policies · thresholds"]
    EXT["External tools + data<br/>Gitleaks · Semgrep · Bandit ·<br/>OSV.dev · package registries"]
    RES["Result JSON<br/>code-risk-scan/v1"]
    GH["GitHub Issues /<br/>Code Scanning"]

    CS --> J1
    CI --> J2
    DEV --> Core
    J1 & J2 --> SRC
    SRC --> DISC --> AG --> POST --> SCORE --> OUT
    POST <--> TL
    AG <--> EXT
    CFG -.-> AG & POST & SCORE & TL
    OUT --> RES --> GH
    GH --> CS
```
