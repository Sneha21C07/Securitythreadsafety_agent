# Workflow (start to end)

```mermaid
flowchart TD
    A([Copilot Studio sends repository_dispatch<br/>target_url, ref, request_id, token_enc]) --> B[run-from-app.yml: scan-remote job]
    B --> C{Validate inputs}
    C -- invalid --> R
    C -- valid --> D[Install Python deps + Gitleaks]
    D --> E{token_enc sent?}
    E -- yes --> E1[Decrypt with SCAN_TOKEN_PRIVATE_KEY<br/>mask and export GITHUB_TOKEN]
    E -- no --> E2[Use SCAN_REPO_TOKEN]
    E1 --> F
    E2 --> F[scripts/orchestrator.py<br/>420 s time limit]
    F --> G[Clone repo shallow]
    G --> H[Discover source files]
    H --> I[Run 16 agents in parallel]
    I --> J[Suppress + deduplicate]
    J --> K[Triage layer removes false positives]
    K --> L[Taxonomy tags + fix advice]
    L --> M[Score categories + quality gate]
    M --> N[Write reports html / json / md / sarif]
    N --> O{Exit code}
    O -- "0 PASS / 1 FAIL" --> R
    O -- "2 error / 124,137 timeout" --> R
    R[scan_result.py builds result.json + issue body] --> S[Upload artifacts]
    S --> T[Create + close issue 'Scan result request_id']
    T --> U([Copilot Studio reads the issue JSON])
```
