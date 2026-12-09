"""Source IP & copyleft header scanner for source code files."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import List, Optional, Pattern, Sequence, Tuple

from cragent.engine.discovery import FileRef
from cragent.engine.response_model import HIGH, LOW, MEDIUM, SECURITY, StandardFinding

_HEADER_MAX_BYTES = 8192
_SKIP_EXTENSIONS = frozenset({".md", ".rst", ".txt", ".json", ".lock", ".yaml", ".yml", ".svg", ".png", ".jpg"})
_SKIP_FILENAMES = frozenset({"license", "license.md", "license.txt", "copying", "copying.txt", "notice", "notice.txt"})


@dataclass(frozen=True)
class IpRule:
    rule_id: str
    severity: str
    label: str
    pattern: Pattern[str]
    remediation: str


_DEFAULT_RULES: Tuple[IpRule, ...] = (
    IpRule(
        rule_id="IP-STRONG-COPYLEFT-SPDX",
        severity=HIGH,
        label="Strong copyleft SPDX identifier",
        pattern=re.compile(r"SPDX-License-Identifier\s*:\s*(?:AGPL|GPL|SSPL)-[\w.+-]+", re.IGNORECASE),
        remediation="Verify legal approval before including strong-copyleft (GPL/AGPL/SSPL) source code.",
    ),
    IpRule(
        rule_id="IP-WEAK-COPYLEFT-SPDX",
        severity=MEDIUM,
        label="Weak copyleft SPDX identifier",
        pattern=re.compile(r"SPDX-License-Identifier\s*:\s*LGPL-[\w.+-]+", re.IGNORECASE),
        remediation="Confirm LGPL compliance (dynamic linking / attribution requirements) with Legal.",
    ),
    IpRule(
        rule_id="IP-COPYLEFT-HEADER",
        severity=HIGH,
        label="GNU copyleft license header",
        pattern=re.compile(
            r"(?:GNU\s+(?:Affero\s+)?General\s+Public\s+License|"
            r"redistribute\s+it\s+and/or\s+modify\s+it\s+under\s+the\s+terms\s+of\s+the\s+GNU)",
            re.IGNORECASE,
        ),
        remediation="Review whether third-party GPL/AGPL code was copied into the repository without approval.",
    ),
    IpRule(
        rule_id="IP-LGPL-HEADER",
        severity=MEDIUM,
        label="GNU LGPL license header",
        pattern=re.compile(r"GNU\s+Lesser\s+General\s+Public\s+License", re.IGNORECASE),
        remediation="Verify LGPL attribution and linking obligations with Legal.",
    ),
    IpRule(
        rule_id="IP-THIRD-PARTY-COPYRIGHT",
        severity=LOW,
        label="Third-party 'All rights reserved' copyright header",
        pattern=re.compile(r"(?:Copyright\s*(?:\(c\)|©)?\s*\d{4}[^\n]{0,120}All\s+rights\s+reserved)", re.IGNORECASE),
        remediation="Confirm the origin and license of third-party copyrighted source code.",
    ),
)


def _read_header(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(_HEADER_MAX_BYTES)
    except OSError:
        return None


def _is_eligible(ref: FileRef) -> bool:
    name = os.path.basename(ref.rel_path).lower()
    if name in _SKIP_FILENAMES or name.startswith(("license.", "copying.", "notice.")):
        return False
    _, ext = os.path.splitext(name)
    if ext in _SKIP_EXTENSIONS:
        return False
    return True


def scan_files(
    files: Sequence[FileRef],
    *,
    allowed_copyright_owners: Sequence[str] = (),
) -> Tuple[List[StandardFinding], int]:
    findings: List[StandardFinding] = []
    scanned = 0
    owners_lower = [owner.strip().lower() for owner in allowed_copyright_owners if owner.strip()]

    for ref in files:
        if not _is_eligible(ref):
            continue
        header = _read_header(ref.path)
        if header is None:
            continue
        scanned += 1
        lines = header.splitlines()
        seen_rules: set[str] = set()

        for rule in _DEFAULT_RULES:
            for match in rule.pattern.finditer(header):
                if rule.rule_id in seen_rules:
                    break
                matched_text = match.group(0)
                if rule.rule_id == "IP-THIRD-PARTY-COPYRIGHT" and owners_lower:
                    low_match = matched_text.lower()
                    if any(owner in low_match for owner in owners_lower):
                        continue
                line_no = header.count("\n", 0, match.start()) + 1
                snippet = lines[line_no - 1].strip() if line_no <= len(lines) else matched_text.strip()
                seen_rules.add(rule.rule_id)
                findings.append(
                    StandardFinding(
                        agent="source_ip",
                        tool="built-in IP rules",
                        category=SECURITY,
                        severity=rule.severity,
                        rule_id=rule.rule_id,
                        title=f"{rule.label}: {matched_text.strip()[:120]}",
                        file=ref.rel_path,
                        line=line_no,
                        remediation=rule.remediation,
                        code_snippet=snippet,
                    )
                )
    return findings, scanned
