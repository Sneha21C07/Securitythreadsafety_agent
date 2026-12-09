"""Analysis agents. Order here is the order they appear in the report."""
from __future__ import annotations

from typing import List

from cragent.agents.base import Agent, AgentOutcome, ScanContext
from cragent.agents.code_agents import AiQualityAgent, PerformanceAgent, ThreadSafetyAgent
from cragent.agents.security_agents import (
    AccessControlAgent,
    BanditAgent,
    ConfigSecurityAgent,
    DependencyLifecycleAgent,
    DependencyPolicyAgent,
    GitleaksAgent,
    OpenSsfScorecardAgent,
    OsvDependencyAgent,
    OsvScannerAgent,
    OwaspDependencyCheckAgent,
    SecureCodePatternAgent,
    SemgrepAgent,
    SourceIpAgent,
)


def default_agents() -> List[Agent]:
    return [
        ThreadSafetyAgent(),
        PerformanceAgent(),
        AiQualityAgent(),
        SecureCodePatternAgent(),
        ConfigSecurityAgent(),
        AccessControlAgent(),
        SourceIpAgent(),
        BanditAgent(),
        SemgrepAgent(),
        GitleaksAgent(),
        OsvDependencyAgent(),
        OsvScannerAgent(),
        OwaspDependencyCheckAgent(),
        DependencyLifecycleAgent(),
        DependencyPolicyAgent(),
        OpenSsfScorecardAgent(),
    ]


__all__ = ["Agent", "AgentOutcome", "ScanContext", "default_agents"]
