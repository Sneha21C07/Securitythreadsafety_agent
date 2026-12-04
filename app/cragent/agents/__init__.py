"""Analysis agents. Order here is the order they appear in the report."""
from __future__ import annotations

from typing import List

from cragent.agents.base import Agent, AgentOutcome, ScanContext
from cragent.agents.code_agents import PerformanceAgent, ThreadSafetyAgent
from cragent.agents.security_agents import (
    BanditAgent,
    ConfigSecurityAgent,
    GitleaksAgent,
    OsvDependencyAgent,
    OwaspDependencyCheckAgent,
    SecureCodePatternAgent,
    SemgrepAgent,
)


def default_agents() -> List[Agent]:
    return [
        ThreadSafetyAgent(),
        PerformanceAgent(),
        SecureCodePatternAgent(),
        ConfigSecurityAgent(),
        BanditAgent(),
        SemgrepAgent(),
        GitleaksAgent(),
        OsvDependencyAgent(),
        OwaspDependencyCheckAgent(),
    ]


__all__ = ["Agent", "AgentOutcome", "ScanContext", "default_agents"]
