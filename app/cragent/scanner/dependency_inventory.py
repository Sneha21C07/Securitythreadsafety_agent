"""Dependency inventory shared by the OSV, lifecycle and policy agents (Maven trees are resolved once per scan)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from cragent.scanner import maven_resolver
from cragent.scanner import vulnerability as vuln


@dataclass
class DependencyInventory:
    manifests: List[str] = field(default_factory=list)
    packages: List[Dict[str, str]] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)
    requirements_files: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    resolved_tree: bool = False


def _build(ctx: Any) -> DependencyInventory:
    manifests = vuln._discover_manifests(ctx.root, ctx.config)
    if ctx.changed_files is not None:
        changed = set(ctx.changed_files)
        manifests = [item for item in manifests if item in changed]
    inventory = DependencyInventory(manifests=manifests)
    if not manifests:
        return inventory
    packages, unresolved, requirements_files = vuln._collect_dependency_packages(ctx.root, manifests)
    poms = [item for item in manifests if item.lower().endswith("pom.xml")]
    if poms:
        resolved, note = maven_resolver.resolve(ctx.root, poms, ctx.settings)
        inventory.notes.append(note)
        if resolved:
            packages = [item for item in packages if item["ecosystem"] != "Maven"] + resolved
            unresolved = [item for item in unresolved if not item.split(":", 1)[0].lower().endswith("pom.xml")]
            inventory.resolved_tree = True
    inventory.packages, inventory.unresolved, inventory.requirements_files = packages, unresolved, requirements_files
    return inventory


def collect(ctx: Any) -> DependencyInventory:
    return ctx.memo("dependency_inventory", lambda: _build(ctx))
