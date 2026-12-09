"""Package metadata from npm, PyPI, Maven repositories and endoflife.date, via the hardened caching client."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote

from cragent.engine.http_client import CachingHttpClient, HttpClientError

_UNSAFE_XML = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)


@dataclass
class RegistryEndpoints:
    npm_url: str = "https://registry.npmjs.org"
    pypi_url: str = "https://pypi.org"
    maven_urls: List[str] = field(default_factory=lambda: ["https://repo1.maven.org/maven2"])
    endoflife_url: str = "https://endoflife.date/api/{product}.json"
    max_parent_depth: int = 5

    @classmethod
    def from_config(cls, data: Optional[Mapping[str, Any]]) -> "RegistryEndpoints":
        data = data or {}
        defaults = cls()
        maven = data.get("maven_urls") or defaults.maven_urls
        endoflife = str(data.get("endoflife_url") or defaults.endoflife_url)
        if "{product}" not in endoflife:
            raise ValueError("registries.endoflife_url must contain a {product} placeholder")
        return cls(
            npm_url=str(data.get("npm_url") or defaults.npm_url).rstrip("/"),
            pypi_url=str(data.get("pypi_url") or defaults.pypi_url).rstrip("/"),
            maven_urls=[str(url).rstrip("/") for url in ([maven] if isinstance(maven, str) else maven)],
            endoflife_url=endoflife,
            max_parent_depth=max(0, int(data.get("maven_max_parent_depth", defaults.max_parent_depth))),
        )


@dataclass
class PomInfo:
    relocation: Optional[Dict[str, str]]
    licenses: List[str]
    parent: Optional[Tuple[str, str, str]]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element: Optional[ET.Element], name: str) -> Optional[ET.Element]:
    if element is None:
        return None
    return next((item for item in list(element) if _local(item.tag) == name), None)


def _text(element: Optional[ET.Element], name: str) -> str:
    node = _child(element, name)
    return (node.text or "").strip() if node is not None and node.text else ""


def parse_pom(text: str) -> Optional[PomInfo]:
    """Relocation, declared licenses and parent coordinates; DTD/entity declarations are refused."""
    if _UNSAFE_XML.search(text):
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    relocation = None
    distribution = _child(root, "distributionManagement")
    relocation_node = _child(distribution, "relocation")
    if relocation_node is not None:
        relocation = {key: _text(relocation_node, key) for key in ("groupId", "artifactId", "version", "message")}
    licenses_node = _child(root, "licenses")
    licenses = [_text(item, "name") or _text(item, "url")
                for item in (list(licenses_node) if licenses_node is not None else []) if _local(item.tag) == "license"]
    parent_node = _child(root, "parent")
    parent = None
    if parent_node is not None and _text(parent_node, "groupId") and _text(parent_node, "artifactId"):
        parent = (_text(parent_node, "groupId"), _text(parent_node, "artifactId"), _text(parent_node, "version"))
    return PomInfo(relocation, [item for item in licenses if item], parent)


class RegistryMetadata:
    def __init__(self, client: CachingHttpClient, endpoints: RegistryEndpoints) -> None:
        self.client = client
        self.endpoints = endpoints

    def npm_version(self, name: str, version: str) -> Optional[Dict[str, Any]]:
        data = self.client.get_json(f"{self.endpoints.npm_url}/{quote(name, safe='@')}/{quote(version, safe='')}")
        return data if isinstance(data, dict) else None

    def npm_latest(self, name: str) -> Optional[str]:
        data = self.client.get_json(f"{self.endpoints.npm_url}/{quote(name, safe='@')}/latest")
        if isinstance(data, dict) and data.get("version"):
            return str(data["version"]).strip()
        return None

    def pypi_release(self, name: str, version: str) -> Optional[Dict[str, Any]]:
        data = self.client.get_json(
            f"{self.endpoints.pypi_url}/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json")
        return data.get("info") if isinstance(data, dict) and isinstance(data.get("info"), dict) else None

    def pypi_latest(self, name: str) -> Optional[str]:
        data = self.client.get_json(f"{self.endpoints.pypi_url}/pypi/{quote(name, safe='')}/json")
        info = data.get("info") if isinstance(data, dict) else None
        if isinstance(info, dict) and info.get("version"):
            return str(info["version"]).strip()
        return None

    def maven_pom(self, group: str, artifact: str, version: str) -> Optional[PomInfo]:
        path = f"{quote(group.replace('.', '/'), safe='/')}/{quote(artifact, safe='')}/{quote(version, safe='')}/" \
               f"{quote(artifact, safe='')}-{quote(version, safe='')}.pom"
        last_error: Optional[HttpClientError] = None
        for base in self.endpoints.maven_urls:
            try:
                text = self.client.get_text(f"{base}/{path}")
            except HttpClientError as exc:
                last_error = exc
                continue
            if text is not None:
                return parse_pom(text)
        if last_error is not None:
            raise last_error
        return None

    def maven_licenses(self, group: str, artifact: str, version: str) -> List[str]:
        """Declared licenses, inherited from parent POMs when the artifact itself declares none."""
        coordinates: Optional[Tuple[str, str, str]] = (group, artifact, version)
        seen = set()
        for _ in range(self.endpoints.max_parent_depth + 1):
            if coordinates is None or coordinates in seen or not coordinates[2]:
                return []
            seen.add(coordinates)
            pom = self.maven_pom(*coordinates)
            if pom is None:
                return []
            if pom.licenses:
                return pom.licenses
            coordinates = pom.parent
        return []

    def maven_latest(self, group: str, artifact: str) -> Optional[str]:
        """Latest release version from maven-metadata.xml."""
        path = f"{quote(group.replace('.', '/'), safe='/')}/{quote(artifact, safe='')}/maven-metadata.xml"
        for base in self.endpoints.maven_urls:
            try:
                text = self.client.get_text(f"{base}/{path}")
            except HttpClientError:
                continue
            if not text or _UNSAFE_XML.search(text):
                continue
            try:
                root = ET.fromstring(text)
            except ET.ParseError:
                continue
            versioning = _child(root, "versioning")
            latest = _text(versioning, "release") or _text(versioning, "latest")
            if latest:
                return latest
        return None

    def eol_cycles(self, product: str) -> Optional[List[Dict[str, Any]]]:
        data = self.client.get_json(self.endpoints.endoflife_url.format(product=quote(product, safe="")))
        return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else None
