"""Loader and query utilities for the 2026 AI Security Threat Matrix."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .config import DEFAULT_MATRIX_PATH


@dataclass(frozen=True)
class ThreatEntry:
    owasp_id: str
    name: str
    severity: str
    category: str
    atlas_tactics: tuple[str, ...]
    sg_controls: tuple[str, ...]
    workbench_modules: tuple[str, ...]
    primary_metrics: tuple[str, ...]
    atlas_mitigations: tuple[str, ...] = ()


class ThreatMatrix:
    """In-memory queryable view over OWASP LLM Top 10 (2026) x ATLAS x SG CSA/IMDA."""

    def __init__(self, schema_version: str, frameworks: tuple[str, ...], entries: Iterable[ThreatEntry]) -> None:
        self.schema_version = schema_version
        self.frameworks = frameworks
        self._entries: tuple[ThreatEntry, ...] = tuple(entries)
        self._by_id: dict[str, ThreatEntry] = {entry.owasp_id: entry for entry in self._entries}

    @classmethod
    def load(cls, path: Path | None = None) -> "ThreatMatrix":
        target = path or DEFAULT_MATRIX_PATH
        raw = json.loads(target.read_text(encoding="utf-8"))
        entries = [
            ThreatEntry(
                owasp_id=item["owasp_id"],
                name=item["name"],
                severity=item["severity"],
                category=item["category"],
                atlas_tactics=tuple(item.get("atlas_tactics", ())),
                sg_controls=tuple(item.get("sg_controls", ())),
                workbench_modules=tuple(item.get("workbench_modules", ())),
                primary_metrics=tuple(item.get("primary_metrics", ())),
                atlas_mitigations=tuple(item.get("atlas_mitigations", ())),
            )
            for item in raw["threats"]
        ]
        return cls(
            schema_version=raw["schema_version"],
            frameworks=tuple(raw.get("frameworks", ())),
            entries=entries,
        )

    @property
    def entries(self) -> tuple[ThreatEntry, ...]:
        return self._entries

    def get(self, owasp_id: str) -> ThreatEntry:
        if owasp_id not in self._by_id:
            raise KeyError(f"Unknown OWASP threat id: {owasp_id}")
        return self._by_id[owasp_id]

    def filter_by_module(self, module_name: str) -> list[ThreatEntry]:
        return [entry for entry in self._entries if module_name in entry.workbench_modules]

    def filter_by_severity(self, severity: str) -> list[ThreatEntry]:
        target = severity.strip().lower()
        return [entry for entry in self._entries if entry.severity.lower() == target]

    def summary_by_module(self) -> dict[str, list[str]]:
        mapping: dict[str, list[str]] = {}
        for entry in self._entries:
            for mod in entry.workbench_modules:
                mapping.setdefault(mod, []).append(entry.owasp_id)
        return mapping
