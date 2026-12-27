"""Runtime configuration helpers for AI Security Workbench."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
STANDARDS_DIR = PROJECT_ROOT / "standards"
DEFAULT_MATRIX_PATH = STANDARDS_DIR / "threat_matrix_2026.json"


@dataclass(frozen=True)
class WorkbenchConfig:
    """Environment-aware configuration without machine-specific hardcoded paths."""

    project_root: Path = PROJECT_ROOT
    threat_matrix_path: Path = DEFAULT_MATRIX_PATH
    model_backend: str = "offline_mock"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"
    tta_project_dir: Path | None = None

    @classmethod
    def from_env(cls) -> "WorkbenchConfig":
        tta_env = os.environ.get("AISEC_TTA_PROJECT_DIR", "").strip()
        return cls(
            model_backend=os.environ.get("AISEC_MODEL_BACKEND", "offline_mock").strip(),
            ollama_base_url=os.environ.get("AISEC_OLLAMA_URL", "http://127.0.0.1:11434").strip(),
            ollama_model=os.environ.get("AISEC_OLLAMA_MODEL", "qwen2.5:3b").strip(),
            tta_project_dir=Path(tta_env) if tta_env else None,
        )
