from __future__ import annotations
from pathlib import Path
from typing import Optional
import yaml
from pydantic import BaseModel, Field, field_validator


class ScopeConfig(BaseModel):
    domains: list[str]
    exclude: list[str] = Field(default_factory=list)
    cloud_keywords: list[str] = Field(default_factory=list)

    @field_validator("domains")
    @classmethod
    def _domains_not_empty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("at least one domain is required")
        return v


class StageConfig(BaseModel):
    enabled: bool = True
    active: bool = False
    tools: list[str] = Field(default_factory=list)
    binary: Optional[str] = None
    rate_limit: Optional[int] = None
    depth: Optional[int] = None
    model_config = {"extra": "allow"}


class ProgramConfig(BaseModel):
    program: str
    scope: ScopeConfig
    stages: dict[str, StageConfig] = Field(default_factory=dict)
    ignore_categories: list[str] = Field(default_factory=list)
    rules_override: Optional[str] = None


def load_program_config(path: Path) -> ProgramConfig:
    with open(path) as fh:
        data = yaml.safe_load(fh)
    return ProgramConfig.model_validate(data)


def find_program_config(name_or_path: str, programs_dir: Path = Path("programs")) -> Path:
    p = Path(name_or_path)
    if p.exists() and p.is_file():
        return p
    candidate = programs_dir / f"{name_or_path}.yaml"
    if candidate.exists():
        return candidate
    raise FileNotFoundError(f"No program config for '{name_or_path}' (tried {p} and {candidate})")


def program_config_hash(cfg: ProgramConfig) -> str:
    import hashlib
    blob = cfg.model_dump_json().encode()
    return hashlib.sha256(blob).hexdigest()[:16]
