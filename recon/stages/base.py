from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar


@dataclass
class StageResult:
    produced: int = 0
    skipped: bool = False
    error: str | None = None
    meta: dict = field(default_factory=dict)


class Stage(ABC):
    name: ClassVar[str] = ""
    consumes: ClassVar[set[str]] = set()
    produces: ClassVar[set[str]] = set()
    active: ClassVar[bool] = False

    @abstractmethod
    def run(self, ctx) -> StageResult:
        """Execute the stage against the run context."""
