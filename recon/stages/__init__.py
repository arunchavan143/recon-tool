from .base import Stage, StageResult
from .categorize import CategorizeStage

REGISTRY: dict[str, type[Stage]] = {
    CategorizeStage.name: CategorizeStage,
}


def all_stages() -> list[Stage]:
    return [cls() for cls in REGISTRY.values()]


def get_stage(name: str) -> Stage:
    if name not in REGISTRY:
        raise KeyError(f"Unknown stage: {name}")
    return REGISTRY[name]()
