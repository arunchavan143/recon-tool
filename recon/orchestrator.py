from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from .config import ProgramConfig
from .db import Database
from .rules import RulePack, load_rule_packs
from .scope import ScopeGuard
from .stages import all_stages, Stage, StageResult
from .tools import SubprocessRunner, ToolRegistry


@dataclass
class RunContext:
    config: ProgramConfig
    scope: ScopeGuard
    db: Database
    program_id: int
    run_id: int
    tools: ToolRegistry
    runner: SubprocessRunner
    rule_packs: dict[str, RulePack]
    allow_active: bool = False
    dry_run: bool = False
    verify_secrets: bool = False
    log: Callable[[str], None] = print


class Orchestrator:
    def __init__(self, stages: list[Stage] | None = None):
        self.stages = stages if stages is not None else all_stages()

    def _order(self) -> list[Stage]:
        by_name = {s.name: s for s in self.stages}
        ordered: list[Stage] = []
        remaining = set(by_name.keys())
        produced_so_far: set[str] = set()

        while remaining:
            progressed = False
            for name in list(remaining):
                s = by_name[name]
                if s.consumes <= produced_so_far:
                    ordered.append(s)
                    produced_so_far |= s.produces
                    remaining.remove(name)
                    progressed = True
            if not progressed:
                # cycle or unsatisfiable — append remaining in original order
                for name in remaining:
                    ordered.append(by_name[name])
                break
        return ordered

    def run(self, ctx: RunContext, only: list[str] | None = None) -> list[tuple[Stage, StageResult]]:
        results: list[tuple[Stage, StageResult]] = []
        for stage in self._order():
            if only and stage.name not in only:
                continue
            cfg = ctx.config.stages.get(stage.name)
            if cfg and not cfg.enabled:
                res = StageResult(skipped=True, meta={"reason": "disabled in config"})
                results.append((stage, res))
                ctx.db.record_stage_state(ctx.run_id, stage.name, "skipped")
                ctx.log(f"[skip] {stage.name} (disabled)")
                continue
            if stage.active and not ctx.allow_active:
                res = StageResult(skipped=True, meta={"reason": "requires --active"})
                results.append((stage, res))
                ctx.db.record_stage_state(ctx.run_id, stage.name, "skipped")
                ctx.log(f"[skip] {stage.name} (needs --active)")
                continue
            try:
                ctx.log(f"[run ] {stage.name}")
                res = stage.run(ctx)
                results.append((stage, res))
                ctx.db.record_stage_state(ctx.run_id, stage.name, "ok", produced=res.produced)
                ctx.log(f"[done] {stage.name} → {res.produced} produced")
            except NotImplementedError:
                res = StageResult(skipped=True, error="not implemented")
                results.append((stage, res))
                ctx.db.record_stage_state(ctx.run_id, stage.name, "not_implemented")
                ctx.log(f"[stub] {stage.name} (not implemented yet)")
            except Exception as e:
                res = StageResult(error=str(e))
                results.append((stage, res))
                ctx.db.record_stage_state(ctx.run_id, stage.name, "error", error=str(e))
                ctx.log(f"[fail] {stage.name}: {e}")
        return results
