from __future__ import annotations
from pathlib import Path
import typer
import yaml
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import load_program_config, find_program_config, program_config_hash
from .db import Database
from .orchestrator import Orchestrator, RunContext
from .rules import load_rule_packs
from .scope import ScopeGuard
from .stages import all_stages
from .tools import BinaryResolver, SubprocessRunner, ToolRegistry

app = typer.Typer(help="Recon tool — bug bounty recon pipeline")
console = Console()

DEFAULT_RULES_DIR = Path(__file__).parent / "rules"


@app.command()
def version() -> None:
    console.print(f"recon-tool [bold]{__version__}[/bold]")


@app.command()
def init(
    program: str = typer.Argument(..., help="Program name"),
    domain: list[str] = typer.Option([], "--domain", "-d", help="In-scope domain (repeatable)"),
    output_dir: Path = typer.Option(Path("programs"), help="Where to write the config"),
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{program}.yaml"
    if path.exists():
        console.print(f"[red]Config already exists:[/red] {path}")
        raise typer.Exit(1)
    data = {
        "program": program,
        "scope": {
            "domains": domain or [f"{program}.com"],
            "exclude": [],
            "cloud_keywords": [program],
        },
        "stages": {},
        "ignore_categories": [],
        "rules_override": None,
    }
    with open(path, "w") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)
    console.print(f"[green]Created:[/green] {path}")


@app.command()
def doctor() -> None:
    resolver = BinaryResolver()
    table = Table(title="Tool availability", show_lines=False)
    table.add_column("Canonical")
    table.add_column("Resolved path")
    table.add_column("Status")
    for name in sorted(resolver.ALIASES):
        path = resolver.resolve(name)
        status = "[green]ok[/green]" if path else "[yellow]missing[/yellow]"
        table.add_row(name, path or "-", status)
    console.print(table)
    console.print("\n[dim]Tip: Kali installs ProjectDiscovery httpx as `httpx-toolkit`. "
                  "The resolver prefers it automatically.[/dim]")


@app.command()
def stages() -> None:
    table = Table(title="Registered stages")
    table.add_column("Name")
    table.add_column("Active?")
    table.add_column("Consumes")
    table.add_column("Produces")
    for s in all_stages():
        table.add_row(
            s.name,
            "yes" if s.active else "no",
            ", ".join(sorted(s.consumes)) or "-",
            ", ".join(sorted(s.produces)) or "-",
        )
    console.print(table)


db_app = typer.Typer(help="DB helpers")
app.add_typer(db_app, name="db")


@db_app.command("add-asset")
def db_add_asset(
    program: str = typer.Option(..., help="Program name"),
    type: str = typer.Option(..., help="Asset type (subdomain/endpoint/param_url/...)"),
    value: str = typer.Option(..., help="Asset value"),
    db_path: Path = typer.Option(Path("recon.db")),
) -> None:
    db = Database(db_path)
    pid = db.get_or_create_program(program)
    aid, is_new = db.upsert_asset(pid, type, value)
    console.print(f"asset_id={aid} new={is_new}")
    db.close()


@db_app.command("list-assets")
def db_list_assets(
    program: str = typer.Option(..., help="Program name"),
    type: str = typer.Option(None, help="Filter by type"),
    db_path: Path = typer.Option(Path("recon.db")),
) -> None:
    db = Database(db_path)
    cur = db.conn.execute("SELECT id FROM programs WHERE name=?", (program,))
    row = cur.fetchone()
    if not row:
        console.print(f"[red]Unknown program:[/red] {program}")
        raise typer.Exit(1)
    assets = db.list_assets(row["id"], type)
    table = Table(title=f"Assets for {program}")
    table.add_column("ID")
    table.add_column("Type")
    table.add_column("Value")
    table.add_column("Tags")
    for a in assets:
        tags = db.tags_for_asset(a["id"])
        cats = ", ".join(sorted({t["category"] for t in tags})) or "-"
        table.add_row(str(a["id"]), a["type"], a["value"], cats)
    console.print(table)
    db.close()


@app.command()
def run(
    program: str = typer.Argument(..., help="Program name or config path"),
    active: bool = typer.Option(False, "--active", help="Allow active stages"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Do not execute tools"),
    verify_secrets: bool = typer.Option(False, "--verify-secrets", help="Run safe secret verification"),
    only: list[str] = typer.Option([], "--only", help="Run only these stage names (repeatable)"),
    db_path: Path = typer.Option(Path("recon.db")),
    rules_dir: Path = typer.Option(DEFAULT_RULES_DIR, help="Rule packs directory"),
) -> None:
    cfg_path = find_program_config(program)
    cfg = load_program_config(cfg_path)
    console.print(f"[bold]Program:[/bold] {cfg.program}  [dim]({cfg_path})[/dim]")

    db = Database(db_path)
    pid = db.get_or_create_program(cfg.program, str(cfg_path))
    run_id = db.create_run(pid, program_config_hash(cfg))
    console.print(f"[bold]Run ID:[/bold] {run_id}")

    scope = ScopeGuard(cfg.scope)
    tools = ToolRegistry()
    runner = SubprocessRunner(log=console.print)
    packs = load_rule_packs(rules_dir)

    ctx = RunContext(
        config=cfg,
        scope=scope,
        db=db,
        program_id=pid,
        run_id=run_id,
        tools=tools,
        runner=runner,
        rule_packs=packs,
        allow_active=active,
        dry_run=dry_run,
        verify_secrets=verify_secrets,
        log=lambda m: console.print(m),
    )

    orch = Orchestrator()
    results = orch.run(ctx, only=list(only) if only else None)

    summary = Table(title="Stage results")
    summary.add_column("Stage")
    summary.add_column("Status")
    summary.add_column("Produced")
    summary.add_column("Note")
    for stage, res in results:
        if res.error:
            status = "[red]error[/red]"
        elif res.skipped:
            status = "[yellow]skipped[/yellow]"
        else:
            status = "[green]ok[/green]"
        summary.add_row(stage.name, status, str(res.produced), res.error or "")
    console.print(summary)

    db.finish_run(run_id, "completed")
    db.close()


if __name__ == "__main__":
    app()
