# recon-tool

Professional bug bounty recon pipeline. Passive-first, scope-enforced,
incremental, with categorized triage and (in later milestones) HTML reporting.

## Install (dev)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick start

```bash
recon version
recon doctor                    # check which external tools are installed
recon init myprogram -d example.com
recon stages                    # list registered stages

# seed a couple of assets and run categorize
recon db add-asset --program myprogram --type subdomain --value admin.example.com
recon db add-asset --program myprogram --type subdomain --value internal-api.example.com
recon run myprogram --only categorize
recon db list-assets --program myprogram
```

## Notes

- **httpx-toolkit**: on Kali, ProjectDiscovery's `httpx` is installed as
  `httpx-toolkit` to avoid the Python `httpx` collision. The resolver in
  `recon/tools.py` handles this automatically (prefers `httpx-toolkit`,
  falls back to `httpx`).
- **Scope is a hard gate** — every asset is checked against `scope.domains`
  and `scope.exclude` before any active stage touches it.
- **Rules** live in `recon/rules/*.yaml` and are user-overridable per program
  via `rules_override`.

## Status

- ✅ M0: skeleton, scope guard, DB, rule engine, categorizer, CLI
- ⏳ M1: subdomain multi-finder → dnsx → httpx-toolkit
- ⏳ M2: cloud enum
- ⏳ M3: archive + passive params
- ⏳ M4: active endpoints + params
- ⏳ M5: nuclei vuln scan
- ⏳ M6: JS sensitive finder
- ⏳ M7: diff + queue export
- ⏳ M8: HTML report
