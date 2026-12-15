from __future__ import annotations
from .base import Stage, StageResult


class CategorizeStage(Stage):
    """
    Tags every asset in the run against the rule packs and records
    vulnerability hints. Passive — pure regex logic, never touches target.
    """
    name = "categorize"
    consumes = {"subdomain", "host", "url", "endpoint", "param_url",
                "js_secret", "cloud_asset"}
    produces = {"tag", "vuln_hint"}
    active = False

    # asset type → rule pack name
    TYPE_TO_PACK = {
        "subdomain":    "subdomain",
        "endpoint":     "endpoint",
        "param_url":    "parameter",
        "js_secret":    "js_secrets",
        "cloud_asset":  "subdomain",  # cloud host names reuse subdomain rules
    }

    def run(self, ctx) -> StageResult:
        packs = ctx.rule_packs
        assets = ctx.db.assets_for_run(ctx.run_id)
        produced = 0
        seen_categories: set[str] = set()

        for asset in assets:
            pack_name = self.TYPE_TO_PACK.get(asset["type"])
            if not pack_name or pack_name not in packs:
                continue
            pack = packs[pack_name]
            ctx.db.clear_tags(asset["id"])
            matches = pack.match(asset["value"])
            for m in matches:
                if m.rule.category in ctx.config.ignore_categories:
                    continue
                ctx.db.add_tag(
                    asset_id=asset["id"],
                    rule_id=m.rule.id,
                    category=m.rule.category,
                    confidence=m.confidence,
                    weight=m.rule.weight,
                    matched_text=m.matched_text,
                )
                for hint in m.rule.vuln_hints:
                    ctx.db.add_vuln_hint(asset["id"], hint, m.rule.category, m.rule.weight)
                    seen_categories.add(hint)
                produced += 1

        return StageResult(produced=produced, meta={"hints": sorted(seen_categories)})
