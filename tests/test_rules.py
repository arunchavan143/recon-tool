from pathlib import Path
from recon.rules import load_rule_packs, _shannon_entropy

RULES_DIR = Path(__file__).parent.parent / "recon" / "rules"


def test_packs_load():
    packs = load_rule_packs(RULES_DIR)
    assert "subdomain" in packs
    assert "endpoint" in packs
    assert "parameter" in packs
    assert "js_secrets" in packs


def test_subdomain_admin_match():
    pack = load_rule_packs(RULES_DIR)["subdomain"]
    matches = pack.match("admin.example.com")
    ids = {m.rule.id for m in matches}
    assert "sub_admin" in ids


def test_subdomain_internal_match():
    pack = load_rule_packs(RULES_DIR)["subdomain"]
    matches = pack.match("internal-api.example.com")
    ids = {m.rule.id for m in matches}
    assert "sub_internal" in ids
    assert "sub_api" in ids


def test_endpoint_debug():
    pack = load_rule_packs(RULES_DIR)["endpoint"]
    matches = pack.match("/actuator/env")
    ids = {m.rule.id for m in matches}
    assert "ep_debug" in ids


def test_param_redirect():
    pack = load_rule_packs(RULES_DIR)["parameter"]
    matches = pack.match("redirect_uri")
    ids = {m.rule.id for m in matches}
    assert "p_redirect" in ids


def test_js_aws_key():
    pack = load_rule_packs(RULES_DIR)["js_secrets"]
    matches = pack.match("AKIAIOSFODNN7EXAMPLE")
    ids = {m.rule.id for m in matches}
    assert "js_aws_key" in ids


def test_js_jwt():
    pack = load_rule_packs(RULES_DIR)["js_secrets"]
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def"
    matches = pack.match(token)
    ids = {m.rule.id for m in matches}
    assert "js_jwt" in ids


def test_entropy():
    assert _shannon_entropy("aaaaaaaa") == 0.0
    assert _shannon_entropy("abcdefgh") > 2.0
