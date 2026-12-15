from recon.config import ScopeConfig
from recon.scope import ScopeGuard


def make_guard(**kw):
    return ScopeGuard(ScopeConfig(**kw))


def test_exact_domain():
    g = make_guard(domains=["example.com"])
    assert g.is_in_scope("example.com")
    assert g.is_in_scope("https://example.com/login")
    assert not g.is_in_scope("evil.com")


def test_wildcard_domain():
    g = make_guard(domains=["*.example.com"])
    assert g.is_in_scope("admin.example.com")
    assert g.is_in_scope("a.b.c.example.com")
    assert not g.is_in_scope("example.com")  # wildcard doesn't include apex


def test_exclusion():
    g = make_guard(domains=["*.example.com"], exclude=["test.example.com"])
    assert g.is_in_scope("admin.example.com")
    assert not g.is_in_scope("test.example.com")


def test_url_with_path():
    g = make_guard(domains=["example.com"])
    assert g.is_in_scope("https://example.com/a/b?c=d")
    assert not g.is_in_scope("https://evil.com/x")


def test_cidr():
    g = make_guard(domains=["10.0.0.0/8"])
    assert g.is_in_scope("10.1.2.3")
    assert not g.is_in_scope("192.168.1.1")


def test_filter():
    g = make_guard(domains=["*.example.com"], exclude=["test.example.com"])
    out = g.filter(["a.example.com", "test.example.com", "evil.com"])
    assert out == ["a.example.com"]
