from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlparse
from .config import ScopeConfig


class ScopeGuard:
    """
    Strict scope enforcement. Every asset passing through the pipeline should
    be checked with is_in_scope() before any active tool touches it.
    Supports: exact domains, wildcard subdomains (*.example.com),
    exclusions, IPv4/IPv6, and CIDR ranges.
    """

    def __init__(self, scope: ScopeConfig):
        self._domains = [d.lower().strip() for d in scope.domains]
        self._exclusions = [e.lower().strip() for e in scope.exclude]
        self._domain_patterns = [self._compile_domain(d) for d in self._domains]
        self._exclusion_patterns = [self._compile_domain(e) for e in self._exclusions]

    @staticmethod
    def _compile_domain(pattern: str) -> re.Pattern:
        if pattern.startswith("*."):
            base = re.escape(pattern[2:])
            return re.compile(rf"^(?:[a-z0-9\-]+\.)+{base}$", re.IGNORECASE)
        return re.compile(rf"^{re.escape(pattern)}$", re.IGNORECASE)

    def _strip_to_host(self, value: str) -> str:
        value = value.strip().lower()
        if "://" in value or "/" in value:
            parsed = urlparse(value if "://" in value else f"http://{value}")
            return (parsed.hostname or "").lower()
        return value

    def _is_ip(self, host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _ip_in_scope(self, host: str) -> bool:
        for d in self._domains:
            if "/" in d:
                try:
                    net = ipaddress.ip_network(d, strict=False)
                    if ipaddress.ip_address(host) in net:
                        return True
                except ValueError:
                    continue
        return False

    def is_in_scope(self, value: str) -> bool:
        host = self._strip_to_host(value)
        if not host:
            return False
        for ex in self._exclusion_patterns:
            if ex.match(host):
                return False
        if self._is_ip(host):
            return self._ip_in_scope(host)
        for pat in self._domain_patterns:
            if pat.match(host):
                return True
        return False

    def filter(self, values) -> list[str]:
        return [v for v in values if self.is_in_scope(v)]
