from __future__ import annotations
import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import Optional


class BinaryNotFoundError(Exception):
    pass


class BinaryResolver:
    """
    Resolves a canonical tool name to an installed binary.
    Handles Kali's httpx-toolkit vs python httpx collision by preferring the
    ProjectDiscovery binary first.
    """

    ALIASES: dict[str, list[str]] = {
        "httpx":        ["httpx-toolkit", "httpx"],
        "subfinder":    ["subfinder"],
        "amass":        ["amass"],
        "assetfinder":  ["assetfinder"],
        "findomain":    ["findomain"],
        "dnsx":         ["dnsx"],
        "naabu":        ["naabu"],
        "nmap":         ["nmap"],
        "gau":          ["gau"],
        "waybackurls":  ["waybackurls"],
        "katana":       ["katana"],
        "nuclei":       ["nuclei"],
        "paramspider":  ["paramspider", "ParamSpider"],
        "arjun":        ["arjun"],
        "x8":           ["x8"],
        "cloud_enum":   ["cloud_enum"],
        "cloudlist":    ["cloudlist"],
        "secretfinder": ["secretfinder", "SecretFinder"],
        "jsleak":       ["jsleak", "JSleak"],
        "trufflehog":   ["trufflehog", "trufflehog3"],
        "gitleaks":     ["gitleaks"],
    }

    def resolve(self, name: str) -> Optional[str]:
        for alias in self.ALIASES.get(name, [name]):
            path = shutil.which(alias)
            if path:
                return path
        return None


@dataclass
class ProcResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False


class SubprocessRunner:
    def __init__(self, log=print):
        self.log = log

    def run(self, cmd: list[str], timeout: int = 300,
            input_text: Optional[str] = None) -> ProcResult:
        t0 = time.time()
        try:
            p = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=timeout, input=input_text,
            )
            return ProcResult(cmd, p.returncode, p.stdout, p.stderr, time.time() - t0)
        except subprocess.TimeoutExpired as e:
            return ProcResult(
                cmd, -1,
                (e.stdout or "") if isinstance(e.stdout, str) else "",
                (e.stderr or "") if isinstance(e.stderr, str) else "",
                time.time() - t0, timed_out=True,
            )


class ToolRegistry:
    def __init__(self, resolver: Optional[BinaryResolver] = None):
        self.resolver = resolver or BinaryResolver()
        self._cache: dict[str, Optional[str]] = {}

    def get(self, name: str) -> Optional[str]:
        if name not in self._cache:
            self._cache[name] = self.resolver.resolve(name)
        return self._cache[name]

    def require(self, name: str) -> str:
        path = self.get(name)
        if not path:
            raise BinaryNotFoundError(f"Tool '{name}' not found in PATH")
        return path
