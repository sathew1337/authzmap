"""authzmap: list every HTTP route in a Python web app with the authorization guarding it."""
from __future__ import annotations

__version__ = "0.2.0"

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

from .guards import GuardConfig
from .index import Project
from .model import Route, sort_routes


@dataclass
class ScanResult:
    routes: List[Route] = field(default_factory=list)
    files: int = 0
    #: files that could not be parsed by the running interpreter
    skipped: List[str] = field(default_factory=list)


def scan(root: "str | Path", config: Optional[GuardConfig] = None,
         excludes: Iterable[str] = (), include_tests: bool = False) -> List[Route]:
    """Scan a source tree and return its routes, least protected first."""
    return scan_project(root, config, excludes, include_tests).routes


def scan_project(root: "str | Path", config: Optional[GuardConfig] = None,
                 excludes: Iterable[str] = (), include_tests: bool = False) -> ScanResult:
    """Like scan(), but also reports how many files were read and which were skipped."""
    from .django import DjangoScanner
    from .pyramid import PyramidScanner
    from .web import WebScanner

    cfg = config or GuardConfig()
    project = Project(Path(root), set(excludes), include_tests)
    routes: List[Route] = []
    for scanner in (WebScanner, DjangoScanner, PyramidScanner):
        routes += scanner(project, cfg).scan()
    seen = set()
    unique = []
    for route in routes:
        ident = (route.key, route.file, route.line)
        if ident not in seen:
            seen.add(ident)
            unique.append(route)
    return ScanResult(sort_routes(unique), len(project.modules), project.skipped)


__all__ = ["GuardConfig", "Route", "ScanResult", "scan", "scan_project", "__version__"]
