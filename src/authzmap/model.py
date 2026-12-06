from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

# Worst first. Used for sorting and for baseline comparison.
STATUS_ORDER = ["open", "unresolved", "inline", "public", "guarded"]
RANK = {name: i for i, name in enumerate(STATUS_ORDER)}


@dataclass
class Route:
    framework: str
    methods: List[str]
    path: str
    handler: str
    file: str
    line: int
    guards: List[str] = field(default_factory=list)
    public: List[str] = field(default_factory=list)
    inline: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    unresolved: bool = False

    @property
    def status(self) -> str:
        if self.guards:
            return "guarded"
        if self.public:
            return "public"
        if self.inline:
            return "inline"
        if self.unresolved:
            return "unresolved"
        return "open"

    @property
    def key(self) -> str:
        return f"{','.join(self.methods)} {self.path} {self.handler}"

    @property
    def evidence(self) -> List[str]:
        return self.guards or self.public or self.inline or self.notes

    def add(self, kind: str, label: str) -> None:
        bucket = {"guard": self.guards, "public": self.public,
                  "inline": self.inline, "note": self.notes}[kind]
        if label not in bucket:
            bucket.append(label)

    def to_dict(self) -> Dict[str, object]:
        return {
            "key": self.key,
            "status": self.status,
            "framework": self.framework,
            "methods": self.methods,
            "path": self.path,
            "handler": self.handler,
            "file": self.file,
            "line": self.line,
            "guards": self.guards,
            "public": self.public,
            "inline": self.inline,
            "notes": self.notes,
        }


def clean_path(path: str) -> str:
    while "//" in path:
        path = path.replace("//", "/")
    if not path.startswith("/"):
        path = "/" + path
    return path


def sort_routes(routes: List[Route]) -> List[Route]:
    return sorted(routes, key=lambda r: (RANK[r.status], r.path, r.methods, r.handler))
