from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Dict, List

from . import __version__
from .model import STATUS_ORDER, Route

DESCRIPTIONS = {
    "open": "no guard recognized on the route, its router, or in the handler body",
    "unresolved": "handler source is outside the scanned tree",
    "inline": "no declarative guard, but the handler body contains a deny check",
    "public": "explicitly marked as public",
    "guarded": "a guard was recognized",
}


def summary(routes: List[Route]) -> Dict[str, int]:
    counts = Counter(r.status for r in routes)
    return {status: counts.get(status, 0) for status in STATUS_ORDER}


def summary_line(routes: List[Route]) -> str:
    counts = summary(routes)
    parts = ", ".join(f"{counts[s]} {s}" for s in STATUS_ORDER)
    return f"{len(routes)} routes: {parts}"


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def _rows(routes: List[Route]) -> List[List[str]]:
    return [[r.status, ",".join(r.methods), r.path, r.handler,
             _clip("; ".join(r.evidence), 64), f"{r.file}:{r.line}"] for r in routes]


HEADERS = ["STATUS", "METHOD", "PATH", "HANDLER", "EVIDENCE", "WHERE"]


def table(routes: List[Route]) -> str:
    rows = [HEADERS] + _rows(routes)
    widths = [max(len(row[i]) for row in rows) for i in range(len(HEADERS))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip()
             for row in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    lines += ["", summary_line(routes)]
    return "\n".join(lines) + "\n"


def markdown(routes: List[Route]) -> str:
    def esc(cell: str) -> str:
        return cell.replace("|", "\\|")

    lines = ["| " + " | ".join(HEADERS) + " |", "|" + "---|" * len(HEADERS)]
    for row in _rows(routes):
        row[2], row[3], row[5] = f"`{row[2]}`", f"`{row[3]}`", f"`{row[5]}`"
        lines.append("| " + " | ".join(esc(c) for c in row) + " |")
    lines += ["", summary_line(routes)]
    return "\n".join(lines) + "\n"


def as_json(routes: List[Route]) -> str:
    return json.dumps({"tool": "authzmap", "version": __version__, "summary": summary(routes),
                       "routes": [r.to_dict() for r in routes]}, indent=2) + "\n"


def sarif(routes: List[Route]) -> str:
    rules = [
        {"id": "AZM001", "name": "RouteWithoutRecognizedGuard",
         "shortDescription": {"text": "Route without a recognized authorization guard"},
         "fullDescription": {"text": "No decorator, dependency, permission setting, router-level "
                                     "guard or deny check in the handler body was recognized. "
                                     "This is a pointer for review, not a confirmed defect."},
         "defaultConfiguration": {"level": "warning"}},
        {"id": "AZM002", "name": "RouteHandlerNotFound",
         "shortDescription": {"text": "Route handler is outside the scanned tree"},
         "fullDescription": {"text": "The route exists but its handler could not be read, so "
                                     "its authorization could not be assessed."},
         "defaultConfiguration": {"level": "note"}},
    ]
    results = []
    for r in routes:
        if r.status not in ("open", "unresolved"):
            continue
        rule = "AZM001" if r.status == "open" else "AZM002"
        text = f"{','.join(r.methods)} {r.path} ({r.handler}): {DESCRIPTIONS[r.status]}."
        if r.notes:
            text += " Seen: " + "; ".join(r.notes) + "."
        results.append({
            "ruleId": rule,
            "level": "warning" if rule == "AZM001" else "note",
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": r.file},
                "region": {"startLine": r.line}}}],
            "partialFingerprints": {
                "authzmap/v1": hashlib.sha256(r.key.encode()).hexdigest()[:32]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "authzmap", "version": __version__,
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2) + "\n"


FORMATS = {"table": table, "md": markdown, "json": as_json, "sarif": sarif}
