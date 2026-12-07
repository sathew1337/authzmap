from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from . import __version__, scan_project
from .config import ConfigError, Settings, find, read
from .guards import GuardConfig
from .model import RANK, STATUS_ORDER, Route
from .report import FORMATS, clean, sarif


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authzmap",
        description="List every HTTP route in a Python web app together with the "
                    "authorization that guards it. Static analysis only: nothing is "
                    "imported or executed.",
    )
    p.add_argument("path", nargs="?", default=".",
                   help="source tree (or a single .py file) to scan (default: the current "
                        "directory)")
    p.add_argument("-f", "--format", choices=sorted(FORMATS), default="table")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--only", metavar="STATUS[,STATUS]",
                   help="show only these statuses: " + ", ".join(STATUS_ORDER))
    p.add_argument("--guard", action="append", default=[], metavar="NAME",
                   help="treat this decorator/dependency/class name as a guard (repeatable)")
    p.add_argument("--not-guard", action="append", default=[], metavar="NAME",
                   help="never treat this name as a guard (repeatable)")
    p.add_argument("--public", action="append", default=[], metavar="NAME",
                   help="treat this name as an explicit public marker (repeatable)")
    p.add_argument("--guard-regex", metavar="REGEX",
                   help="replace the built-in guard name pattern")
    p.add_argument("--exclude", action="append", default=[], metavar="DIR",
                   help="directory name to skip (repeatable)")
    p.add_argument("--include-tests", action="store_true", help="also scan test files")
    p.add_argument("--config", metavar="FILE",
                   help="read settings from the [tool.authzmap] table of this TOML file "
                        "(default: the nearest pyproject.toml at or above PATH)")
    p.add_argument("--no-config", action="store_true",
                   help="do not read settings from any pyproject.toml")
    p.add_argument("--baseline", metavar="FILE",
                   help="JSON report from an earlier run; report only routes that are new "
                        "or less protected than in the baseline")
    p.add_argument("--fail-on", metavar="STATUS[,STATUS]",
                   help="exit with code 1 if any reported route has one of these statuses")
    p.add_argument("--version", action="version", version=f"authzmap {__version__}")
    return p


def _statuses(value: Optional[str], parser: argparse.ArgumentParser) -> List[str]:
    if not value:
        return []
    names = [v.strip() for v in value.split(",") if v.strip()]
    for name in names:
        if name not in RANK:
            parser.error(f"unknown status {name!r}; choose from {', '.join(STATUS_ORDER)}")
    return names


def against_baseline(routes: List[Route], baseline: Dict[str, str]) -> List[Route]:
    """Routes that are absent from the baseline or less protected than they were."""
    out = []
    for route in routes:
        before = baseline.get(route.key)
        if before is None or RANK.get(before, len(RANK)) > RANK[route.status]:
            out.append(route)
    return out


def uri_prefix(root: Path) -> str:
    """Path of the scanned directory relative to the working directory, with a trailing slash.

    File paths in a report are relative to the scanned directory. Code scanning and CI
    annotations need them relative to the repository root, which is where CI runs.
    """
    base = root.resolve()
    if base.is_file():
        base = base.parent
    try:
        rel = base.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return ""
    return "" if rel == "." else rel + "/"


@dataclass
class Run:
    #: every route found
    all_routes: List[Route] = field(default_factory=list)
    #: the routes the report shows, after --baseline and --only
    routes: List[Route] = field(default_factory=list)
    #: reported routes whose status is named in --fail-on
    failing: List[Route] = field(default_factory=list)
    #: files the running interpreter could not parse
    skipped: List[str] = field(default_factory=list)
    #: the file [tool.authzmap] settings were read from, "" when there were none
    config: str = ""


def skipped_warning(skipped: List[str]) -> str:
    version = ".".join(map(str, sys.version_info[:2]))
    shown = ", ".join(clean(name) for name in skipped[:5]) + (" ..." if len(skipped) > 5 else "")
    return (f"{len(skipped)} file(s) could not be parsed by Python {version} and were "
            f"skipped: {shown}. Routes and guards defined there are missing from this "
            f"report; run authzmap with a Python at least as new as the code.")


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return str(path)


def config_note(run: "Run") -> str:
    return f"settings from the [tool.authzmap] table of {clean(run.config)}"


def collect(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Run:
    """Scan and apply --baseline, --only and --fail-on. Shared by the CLI and the Action."""
    root = Path(args.path)
    if not root.exists():
        parser.error(f"path not found: {root}")
    if args.config and args.no_config:
        parser.error("--config and --no-config cannot be used together")
    settings: Optional[Settings] = None
    if not args.no_config:
        try:
            settings = read(Path(args.config), required=True) if args.config else find(root)
        except ConfigError as exc:
            parser.error(str(exc))
    if settings is None:
        settings = Settings(Path())
        source = ""
    else:
        source = _display(settings.source)

    cfg = GuardConfig()
    guard_regex, where = args.guard_regex, "--guard-regex"
    if not guard_regex and settings.guard_regex:
        guard_regex, where = settings.guard_regex, f"guard-regex in {source}"
    if guard_regex:
        try:
            cfg.guard_re = re.compile(guard_regex)
        except re.error as exc:
            parser.error(f"invalid {where}: {exc}")
    cfg.extra_guards |= {n.lower() for n in settings.guard + args.guard}
    cfg.not_guards |= {n.lower() for n in settings.not_guard + args.not_guard}
    cfg.public |= {n.lower() for n in settings.public + args.public}
    only = _statuses(args.only, parser)
    fail_on = _statuses(args.fail_on, parser)

    result = scan_project(root, cfg, settings.exclude + args.exclude,
                          args.include_tests or settings.include_tests)
    routes = result.routes
    if args.baseline:
        try:
            data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            baseline = {r["key"]: r["status"] for r in data["routes"]}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(f"cannot read baseline {args.baseline}: {exc}")
        routes = against_baseline(routes, baseline)
    if only:
        routes = [r for r in routes if r.status in only]
    failing = [r for r in routes if r.status in fail_on]
    return Run(result.routes, routes, failing, result.skipped, source)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run = collect(args, parser)
    if run.config:
        print(f"authzmap: using {config_note(run)}", file=sys.stderr)
    if run.skipped:
        print(f"authzmap: warning: {skipped_warning(run.skipped)}", file=sys.stderr)

    if args.format == "sarif":
        text = sarif(run.routes, uri_prefix(Path(args.path)))
    else:
        text = FORMATS[args.format](run.routes)
    if args.format == "json" and run.skipped:
        data = json.loads(text)
        data["skipped_files"] = run.skipped
        text = json.dumps(data, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if run.failing else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
