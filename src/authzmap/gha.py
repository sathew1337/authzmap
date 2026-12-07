"""Entry point of the GitHub Action described in action.yml.

The Action passes its inputs as AUTHZMAP_* environment variables. Nothing a workflow
passes in is put into a shell command, and text taken from the scanned code is escaped
before it is printed, so a pull request cannot smuggle workflow commands into the log.
"""
from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path
from typing import List, Mapping, Optional

from .cli import Run, build_parser, collect, config_note, skipped_warning, uri_prefix
from .model import Route
from .report import DESCRIPTIONS, clean, markdown, sarif, summary_line, table

#: GitHub shows at most ten error annotations per step
MAX_ANNOTATIONS = 10
MAX_SUMMARY_ROWS = 500


def _data(text: str) -> str:
    return clean(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _prop(text: str) -> str:
    return _data(text).replace(":", "%3A").replace(",", "%2C")


def _append(path: str, text: str) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text)


def _annotation(route: Route, prefix: str, baseline: bool) -> str:
    message = (f"{','.join(route.methods)} {route.path} ({route.handler}) is "
               f"{route.status}: {DESCRIPTIONS[route.status]}.")
    if baseline:
        message += " It is new or less protected than in the baseline."
    return (f"::error file={_prop(prefix + route.file)},line={route.line},"
            f"title=authzmap::{_data(message)}")


def step_summary(run: Run, path: str, baseline: str) -> str:
    lines = ["### authzmap", "", f"`{clean(path)}`: {summary_line(run.all_routes)}", ""]
    if run.config:
        lines += [f"Scanned with {config_note(run)}.", ""]
    if baseline:
        if run.routes:
            lines.append(f"{len(run.routes)} route(s) are new or less protected than in "
                         f"`{clean(baseline)}`:")
        else:
            lines.append(f"No route is new or less protected than in `{clean(baseline)}`.")
        lines.append("")
    if run.routes:
        shown: List[Route] = run.routes[:MAX_SUMMARY_ROWS]
        lines.append(markdown(shown).rsplit("\n\n", 1)[0])
        if len(run.routes) > len(shown):
            lines.append("")
            lines.append(f"Showing the first {len(shown)} of {len(run.routes)} routes.")
        lines.append("")
    if run.skipped:
        lines += [f"Warning: {skipped_warning(run.skipped)}", ""]
    return "\n".join(lines) + "\n"


def main(env: Optional[Mapping[str, str]] = None) -> int:
    env = os.environ if env is None else env

    def get(name: str) -> str:
        return (env.get(name) or "").strip()

    path = get("AUTHZMAP_PATH") or "."
    baseline = get("AUTHZMAP_BASELINE")
    argv = [path]
    if baseline:
        argv += ["--baseline", baseline]
    if get("AUTHZMAP_FAIL_ON"):
        argv += ["--fail-on", get("AUTHZMAP_FAIL_ON")]
    parser = build_parser()
    parser.prog = "authzmap action"
    try:
        argv += shlex.split(get("AUTHZMAP_ARGS"))
    except ValueError as exc:
        parser.error(f"cannot read the args input: {exc}")
    args = parser.parse_args(argv)
    if args.output or args.format != "table":
        parser.error("the args input cannot contain -f or -o; "
                     "use the sarif-file input for a SARIF report")

    run = collect(args, parser)
    prefix = uri_prefix(Path(args.path))
    sys.stdout.write(table(run.routes))
    if run.config:
        print(f"authzmap: using {config_note(run)}")
    if run.skipped:
        print(f"::warning title=authzmap::{_data(skipped_warning(run.skipped))}")
    for route in run.failing[:MAX_ANNOTATIONS]:
        print(_annotation(route, prefix, bool(baseline)))

    if get("AUTHZMAP_SARIF"):
        # Code scanning compares uploads itself, so it gets every route, not the baseline diff.
        Path(get("AUTHZMAP_SARIF")).write_text(sarif(run.all_routes, prefix), encoding="utf-8")
    if get("GITHUB_STEP_SUMMARY") and get("AUTHZMAP_SUMMARY").lower() != "false":
        _append(get("GITHUB_STEP_SUMMARY"), step_summary(run, path, baseline))
    if get("GITHUB_OUTPUT"):
        opened = sum(1 for route in run.routes if route.status == "open")
        _append(get("GITHUB_OUTPUT"),
                f"routes={len(run.all_routes)}\nreported={len(run.routes)}\n"
                f"open={opened}\nfailed={'true' if run.failing else 'false'}\n")
    if run.failing:
        print(f"authzmap: {len(run.failing)} route(s) have a status named in fail-on.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
