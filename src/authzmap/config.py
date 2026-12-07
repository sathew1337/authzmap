"""Settings from the [tool.authzmap] table of a pyproject.toml.

The table holds what would otherwise be repeated on every command line: project-specific
guard names, public markers and directories to skip. It is looked up from the scanned
path upwards and never outside the repository the path belongs to.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

LIST_KEYS = ("guard", "not-guard", "public", "exclude")
KEYS = LIST_KEYS + ("guard-regex", "include-tests")
#: a [tool.authzmap] table header, found without a TOML parser
_TABLE = re.compile(r"(?m)^[ \t]*\[[ \t]*tool[ \t]*\.[ \t]*authzmap[ \t]*[\].]")
_REPO_MARKERS = (".git", ".hg")


class ConfigError(Exception):
    pass


@dataclass
class Settings:
    #: the file the settings were read from
    source: Path
    guard: List[str] = field(default_factory=list)
    not_guard: List[str] = field(default_factory=list)
    public: List[str] = field(default_factory=list)
    exclude: List[str] = field(default_factory=list)
    guard_regex: Optional[str] = None
    include_tests: bool = False


def _toml() -> Any:
    try:
        import tomllib  # Python 3.11+
        return tomllib
    except ImportError:
        try:
            import tomli
            return tomli
        except ImportError:
            return None


def _settings(path: Path, table: Any) -> Settings:
    if not isinstance(table, dict):
        raise ConfigError(f"{path}: [tool.authzmap] must be a table")
    settings = Settings(path)
    for raw_key, value in table.items():
        key = str(raw_key).replace("_", "-")
        if key not in KEYS:
            raise ConfigError(f"{path}: unknown key {raw_key!r} in [tool.authzmap]; "
                              f"the keys are {', '.join(KEYS)}")
        if key in LIST_KEYS:
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ConfigError(f"{path}: {key} in [tool.authzmap] must be a list of strings")
        elif key == "guard-regex":
            if not isinstance(value, str):
                raise ConfigError(f"{path}: guard-regex in [tool.authzmap] must be a string")
        elif not isinstance(value, bool):
            raise ConfigError(f"{path}: include-tests in [tool.authzmap] must be true or false")
        setattr(settings, key.replace("-", "_"), value)
    return settings


def read(path: Path, required: bool = False) -> Optional[Settings]:
    """Settings from one file, or None when it has no [tool.authzmap] table.

    With `required` a missing table is an error, as is a file that cannot be read.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        if required:
            raise ConfigError(f"cannot read {path}: {exc}")
        return None
    mentioned = bool(_TABLE.search(text))
    toml = _toml()
    if toml is None:
        if mentioned or required:
            raise ConfigError(
                f"{path} has settings for authzmap, but reading them needs Python 3.11 or "
                "newer, or the tomli package. Use --no-config to run without them.")
        return None
    try:
        data = toml.loads(text)
    except toml.TOMLDecodeError as exc:
        if mentioned or required:
            raise ConfigError(f"cannot parse {path}: {exc}")
        return None
    tool = data.get("tool")
    table = tool.get("authzmap") if isinstance(tool, dict) else None
    if table is None:
        if required:
            raise ConfigError(f"{path} has no [tool.authzmap] table")
        return None
    return _settings(path, table)


def find(start: Path) -> Optional[Settings]:
    """The nearest pyproject.toml with a [tool.authzmap] table, at or above `start`.

    The search stops at the root of the repository (a directory with .git or .hg), so
    a file outside the project being scanned is never picked up.
    """
    here = start.resolve()
    if here.is_file():
        here = here.parent
    for directory in (here, *here.parents):
        candidate = directory / "pyproject.toml"
        if candidate.is_file():
            settings = read(candidate)
            if settings is not None:
                return settings
        if any((directory / marker).exists() for marker in _REPO_MARKERS):
            break
    return None
