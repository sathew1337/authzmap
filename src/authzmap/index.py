"""Parse a source tree once and answer "what does this name point to?"."""
from __future__ import annotations

import ast
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple

DEFAULT_EXCLUDES = frozenset(
    {
        ".git", ".hg", ".svn", ".tox", ".nox", ".venv", "venv", "env", ".env",
        "node_modules", "__pycache__", "build", "dist", "site-packages",
        "migrations", ".eggs", ".mypy_cache", ".pytest_cache",
    }
)
TEST_DIRS = frozenset({"tests", "test", "testing"})

FuncDef = (ast.FunctionDef, ast.AsyncFunctionDef)


def dotted(node: Optional[ast.AST]) -> str:
    """`a.b.c` for a Name/Attribute chain; calls and subscripts are unwrapped."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Subscript):
        return dotted(node.value)
    return ""


def last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out = []
        for part in node.values:
            if isinstance(part, ast.Constant):
                out.append(str(part.value))
            elif isinstance(part, ast.FormattedValue):
                out.append("{" + ast.unparse(part.value) + "}")
        return "".join(out)
    return None


def text_or_placeholder(node: Optional[ast.AST]) -> Optional[str]:
    """A string constant as is; any other expression as a "{expr}" placeholder."""
    if node is None:
        return None
    value = const_str(node)
    return value if value is not None else "{" + short(node, 40) + "}"


def kw(call: ast.Call, *names: str) -> Optional[ast.expr]:
    for k in call.keywords:
        if k.arg in names:
            return k.value
    return None


def elts(node: Optional[ast.AST]) -> List[ast.expr]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return list(node.elts)
    return []


def short(node: ast.AST, limit: int = 70) -> str:
    text = " ".join(ast.unparse(node).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def walk_defs(tree: ast.AST, prefix: str = "", cls: Optional[ast.ClassDef] = None
              ) -> Iterator[Tuple[str, ast.AST, Optional[ast.ClassDef]]]:
    """Yield (qualified name, def node, enclosing class) for every def in the tree."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, FuncDef) or isinstance(node, ast.ClassDef):
            qual = f"{prefix}{node.name}"
            yield qual, node, cls
            inner_cls = node if isinstance(node, ast.ClassDef) else None
            yield from walk_defs(node, qual + ".", inner_cls)
        elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
            yield from walk_defs(node, prefix, cls)


@dataclass
class Module:
    path: Path
    rel: str
    dotted: str
    is_pkg: bool
    tree: ast.Module
    imports: Dict[str, str] = field(default_factory=dict)
    defs: Dict[str, ast.AST] = field(default_factory=dict)
    assigns: Dict[str, ast.expr] = field(default_factory=dict)
    roots: Set[str] = field(default_factory=set)
    #: modules named in `from x import *`, in import order
    stars: List[str] = field(default_factory=list)
    #: names listed in a literal __all__, None when there is none
    exports: Optional[Set[str]] = None

    def absolute(self, module: Optional[str], level: int) -> str:
        if level == 0:
            return module or ""
        parts = self.dotted.split(".") if self.dotted else []
        pkg = parts if self.is_pkg else parts[:-1]
        base = pkg[: max(0, len(pkg) - (level - 1))]
        if module:
            base = base + module.split(".")
        return ".".join(base)


@dataclass
class Ref:
    module: Module
    name: str
    node: Optional[ast.AST]
    kind: str  # "def" | "assign" | "module"


class Project:
    def __init__(self, root: Path, excludes: Set[str] = frozenset(),
                 include_tests: bool = False) -> None:
        self.root = root.resolve()
        self.single: Optional[Path] = None
        if self.root.is_file():
            self.single, self.root = self.root, self.root.parent
        self.modules: List[Module] = []
        self.by_dotted: Dict[str, Module] = {}
        self.by_rel: Dict[str, Module] = {}
        self.skipped: List[str] = []
        skip_dirs = set(DEFAULT_EXCLUDES) | set(excludes)
        if not include_tests:
            skip_dirs |= TEST_DIRS
        for path in self._files(skip_dirs, include_tests):
            self._load(path)

    def _files(self, skip_dirs: Set[str], include_tests: bool) -> Iterator[Path]:
        if self.single is not None:
            yield self.single
            return
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
            for name in sorted(filenames):
                if not name.endswith(".py"):
                    continue
                if not include_tests and (
                    name.startswith("test_") or name.endswith("_test.py")
                    or name == "conftest.py"
                ):
                    continue
                yield Path(dirpath) / name

    def _load(self, path: Path) -> None:
        rel = path.relative_to(self.root).as_posix()
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except (SyntaxError, ValueError, OSError):
            self.skipped.append(rel)
            return
        parts = rel[:-3].split("/")
        is_pkg = parts[-1] == "__init__"
        if is_pkg:
            parts = parts[:-1]
        mod = Module(path=path, rel=rel, dotted=".".join(parts), is_pkg=is_pkg, tree=tree)
        nested_assigns: Dict[str, ast.expr] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod.roots.add(alias.name.split(".")[0])
                    if alias.asname:
                        mod.imports[alias.asname] = alias.name
                    else:
                        head = alias.name.split(".")[0]
                        mod.imports[head] = head
            elif isinstance(node, ast.ImportFrom):
                base = mod.absolute(node.module, node.level)
                if node.level == 0 and node.module:
                    mod.roots.add(node.module.split(".")[0])
                for alias in node.names:
                    if alias.name == "*":
                        if base and base not in mod.stars:
                            mod.stars.append(base)
                        continue
                    target = f"{base}.{alias.name}" if base else alias.name
                    mod.imports[alias.asname or alias.name] = target
            elif isinstance(node, ast.Assign):
                if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    nested_assigns[node.targets[0].id] = node.value
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.value is not None:
                    nested_assigns[node.target.id] = node.value
        mod.assigns.update(nested_assigns)
        for node in tree.body:
            if isinstance(node, FuncDef) or isinstance(node, ast.ClassDef):
                mod.defs[node.name] = node
            elif isinstance(node, ast.Assign):
                if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    mod.assigns[node.targets[0].id] = node.value
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.value is not None:
                    mod.assigns[node.target.id] = node.value
        exported = mod.assigns.get("__all__")
        if isinstance(exported, (ast.List, ast.Tuple)):
            mod.exports = {e.value for e in exported.elts
                           if isinstance(e, ast.Constant) and isinstance(e.value, str)}
        self.modules.append(mod)
        self.by_dotted[mod.dotted] = mod
        self.by_rel[mod.rel] = mod

    # -- lookups ---------------------------------------------------------

    def find_module(self, name: str) -> Optional[Module]:
        if not name:
            return None
        if name in self.by_dotted:
            return self.by_dotted[name]
        suffix = "." + name
        hits = [m for m in self.modules if m.dotted.endswith(suffix)]
        if hits:
            return min(hits, key=lambda m: len(m.dotted))
        parts = name.split(".")
        for i in range(1, len(parts)):
            tail = ".".join(parts[i:])
            if tail in self.by_dotted:
                return self.by_dotted[tail]
        return None

    def resolve_name(self, module: Module, name: str, depth: int = 0) -> Optional[Ref]:
        if depth > 6:
            return None
        if name in module.defs:
            return Ref(module, name, module.defs[name], "def")
        if name in module.imports:
            target = module.imports[name]
            as_module = self._exact_or_suffix(target)
            if as_module is not None:
                return Ref(as_module, "", as_module.tree, "module")
            if "." in target:
                owner, attr = target.rsplit(".", 1)
                owner_mod = self.find_module(owner)
                if owner_mod is not None and owner_mod is not module:
                    return self.resolve_name(owner_mod, attr, depth + 1)
            return None
        if name in module.assigns:
            return Ref(module, name, module.assigns[name], "assign")
        sub = self.by_dotted.get(f"{module.dotted}.{name}" if module.dotted else name)
        if sub is not None and sub is not module:
            return Ref(sub, "", sub.tree, "module")
        for star in module.stars:  # from .views import *
            source = self._exact_or_suffix(star)
            if source is None or source is module:
                continue
            # `import *` takes the names in __all__, or else every name without a leading _
            if (name not in source.exports) if source.exports is not None \
                    else name.startswith("_"):
                continue
            ref = self.resolve_name(source, name, depth + 1)
            if ref is not None:
                return ref
        return None

    def origin(self, module: Module, expr: Optional[ast.AST]) -> str:
        """Import target of an expression's root name, e.g. "django.views.generic.TemplateView"."""
        name = dotted(expr)
        if not name:
            return ""
        head, _, rest = name.partition(".")
        target = module.imports.get(head)
        if not target:
            return ""
        return f"{target}.{rest}" if rest else target

    def resolve_dotted(self, name: str) -> Optional[Ref]:
        """Resolve a dotted string such as "pkg.views.handler" or "pkg.views:handler"."""
        name = name.replace(":", ".")
        if "." not in name:
            return None
        owner, attr = name.rsplit(".", 1)
        module = self.find_module(owner)
        return self.resolve_name(module, attr) if module is not None else None

    def _exact_or_suffix(self, name: str) -> Optional[Module]:
        if name in self.by_dotted:
            return self.by_dotted[name]
        suffix = "." + name
        hits = [m for m in self.modules if m.dotted.endswith(suffix)]
        return min(hits, key=lambda m: len(m.dotted)) if hits else None

    def resolve(self, module: Module, expr: Optional[ast.AST], depth: int = 0) -> Optional[Ref]:
        if expr is None or depth > 6:
            return None
        if isinstance(expr, ast.Name):
            return self.resolve_name(module, expr.id, depth)
        if isinstance(expr, ast.Attribute):
            base = self.resolve(module, expr.value, depth + 1)
            if base is not None and base.kind == "module":
                return self.resolve_name(base.module, expr.attr, depth + 1)
        return None
