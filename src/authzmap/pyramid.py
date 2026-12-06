"""Pyramid: add_route, view_config, view_defaults, add_view, set_default_permission."""
from __future__ import annotations

import ast
from typing import Dict, List, Optional, Tuple

from .guards import GuardConfig, inline_evidence
from .index import FuncDef, Module, Project, const_str, dotted, elts, kw, last, short, walk_defs
from .model import Route, clean_path


class PyramidScanner:
    def __init__(self, project: Project, cfg: GuardConfig) -> None:
        self.project = project
        self.cfg = cfg
        self.route_patterns: Dict[str, str] = {}
        self.default_permission: Optional[ast.expr] = None

    def scan(self) -> List[Route]:
        if not any("pyramid" in m.roots for m in self.project.modules):
            return []
        add_views: List[Tuple[Module, ast.Call]] = []
        for mod in self.project.modules:
            for node in ast.walk(mod.tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                attr = node.func.attr
                if attr == "add_route":
                    name = const_str(node.args[0] if node.args else kw(node, "name"))
                    pattern = const_str(node.args[1] if len(node.args) > 1
                                        else kw(node, "pattern", "path"))
                    if name and pattern is not None:
                        self.route_patterns[name] = pattern
                elif attr == "set_default_permission" and node.args:
                    self.default_permission = node.args[0]
                elif attr == "add_view":
                    add_views.append((mod, node))
        routes: List[Route] = []
        for mod in self.project.modules:
            if "pyramid" not in mod.roots:
                continue
            for qual, node, cls in walk_defs(mod.tree):
                defaults = self._defaults(node) if isinstance(node, ast.ClassDef) else \
                    self._defaults(cls) if cls is not None else {}
                for dec in node.decorator_list:  # type: ignore[attr-defined]
                    if isinstance(dec, ast.Call) and last(dotted(dec.func)) == "view_config":
                        settings = dict(defaults)
                        settings.update({k.arg: k.value for k in dec.keywords if k.arg})
                        routes.append(self._route(mod, qual, node, settings))
        for mod, call in add_views:
            view = call.args[0] if call.args else kw(call, "view")
            settings = {k.arg: k.value for k in call.keywords if k.arg and k.arg != "view"}
            ref = self.project.resolve(mod, view)
            if ref is None and const_str(view):
                ref = self.project.resolve_dotted(const_str(view) or "")
            if ref is not None and ref.kind == "def":
                attr = const_str(settings.get("attr"))
                node, qual = ref.node, ref.name
                if attr and isinstance(node, ast.ClassDef):
                    for stmt in node.body:
                        if isinstance(stmt, FuncDef) and stmt.name == attr:
                            node, qual = stmt, f"{ref.name}.{attr}"
                routes.append(self._route(ref.module, qual, node, settings))
            elif view is not None:
                route = self._route(mod, const_str(view) or short(view, 50), call, settings)
                route.unresolved = True
                route.add("note", "view source not found in the scanned tree")
                routes.append(route)
        return routes

    @staticmethod
    def _defaults(cls: Optional[ast.ClassDef]) -> Dict[str, ast.expr]:
        out: Dict[str, ast.expr] = {}
        if cls is None:
            return out
        for dec in cls.decorator_list:
            if isinstance(dec, ast.Call) and last(dotted(dec.func)) == "view_defaults":
                out.update({k.arg: k.value for k in dec.keywords if k.arg})
        return out

    def _route(self, mod: Module, qual: str, node: ast.AST, settings: Dict[str, ast.expr]) -> Route:
        route_name = const_str(settings.get("route_name"))
        if route_name:
            pattern = self.route_patterns.get(route_name)
            path = clean_path(pattern) if pattern is not None else f"<route:{route_name}>"
        else:
            parts = [f"{key}={short(settings[key], 30)}" for key in ("context", "name")
                     if key in settings]
            path = "<traversal " + " ".join(parts) + ">" if parts else "<default view>"
        method = settings.get("request_method")
        methods = [m.upper() for m in map(const_str, elts(method) or [method]) if m] or ["ANY"]
        route = Route("pyramid", methods, path, qual, mod.rel,
                      node.lineno)  # type: ignore[attr-defined]
        permission = settings.get("permission", self.default_permission)
        if permission is not None:
            name = dotted(permission) or (const_str(permission) or "")
            if self.cfg.classify(name) == "public" or name == "__no_permission_required__":
                route.add("public", last(name))
            else:
                origin = "permission" if "permission" in settings else "default_permission"
                route.add("guard", f"{origin}={short(permission, 40)}")
        for dec in getattr(node, "decorator_list", []):
            if isinstance(dec, ast.Call) and last(dotted(dec.func)) in ("view_config",
                                                                         "view_defaults"):
                continue
            kind = self.cfg.classify(dotted(dec))
            if kind:
                route.add(kind, short(dec, 50))
        if isinstance(node, (ast.ClassDef,) + FuncDef):
            for item in inline_evidence(node):
                route.add("inline", item)
        return route
