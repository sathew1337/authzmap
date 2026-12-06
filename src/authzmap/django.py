"""Django URLconfs, class-based views, Django REST framework views and routers."""
from __future__ import annotations

import ast
import re
from typing import Dict, List, Optional, Set, Tuple

from .guards import GuardConfig, inline_evidence
from .index import FuncDef, Module, Project, const_str, dotted, elts, kw, last, short
from .model import Route, clean_path

URL_FUNCS = {"path", "re_path", "url"}
VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
ACTIONS = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT",
           "partial_update": "PATCH", "destroy": "DELETE"}
_DRF_BASE = re.compile(r"(APIView|ViewSet|GenericAPIView)$")


class DjangoScanner:
    def __init__(self, project: Project, cfg: GuardConfig) -> None:
        self.project = project
        self.cfg = cfg
        self.included: Set[str] = set()
        self.drf_default: List[str] = []
        self.login_middleware = False
        self._settings()

    def _settings(self) -> None:
        for mod in self.project.modules:
            rest = mod.assigns.get("REST_FRAMEWORK")
            if isinstance(rest, ast.Dict):
                for key, value in zip(rest.keys, rest.values):
                    if const_str(key) == "DEFAULT_PERMISSION_CLASSES":
                        self.drf_default = [s for s in map(const_str, elts(value)) if s]
            middleware = mod.assigns.get("MIDDLEWARE")
            for item in elts(middleware):
                if (const_str(item) or "").endswith("LoginRequiredMiddleware"):
                    self.login_middleware = True

    def scan(self) -> List[Route]:
        urlmods = [m for m in self.project.modules if self._patterns(m)]
        for mod in urlmods:
            self._expand(mod, "", (mod.rel,))
        routes: List[Route] = []
        for mod in urlmods:
            if mod.rel not in self.included:
                routes += self._expand(mod, "", (mod.rel,))
        return routes

    # -- URLconf walking ------------------------------------------------------

    def _patterns(self, mod: Module) -> List[ast.expr]:
        found: List[ast.expr] = []
        for stmt in mod.tree.body:
            value = None
            if isinstance(stmt, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "urlpatterns" for t in stmt.targets):
                value = stmt.value
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name) \
                    and stmt.target.id == "urlpatterns":
                value = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) \
                    and stmt.target.id == "urlpatterns":
                value = stmt.value
            if value is not None:
                found += self._elements(mod, value)
        return found

    def _elements(self, mod: Module, node: ast.expr, depth: int = 0) -> List[ast.expr]:
        if depth > 4:
            return []
        if isinstance(node, (ast.List, ast.Tuple)):
            out: List[ast.expr] = []
            for item in node.elts:
                out += self._elements(mod, item.value, depth + 1) \
                    if isinstance(item, ast.Starred) else [item]
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._elements(mod, node.left, depth + 1) + \
                self._elements(mod, node.right, depth + 1)
        if isinstance(node, ast.Call) and last(dotted(node.func)) not in URL_FUNCS | {"include"}:
            out = []
            for arg in node.args:
                out += self._elements(mod, arg.value if isinstance(arg, ast.Starred) else arg,
                                      depth + 1)
            return out
        if isinstance(node, ast.Name) and node.id != "urlpatterns":
            value = mod.assigns.get(node.id)
            if isinstance(value, (ast.List, ast.Tuple, ast.BinOp)):
                return self._elements(mod, value, depth + 1)
        if isinstance(node, ast.Attribute) and node.attr == "urls":
            return [node]
        return []

    def _expand(self, mod: Module, prefix: str, stack: Tuple[str, ...]) -> List[Route]:
        routes: List[Route] = []
        for element in self._patterns(mod):
            routes += self._element(mod, element, prefix, stack)
        return routes

    def _element(self, mod: Module, element: ast.expr, prefix: str,
                 stack: Tuple[str, ...]) -> List[Route]:
        if isinstance(element, ast.Attribute) and element.attr == "urls":
            return self._router(mod, element, prefix)
        if not (isinstance(element, ast.Call) and last(dotted(element.func)) in URL_FUNCS):
            return []
        raw = element.args[0] if element.args else kw(element, "route", "regex")
        piece = const_str(raw)
        if piece is None:
            piece = "<dynamic>"
        piece = piece.lstrip("^").rstrip("$")
        view = element.args[1] if len(element.args) > 1 else kw(element, "view")
        if view is None:
            return []
        full = prefix + piece
        if isinstance(view, ast.Call) and last(dotted(view.func)) == "include":
            return self._include(mod, view, full, stack, element)
        if isinstance(view, ast.Attribute) and view.attr == "urls":
            routes = self._router(mod, view, full)
            if routes:
                return routes
            return [self._unresolved(mod, element, full, view, "third-party URLconf")]
        return [self._view_route(mod, element, full, view)]

    def _include(self, mod: Module, call: ast.Call, prefix: str, stack: Tuple[str, ...],
                 element: ast.Call) -> List[Route]:
        if not call.args:
            return []
        target = call.args[0]
        if isinstance(target, (ast.Tuple, ast.List)) and target.elts and not all(
                isinstance(e, ast.Call) for e in target.elts):
            target = target.elts[0]
        if isinstance(target, (ast.List, ast.Tuple)):
            routes: List[Route] = []
            for item in target.elts:
                routes += self._element(mod, item, prefix, stack)
            return routes
        if isinstance(target, ast.Attribute) and target.attr == "urls":
            routes = self._router(mod, target, prefix)
            if routes:
                return routes
        included: Optional[Module] = None
        name = const_str(target)
        if name is not None:
            included = self.project.find_module(name)
        else:
            ref = self.project.resolve(mod, target)
            if ref is not None and ref.kind == "module":
                included = ref.module
            elif ref is not None and ref.kind == "assign" and isinstance(ref.node, ast.expr):
                routes = []
                for item in self._elements(ref.module, ref.node):
                    routes += self._element(ref.module, item, prefix, stack)
                return routes
        if included is None:
            return [self._unresolved(mod, element, prefix, target, "included URLconf not in tree")]
        self.included.add(included.rel)
        if included.rel in stack:
            return []
        return self._expand(included, prefix, stack + (included.rel,))

    def _router(self, mod: Module, urls: ast.Attribute, prefix: str) -> List[Route]:
        ref = self.project.resolve(mod, urls.value)
        if ref is None or ref.kind != "assign":
            return []
        routes = []
        for node in ast.walk(ref.module.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "register" and dotted(node.func.value) == ref.name \
                    and len(node.args) >= 2:
                piece = const_str(node.args[0]) or "<dynamic>"
                routes.append(self._view_route(ref.module, node, f"{prefix}/{piece}/",
                                               node.args[1]))
        return routes

    # -- views ----------------------------------------------------------------

    def _unresolved(self, mod: Module, at: ast.AST, path: str, view: ast.AST, why: str) -> Route:
        route = Route("django", ["ANY"], clean_path(path), short(view, 50), mod.rel,
                      at.lineno, unresolved=True)  # type: ignore[attr-defined]
        route.add("note", why)
        return route

    def _view_route(self, mod: Module, at: ast.AST, path: str, view: ast.expr) -> Route:
        wrappers: List[ast.expr] = []
        expr: Optional[ast.expr] = view
        while isinstance(expr, ast.Call):
            if last(dotted(expr.func)) == "as_view":
                expr = expr.func.value  # type: ignore[attr-defined]
                break
            wrappers.append(expr.func)
            expr = expr.args[0] if expr.args else None
        ref = self.project.resolve(mod, expr)
        if ref is None or ref.kind != "def":
            origin = self.project.origin(mod, expr)
            why = f"view is defined outside the scanned tree ({origin})" if origin \
                else "view source not found in the scanned tree"
            route = self._unresolved(mod, at, path, view, why)
            self._wrappers(route, wrappers)
            return route
        node = ref.node
        route = Route("django", ["ANY"], clean_path(path), ref.name, ref.module.rel,
                      node.lineno)  # type: ignore[union-attr]
        self._wrappers(route, wrappers)
        if isinstance(node, ast.ClassDef):
            self._class_view(route, ref.module, node)
        else:
            self._function_view(route, ref.module, node)
        if self.login_middleware and not route.public:
            route.add("guard", "settings:LoginRequiredMiddleware")
        return route

    def _wrappers(self, route: Route, wrappers: List[ast.expr]) -> None:
        for wrapper in wrappers:
            kind = self.cfg.classify(dotted(wrapper))
            if kind:
                route.add(kind, f"{short(wrapper, 40)}(...)")

    def _names(self, value: ast.expr) -> List[str]:
        out: List[str] = []

        def visit(node: ast.AST) -> None:
            if isinstance(node, (ast.Name, ast.Attribute)):
                if dotted(node):
                    out.append(dotted(node))
                return
            for child in ast.iter_child_nodes(node):
                visit(child)

        visit(value)
        return out

    def _permission_classes(self, route: Route, value: ast.expr, origin: str = "") -> None:
        names = self._names(value)
        if not names:
            route.add("public", f"{origin}permission_classes=[]")
        for name in names:
            kind = self.cfg.classify(name) or "guard"
            route.add(kind, f"{origin}{last(name)}")
            if "OrReadOnly" in name:
                route.add("note", f"{last(name)}: read access is anonymous")

    def _decorator(self, route: Route, dec: ast.expr) -> bool:
        """Apply one decorator. Returns True when it sets DRF permissions explicitly."""
        name = last(dotted(dec))
        if isinstance(dec, ast.Call) and name == "permission_classes" and dec.args:
            self._permission_classes(route, dec.args[0])
            return True
        if isinstance(dec, ast.Call) and name == "method_decorator" and dec.args:
            for inner in elts(dec.args[0]) or [dec.args[0]]:
                kind = self.cfg.classify(dotted(inner))
                if kind:
                    route.add(kind, short(inner, 50))
            return False
        if isinstance(dec, ast.Call) and name in ("api_view", "require_http_methods") and dec.args:
            methods = [m.upper() for m in map(const_str, elts(dec.args[0])) if m]
            if methods:
                route.methods = methods
            return False
        if name in ("require_GET", "require_POST", "require_safe"):
            route.methods = {"require_GET": ["GET"], "require_POST": ["POST"],
                             "require_safe": ["GET", "HEAD"]}[name]
            return False
        kind = self.cfg.classify(dotted(dec))
        if kind:
            route.add(kind, short(dec, 50))
        return False

    def _function_view(self, route: Route, mod: Module, fn: ast.AST) -> None:
        decorators = fn.decorator_list  # type: ignore[attr-defined]
        explicit = False
        for dec in decorators:
            explicit = self._decorator(route, dec) or explicit
        is_drf = any(last(dotted(d)) == "api_view" for d in decorators)
        if is_drf and not explicit:
            self._drf_default(route)
        for item in inline_evidence(fn):
            route.add("inline", item)

    def _lineage(self, mod: Module, cls: ast.ClassDef, depth: int = 0
                 ) -> List[Tuple[Module, ast.ClassDef]]:
        out = [(mod, cls)]
        if depth > 4:
            return out
        for base in cls.bases:
            ref = self.project.resolve(mod, base)
            if ref is not None and ref.kind == "def" and isinstance(ref.node, ast.ClassDef):
                out += self._lineage(ref.module, ref.node, depth + 1)
        return out

    def _class_view(self, route: Route, mod: Module, cls: ast.ClassDef) -> None:
        lineage = self._lineage(mod, cls)
        explicit = False
        is_drf = False
        methods: List[str] = []
        base_names: List[str] = []
        for _c_mod, c in lineage:
            for base in c.bases:
                name = dotted(base)
                base_names.append(name)
                if _DRF_BASE.search(last(name)):
                    is_drf = True
                kind = self.cfg.classify(name)
                if kind:
                    route.add(kind, last(name))
            for dec in c.decorator_list:
                explicit = self._decorator(route, dec) or explicit
            attrs: Dict[str, ast.expr] = {}
            for stmt in c.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name):
                    attrs[stmt.targets[0].id] = stmt.value
                elif isinstance(stmt, FuncDef):
                    if stmt.name in VERBS:
                        methods.append(stmt.name.upper())
                    elif stmt.name in ACTIONS:
                        methods.append(ACTIONS[stmt.name])
                    elif stmt.name == "get_permissions":
                        route.add("inline", "get_permissions()")
                        explicit = True
                    for dec in stmt.decorator_list:
                        self._decorator(route, dec)
                    for item in inline_evidence(stmt):
                        route.add("inline", item)
            if "permission_classes" in attrs and not explicit:
                self._permission_classes(route, attrs["permission_classes"])
                explicit = True
                is_drf = True
            if "permission_required" in attrs:
                route.add("guard", f"permission_required={short(attrs['permission_required'], 30)}")
        if methods:
            route.methods = sorted(set(methods))
        elif any("ReadOnly" in last(b) for b in base_names):
            route.methods = ["GET"]
        if is_drf and not explicit:
            self._drf_default(route)

    def _drf_default(self, route: Route) -> None:
        if not self.drf_default:
            route.add("note", "DRF view without permission_classes and no "
                              "DEFAULT_PERMISSION_CLASSES found (DRF default is AllowAny)")
            return
        for name in self.drf_default:
            kind = self.cfg.classify(name) or "guard"
            route.add(kind, f"settings:{last(name)}")
