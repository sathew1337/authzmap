"""Django URLconfs, class-based views, Django REST framework views and routers."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .guards import GuardConfig, inline_evidence
from .index import (FuncDef, Module, Project, const_str, dotted, elts, kw, last, short,
                    text_or_placeholder)
from .model import Route, clean_path

URL_FUNCS = {"path", "re_path", "url"}
VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
ACTIONS = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT",
           "partial_update": "PATCH", "destroy": "DELETE"}
COLLECTION_ACTIONS = ("list", "create")
DETAIL_ACTIONS = ("retrieve", "update", "partial_update", "destroy")
#: standard actions a viewset gets from DRF base classes without defining them in the tree
VIEWSET_ACTIONS = {
    "ModelViewSet": tuple(ACTIONS), "ReadOnlyModelViewSet": ("list", "retrieve"),
    "ListModelMixin": ("list",), "CreateModelMixin": ("create",),
    "RetrieveModelMixin": ("retrieve",), "UpdateModelMixin": ("update", "partial_update"),
    "DestroyModelMixin": ("destroy",),
}
#: HTTP methods a DRF generic view answers without defining them in the tree
GENERIC_VERBS = {
    "ListAPIView": ("get",), "CreateAPIView": ("post",), "RetrieveAPIView": ("get",),
    "DestroyAPIView": ("delete",), "UpdateAPIView": ("put", "patch"),
    "ListCreateAPIView": ("get", "post"), "RetrieveUpdateAPIView": ("get", "put", "patch"),
    "RetrieveDestroyAPIView": ("get", "delete"),
    "RetrieveUpdateDestroyAPIView": ("get", "put", "patch", "delete"),
}
_DRF_BASE = re.compile(r"(APIView|ViewSet|GenericAPIView)$")
_VIEWSET_BASE = re.compile(r"ViewSet(Mixin)?$")
_OLD_ACTIONS = {"detail_route": True, "list_route": False}


def _bag() -> Route:
    """A Route used only as a container for evidence."""
    return Route("django", [], "", "", "", 0)


def _merge(dst: Route, src: Route) -> None:
    for kind, items in (("guard", src.guards), ("public", src.public),
                        ("inline", src.inline), ("note", src.notes)):
        for item in items:
            dst.add(kind, item)


def _clone(route: Route) -> Route:
    return Route(route.framework, list(route.methods), route.path, route.handler, route.file,
                 route.line, list(route.guards), list(route.public), list(route.inline),
                 list(route.notes), route.unresolved)


@dataclass
class _Action:
    """An extra viewset action declared with @action."""
    name: str
    module: Module
    line: int
    detail: Optional[bool]
    url_path: str
    #: (HTTP method, evidence found on the method that handles it)
    handlers: List[Tuple[str, Route]] = field(default_factory=list)
    #: permission_classes= given to @action; replaces the permissions of the class
    perm: Optional[Route] = None


@dataclass
class _ClassInfo:
    name: str
    module: Module
    line: int
    #: evidence that holds for every method: mixins, class decorators, dispatch(), helpers
    base: Route = field(default_factory=_bag)
    #: evidence from the permission_classes attribute, None when the class has none
    perm: Optional[Route] = None
    #: permissions are set in the class itself, so the DRF default does not apply
    explicit: bool = False
    is_drf: bool = False
    is_viewset: bool = False
    base_names: List[str] = field(default_factory=list)
    #: handler methods defined in the tree: HTTP verbs, and standard actions of a viewset
    handlers: Dict[str, Route] = field(default_factory=dict)
    actions: Dict[str, _Action] = field(default_factory=dict)
    lookup: str = "pk"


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
        return self._view_routes(mod, element, full, view)

    def _include(self, mod: Module, call: ast.Call, prefix: str, stack: Tuple[str, ...],
                 element: ast.Call) -> List[Route]:
        if not call.args:
            return []
        target = call.args[0]
        if isinstance(target, ast.Tuple) and len(target.elts) in (2, 3) \
                and not self._is_pattern(target.elts[0]):
            target = target.elts[0]  # include((patterns, "app_name"))
        if isinstance(target, (ast.List, ast.Tuple)):
            routes: List[Route] = []
            for item in self._elements(mod, target):  # also unpacks *router.urls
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

    @staticmethod
    def _is_pattern(node: ast.expr) -> bool:
        return isinstance(node, ast.Starred) or (
            isinstance(node, ast.Call) and last(dotted(node.func)) in URL_FUNCS)

    def _router(self, mod: Module, urls: ast.Attribute, prefix: str) -> List[Route]:
        ref = self.project.resolve(mod, urls.value)
        if ref is None or ref.kind != "assign":
            return []
        slash = True
        if isinstance(ref.node, ast.Call):
            option = kw(ref.node, "trailing_slash")
            slash = not (isinstance(option, ast.Constant) and option.value is False)
        routes: List[Route] = []
        for node in ast.walk(ref.module.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "register" and dotted(node.func.value) == ref.name:
                piece_node = node.args[0] if node.args else kw(node, "prefix")
                view = node.args[1] if len(node.args) > 1 else kw(node, "viewset")
                if view is None:
                    continue
                piece = const_str(piece_node)
                if piece is None:
                    piece = "<dynamic>"
                routes += self._viewset_routes(ref.module, node, f"{prefix}/{piece}", view,
                                               slash)
        return routes

    # -- views ----------------------------------------------------------------

    def _unresolved(self, mod: Module, at: ast.AST, path: str, view: ast.AST, why: str) -> Route:
        route = Route("django", ["ANY"], clean_path(path), short(view, 50), mod.rel,
                      at.lineno, unresolved=True)  # type: ignore[attr-defined]
        route.add("note", why)
        return route

    def _unwrap(self, view: ast.expr) -> Tuple[Optional[ast.expr], List[ast.expr],
                                               Optional[ast.expr]]:
        """Split `wrapper(View.as_view(...))` into the view, its wrappers and as_view's argument."""
        wrappers: List[ast.expr] = []
        mapping: Optional[ast.expr] = None
        expr: Optional[ast.expr] = view
        while isinstance(expr, ast.Call):
            if last(dotted(expr.func)) == "as_view":
                mapping = expr.args[0] if expr.args else kw(expr, "actions")
                expr = expr.func.value  # type: ignore[attr-defined]
                break
            wrappers.append(expr.func)
            expr = expr.args[0] if expr.args else None
        return expr, wrappers, mapping

    def _view_routes(self, mod: Module, at: ast.AST, path: str, view: ast.expr) -> List[Route]:
        expr, wrappers, mapping = self._unwrap(view)
        ref = self.project.resolve(mod, expr)
        if ref is None or ref.kind != "def":
            origin = self.project.origin(mod, expr)
            why = f"view is defined outside the scanned tree ({origin})" if origin \
                else "view source not found in the scanned tree"
            route = self._unresolved(mod, at, path, view, why)
            self._wrappers(route, wrappers)
            return [route]
        node = ref.node
        route = Route("django", ["ANY"], clean_path(path), ref.name, ref.module.rel,
                      node.lineno)  # type: ignore[union-attr]
        self._wrappers(route, wrappers)
        if isinstance(node, ast.ClassDef):
            info = self._class_info(ref.module, node)
            if info.is_viewset and isinstance(mapping, ast.Dict):
                return self._grouped(info, route, self._mapped(info, mapping))
            return self._grouped(info, route, self._verb_handlers(info, route))
        self._function_view(route, ref.module, node)
        self._middleware(route)
        return [route]

    def _middleware(self, route: Route) -> None:
        if self.login_middleware and not route.public:
            route.add("guard", "settings:LoginRequiredMiddleware")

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

    def _drf_default(self, route: Route) -> None:
        if not self.drf_default:
            route.add("note", "DRF view without permission_classes and no "
                              "DEFAULT_PERMISSION_CLASSES found (DRF default is AllowAny)")
            return
        for name in self.drf_default:
            kind = self.cfg.classify(name) or "guard"
            route.add(kind, f"settings:{last(name)}")

    # -- class-based views ------------------------------------------------------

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

    def _method_evidence(self, fn: ast.AST) -> Route:
        """Guards and deny checks found on one method of a class."""
        found = _bag()
        for dec in fn.decorator_list:  # type: ignore[attr-defined]
            if self._action_decorator(dec) is None:
                self._decorator(found, dec)
        for item in inline_evidence(fn):
            found.add("inline", item)
        found.methods = []
        return found

    @staticmethod
    def _action_decorator(dec: ast.expr) -> Optional[Tuple[ast.Call, Optional[bool]]]:
        """The @action(...) call and the `detail` value an old-style decorator implies."""
        if not isinstance(dec, ast.Call):
            return None
        name = last(dotted(dec.func))
        if name == "action":
            return dec, None
        if name in _OLD_ACTIONS:
            return dec, _OLD_ACTIONS[name]
        return None

    def _class_info(self, mod: Module, cls: ast.ClassDef) -> _ClassInfo:
        info = _ClassInfo(cls.name, mod, cls.lineno)
        lineage = self._lineage(mod, cls)
        for _c_mod, c in lineage:
            for base in c.bases:
                name = dotted(base)
                info.base_names.append(name)
                if _DRF_BASE.search(last(name)):
                    info.is_drf = True
                if _VIEWSET_BASE.search(last(name)):
                    info.is_viewset = True
        mapped: List[Tuple[str, str, Route]] = []
        named: List[Tuple[str, Route]] = []
        seen: Set[str] = set()
        lookup: Dict[str, str] = {}
        for c_mod, c in lineage:  # the class itself first, then its bases
            for base in c.bases:
                kind = self.cfg.classify(dotted(base))
                if kind:
                    info.base.add(kind, last(dotted(base)))
            for dec in c.decorator_list:
                target = const_str(kw(dec, "name")) if isinstance(dec, ast.Call) \
                    and last(dotted(dec.func)) == "method_decorator" else None
                if target and target != "dispatch":
                    found = _bag()
                    self._decorator(found, dec)
                    named.append((target, found))
                else:
                    info.explicit = self._decorator(info.base, dec) or info.explicit
            attrs: Dict[str, ast.expr] = {}
            for stmt in c.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name):
                    attrs[stmt.targets[0].id] = stmt.value
                elif isinstance(stmt, FuncDef):
                    if stmt.name in seen:
                        continue  # overridden in a subclass
                    seen.add(stmt.name)
                    self._method(info, c_mod, stmt, mapped)
            if "permission_classes" in attrs and not info.explicit:
                info.perm = _bag()
                self._permission_classes(info.perm, attrs["permission_classes"])
                info.explicit = True
                info.is_drf = True
            if "permission_required" in attrs:
                info.base.add("guard", "permission_required="
                                       f"{short(attrs['permission_required'], 30)}")
            for key in ("lookup_url_kwarg", "lookup_field"):
                value = const_str(attrs.get(key))
                if value and key not in lookup:
                    lookup[key] = value
        info.lookup = lookup.get("lookup_url_kwarg") or lookup.get("lookup_field") or "pk"
        info.base.methods = []
        for target, found in named:  # @method_decorator(login_required, name="get")
            if target in info.handlers:
                _merge(info.handlers[target], found)
            elif target in info.actions:
                for _verb, item in info.actions[target].handlers:
                    _merge(item, found)
            elif target in VERBS or (info.is_viewset and target in ACTIONS):
                info.handlers[target] = found  # the method itself comes from a base class
            else:
                _merge(info.base, found)
        for action_name, verb, found in mapped:  # @avatar.mapping.delete
            if action_name in info.actions:
                info.actions[action_name].handlers.append((verb, found))
            else:
                _merge(info.base, found)
        return info

    def _method(self, info: _ClassInfo, mod: Module, fn: ast.AST,
                mapped: List[Tuple[str, str, Route]]) -> None:
        name: str = fn.name  # type: ignore[attr-defined]
        found = self._method_evidence(fn)
        for dec in fn.decorator_list:  # type: ignore[attr-defined]
            declared = self._action_decorator(dec)
            if declared is not None and info.is_viewset:
                info.actions[name] = self._action(mod, fn, declared[0], declared[1], found)
                return
            parts = dotted(dec).split(".")
            if len(parts) == 3 and parts[1] == "mapping" and parts[2] in VERBS:
                mapped.append((parts[0], parts[2].upper(), found))
                return
        if name in VERBS or (info.is_viewset and name in ACTIONS):
            info.handlers[name] = found
            return
        if name == "get_permissions":
            info.base.add("inline", "get_permissions()")
            info.explicit = True
        _merge(info.base, found)

    def _action(self, mod: Module, fn: ast.AST, call: ast.Call, implied: Optional[bool],
                found: Route) -> _Action:
        name: str = fn.name  # type: ignore[attr-defined]
        detail = implied
        option = kw(call, "detail") or (call.args[1] if len(call.args) > 1 else None)
        if isinstance(option, ast.Constant) and isinstance(option.value, bool):
            detail = option.value
        url_path = text_or_placeholder(kw(call, "url_path")) or name
        methods_node = kw(call, "methods") or (call.args[0] if call.args else None)
        if methods_node is None:
            methods = ["GET"]
        else:
            methods = [m.upper() for m in map(const_str, elts(methods_node)) if m] or ["ANY"]
        action = _Action(name, mod, fn.lineno, detail, url_path)  # type: ignore[attr-defined]
        action.handlers = [(method, found) for method in methods]
        perm = kw(call, "permission_classes")
        if perm is not None:
            action.perm = _bag()
            self._permission_classes(action.perm, perm, "@action:")
        return action

    def _compose(self, info: _ClassInfo, proto: Route, found: List[Route],
                 perm: Optional[Route] = None) -> Route:
        """One route: the evidence of the class plus the evidence of the given methods."""
        route = _clone(proto)
        _merge(route, info.base)
        for item in found:
            _merge(route, item)
        perm = perm if perm is not None else info.perm
        if perm is not None:
            _merge(route, perm)
        elif info.is_drf and not info.explicit:
            self._drf_default(route)
        self._middleware(route)
        return route

    def _grouped(self, info: _ClassInfo, proto: Route, handlers: List[Tuple[str, Route]],
                 perm: Optional[Route] = None) -> List[Route]:
        """Routes for the HTTP methods of one path.

        Methods that end up with the same status share a route. A class in which one
        method is guarded and another is not gets a route for each group, so the
        unguarded method cannot hide behind the guarded one.
        """
        if not handlers:
            return [self._compose(info, proto, [], perm)]
        groups: Dict[str, List[Tuple[str, Route]]] = {}
        for method, found in handlers:
            status = self._compose(info, proto, [found], perm).status
            groups.setdefault(status, []).append((method, found))
        routes = []
        for items in groups.values():
            part = _clone(proto)
            part.methods = sorted({method for method, _found in items})
            routes.append(self._compose(info, part, [found for _method, found in items], perm))
        return routes

    def _verb_handlers(self, info: _ClassInfo, proto: Route) -> List[Tuple[str, Route]]:
        """HTTP methods of an ordinary class-based view. Also sets proto.methods as a fallback."""
        verbs = {name: found for name, found in info.handlers.items() if name in VERBS}
        for base in info.base_names:
            for verb in GENERIC_VERBS.get(last(base), ()):
                verbs.setdefault(verb, _bag())
        if not verbs and any("ReadOnly" in last(base) for base in info.base_names):
            proto.methods = ["GET"]
        return [(verb.upper(), found) for verb, found in verbs.items()]

    def _mapped(self, info: _ClassInfo, mapping: ast.Dict) -> List[Tuple[str, Route]]:
        """ViewSet.as_view({"get": "list", "post": "create"})."""
        handlers = []
        for key, value in zip(mapping.keys, mapping.values):
            verb, action = const_str(key), const_str(value)
            if not verb:
                continue
            found = info.handlers.get(action or "")
            if found is None and action in info.actions:
                found = _bag()
                for _method, item in info.actions[action].handlers:
                    _merge(found, item)
            handlers.append((verb.upper(), found if found is not None else _bag()))
        return handlers

    # -- viewsets registered on a router ----------------------------------------

    def _viewset_routes(self, mod: Module, at: ast.AST, prefix: str, view: ast.expr,
                        slash: bool) -> List[Route]:
        def url(*pieces: str) -> str:
            path = clean_path("/".join((prefix,) + pieces) + "/")
            return path if slash or path == "/" else path.rstrip("/")

        ref = self.project.resolve(mod, view)
        if ref is None or ref.kind != "def" or not isinstance(ref.node, ast.ClassDef):
            return self._view_routes(mod, at, url(), view)
        info = self._class_info(ref.module, ref.node)
        available = {name: found for name, found in info.handlers.items() if name in ACTIONS}
        for base in info.base_names:
            for name in VIEWSET_ACTIONS.get(last(base), ()):
                available.setdefault(name, _bag())
        proto = Route("django", ["ANY"], url(), info.name, info.module.rel, info.line)
        if not available and not info.actions:
            route = self._compose(info, proto, [])
            route.add("note", "no actions found: the viewset gets them from a base class "
                              "outside the scanned tree")
            return [route]
        detail = f"<{info.lookup}>"
        routes: List[Route] = []
        for names, path in ((COLLECTION_ACTIONS, url()), (DETAIL_ACTIONS, url(detail))):
            handlers = [(ACTIONS[name], available[name]) for name in names if name in available]
            if handlers:
                part = _clone(proto)
                part.path = path
                routes += self._grouped(info, part, handlers)
        for action in info.actions.values():
            pieces = (detail, action.url_path) if action.detail else (action.url_path,)
            part = Route("django", ["ANY"], url(*pieces), f"{info.name}.{action.name}",
                         action.module.rel, action.line)
            if action.detail is None:
                part.add("note", "@action without a literal detail=; shown as a list route")
            routes += self._grouped(info, part, action.handlers, action.perm)
        return routes
