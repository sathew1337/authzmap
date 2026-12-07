"""Decorator-routed frameworks: Flask, Quart, FastAPI, Starlette-style routers, Django Ninja.

Also covers class-based resources registered with add_resource / add_url_rule.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

from .guards import GuardConfig, inline_evidence
from .index import (FuncDef, Module, Project, const_str, dotted, elts, kw, last, short,
                    text_or_placeholder, walk_defs)
from .model import Route, clean_path

ROUTE_ATTRS = {
    "route": None, "api_route": None, "get": "GET", "post": "POST", "put": "PUT",
    "delete": "DELETE", "patch": "PATCH", "head": "HEAD", "options": "OPTIONS",
    "websocket": "WS",
}
VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
FRAMEWORKS = [
    ("flask_appbuilder", "flask-appbuilder"),
    ("fastapi", "fastapi"), ("starlette", "fastapi"), ("ninja", "django-ninja"),
    ("flask", "flask"), ("flask_restful", "flask"), ("flask_restx", "flask"),
    ("flask_smorest", "flask"), ("apiflask", "flask"), ("quart", "quart"),
    ("sanic", "sanic"), ("aiohttp", "aiohttp"), ("bottle", "bottle"),
]
APP_CLASSES = {"Flask", "Quart", "APIFlask", "OpenAPI"}
#: Flask-AppBuilder base classes whose routes live under /api/<version>/<resource_name>
FAB_API_BASES = {"BaseApi", "ModelRestApi", "BaseModelApi", "BaseCRUDApi"}
Key = Tuple[str, str]


def framework_of(mod: Module) -> str:
    for root, label in FRAMEWORKS:
        if root in mod.roots:
            return label
    return "python"


@dataclass
class Mount:
    prefix: Optional[str]
    deps: List[Tuple[Module, ast.expr]]
    parent: Optional[Key]
    flask: bool


@dataclass
class Chain:
    prefix: str = ""
    deps: List[Tuple[Module, ast.expr]] = field(default_factory=list)
    keys: List[Key] = field(default_factory=list)
    labels: List[Tuple[str, str]] = field(default_factory=list)


class WebScanner:
    def __init__(self, project: Project, cfg: GuardConfig) -> None:
        self.project = project
        self.cfg = cfg
        self.mounts: Dict[Key, List[Mount]] = {}
        self.hooks: Dict[Key, List[Tuple[Module, ast.AST]]] = {}
        self.global_hooks: List[Tuple[Module, ast.AST]] = []
        self.registrations: List[Tuple[Module, ast.Call]] = []
        self._prepass()

    # -- pre-pass: mounts, hooks, class registrations ------------------------

    def _prepass(self) -> None:
        for mod in self.project.modules:
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    attr = node.func.attr
                    if attr in ("register_blueprint", "include_router") and node.args:
                        child = self.key_of(mod, node.args[0])
                        if child is None:
                            continue
                        prefix = text_or_placeholder(kw(node, "url_prefix", "prefix"))
                        deps = [(mod, d) for d in elts(kw(node, "dependencies"))]
                        parent = self.key_of(mod, node.func.value)
                        self.mounts.setdefault(child, []).append(
                            Mount(prefix, deps, parent, attr == "register_blueprint"))
                    elif attr in ("add_resource", "add_url_rule", "add_api_route",
                                  "before_request", "before_app_request"):
                        if attr.startswith("before_"):
                            self._hook_call(mod, node)
                        else:
                            self.registrations.append((mod, node))
                elif isinstance(node, FuncDef):
                    for dec in node.decorator_list:
                        target = dec.func if isinstance(dec, ast.Call) else dec
                        if isinstance(target, ast.Attribute) and target.attr in (
                                "before_request", "before_app_request"):
                            self._add_hook(mod, target, mod, node)

    def _hook_call(self, mod: Module, call: ast.Call) -> None:
        if not call.args:
            return
        ref = self.project.resolve(mod, call.args[0])
        if ref is not None and ref.kind == "def" and isinstance(ref.node, FuncDef):
            self._add_hook(mod, call.func, ref.module, ref.node)

    def _add_hook(self, mod: Module, target: ast.Attribute, fmod: Module, fn: ast.AST) -> None:
        key = self.key_of(mod, target.value)
        is_app = False
        if key is not None:
            created = self.project.by_rel[key[0]].assigns.get(key[1])
            is_app = isinstance(created, ast.Call) and last(dotted(created)) in APP_CLASSES
        if target.attr == "before_app_request" or is_app or key is None:
            self.global_hooks.append((fmod, fn))
        else:
            self.hooks.setdefault(key, []).append((fmod, fn))

    def key_of(self, mod: Module, expr: Optional[ast.AST]) -> Optional[Key]:
        ref = self.project.resolve(mod, expr)
        if ref is not None and ref.kind == "assign":
            return (ref.module.rel, ref.name)
        return None

    def chain(self, key: Optional[Key], seen: Tuple[Key, ...] = ()) -> Chain:
        if key is None or key in seen or len(seen) > 6:
            return Chain()
        mod = self.project.by_rel[key[0]]
        created = mod.assigns.get(key[1])
        own_prefix = ""
        own_deps: List[Tuple[Module, ast.expr]] = []
        own_labels: List[Tuple[str, str]] = []
        parent: Optional[Key] = None
        if isinstance(created, ast.Call):
            own_prefix = text_or_placeholder(kw(created, "prefix", "url_prefix")) or ""
            own_deps = [(mod, d) for d in elts(kw(created, "dependencies"))]
            own_deps += self._router_class_deps(mod, created)
            auth = kw(created, "auth")
            if auth is not None:
                own_labels.append(self._auth_kw(auth))
            if created.args and isinstance(created.args[0], (ast.Name, ast.Attribute)):
                parent = self.key_of(mod, created.args[0])
            if parent is None:
                parent = self.key_of(mod, kw(created, "app", "blueprint"))
        mounts = self.mounts.get(key, [])
        if mounts:
            mount = mounts[0]
            up = self.chain(mount.parent, seen + (key,))
            if mount.flask and mount.prefix is not None:
                own_prefix = ""
            return Chain(up.prefix + (mount.prefix or "") + own_prefix,
                         up.deps + mount.deps + own_deps, up.keys + [key],
                         up.labels + own_labels)
        up = self.chain(parent, seen + (key,))
        return Chain(up.prefix + own_prefix, up.deps + own_deps, up.keys + [key],
                     up.labels + own_labels)

    def _router_class_deps(self, mod: Module, created: ast.Call) -> List[Tuple[Module, ast.expr]]:
        """`dependencies=` that a router subclass passes to super().__init__().

        Covers `class AdminRouter(APIRouter)` whose __init__ adds
        `dependencies=[Depends(get_admin_user)]` for every router made from it.
        """
        ref = self.project.resolve(mod, created.func)
        if ref is None or ref.kind != "def" or not isinstance(ref.node, ast.ClassDef):
            return []
        for c_mod, cls in self.class_chain(ref.module, ref.node):
            for stmt in cls.body:
                if not (isinstance(stmt, FuncDef) and stmt.name == "__init__"):
                    continue
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                            and node.func.attr == "__init__" \
                            and isinstance(node.func.value, ast.Call) \
                            and dotted(node.func.value.func) == "super":
                        return [(c_mod, d) for d in elts(kw(node, "dependencies"))]
                return []  # an __init__ that adds nothing hides the ones of its bases
        return []

    def class_deps(self, mod: Module, cls: ast.ClassDef) -> List[Tuple[Module, ast.expr]]:
        """Class attributes such as `user: User = Depends(get_current_user)`.

        In class-based views (fastapi-utils `@cbv`, fastapi-restful, a project's own
        `@controller`) such an attribute runs for every route method of the class. An
        attribute redefined in a subclass replaces the one of its base.
        """
        deps: List[Tuple[Module, ast.expr]] = []
        seen = set()
        for c_mod, c in self.class_chain(mod, cls):
            for stmt in c.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    name, value, annotation = stmt.target.id, stmt.value, stmt.annotation
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name):
                    name, value, annotation = stmt.targets[0].id, stmt.value, None
                else:
                    continue
                if name in seen:
                    continue
                seen.add(name)
                if value is None:
                    continue
                for d_mod, target, is_security in self._find_depends(c_mod, value, annotation):
                    call = ast.Call(func=ast.Name(id="Security" if is_security else "Depends",
                                                  ctx=ast.Load()), args=[target], keywords=[])
                    deps.append((d_mod, call))
        return deps

    @staticmethod
    def _auth_kw(value: ast.expr) -> Tuple[str, str]:
        if isinstance(value, ast.Constant) and value.value is None:
            return ("public", "auth=None")
        return ("guard", f"auth={short(value, 40)}")

    # -- classification helpers ---------------------------------------------

    def classify_callable(self, mod: Module, expr: ast.expr) -> Optional[Tuple[str, str]]:
        """Classify a decorator: by name first, then by what its definition does."""
        name = dotted(expr)
        kind = self.cfg.classify(name)
        if kind:
            return kind, short(expr)
        if self.cfg.is_optional(name):
            return None
        target = expr.func if isinstance(expr, ast.Call) else expr
        ref = self.project.resolve(mod, target)
        if ref is not None and ref.kind == "def" and isinstance(ref.node, FuncDef):
            evidence = inline_evidence(ref.node)
            if evidence:
                return "guard", f"{short(expr)} [{evidence[0]}]"
        return None

    def param_deps(self, mod: Module, fn: ast.AST) -> Iterator[Tuple[Module, ast.expr, bool]]:
        args = fn.args  # type: ignore[attr-defined]
        positional = list(args.posonlyargs) + list(args.args)
        defaults: List[Optional[ast.expr]] = [None] * (len(positional) - len(args.defaults))
        defaults += list(args.defaults)
        pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
        for arg, default in pairs:
            for expr in (default, arg.annotation):
                yield from self._find_depends(mod, expr, arg.annotation)

    def _find_depends(self, mod: Module, expr: Optional[ast.expr],
                      annotation: Optional[ast.expr], depth: int = 0
                      ) -> Iterator[Tuple[Module, ast.expr, bool]]:
        if expr is None or depth > 3:
            return
        if isinstance(expr, (ast.Name, ast.Attribute)):
            ref = self.project.resolve(mod, expr)
            if ref is not None and ref.kind == "assign" and isinstance(ref.node, ast.expr):
                yield from self._find_depends(ref.module, ref.node, None, depth + 1)
            return
        for node in ast.walk(expr):
            if isinstance(node, ast.Call) and last(dotted(node.func)) in ("Depends", "Security"):
                target = node.args[0] if node.args else kw(node, "dependency")
                if target is None:
                    target = annotation
                    if isinstance(target, ast.Subscript) and \
                            last(dotted(target.value)) == "Annotated":
                        inner = elts(target.slice)
                        target = inner[0] if inner else None
                if target is not None:
                    yield mod, target, last(dotted(node.func)) == "Security"

    def classify_dep(self, mod: Module, target: ast.expr, depth: int = 0
                     ) -> Optional[Tuple[str, str]]:
        name = dotted(target)
        kind = self.cfg.classify(name)
        if kind:
            return kind, name
        if depth > 3:
            return None
        ref = self.project.resolve(mod, target.func if isinstance(target, ast.Call) else target)
        if ref is None:
            return None
        if ref.kind == "assign" and isinstance(ref.node, ast.Call):
            return self.classify_dep(ref.module, ref.node, depth + 1)
        if ref.kind != "def":
            return None
        bodies: List[ast.AST] = []
        if isinstance(ref.node, FuncDef):
            bodies = [ref.node]
        elif isinstance(ref.node, ast.ClassDef):
            bodies = [n for n in ref.node.body if isinstance(n, FuncDef)
                      and n.name in ("__call__", "__init__")]
        for body in bodies:
            for sub_mod, sub, is_security in self.param_deps(ref.module, body):
                if is_security:
                    return "guard", f"{last(name)} -> Security({dotted(sub)})"
                inner = self.classify_dep(sub_mod, sub, depth + 1)
                if inner and inner[0] == "guard":
                    return "guard", f"{last(name)} -> {inner[1]}"
            evidence = inline_evidence(body)
            if evidence:
                return "guard", f"{last(name)} [{evidence[0]}]"
        return None

    def apply_deps(self, route: Route, deps: List[Tuple[Module, ast.expr]], via: str = "") -> None:
        for dep_mod, dep in deps:
            targets = list(self._find_depends(dep_mod, dep, None)) or [(dep_mod, dep, False)]
            for t_mod, target, is_security in targets:
                self._apply_dep(route, t_mod, target, is_security, via)

    def _apply_dep(self, route: Route, mod: Module, target: ast.expr,
                   is_security: bool, via: str = "") -> None:
        if self.cfg.is_optional(dotted(target)):
            # It authenticates when it can and lets anonymous callers through otherwise,
            # so neither its name nor what it calls inside makes the route guarded.
            route.add("note", f"{via}optional auth: {dotted(target)}")
            return
        if is_security:
            route.add("guard", f"{via}Security({dotted(target)})")
            return
        result = self.classify_dep(mod, target)
        if result:
            route.add(result[0], via + result[1])
        elif dotted(target):
            route.add("note", f"dep:{dotted(target)}")

    def apply_decorators(self, route: Route, mod: Module, decorators: List[ast.expr]) -> None:
        for dec in decorators:
            result = self.classify_callable(mod, dec)
            if result:
                route.add(result[0], result[1])
            else:
                route.add("note", "@" + short(dec, 40))

    def apply_hooks(self, route: Route, keys: List[Key]) -> None:
        hooks = list(self.global_hooks)
        for key in keys:
            hooks += self.hooks.get(key, [])
        for _mod, fn in hooks:
            evidence = inline_evidence(fn)
            name = fn.name  # type: ignore[attr-defined]
            if evidence:
                route.add("inline", f"before_request:{name} [{evidence[0]}]")
            else:
                route.add("note", f"before_request:{name} (no deny found)")

    # -- scanning -------------------------------------------------------------

    def scan(self) -> List[Route]:
        routes: List[Route] = []
        for mod in self.project.modules:
            label = framework_of(mod)
            for qual, node, cls in walk_defs(mod.tree):
                if isinstance(node, FuncDef):
                    routes += self._function_routes(mod, label, qual, node, cls)
        for mod, call in self.registrations:
            routes += self._registered(mod, call)
        return routes

    def _route_decorator(self, dec: ast.expr) -> Optional[Tuple[ast.Call, str, str]]:
        if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
            return None
        attr = dec.func.attr
        if attr not in ROUTE_ATTRS:
            return None
        raw = dec.args[0] if dec.args else kw(dec, "rule", "path")
        path = const_str(raw)
        if path is None or not (path == "" or path.startswith("/")):
            return None
        return dec, attr, path

    def _function_routes(self, mod: Module, label: str, qual: str, node: ast.AST,
                         cls: Optional[ast.ClassDef] = None) -> List[Route]:
        decorators = node.decorator_list  # type: ignore[attr-defined]
        found = [r for r in map(self._route_decorator, decorators) if r]
        if not found:
            return self._fab_routes(mod, qual, node, cls) if cls is not None else []
        from_class = self.class_deps(mod, cls) if cls is not None else []
        route_nodes = {id(r[0]) for r in found}
        others = [d for d in decorators if id(d) not in route_nodes]
        routes = []
        for dec, attr, path in found:
            methods = [ROUTE_ATTRS[attr]] if ROUTE_ATTRS[attr] else (
                [m.upper() for m in map(const_str, elts(kw(dec, "methods"))) if m] or ["GET"])
            chain = self.chain(self.key_of(mod, dec.func.value))  # type: ignore[attr-defined]
            route = Route(label, methods, clean_path(chain.prefix + path), qual,
                          mod.rel, node.lineno)  # type: ignore[attr-defined]
            self.apply_decorators(route, mod, others)
            auth = kw(dec, "auth")
            if auth is not None:
                route.add(*self._auth_kw(auth))
            if auth is None:
                for kind, text in chain.labels:
                    route.add(kind, text)
            self.apply_deps(route, [(mod, d) for d in elts(kw(dec, "dependencies"))])
            self.apply_deps(route, chain.deps, via="router:")
            self.apply_deps(route, from_class, via="class:")
            for d_mod, target, is_security in self.param_deps(mod, node):
                self._apply_dep(route, d_mod, target, is_security)
            self.apply_hooks(route, chain.keys)
            for item in inline_evidence(node):
                route.add("inline", item)
            routes.append(route)
        return routes

    # -- Flask-AppBuilder ------------------------------------------------------

    def _fab_route_base(self, mod: Module, cls: ast.ClassDef) -> str:
        """The URL prefix Flask-AppBuilder gives a view or API class."""
        attrs: Dict[str, ast.expr] = {}
        base_names: List[str] = []
        for _c_mod, c in self.class_chain(mod, cls):
            base_names += [last(dotted(b)) for b in c.bases]
            for stmt in c.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name):
                    attrs.setdefault(stmt.targets[0].id, stmt.value)
        if "route_base" in attrs:
            return text_or_placeholder(attrs["route_base"]) or ""
        if any(name in FAB_API_BASES or name.endswith("RestApi") for name in base_names):
            version = text_or_placeholder(attrs.get("version")) or "v1"
            resource = text_or_placeholder(attrs.get("resource_name")) or cls.name.lower()
            return f"/api/{version}/{resource}"
        return "/" + cls.name.lower()

    def _fab_routes(self, mod: Module, qual: str, node: ast.AST,
                    cls: ast.ClassDef) -> List[Route]:
        """Methods decorated with Flask-AppBuilder's @expose(...)."""
        decorators = node.decorator_list  # type: ignore[attr-defined]
        exposes = [d for d in decorators
                   if isinstance(d, ast.Call) and last(dotted(d.func)) == "expose"]
        if not exposes:
            return []
        others = [d for d in decorators if all(d is not e for e in exposes)]
        base = self._fab_route_base(mod, cls)
        routes = []
        for dec in exposes:
            path = text_or_placeholder(dec.args[0] if dec.args else kw(dec, "url")) or "/"
            methods = [m.upper() for m in map(const_str, elts(kw(dec, "methods"))) if m] \
                or ["GET"]
            route = Route("flask-appbuilder", methods, clean_path(base + path), qual, mod.rel,
                          node.lineno)  # type: ignore[attr-defined]
            self.apply_decorators(route, mod, others)
            for item in inline_evidence(node):
                route.add("inline", item)
            routes.append(route)
        return routes

    def _registered(self, mod: Module, call: ast.Call) -> List[Route]:
        attr = call.func.attr  # type: ignore[attr-defined]
        if attr == "add_resource":
            if not call.args:
                return []
            view, paths = call.args[0], [const_str(a) for a in call.args[1:]]
        else:
            raw = call.args[0] if call.args else kw(call, "rule", "path")
            if attr == "add_url_rule":
                view = kw(call, "view_func") or (call.args[2] if len(call.args) > 2 else None)
            else:
                view = kw(call, "endpoint") or (call.args[1] if len(call.args) > 1 else None)
            paths = [const_str(raw)]
            if view is None:
                return []
        paths = [p for p in paths if p is not None and (p == "" or p.startswith("/"))]
        if not paths:
            return []
        if isinstance(view, ast.Call) and last(dotted(view.func)) == "as_view":
            view = view.func.value  # type: ignore[attr-defined]
        chain = self.chain(self.key_of(mod, call.func.value))  # type: ignore[attr-defined]
        explicit = [m.upper() for m in map(const_str, elts(kw(call, "methods"))) if m]
        ref = self.project.resolve(mod, view)
        routes: List[Route] = []
        for path in paths:
            full = clean_path(chain.prefix + path)
            if ref is None or ref.kind != "def":
                route = Route(framework_of(mod), explicit or ["ANY"], full, short(view, 50),
                              mod.rel, call.lineno, unresolved=True)
                origin = self.project.origin(mod, view)
                route.add("note", f"handler is defined outside the scanned tree ({origin})"
                          if origin else "handler source not found in the scanned tree")
                routes.append(route)
            elif isinstance(ref.node, ast.ClassDef):
                routes += self._class_routes(ref.module, ref.node, full, chain, mod)
            else:
                route = Route(framework_of(ref.module), explicit or ["GET"], full, ref.name,
                              ref.module.rel, ref.node.lineno)  # type: ignore[union-attr]
                self.apply_decorators(route, ref.module, ref.node.decorator_list)  # type: ignore
                self._finish(route, mod, call, chain, ref.module, ref.node)
                routes.append(route)
        return routes

    def _finish(self, route: Route, mod: Module, call: Optional[ast.Call], chain: Chain,
                fn_mod: Module, fn: ast.AST) -> None:
        if call is not None:
            self.apply_deps(route, [(mod, d) for d in elts(kw(call, "dependencies"))])
        self.apply_deps(route, chain.deps, via="router:")
        for kind, text in chain.labels:
            route.add(kind, text)
        for d_mod, target, is_security in self.param_deps(fn_mod, fn):
            self._apply_dep(route, d_mod, target, is_security)
        self.apply_hooks(route, chain.keys)
        for item in inline_evidence(fn):
            route.add("inline", item)

    def class_chain(self, mod: Module, cls: ast.ClassDef, depth: int = 0
                    ) -> List[Tuple[Module, ast.ClassDef]]:
        """The class and every base class whose source is in the tree."""
        out = [(mod, cls)]
        if depth > 4:
            return out
        for base in cls.bases:
            ref = self.project.resolve(mod, base)
            if ref is not None and ref.kind == "def" and isinstance(ref.node, ast.ClassDef):
                out += self.class_chain(ref.module, ref.node, depth + 1)
        return out

    def _class_routes(self, mod: Module, cls: ast.ClassDef, path: str, chain: Chain,
                      reg_mod: Module) -> List[Route]:
        lineage = self.class_chain(mod, cls)
        class_wide: List[Tuple[Module, ast.expr]] = []
        per_verb: Dict[str, List[Tuple[Module, ast.expr]]] = {}
        methods: Dict[str, Tuple[Module, ast.AST]] = {}
        for c_mod, c in lineage:
            for stmt in c.body:
                if isinstance(stmt, FuncDef) and stmt.name in VERBS:
                    methods.setdefault(stmt.name, (c_mod, stmt))
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name) \
                        and stmt.targets[0].id in ("decorators", "method_decorators"):
                    if isinstance(stmt.value, ast.Dict):
                        for k, v in zip(stmt.value.keys, stmt.value.values):
                            verb = (const_str(k) or "").lower()
                            per_verb.setdefault(verb, []).extend((c_mod, e) for e in elts(v))
                    else:
                        class_wide += [(c_mod, e) for e in elts(stmt.value)]
        routes = []
        for verb, (m_mod, fn) in sorted(methods.items()):
            route = Route(framework_of(mod), [verb.upper()], path, f"{cls.name}.{verb}",
                          m_mod.rel, fn.lineno)  # type: ignore[attr-defined]
            self.apply_decorators(route, m_mod, fn.decorator_list)  # type: ignore[attr-defined]
            for d_mod, dec in class_wide + per_verb.get(verb, []):
                self.apply_decorators(route, d_mod, [dec])
            self._finish(route, reg_mod, None, chain, m_mod, fn)
            routes.append(route)
        if not routes:
            route = Route(framework_of(mod), ["ANY"], path, cls.name, mod.rel, cls.lineno,
                          unresolved=True)
            route.add("note", "no HTTP method handlers found on the class or its local bases")
            routes.append(route)
        return routes
