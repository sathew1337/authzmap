import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from authzmap import scan, scan_project  # noqa: E402
from authzmap.cli import main  # noqa: E402
from authzmap.guards import GuardConfig  # noqa: E402

FIXTURES = ROOT / "fixtures"


def table(name, **kwargs):
    """{"METHODS PATH": route} for one fixture app."""
    return {f"{','.join(r.methods)} {r.path}": r for r in scan(FIXTURES / name, **kwargs)}


class FlaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = table("flask_app")

    def status(self, key):
        return self.routes[key].status

    def test_plain_routes(self):
        self.assertEqual(self.status("GET /"), "open")
        self.assertEqual(self.status("GET,POST /profile"), "guarded")

    def test_check_in_body_is_inline(self):
        self.assertEqual(self.status("GET /notes/<int:note_id>"), "inline")

    def test_blueprint_prefix_and_before_request(self):
        # A hook that denies some requests is not proof that it denies anonymous ones,
        # so it is reported as evidence to read rather than as a guard.
        route = self.routes["GET /admin/users"]
        self.assertEqual(route.status, "inline")
        self.assertIn("before_request:admin_only", route.inline[0])

    def test_register_prefix_overrides_blueprint_prefix(self):
        self.assertEqual(self.status("POST /api/v1/items"), "guarded")
        self.assertEqual(self.status("GET /api/v1/health"), "open")
        self.assertFalse(any("/ignored" in key for key in self.routes))

    def test_guard_recognized_by_its_definition(self):
        route = self.routes["DELETE /api/v1/items/<id>"]
        self.assertEqual(route.status, "guarded")
        self.assertIn("owner_gate", route.guards[0])

    def test_restful_resources(self):
        self.assertEqual(self.status("GET /rest/user/<login>"), "guarded")
        self.assertEqual(self.status("POST /rest/user/<login>"), "open")
        self.assertEqual(self.status("OPTIONS /rest/user/<login>"), "open")

    def test_route_count(self):
        self.assertEqual(len(self.routes), 10)


class FastAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = table("fastapi_app")

    def test_router_level_dependencies(self):
        self.assertEqual(self.routes["GET /items/"].status, "guarded")
        self.assertEqual(self.routes["POST /items/"].status, "guarded")

    def test_include_router_prefix_and_dependencies(self):
        route = self.routes["GET /admin/stats"]
        self.assertEqual(route.status, "guarded")
        self.assertEqual(route.guards, ["router:require_admin"])

    def test_annotated_alias(self):
        self.assertEqual(self.routes["GET /public/me"].status, "guarded")

    def test_transitive_dependency(self):
        route = self.routes["GET /public/item/{item_id}"]
        self.assertEqual(route.guards, ["get_item -> get_current_user"])

    def test_dependency_recognized_by_its_body(self):
        self.assertEqual(self.routes["GET /public/tenant/{tenant}"].status, "guarded")

    def test_non_auth_dependency_is_only_a_note(self):
        route = self.routes["GET /public/ping"]
        self.assertEqual(route.status, "open")
        self.assertEqual(route.notes, ["dep:get_db"])

    def test_login_endpoint_is_not_mistaken_for_guarded(self):
        self.assertEqual(self.routes["POST /login"].status, "open")
        self.assertEqual(self.routes["GET /health"].status, "open")
        self.assertEqual(self.routes["POST /token"].status, "open")


class DjangoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = table("django_proj")

    def status(self, key):
        return self.routes[key].status

    def test_function_views(self):
        self.assertEqual(self.status("ANY /"), "open")
        self.assertEqual(self.status("ANY /orders/"), "guarded")
        self.assertEqual(self.status("ANY /hook/"), "open")
        self.assertEqual(self.status("ANY /export/"), "inline")

    def test_wrapper_in_urlconf(self):
        self.assertEqual(self.routes["ANY /reports/"].guards, ["login_required(...)"])

    def test_class_based_view_mixin(self):
        self.assertEqual(self.status("GET,POST /staff/"), "guarded")

    def test_augmented_urlpatterns_and_re_path(self):
        self.assertEqual(self.status(r"ANY /legacy/(?P<pk>\d+)/"), "open")

    def test_drf_function_views(self):
        self.assertEqual(self.status("GET /api/ping/"), "public")
        self.assertEqual(self.routes["GET,PUT /api/me/"].guards, ["settings:IsAuthenticated"])

    def test_drf_router(self):
        self.assertEqual(self.status("GET,POST /api/products/"), "guarded")
        self.assertEqual(self.status("DELETE,GET,PATCH,PUT /api/products/<pk>/"), "guarded")
        self.assertTrue(any("anonymous" in n
                            for n in self.routes["GET,POST /api/products/"].notes))
        self.assertEqual(self.status("GET /api/orders/"), "guarded")
        self.assertEqual(self.status("GET /api/orders/<pk>/"), "guarded")
        self.assertEqual(self.status("GET /api/open/"), "public")
        self.assertNotIn("GET /api/open/<pk>/", self.routes)

    def test_third_party_urlconf_is_unresolved(self):
        self.assertEqual(self.status("ANY /admin/"), "unresolved")


class DrfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = table("drf_app")

    def status(self, key):
        return self.routes[key].status

    def test_model_viewset_has_list_and_detail_routes(self):
        self.assertEqual(self.routes["GET,POST /api/users/"].guards, ["IsAuthenticated"])
        self.assertEqual(self.status("DELETE,GET,PATCH,PUT /api/users/<pk>/"), "guarded")

    def test_action_with_its_own_permissions_is_not_hidden_by_the_class(self):
        route = self.routes["POST /api/users/reset_password/"]
        self.assertEqual(route.status, "public")
        self.assertEqual(route.public, ["@action:AllowAny"])
        self.assertEqual(route.guards, [])
        self.assertEqual(route.handler, "UserViewSet.reset_password")
        self.assertEqual((route.file, route.line), ("api/views.py", 19))

    def test_action_permissions_replace_those_of_the_class(self):
        route = self.routes["POST /api/users/<pk>/make-admin/"]
        self.assertEqual(route.guards, ["@action:IsAdminUser"])

    def test_action_without_permissions_inherits_them(self):
        route = self.routes["DELETE,GET /api/users/<pk>/avatar/"]
        self.assertEqual(route.guards, ["IsAuthenticated"])
        self.assertEqual(route.handler, "UserViewSet.avatar")

    def test_mixins_decide_which_standard_routes_exist(self):
        self.assertEqual(self.status("GET,POST /api/tags/"), "open")
        self.assertEqual(self.routes["DELETE /api/tags/<slug>/"].inline,
                         ["PermissionDenied", ".is_staff"])
        self.assertFalse(any(key.endswith("/api/tags/<pk>/") for key in self.routes))

    def test_actions_and_permissions_inherited_from_a_base_in_the_tree(self):
        self.assertEqual(self.status("GET /api/audit/"), "guarded")
        self.assertEqual(self.status("GET /api/audit/<pk>/"), "guarded")
        route = self.routes["GET,POST /api/audit/export/"]
        self.assertEqual(route.guards, ["IsAdminUser"])
        self.assertEqual(route.handler, "AuditViewSet.export")

    def test_viewset_with_a_base_outside_the_tree_keeps_one_route(self):
        route = self.routes["ANY /api/tenants/"]
        self.assertEqual(route.status, "open")
        self.assertTrue(any("outside the scanned tree" in note for note in route.notes))

    def test_router_without_trailing_slash_and_old_style_action(self):
        self.assertEqual(self.status("GET /v2/notes"), "guarded")
        route = self.routes["POST /v2/notes/<pk>/share"]
        self.assertEqual(route.status, "public")
        self.assertEqual(route.public, ["@action:permission_classes=[]"])

    def test_as_view_with_an_action_mapping(self):
        self.assertEqual(self.status("GET /me/"), "open")
        self.assertEqual(self.routes["PUT /me/"].guards, ["login_required"])

    def test_guard_on_one_method_does_not_cover_the_others(self):
        self.assertEqual(self.routes["GET /mixed/"].guards, ["login_required"])
        self.assertEqual(self.status("POST /mixed/"), "open")
        self.assertEqual(self.routes["POST /mixed/"].guards, [])

    def test_generic_views_list_the_methods_they_inherit(self):
        self.assertEqual(self.status("GET /articles/"), "open")
        self.assertEqual(self.status("POST /articles/"), "inline")
        self.assertEqual(self.status("DELETE,GET,PATCH,PUT /articles/<int:pk>/"), "guarded")

    def test_router_urls_unpacked_in_an_include_list(self):
        self.assertEqual(self.status("ANY /api/health/"), "open")
        self.assertFalse(any(route.status == "unresolved" for route in self.routes.values()))

    def test_method_decorator_on_the_class_names_one_method(self):
        self.assertEqual(self.status("GET /feedback/"), "open")
        self.assertEqual(self.routes["POST /feedback/"].guards, ["login_required"])
        self.assertEqual(self.routes["GET,POST /dashboard/"].guards, ["login_required"])

    def test_route_count(self):
        self.assertEqual(len(self.routes), 24)

    def test_default_permission_classes_still_apply_to_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "settings.py").write_text(
                'REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": '
                '["rest_framework.permissions.IsAuthenticated"]}\n', encoding="utf-8")
            (root / "views.py").write_text(
                "from rest_framework import viewsets\n"
                "from rest_framework.decorators import action\n"
                "from rest_framework.permissions import AllowAny\n\n"
                "class ItemViewSet(viewsets.ModelViewSet):\n"
                "    @action(detail=False)\n"
                "    def recent(self, request):\n"
                "        return None\n\n"
                "    @action(detail=False, permission_classes=[AllowAny])\n"
                "    def count(self, request):\n"
                "        return None\n", encoding="utf-8")
            (root / "urls.py").write_text(
                "from rest_framework.routers import DefaultRouter\n"
                "from views import ItemViewSet\n\n"
                "router = DefaultRouter()\n"
                'router.register("items", ItemViewSet)\n'
                "urlpatterns = router.urls\n", encoding="utf-8")
            routes = {f"{','.join(r.methods)} {r.path}": r for r in scan(root)}
        self.assertEqual(routes["GET /items/recent/"].guards, ["settings:IsAuthenticated"])
        self.assertEqual(routes["GET /items/count/"].status, "public")
        self.assertEqual(routes["GET,POST /items/"].guards, ["settings:IsAuthenticated"])


class FlaskAppBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = table("fab_app")

    def test_view_route_base_defaults_to_the_class_name(self):
        route = self.routes["GET /reportview/list/"]
        self.assertEqual((route.status, route.guards), ("guarded", ["has_access"]))
        self.assertEqual(route.framework, "flask-appbuilder")
        self.assertEqual(self.routes["GET,POST /reportview/download/<int:pk>"].status, "open")

    def test_explicit_route_base(self):
        self.assertEqual(self.routes["GET /health"].status, "open")
        self.assertEqual(self.routes["POST /warm_up/"].guards, ["has_access_api"])

    def test_api_path_uses_version_and_resource_name(self):
        self.assertEqual(self.routes["GET /api/v2/chart/<pk>"].guards, ["protect()"])
        self.assertEqual(self.routes["GET /api/v2/chart/<pk>/thumbnail/"].status, "open")
        self.assertEqual(self.routes["DELETE /api/v1/tagrestapi/"].status, "guarded")

    def test_route_count(self):
        self.assertEqual(len(self.routes), 7)


class FastAPIClassBasedViewTests(unittest.TestCase):
    def test_class_attribute_dependencies_and_router_subclass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deps.py").write_text(
                "def get_current_user(token: str = ''):\n    return token\n\n"
                "def get_admin_user(token: str = ''):\n    return token\n\n"
                "def try_get_current_user(token: str = ''):\n"
                "    return get_current_user(token)\n", encoding="utf-8")
            (root / "routers.py").write_text(
                "from fastapi import APIRouter, Depends\n"
                "from deps import get_admin_user\n\n"
                "class AdminRouter(APIRouter):\n"
                "    def __init__(self, prefix: str = '', **kwargs):\n"
                "        super().__init__(prefix=prefix,\n"
                "                         dependencies=[Depends(get_admin_user)], **kwargs)\n",
                encoding="utf-8")
            (root / "views.py").write_text(
                "from fastapi import APIRouter, Depends\n"
                "from deps import get_admin_user, get_current_user, try_get_current_user\n"
                "from routers import AdminRouter\n\n"
                "router = APIRouter(prefix='/items')\n"
                "admin = AdminRouter(prefix='/admin')\n\n"
                "class BaseUserView:\n"
                "    user = Depends(get_current_user)\n\n"
                "class BaseAdminView(BaseUserView):\n"
                "    user: dict = Depends(get_admin_user)\n\n"
                "class ItemView(BaseUserView):\n"
                "    @router.get('/')\n"
                "    def list_items(self):\n"
                "        return []\n\n"
                "class AdminItemView(BaseAdminView):\n"
                "    @router.delete('/{pk}')\n"
                "    def delete_item(self, pk: int):\n"
                "        return None\n\n"
                "class PlainView:\n"
                "    @router.get('/public')\n"
                "    def public(self):\n"
                "        return []\n\n"
                "@admin.get('/stats')\n"
                "def stats():\n"
                "    return {}\n\n"
                "@router.get('/maybe')\n"
                "def maybe(user=Depends(try_get_current_user)):\n"
                "    return {}\n", encoding="utf-8")
            routes = {f"{','.join(r.methods)} {r.path}": r for r in scan(root)}
        self.assertEqual(routes["GET /items/"].guards, ["class:get_current_user"])
        # the attribute of the subclass replaces the one of its base
        self.assertEqual(routes["DELETE /items/{pk}"].guards, ["class:get_admin_user"])
        self.assertEqual(routes["GET /items/public"].status, "open")
        self.assertEqual(routes["GET /admin/stats"].guards, ["router:get_admin_user"])
        maybe = routes["GET /items/maybe"]
        self.assertEqual(maybe.status, "open")
        self.assertIn("optional auth: try_get_current_user", maybe.notes)


class StarImportTests(unittest.TestCase):
    def test_names_imported_with_a_star_are_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "generic").mkdir()
            (root / "generic" / "__init__.py").write_text(
                "from .base import *\n", encoding="utf-8")
            (root / "generic" / "base.py").write_text(
                "from django.contrib.auth.mixins import LoginRequiredMixin\n"
                "from django.views import View\n\n"
                "__all__ = ['ReportsBaseView']\n\n"
                "class ReportsBaseView(LoginRequiredMixin, View):\n"
                "    def get(self, request):\n        return None\n\n"
                "class HiddenView(LoginRequiredMixin, View):\n"
                "    def get(self, request):\n        return None\n", encoding="utf-8")
            (root / "views.py").write_text(
                "import generic\n\n"
                "class ReportView(generic.ReportsBaseView):\n    pass\n\n"
                "class OtherView(generic.HiddenView):\n    pass\n", encoding="utf-8")
            (root / "urls.py").write_text(
                "from django.conf import settings\n"
                "from django.urls import path\n"
                "import views\n\n"
                "urlpatterns = [\n"
                "    path(settings.BASE_PATH + 'reports/', views.ReportView.as_view()),\n"
                "    path('other/', views.OtherView.as_view()),\n"
                "]\n", encoding="utf-8")
            routes = {f"{','.join(r.methods)} {r.path}": r for r in scan(root)}
        self.assertEqual(routes["GET /{settings.BASE_PATH + 'reports/'}"].guards,
                         ["LoginRequiredMixin"])
        # HiddenView is not in __all__, so the star import does not bring it in
        self.assertEqual(routes["ANY /other/"].guards, [])


class PyramidTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = table("pyramid_app")

    def test_view_config(self):
        self.assertEqual(self.routes["ANY /"].status, "open")
        self.assertEqual(self.routes["ANY /admin"].guards, ["permission='admin'"])
        self.assertEqual(self.routes["POST /login"].status, "public")

    def test_view_defaults_and_override(self):
        self.assertEqual(self.routes["GET /api/items/{id}"].guards, ["permission='view'"])
        self.assertEqual(self.routes["DELETE /api/items/{id}"].guards, ["permission='edit'"])

    def test_add_view_with_dotted_string(self):
        self.assertEqual(self.routes["ANY /legacy"].status, "inline")


class NinjaTests(unittest.TestCase):
    def test_api_level_auth_and_per_route_override(self):
        routes = table("ninja_app")
        self.assertEqual(routes["GET /me"].guards, ["auth=BearerAuth()"])
        self.assertEqual(routes["GET /ping"].status, "public")


class ConfigAndCliTests(unittest.TestCase):
    def test_custom_public_marker(self):
        cfg = GuardConfig()
        cfg.public.add("csrf_exempt")
        routes = table("django_proj", config=cfg)
        self.assertEqual(routes["ANY /hook/"].status, "public")

    def test_not_guard(self):
        cfg = GuardConfig()
        cfg.not_guards.add("login_required")
        routes = table("flask_app", config=cfg)
        self.assertEqual(routes["GET,POST /profile"].status, "open")

    def test_guard_name_heuristics(self):
        cfg = GuardConfig()
        for name in ("login_required", "jwt_required", "IsAdminUser", "get_current_user",
                     "requires_capabilities", "HTTPBearer", "roles_accepted", "verify_token"):
            self.assertEqual(cfg.classify(name), "guard", name)
        for name in ("get_db", "csrf_exempt", "cache_page", "get_author", "enroll",
                     "controller", "ratelimit", "require_http_methods",
                     "try_get_current_user", "get_current_user_optional", "jwt_optional"):
            self.assertIsNone(cfg.classify(name), name)
        for name in ("has_access", "has_access_api"):
            self.assertEqual(cfg.classify(name), "guard", name)
        self.assertEqual(cfg.classify("permissions.AllowAny"), "public")

    def run_cli(self, *args):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code = main([*args, "-o", str(out)])
            return code, out.read_text(encoding="utf-8")

    def test_json_and_fail_on(self):
        code, text = self.run_cli(str(FIXTURES / "fastapi_app"), "-f", "json",
                                  "--fail-on", "open")
        self.assertEqual(code, 1)
        data = json.loads(text)
        self.assertEqual(data["summary"]["open"], 4)
        self.assertEqual(len(data["routes"]), 10)

    def test_baseline_reports_only_new_or_weaker_routes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            main([str(FIXTURES / "fastapi_app"), "-f", "json", "-o", str(base)])
            code, text = self.run_cli(str(FIXTURES / "fastapi_app"), "-f", "json",
                                      "--baseline", str(base), "--fail-on", "open")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(text)["routes"], [])

            data = json.loads(base.read_text(encoding="utf-8"))
            data["routes"] = [r for r in data["routes"] if r["path"] != "/health"]
            for route in data["routes"]:
                if route["path"] == "/login":
                    route["status"] = "guarded"
            base.write_text(json.dumps(data), encoding="utf-8")
            code, text = self.run_cli(str(FIXTURES / "fastapi_app"), "-f", "json",
                                      "--baseline", str(base), "--fail-on", "open")
            self.assertEqual(code, 1)
            self.assertEqual(sorted(r["path"] for r in json.loads(text)["routes"]),
                             ["/health", "/login"])

    def test_sarif_lists_open_and_unresolved(self):
        _code, text = self.run_cli(str(FIXTURES / "django_proj"), "-f", "sarif")
        results = json.loads(text)["runs"][0]["results"]
        self.assertEqual(sorted(r["ruleId"] for r in results),
                         ["AZM001", "AZM001", "AZM001", "AZM002"])

    def test_markdown_and_only(self):
        _code, text = self.run_cli(str(FIXTURES / "pyramid_app"), "-f", "md", "--only", "open")
        self.assertIn("| open | ANY | `/` | `home` |", text)
        self.assertIn("1 routes: 1 open", text)

    def test_syntax_errors_do_not_stop_the_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "broken.py").write_text("def (:\n", encoding="utf-8")
            (Path(tmp) / "ok.py").write_text(
                "from flask import Flask\napp = Flask(__name__)\n"
                "@app.route('/x')\ndef x():\n    return ''\n", encoding="utf-8")
            result = scan_project(tmp)
            self.assertEqual([r.path for r in result.routes], ["/x"])
            self.assertEqual(result.skipped, ["broken.py"])


if __name__ == "__main__":
    unittest.main()
