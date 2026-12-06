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
        self.assertEqual(self.status("ANY /api/products/"), "guarded")
        self.assertTrue(any("anonymous" in n for n in self.routes["ANY /api/products/"].notes))
        self.assertEqual(self.status("GET /api/orders/"), "guarded")
        self.assertEqual(self.status("GET /api/open/"), "public")

    def test_third_party_urlconf_is_unresolved(self):
        self.assertEqual(self.status("ANY /admin/"), "unresolved")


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
                     "controller", "ratelimit", "require_http_methods"):
            self.assertIsNone(cfg.classify(name), name)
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
