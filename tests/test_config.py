import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from authzmap import config, gha  # noqa: E402
from authzmap.cli import main  # noqa: E402

HAS_TOML = config._toml() is not None
needs_toml = unittest.skipUnless(HAS_TOML, "needs tomllib (Python 3.11+) or tomli")

APP = '''from flask import Flask

from gates import tenant_gate

app = Flask(__name__)


@app.route("/reports")
@tenant_gate
def reports():
    return ""


@app.route("/ping")
@open_to_all
def ping():
    return ""
'''
TEST_FILE = '''from flask import Flask

app = Flask(__name__)


@app.route("/from-a-test")
def helper():
    return ""
'''


class ConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # A .git directory marks the repository root, where the search for settings stops.
        self.outside = Path(tmp.name).resolve()
        self.repo = self.outside / "repo"
        (self.repo / ".git").mkdir(parents=True)
        self.src = self.repo / "src"
        (self.src / "vendored").mkdir(parents=True)
        (self.src / "app.py").write_text(APP, encoding="utf-8")
        (self.src / "test_app.py").write_text(TEST_FILE, encoding="utf-8")
        (self.src / "vendored" / "extra.py").write_text(
            TEST_FILE.replace("/from-a-test", "/vendored"), encoding="utf-8")

    def pyproject(self, body, where=None):
        path = (where or self.repo) / "pyproject.toml"
        path.write_text('[project]\nname = "demo"\n\n' + body, encoding="utf-8")
        return path

    def run_cli(self, *args):
        """(exit code, {path: status}, stderr) of `authzmap SRC -f json ARGS`."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main([str(self.src), "-f", "json", *args])
            except SystemExit as exc:
                code = exc.code
        statuses = {}
        if code in (0, 1):
            statuses = {r["path"]: r["status"] for r in json.loads(out.getvalue())["routes"]}
        return code, statuses, err.getvalue()

    def test_without_settings_nothing_changes(self):
        code, statuses, err = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(statuses, {"/reports": "open", "/ping": "open", "/vendored": "open"})
        self.assertNotIn("settings", err)

    @needs_toml
    def test_settings_are_found_above_the_scanned_path(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\npublic = ["open_to_all"]\n'
                       'exclude = ["vendored"]\n')
        code, statuses, err = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(statuses, {"/reports": "guarded", "/ping": "public"})
        self.assertIn("[tool.authzmap]", err)
        self.assertIn("pyproject.toml", err)

    @needs_toml
    def test_command_line_adds_to_the_settings(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\n')
        _code, statuses, _err = self.run_cli("--public", "open_to_all", "--exclude", "vendored")
        self.assertEqual(statuses, {"/reports": "guarded", "/ping": "public"})

    @needs_toml
    def test_not_guard_guard_regex_and_include_tests(self):
        self.pyproject('[tool.authzmap]\nnot_guard = ["tenant_gate"]\n'
                       'guard-regex = "open_to"\ninclude-tests = true\n')
        _code, statuses, _err = self.run_cli()
        self.assertEqual(statuses, {"/reports": "open", "/ping": "guarded",
                                    "/vendored": "open", "/from-a-test": "open"})
        _code, statuses, _err = self.run_cli("--guard-regex", "tenant")
        self.assertEqual(statuses["/ping"], "open")

    @needs_toml
    def test_no_config_ignores_the_file(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\n')
        _code, statuses, err = self.run_cli("--no-config")
        self.assertEqual(statuses["/reports"], "open")
        self.assertNotIn("settings", err)

    @needs_toml
    def test_search_stops_at_the_repository_root(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\n', where=self.outside)
        _code, statuses, _err = self.run_cli()
        self.assertEqual(statuses["/reports"], "open")

    @needs_toml
    def test_nearest_file_with_the_table_wins(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\n')
        self.pyproject('[tool.other]\nx = 1\n', where=self.src)
        _code, statuses, _err = self.run_cli()
        self.assertEqual(statuses["/reports"], "guarded")
        self.pyproject('[tool.authzmap]\npublic = ["tenant_gate"]\n', where=self.src)
        _code, statuses, _err = self.run_cli()
        self.assertEqual(statuses["/reports"], "public")

    @needs_toml
    def test_explicit_config_file(self):
        other = self.outside / "authz.toml"
        other.write_text('[tool.authzmap]\nguard = ["tenant_gate"]\n', encoding="utf-8")
        _code, statuses, _err = self.run_cli("--config", str(other))
        self.assertEqual(statuses["/reports"], "guarded")

        other.write_text('[tool.other]\nx = 1\n', encoding="utf-8")
        code, _statuses, err = self.run_cli("--config", str(other))
        self.assertEqual(code, 2)
        self.assertIn("no [tool.authzmap] table", err)

        code, _statuses, err = self.run_cli("--config", str(self.outside / "missing.toml"))
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

        code, _statuses, err = self.run_cli("--config", str(other), "--no-config")
        self.assertEqual(code, 2)

    @needs_toml
    def test_mistakes_in_the_table_stop_the_run(self):
        for body, expected in (
            ('[tool.authzmap]\nguards = ["x"]\n', "unknown key 'guards'"),
            ('[tool.authzmap]\nguard = "tenant_gate"\n', "guard in [tool.authzmap] must be a list"),
            ('[tool.authzmap]\nexclude = [1]\n', "exclude in [tool.authzmap] must be a list"),
            ('[tool.authzmap]\nguard-regex = ["x"]\n', "must be a string"),
            ('[tool.authzmap]\ninclude-tests = "yes"\n', "must be true or false"),
            ('[tool.authzmap]\nguard-regex = "("\n', "invalid guard-regex in"),
            ('[tool.authzmap]\nguard = [\n', "cannot parse"),
        ):
            self.pyproject(body)
            code, _statuses, err = self.run_cli()
            self.assertEqual(code, 2, body)
            self.assertIn(expected, err, body)

    @needs_toml
    def test_broken_file_without_the_table_is_not_our_problem(self):
        self.pyproject('[tool.other\n')
        code, statuses, _err = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(statuses["/reports"], "open")

    def test_without_a_toml_parser_the_table_is_an_error_not_ignored(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\n')
        with mock.patch.object(config, "_toml", return_value=None):
            code, _statuses, err = self.run_cli()
            self.assertEqual(code, 2)
            self.assertIn("Python 3.11", err)
            self.assertIn("--no-config", err)
            code, statuses, _err = self.run_cli("--no-config")
            self.assertEqual(code, 0)
            self.assertEqual(statuses["/reports"], "open")

    def test_without_a_toml_parser_other_files_are_fine(self):
        self.pyproject('[tool.black]\nline-length = 100\n')
        with mock.patch.object(config, "_toml", return_value=None):
            code, statuses, _err = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(statuses["/reports"], "open")

    @needs_toml
    def test_action_reports_which_settings_it_used(self):
        self.pyproject('[tool.authzmap]\nguard = ["tenant_gate"]\nexclude = ["vendored"]\n')
        summary = self.outside / "summary.md"
        env = {"AUTHZMAP_PATH": str(self.src), "AUTHZMAP_FAIL_ON": "open",
               "GITHUB_STEP_SUMMARY": str(summary)}
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gha.main(env)
        self.assertEqual(code, 1)  # /ping is still open
        self.assertIn("settings from the [tool.authzmap] table of", out.getvalue())
        self.assertIn("settings from the [tool.authzmap] table of", summary.read_text())
        self.assertEqual(out.getvalue().count("::error "), 1)


if __name__ == "__main__":
    unittest.main()
