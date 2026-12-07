import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from authzmap import gha  # noqa: E402
from authzmap.cli import main as cli_main  # noqa: E402

FIXTURES = ROOT / "fixtures"
FLASK_APP = ("from flask import Flask\napp = Flask(__name__)\n\n"
             "@app.route({path!r})\ndef handler():\n    return ''\n")


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.summary = self.dir / "summary.md"
        self.output = self.dir / "output.txt"

    def run_action(self, **inputs):
        env = {"GITHUB_STEP_SUMMARY": str(self.summary), "GITHUB_OUTPUT": str(self.output)}
        env.update({f"AUTHZMAP_{name.upper()}": value for name, value in inputs.items()})
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = gha.main(env)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def outputs(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def test_report_only(self):
        code, out, _ = self.run_action(path=str(FIXTURES / "fastapi_app"))
        self.assertEqual(code, 0)
        self.assertIn("10 routes: 4 open", out)
        self.assertNotIn("::error", out)
        self.assertEqual(self.outputs(), {"routes": "10", "reported": "10", "open": "4",
                                          "failed": "false"})
        summary = self.summary.read_text()
        self.assertIn("### authzmap", summary)
        self.assertIn("| open | GET | `/health` | `health` |", summary)

    def test_fail_on_adds_annotations_and_fails(self):
        code, out, err = self.run_action(path=str(FIXTURES / "fastapi_app"), fail_on="open")
        self.assertEqual(code, 1)
        errors = [line for line in out.splitlines() if line.startswith("::error ")]
        self.assertEqual(len(errors), 4)
        self.assertTrue(all(",line=" in line and "title=authzmap::" in line for line in errors))
        self.assertIn("main.py,line=21", "\n".join(errors))
        self.assertEqual(self.outputs()["failed"], "true")
        self.assertIn("4 route(s)", err)

    def test_baseline_reports_only_what_changed(self):
        base = self.dir / "base.json"
        cli_main([str(FIXTURES / "fastapi_app"), "-f", "json", "-o", str(base)])
        code, _, _ = self.run_action(path=str(FIXTURES / "fastapi_app"), baseline=str(base),
                                     fail_on="open")
        self.assertEqual(code, 0)
        self.assertEqual(self.outputs()["reported"], "0")
        self.assertIn("No route is new or less protected", self.summary.read_text())

        data = json.loads(base.read_text())
        data["routes"] = [r for r in data["routes"] if r["path"] != "/health"]
        base.write_text(json.dumps(data))
        self.output.write_text("")
        code, out, _ = self.run_action(path=str(FIXTURES / "fastapi_app"), baseline=str(base),
                                       fail_on="open")
        self.assertEqual(code, 1)
        self.assertEqual(self.outputs(), {"routes": "10", "reported": "1", "open": "1",
                                          "failed": "true"})
        self.assertIn("new or less protected than in the baseline", out)

    def test_sarif_has_every_route_and_repository_relative_paths(self):
        base = self.dir / "base.json"
        cli_main([str(FIXTURES / "fastapi_app"), "-f", "json", "-o", str(base)])
        sarif = self.dir / "out.sarif"
        before = os.getcwd()
        os.chdir(ROOT.parent)
        try:
            self.run_action(path="tests/fixtures/fastapi_app", baseline=str(base),
                            sarif=str(sarif))
        finally:
            os.chdir(before)
        results = json.loads(sarif.read_text())["runs"][0]["results"]
        self.assertEqual(len(results), 4)
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
        self.assertIn("tests/fixtures/fastapi_app/main.py", uris)

    def test_extra_args_and_summary_switch(self):
        code, out, _ = self.run_action(path=str(FIXTURES / "fastapi_app"), summary="false",
                                       args="--guard get_db --only open")
        self.assertEqual(code, 0)
        self.assertNotIn("/public/ping", out)
        self.assertEqual(self.outputs()["reported"], "3")
        self.assertFalse(self.summary.exists())

    def test_bad_inputs_are_usage_errors(self):
        for inputs in ({"path": str(self.dir / "missing")},
                       {"path": str(FIXTURES / "flask_app"), "fail_on": "nonsense"},
                       {"path": str(FIXTURES / "flask_app"), "args": "-f json"},
                       {"path": str(FIXTURES / "flask_app"), "args": "-o report.txt"},
                       {"path": str(FIXTURES / "flask_app"), "args": "--guard 'unclosed"},
                       {"path": str(FIXTURES / "flask_app"), "baseline": str(self.dir / "no.json")}):
            code, _, err = self.run_action(**inputs)
            self.assertEqual(code, 2, inputs)
            self.assertIn("authzmap action: error:", err)

    def test_text_from_scanned_code_cannot_start_a_workflow_command(self):
        app = self.dir / "app"
        app.mkdir()
        (app / "web.py").write_text(
            FLASK_APP.format(path="/x\n::error::injected\r\n::add-mask::secret%0A"))
        code, out, _ = self.run_action(path=str(app), fail_on="open")
        self.assertEqual(code, 1)
        commands = [line for line in out.splitlines() if line.startswith("::")]
        self.assertEqual(len(commands), 1)
        self.assertTrue(commands[0].startswith("::error file="))
        self.assertNotIn("\r", out)
        self.assertIn("%250A", commands[0])
        summary = self.summary.read_text()
        self.assertEqual(sum(1 for line in summary.splitlines() if line.startswith("| open")), 1)

    def test_at_most_ten_annotations(self):
        app = self.dir / "many"
        app.mkdir()
        body = "from flask import Flask\napp = Flask(__name__)\n" + "".join(
            f"\n@app.route('/r{i}')\ndef r{i}():\n    return ''\n" for i in range(15))
        (app / "web.py").write_text(body)
        code, out, err = self.run_action(path=str(app), fail_on="open")
        self.assertEqual(code, 1)
        self.assertEqual(sum(1 for line in out.splitlines() if line.startswith("::error")), 10)
        self.assertIn("15 route(s)", err)

    def test_entry_script_ignores_modules_planted_in_the_scanned_repository(self):
        repo = self.dir / "repo"
        repo.mkdir()
        (repo / "json.py").write_text("raise SystemExit('planted module was imported')\n")
        (repo / "authzmap.py").write_text("raise SystemExit('planted module was imported')\n")
        (repo / "web.py").write_text(FLASK_APP.format(path="/x"))
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(repo),
               "AUTHZMAP_PATH": ".", "AUTHZMAP_SARIF": "out.sarif"}
        proc = subprocess.run([sys.executable, "-I", str(ROOT.parent / "action" / "entry.py")],
                              cwd=repo, env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("/x", proc.stdout)
        self.assertTrue((repo / "out.sarif").exists())


class ActionMetadataTests(unittest.TestCase):
    def test_metadata_meets_the_marketplace_rules(self):
        text = (ROOT.parent / "action.yml").read_text(encoding="utf-8")
        fields = dict(line.split(": ", 1) for line in text.splitlines()
                      if line.startswith(("name: ", "description: ", "author: ")))
        self.assertEqual(fields["name"], "authzmap")
        self.assertLess(len(fields["description"]), 125)
        self.assertIn("  icon: ", text)
        self.assertIn("  color: ", text)


class PreCommitHookTests(unittest.TestCase):
    def test_hook_definition(self):
        text = (ROOT.parent / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
        fields = dict(line.strip().lstrip("- ").split(": ", 1) for line in text.splitlines()
                      if ": " in line)
        self.assertEqual(fields["id"], "authzmap")
        self.assertEqual(fields["language"], "python")
        # pre-commit passes changed file names by default; the scan needs the whole tree.
        self.assertEqual(fields["pass_filenames"], "false")
        pyproject = (ROOT.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'{fields["entry"]} = "authzmap.cli:main"', pyproject)

    def test_path_defaults_to_the_current_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "web.py").write_text(FLASK_APP.format(path="/x"))
            out = Path(tmp) / "out.json"
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                code = cli_main(["-f", "json", "-o", str(out), "--no-config"])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 0)
            self.assertEqual([r["path"] for r in json.loads(out.read_text())["routes"]], ["/x"])


class ReportHardeningTests(unittest.TestCase):
    def test_single_file_scan_reports_the_file_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "web.py"
            path.write_text(FLASK_APP.format(path="/x"))
            out = Path(tmp) / "out.json"
            cli_main([str(path), "-f", "json", "-o", str(out)])
            self.assertEqual(json.loads(out.read_text())["routes"][0]["file"], "web.py")

    def test_control_characters_stay_on_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "web.py").write_text(FLASK_APP.format(path="/a\nb|c`d"))
            for fmt in ("table", "md"):
                out = Path(tmp) / "out.txt"
                cli_main([tmp, "-f", fmt, "-o", str(out)])
                rows = [line for line in out.read_text().splitlines() if "open" in line
                        and "routes:" not in line]
                self.assertEqual(len(rows), 1, fmt)
                self.assertIn("/a\\nb", rows[0])
            self.assertIn("`` /a\\nb\\|c`d ``", rows[0])


if __name__ == "__main__":
    unittest.main()
