import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import secret_scan


class SecretScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, content: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def test_detects_aws_key(self):
        self.write("config.txt", "aws_key = AKIAIOSFODNN7EXAMPLE\n")
        findings = secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES)
        self.assertEqual([f["rule"] for f in findings], ["aws-access-key"])

    def test_detects_private_key_block(self):
        self.write("key.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIBOg==\n")
        findings = secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES)
        self.assertEqual([f["rule"] for f in findings], ["private-key-block"])

    def test_detects_generic_secret_assignment(self):
        self.write("app.py", 'api_key = "abcdefghijklmnop1234"\n')
        findings = secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES)
        self.assertEqual([f["rule"] for f in findings], ["generic-secret-assignment"])

    def test_clean_file_has_no_findings(self):
        self.write("hello.py", 'greeting = "hello world"\n')
        self.assertEqual(secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES), [])

    def test_short_values_are_not_flagged(self):
        self.write("app.py", 'password = "short"\n')
        self.assertEqual(secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES), [])

    def test_excluded_directory_is_skipped(self):
        self.write("node_modules/pkg/leak.txt", "token AKIAIOSFODNN7EXAMPLE\n")
        self.assertEqual(secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES), [])

    def test_main_returns_1_and_prints_findings(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = secret_scan.main([str(self.root)])
        self.assertEqual(code, 1)
        self.assertIn("aws-access-key", out.getvalue())

    def test_main_json_output_parses(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = secret_scan.main([str(self.root), "--json"])
        self.assertEqual(code, 1)
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed[0]["rule"], "aws-access-key")

    def test_main_returns_0_when_clean(self):
        self.write("ok.py", "x = 1\n")
        with contextlib.redirect_stdout(io.StringIO()):
            code = secret_scan.main([str(self.root)])
        self.assertEqual(code, 0)

    def write_baseline_file(self) -> Path:
        baseline_path = self.root / "baseline.json"
        with contextlib.redirect_stdout(io.StringIO()):
            secret_scan.main([str(self.root), "--write-baseline", str(baseline_path)])
        return baseline_path

    def test_inline_suppression_skips_marked_line(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE  # secret-scan:ignore\n")
        self.assertEqual(secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES), [])

    def test_inline_suppression_leaves_other_lines(self):
        self.write(
            "leak.txt",
            "AKIAIOSFODNN7EXAMPLE  # secret-scan:ignore\n"
            "token = AKIAIOSFODNN7EXAMPLE\n",
        )
        findings = secret_scan.scan(self.root, secret_scan.DEFAULT_EXCLUDES)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 2)

    def test_write_baseline_then_baseline_suppresses(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        baseline_path = self.write_baseline_file()
        entries = json.loads(baseline_path.read_text())
        self.assertEqual(len(entries), 1)
        self.assertEqual(set(entries[0]), {"file", "rule", "line_sha256"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = secret_scan.main([str(self.root), "--baseline", str(baseline_path)])
        self.assertEqual(code, 0)
        self.assertNotIn("aws-access-key", out.getvalue())

    def test_baseline_suppresses_after_line_numbers_shift(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        baseline_path = self.write_baseline_file()
        self.write("leak.txt", "# comment\n# another comment\nAKIAIOSFODNN7EXAMPLE\n")
        with contextlib.redirect_stdout(io.StringIO()):
            code = secret_scan.main([str(self.root), "--baseline", str(baseline_path)])
        self.assertEqual(code, 0)

    def test_baseline_does_not_suppress_new_findings(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        baseline_path = self.write_baseline_file()
        self.write("leak.txt", 'AKIAIOSFODNN7EXAMPLE\npassword = "brandnewsecretvalue1"\n')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = secret_scan.main([str(self.root), "--baseline", str(baseline_path)])
        self.assertEqual(code, 1)
        self.assertIn("generic-secret-assignment", out.getvalue())
        self.assertNotIn("aws-access-key", out.getvalue())

    def test_missing_baseline_exits_2(self):
        self.write("ok.py", "x = 1\n")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = secret_scan.main([str(self.root), "--baseline", str(self.root / "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("baseline", err.getvalue())

    def test_corrupt_baseline_exits_2(self):
        self.write("ok.py", "x = 1\n")
        baseline_path = self.write("baseline.json", "not json {\n")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = secret_scan.main([str(self.root), "--baseline", str(baseline_path)])
        self.assertEqual(code, 2)
        self.assertIn("baseline", err.getvalue())

    def test_sarif_output_has_required_keys(self):
        self.write("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = secret_scan.main([str(self.root), "--format", "sarif"])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        self.assertEqual(report["version"], "2.1.0")
        driver = report["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "secret-scan")
        self.assertIn("aws-access-key", [rule["id"] for rule in driver["rules"]])
        result = report["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "aws-access-key")
        self.assertEqual(result["level"], "warning")
        self.assertIn("text", result["message"])
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "leak.txt")
        self.assertEqual(location["region"]["startLine"], 1)

    def test_sarif_zero_findings_is_valid(self):
        self.write("ok.py", "x = 1\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = secret_scan.main([str(self.root), "--format", "sarif"])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["version"], "2.1.0")
        run = report["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "secret-scan")
        self.assertEqual(run["results"], [])
        self.assertTrue(run["tool"]["driver"]["rules"])


class HistoryScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(
            [
                "git", "-C", str(self.root),
                "-c", "user.email=test@example.com",
                "-c", "user.name=Test",
                "-c", "commit.gpgsign=false",
                *args,
            ],
            check=True,
            capture_output=True,
        )

    def commit_file(self, name: str, content: str) -> None:
        (self.root / name).write_text(content)
        self.git("add", name)
        self.git("commit", "-m", f"update {name}")

    def commit_secret_then_remove(self) -> None:
        self.git("init")
        self.commit_file("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        self.commit_file("leak.txt", "clean = true\n")

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = secret_scan.main([str(self.root), *args])
        return code, out.getvalue(), err.getvalue()

    def test_history_finds_secret_removed_from_current_tree(self):
        self.commit_secret_then_remove()
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertNotIn("aws-access-key", out)
        code, out, _ = self.run_main("--history")
        self.assertEqual(code, 1)
        self.assertRegex(out, r"leak\.txt@[0-9a-f]{7}: aws-access-key")

    def test_secret_in_current_tree_found_with_and_without_history(self):
        self.git("init")
        self.commit_file("leak.txt", "AKIAIOSFODNN7EXAMPLE\n")
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("aws-access-key", out)
        code, out, _ = self.run_main("--history")
        self.assertEqual(code, 1)
        self.assertIn("leak.txt:1: aws-access-key", out)
        self.assertNotIn("leak.txt@", out)

    def test_history_on_non_repo_exits_2(self):
        (self.root / "ok.py").write_text("x = 1\n")
        code, _, err = self.run_main("--history")
        self.assertEqual(code, 2)
        self.assertIn("git", err)

    def test_history_max_commits_caps_scan(self):
        self.git("init")
        self.commit_file("old.txt", "AKIAIOSFODNN7EXAMPLE\n")
        self.commit_file("old.txt", "clean = true\n")
        self.commit_file("new.txt", "y = 2\n")
        self.assertEqual(len(secret_scan.list_commits(self.root, 2)), 2)
        code, out, _ = self.run_main("--history", "--history-max-commits", "2")
        self.assertEqual(code, 0)
        self.assertNotIn("aws-access-key", out)
        code, out, _ = self.run_main("--history", "--history-max-commits", "10")
        self.assertEqual(code, 1)
        self.assertIn("aws-access-key", out)

    def test_history_finding_in_json_has_commit(self):
        self.commit_secret_then_remove()
        code, out, _ = self.run_main("--history", "--json")
        self.assertEqual(code, 1)
        parsed = json.loads(out)
        self.assertEqual(parsed[0]["file"], "leak.txt")
        self.assertEqual(parsed[0]["rule"], "aws-access-key")
        self.assertEqual(len(parsed[0]["commit"]), 7)

    def test_history_finding_in_sarif_has_commit(self):
        self.commit_secret_then_remove()
        code, out, _ = self.run_main("--history", "--format", "sarif")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["version"], "2.1.0")
        result = report["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "aws-access-key")
        self.assertIn("commit", result["properties"])
        self.assertIn(result["properties"]["commit"], result["message"]["text"])

    def test_history_findings_participate_in_baseline(self):
        self.commit_secret_then_remove()
        baseline_path = self.root / "baseline.json"
        code, _, _ = self.run_main("--history", "--write-baseline", str(baseline_path))
        self.assertEqual(code, 1)
        entries = json.loads(baseline_path.read_text())
        self.assertEqual(len(entries), 1)
        self.assertEqual(set(entries[0]), {"file", "rule", "line_sha256"})
        code, out, _ = self.run_main("--history", "--baseline", str(baseline_path))
        self.assertEqual(code, 0)
        self.assertNotIn("aws-access-key", out)


if __name__ == "__main__":
    unittest.main()
