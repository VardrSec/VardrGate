import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ci_changes import affected_checks, classify


class ChangeRoutingTests(unittest.TestCase):
    def test_prose_does_not_run_binary_or_action_checks(self):
        self.assertEqual(
            classify(["README.md", "CHANGELOG.md", "SECURITY.md", "docs/strict-ci.md",
                      "docs/releases/v0.3.0.md", "benchmarks/comparison/README.md"]),
            (False, False),
        )

    def test_core_inputs_and_unknown_files_keep_core_checks(self):
        for path in ["cmd/vardrgate/main.go", "internal/demo/demo_test.go", "go.mod",
                     "go.sum", "examples/suite.yaml", "cmd/authbench/cases.json",
                     "docs/new-fixture.json", "new-component/input", "LICENSE"]:
            with self.subTest(path=path):
                self.assertEqual(classify(["README.md", path]), (True, False))

    def test_action_and_release_inputs_keep_both_checks(self):
        for path in ["action.yml", "VERSION", "scripts/release_archive.py",
                     ".github/workflows/ci.yml", ".github/scripts/ci_changes.py"]:
            with self.subTest(path=path):
                self.assertEqual(classify([path]), (True, True))

    def test_empty_unknown_events_and_missing_comparisons_run_everything(self):
        self.assertEqual(classify([]), (True, True))
        self.assertEqual(affected_checks("push", "a" * 40, "b" * 40, "tag"), (True, True))
        for event, base, head in [("workflow_dispatch", "a" * 40, "b" * 40),
                                  ("push", "0" * 40, "b" * 40),
                                  ("push", "--invalid-option", "b" * 40),
                                  ("pull_request", "", "b" * 40)]:
            self.assertEqual(affected_checks(event, base, head), (True, True))
        with patch("ci_changes.subprocess.run", side_effect=OSError("unavailable")):
            self.assertEqual(affected_checks("push", "a" * 40, "b" * 40), (True, True))

    def test_real_git_diff_preserves_removed_paths_and_pr_merge_base(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            try:
                os.chdir(directory)

                def git(*args):
                    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL).decode().strip()

                git("init", "-q")
                git("config", "user.email", "ci@example.invalid")
                git("config", "user.name", "CI routing test")
                Path("source.go").write_text("package gate\n")
                git("add", ".")
                git("commit", "-qm", "base")
                base = git("rev-parse", "HEAD")
                git("checkout", "-qb", "feature")
                Path("docs").mkdir()
                Path("docs/guide with\nnewline.md").write_text("Guide\n")
                git("add", ".")
                git("commit", "-qm", "prose")
                prose = git("rev-parse", "HEAD")
                self.assertEqual(affected_checks("push", base, prose), (False, False))
                git("checkout", "-q", "--detach", base)
                Path("other.go").write_text("package gate\n")
                git("add", ".")
                git("commit", "-qm", "base advanced")
                advanced_base = git("rev-parse", "HEAD")
                self.assertEqual(affected_checks("pull_request", advanced_base, prose), (False, False))
                git("checkout", "-q", "feature")
                git("mv", "source.go", "docs/removed-source.md")
                git("commit", "-qm", "move source")
                removed = git("rev-parse", "HEAD")
                self.assertEqual(affected_checks("push", prose, removed), (True, False))
                git("mv", "docs/guide with\nnewline.md", "new-source.go")
                git("commit", "-qm", "move documentation into source")
                moved = git("rev-parse", "HEAD")
                self.assertEqual(affected_checks("push", removed, moved), (True, False))
                Path("new-source.go").write_text("package gate\n")
                git("add", ".")
                git("commit", "-qm", "source change")
                Path("README.md").write_text("Documentation after source change\n")
                git("add", ".")
                git("commit", "-qm", "prose follows source change")
                head = git("rev-parse", "HEAD")
                self.assertEqual(affected_checks("push", moved, head), (True, False))
                self.assertEqual(affected_checks("push", "a" * 40, head), (True, True))
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
