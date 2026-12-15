"""Offline regression tests for dependency candidate selection."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("dependency_plan", Path(__file__).with_name("dependency-plan.py"))
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)


class DependencyPlanTests(unittest.TestCase):
    def test_numeric_order_and_same_major(self):
        versions = ["2.6.2", "2.6.10", "2.7.0-preview.1", "3.0.0", "2.6.3"]
        self.assertEqual("2.6.10", plan.newest(versions, "2.6.2", True))
        self.assertEqual("3.0.0", plan.newest(versions, "2.6.2"))
        self.assertEqual("2.6.20", plan.newest(versions, "2.6.20", True))
        self.assertIsNone(plan.numeric("2.7.0-rc.1"))

    def test_sdk_security_compares_runtime_not_feature_band(self):
        metadata = {"latest-sdk": "10.0.404", "releases": [
            {"release-version": "10.0.15", "security": True, "sdks": [{"version": "10.0.404"}]},
            {"release-version": "10.0.14", "security": True, "sdks": [{"version": "10.0.403"}, {"version": "10.0.303"}]},
        ]}
        self.assertEqual(("10.0.404", ["10.0.15"]), plan.sdk_status("10.0.403", metadata))
        self.assertEqual(("10.0.404", []), plan.sdk_status("10.0.404", metadata))
        self.assertEqual(("10.0.404", ["10.0.15"]), plan.sdk_status("10.0.303", metadata))
        with self.assertRaises(ValueError):
            plan.sdk_status("10.0.402", metadata)
        with self.assertRaises(ValueError):
            plan.sdk_status("10.0.405", metadata)

    def test_candidate_version_and_no_security_relaxation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = {
                "global.json": '{"sdk": {"version": "10.0.403", "rollForward": "disable", "allowPrerelease": false}}\n',
                "Directory.Build.props": "<Project><PropertyGroup><Version>0.4.3</Version></PropertyGroup></Project>\n",
                "Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="Example" Version="2.6.2" /></ItemGroup></Project>\n',
                "README.md": "dotnet add package KeePassXC.Kdbx --version 0.4.2\n",
                "CHANGELOG.md": "# Changelog\n\n## [0.4.3]\n",
            }
            for path, text in sources.items():
                (root / path).write_text(text, encoding="utf-8")
            with patch.object(plan, "ROOT", root):
                plan.prepare("10.0.403", "10.0.404", [("Example", "2.6.2", "2.6.3")])
            sdk = json.loads((root / "global.json").read_text())["sdk"]
            self.assertEqual({"version": "10.0.404", "rollForward": "disable", "allowPrerelease": False}, sdk)
            self.assertIn("<Version>0.4.4</Version>", (root / "Directory.Build.props").read_text())
            self.assertIn('Version="2.6.3"', (root / "Directory.Packages.props").read_text())
            self.assertEqual(sources["README.md"], (root / "README.md").read_text())
            self.assertIn("## [0.4.4]", (root / "CHANGELOG.md").read_text())
            self.assertIn("## [0.4.3]", (root / "CHANGELOG.md").read_text())

    def test_candidate_does_not_depend_on_installation_example(self):
        for readme in (None, "dotnet add package KeePassXC.Kdbx\n"):
            with self.subTest(readme=readme), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "Directory.Build.props").write_text(
                    "<Project><PropertyGroup><Version>0.5.1</Version></PropertyGroup></Project>\n",
                    encoding="utf-8")
                (root / "CHANGELOG.md").write_text("# Changelog\n\n## [0.5.1]\n", encoding="utf-8")
                if readme is not None:
                    (root / "README.md").write_text(readme, encoding="utf-8")
                with patch.object(plan, "ROOT", root):
                    plan.prepare("10.0.405", "10.0.405", [])
                self.assertIn("<Version>0.5.2</Version>", (root / "Directory.Build.props").read_text())
                self.assertIn("## [0.5.2]", (root / "CHANGELOG.md").read_text())
                if readme is None:
                    self.assertFalse((root / "README.md").exists())
                else:
                    self.assertEqual(readme, (root / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
