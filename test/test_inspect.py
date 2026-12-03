import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


def load_inspect(temp_dir: Path):
    spec = importlib.util.spec_from_file_location(
        "vug_gate_inspect", Path(__file__).resolve().parent.parent / "scripts" / "inspect.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(temp_dir)}):
        spec.loader.exec_module(module)
    return module


class InspectApprovalChangeTest(unittest.TestCase):
    def run_inspect_case(self, change_class: str):
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            output_file = temp_dir / "github-output.txt"
            output_file.write_text("")
            module = load_inspect(temp_dir)
            identity = {
                "base_sha": "a" * 40,
                "head_sha": "b" * 40,
                "tree_oid": "c" * 40,
                "policy_digest": "d" * 64,
            }
            changes = [{"path": "packages/he/hello/patches/fix.patch", "before": None, "after": {"mode": "100644"}}]
            planned = []

            def fake_source_plan(ident, targets, names, current_record):
                planned.append((ident, targets, names))

            fake_tools = {
                "reverse_dependencies": lambda root, names: set(),
                "current_record": lambda directory: ("1.0.0", {}),
            }

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "prepare", return_value=(identity, changes)),
                mock.patch.object(
                    module,
                    "decide",
                    return_value={
                        "AffectedPackages": ["hello"],
                        "ChangeClass": change_class,
                        "Scope": "passed",
                    },
                ),
                mock.patch.object(
                    module.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0),
                ),
                mock.patch.object(
                    module,
                    "vug",
                    return_value={
                        "Results": [
                            {"check": 3, "target": "hello", "identity": identity, "status": "passed"},
                            {"check": 4, "target": "hello", "identity": identity, "status": "passed"},
                            {"check": 5, "target": "hello", "identity": identity, "status": "passed"},
                        ]
                    },
                ),
                mock.patch.object(module, "tools", return_value=fake_tools),
                mock.patch.object(module, "source_plan", side_effect=fake_source_plan),
            ):
                module.inspect({"repo": "example/packages", "base_sha": "a" * 40, "head_sha": "b" * 40})

            outputs = {}
            for line in output_file.read_text().splitlines():
                key, value = line.split("=", 1)
                outputs[key] = json.loads(value)
            return outputs, planned

    def test_approval_change_runs_isolated_build_plan(self):
        outputs, planned = self.run_inspect_case("approval_change")
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], ["hello"])
        self.assertEqual(len(planned), 1)

    def test_record_change_runs_isolated_build_plan(self):
        outputs, planned = self.run_inspect_case("record_change")
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], ["hello"])
        self.assertEqual(len(planned), 1)

    def test_repository_change_skips_isolated_build_plan(self):
        outputs, planned = self.run_inspect_case("repository_change")
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], [])
        self.assertEqual(planned, [])


if __name__ == "__main__":
    unittest.main()
