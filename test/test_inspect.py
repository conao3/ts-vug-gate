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


class InspectStarlarkTest(unittest.TestCase):
    def sample_record(self):
        return {
            "schema_version": 1,
            "version": "2.12.2",
            "build": {
                "kind": "nix-output",
                "nix_system": "x86_64-linux",
                "nixpkgs_rev": "2786a2a72088ecf32aea5b3ec52099e6a7cff78f",
                "nix_attribute": ["hello"],
                "outputs": ["out"],
            },
        }

    def run_inspect_case(self, change_class: str, records=None):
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
            evaluated = (
                {"packages/he/hello/versions/2.12.2.star": self.sample_record()}
                if records is None
                else records
            )
            changes = [
                {
                    "path": "packages/he/hello/versions/2.12.2.star",
                    "before": None,
                    "after": {"mode": "100644", "evaluated": self.sample_record()},
                }
            ]

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "prepare", return_value=(identity, changes, 0, evaluated)),
                mock.patch.object(
                    module,
                    "decide",
                    return_value={
                        "AffectedPackages": ["hello"],
                        "ChangeClass": change_class,
                        "Scope": "requires_approval" if change_class != "record_change" else "passed",
                    },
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
            ):
                module.inspect({"repo": "example/packages", "base_sha": "a" * 40, "head_sha": "b" * 40})

            outputs = {}
            for line in output_file.read_text().splitlines():
                key, value = line.split("=", 1)
                outputs[key] = json.loads(value)
            manifest_path = module.VERIFIED / "manifest.json"
            manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else None
            return outputs, manifest

    def test_approval_change_runs_isolated_nix_plan(self):
        outputs, manifest = self.run_inspect_case("approval_change")
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], ["hello"])
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest["targets"], ["hello"])
        self.assertIn("packages/he/hello/versions/2.12.2.star", manifest["records"]["hello"])

    def test_record_change_runs_isolated_nix_plan(self):
        outputs, manifest = self.run_inspect_case("record_change")
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], ["hello"])
        self.assertIsNotNone(manifest)

    def test_repository_change_runs_isolated_nix_plan(self):
        outputs, manifest = self.run_inspect_case("repository_change")
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], ["hello"])
        self.assertEqual(manifest["targets"], ["hello"])

    def test_overlay_record_skips_nix_output_plan(self):
        overlay = {
            "schema_version": 1,
            "version": "1.0.0",
            "build": {"kind": "overlay", "nix_system": "x86_64-linux"},
        }
        outputs, manifest = self.run_inspect_case(
            "approval_change",
            records={"packages/he/hello/versions/1.0.0.star": overlay},
        )
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], [])
        self.assertIsNone(manifest)

    def test_build_resolves_signed_cache_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            output_file = temp_dir / "github-output.txt"
            output_file.write_text("")
            module = load_inspect(temp_dir)
            policy_digest = module.hashlib.sha256(module.POLICY.read_bytes()).hexdigest()
            identity = {
                "base_sha": "a" * 40,
                "head_sha": "b" * 40,
                "tree_oid": "c" * 40,
                "policy_digest": policy_digest,
            }
            module.VERIFIED.mkdir(parents=True, exist_ok=True)
            (module.VERIFIED / "manifest.json").write_text(
                json.dumps(
                    {
                        "identity": identity,
                        "targets": ["hello"],
                        "records": {
                            "hello": {
                                "packages/he/hello/versions/2.12.2.star": self.sample_record()["build"]
                            }
                        },
                    }
                )
            )
            fake_path = "/nix/store/sd779x86bjaqxj2lzh2jsir4h0zjz6d1-hello-2.12.3"
            calls = []

            def fake_nix(*args):
                calls.append(args)
                if args[0] == "eval":
                    return json.dumps(fake_path)
                return ""

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
            ):
                module.build(
                    {"base_sha": "a" * 40, "head_sha": "b" * 40, "tree_oid": "c" * 40},
                    ["hello"],
                )

            outputs = {}
            for line in output_file.read_text().splitlines():
                key, value = line.split("=", 1)
                outputs[key] = json.loads(value)
            self.assertIn("hello", outputs["ids"])
            self.assertEqual(len(outputs["ids"]["hello"]), 64)
            self.assertEqual(calls[0][0], "eval")
            self.assertEqual(calls[1], ("build", "--no-link", "--max-jobs", "0", fake_path))


if __name__ == "__main__":
    unittest.main()
