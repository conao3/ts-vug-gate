import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from unittest import mock

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import elf_abi
import starlark_loads

PINNED = "2786a2a72088ecf32aea5b3ec52099e6a7cff78f"


def load_inspect(temp_dir: Path):
    spec = importlib.util.spec_from_file_location(
        "gate_inspect_under_test", SCRIPTS / "gate_inspect.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(temp_dir)}):
        spec.loader.exec_module(module)
    return module


def sample_record(version="2.12.2"):
    return {
        "schema_version": 1,
        "version": version,
        "nixpkgs_rev": PINNED,
        "source": {"url": "https://example.test/releases/archive.tar.gz", "sha256": "5" * 64},
    }


def sample_metadata(name="hello", **changes):
    return {
        "schema_version": 1, "name": name, "license": "GPL-3.0-or-later",
        "visibility": "public", "reason": "fast-lane", "recipe": "nix-package",
        "nix_system": "x86_64-linux", "nix_attribute": [name], "outputs": ["out"],
        "upstream": {"sources": ["https://example.test/releases/"]},
    } | changes


class InspectStarlarkTest(unittest.TestCase):
    def run_inspect_case(self, change_class: str, records=None):
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            output_file = temp_dir / "github-output.txt"
            output_file.write_text("")
            module = load_inspect(temp_dir)
            identity = {
                "base_sha": PINNED,
                "head_sha": "b" * 40,
                "tree_oid": "c" * 40,
                "policy_digest": "d" * 64,
            }
            evaluated = (
                {"packages/he/hello/package.star": sample_metadata(),
                 "packages/he/hello/versions/2.12.2.star": sample_record()}
                if records is None
                else records
            )
            changes = [
                {
                    "path": "packages/he/hello/versions/2.12.2.star",
                    "before": None,
                    "after": {"mode": "100644", "evaluated": sample_record()},
                }
            ]

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(
                    module, "prepare", return_value=(identity, changes, 0, evaluated, {})
                ),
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
                module.inspect({"repo": "example/packages", "base_sha": PINNED, "head_sha": "b" * 40})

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

    def test_incomplete_overlay_record_skips_isolated_plan(self):
        overlay = {
            "schema_version": 1,
            "version": "1.0.0",
        }
        outputs, manifest = self.run_inspect_case(
            "approval_change",
            records={"packages/he/hello/versions/1.0.0.star": overlay},
        )
        self.assertEqual(outputs["changed"], ["hello"])
        self.assertEqual(outputs["targets"], [])
        self.assertIsNone(manifest)

    def test_shared_lib_change_requires_checks_for_importers(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            output_file = temp_dir / "github-output.txt"
            output_file.write_text("")
            module = load_inspect(temp_dir)
            for path, text in {
                "candidate/lib/release.star": "X = 1\n",
                "candidate/packages/he/hello/versions/2.12.2.star": 'load("//lib/release.star", "X")\n',
                "candidate/packages/gr/grep/versions/3.11.star": 'load("//lib/release.star", "X")\n',
            }.items():
                (temp_dir / path).parent.mkdir(parents=True, exist_ok=True)
                (temp_dir / path).write_text(text)
            identity = {"base_sha": PINNED, "head_sha": "b" * 40, "tree_oid": "c" * 40,
                        "policy_digest": "d" * 64}
            records = {
                "packages/he/hello/package.star": sample_metadata(),
                "packages/he/hello/versions/2.12.2.star": sample_record(),
                "packages/gr/grep/package.star": sample_metadata("grep", nix_attribute=["gnugrep"]),
                "packages/gr/grep/versions/3.11.star": sample_record("3.11"),
            }
            changes = [{"path": "lib/release.star", "before": {"mode": "100644"},
                        "after": {"mode": "100644"}}]

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "prepare", return_value=(identity, changes, 0, records, {})),
                mock.patch.object(
                    module, "decide",
                    return_value={"AffectedPackages": [], "Scope": "requires_approval"},
                ),
                mock.patch.object(module, "vug", return_value={"Results": [
                    {"check": check, "target": "hello", "identity": identity, "status": "passed"}
                    for check in (3, 4, 5)
                ]}),
            ):
                module.inspect({"repo": "example/packages", "base_sha": PINNED, "head_sha": "b" * 40})
            outputs = {}
            for line in output_file.read_text().splitlines():
                key, value = line.split("=", 1)
                outputs[key] = json.loads(value)
            self.assertEqual(outputs["changed"], ["grep", "hello"])
            self.assertEqual(outputs["targets"], ["grep", "hello"])
            self.assertEqual(outputs["repeat"], ["grep", "hello"])
            inspection = json.loads((temp_dir / "inspection.json").read_text())
            required = {(row["check"], row["target"]) for row in inspection["required_checks"]}
            self.assertEqual(
                required,
                {(check, "hello") for check in (3, 4, 5, 6, 7, 8)}
                | {(check, "grep") for check in (6, 7, 8)}
                | {(1, "hello"), (1, "grep"), (1, ".")},
            )
            plan = json.loads(module.PLAN.read_text())
            self.assertEqual(plan["impacted"], ["grep", "hello"])

    def test_recipe_changes_are_required_targets_and_staged_by_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            module = load_inspect(Path(tmp))
            root = module.TEMP / "candidate"
            recipe = root / "recipes/example.nix"
            recipe.parent.mkdir(parents=True)
            recipe.write_text("{ pkgs, prev, patches, src, version }: prev")
            digest = module.hashlib.sha256(recipe.read_bytes()).hexdigest()
            metadata = "packages/he/hello/package.star"
            version = "packages/he/hello/versions/2.12.2.star"
            records = {metadata: sample_metadata(recipe="recipes/example.nix"), version: sample_record()}
            base = records | {"packages/ol/old/package.star": sample_metadata("old", recipe="recipes/example.nix")}
            changes = [{"path": "recipes/example.nix"}]
            self.assertEqual(module.recipe_users(changes, records, base), {"hello", "old"})

            identity = {"policy_digest": module.hashlib.sha256(module.POLICY.read_bytes()).hexdigest()}
            with (
                mock.patch.object(module, "prepare", return_value=(identity, changes, 0, records, records)),
                mock.patch.object(module, "decide", return_value={"AffectedPackages": [], "Scope": "requires_approval"}),
                mock.patch.object(module, "vug", return_value={"Results": []}),
                mock.patch.object(module, "emit") as emit,
            ):
                module.inspect({})
            emit.assert_called_once_with(changed=["hello"], targets=["hello"], repeat=["hello"])
            inspection = json.loads((module.TEMP / "inspection.json").read_text())
            self.assertEqual({(row["check"], row["target"]) for row in inspection["required_checks"]},
                             {(1, "."), (1, "hello"), (6, "hello"), (7, "hello"), (8, "hello")})
            row = json.loads((module.VERIFIED / "manifest.json").read_text())["records"]["hello"][version]
            staged = module.RECIPES / digest / "example.nix"
            self.assertEqual(row["recipe_file"], "example.nix")
            self.assertEqual(row["recipe_sha256"], digest)
            self.assertEqual(staged.read_bytes(), recipe.read_bytes())
            self.assertEqual(module.realise_request(row, [row])["overlay_packages"][0]["recipe_path"],
                             str(staged))
            staged.write_text("modified")
            with mock.patch.object(module, "nix") as nix:
                with self.assertRaisesRegex(ValueError, "Verified recipe digest mismatch"):
                    module.build({}, ["hello"])
                nix.assert_not_called()
            with self.assertRaisesRegex(ValueError, "unsupported overlay recipe"):
                module.plan_record(version, records[version],
                                   sample_metadata(recipe="recipes/cross..nix"), root)

    def test_materialize_includes_safe_regular_recipes(self):
        with tempfile.TemporaryDirectory() as tmp:
            module = load_inspect(Path(tmp))
            root = module.TEMP / "candidate"
            objects = module.OBJECTS

            def git(*args, data=None):
                return subprocess.run(["git", "--git-dir", objects, *args], input=data, check=True,
                                      capture_output=True).stdout.decode().strip()

            subprocess.run(["git", "init", "--quiet", "--bare", objects], check=True)
            contents = {"recipes/example.nix": b"recipe", "lib/empty.star": b"",
                        "packages/he/hello/package.star": b"\0binary\n\nblob\n"}
            blobs = {path: git("hash-object", "-w", "--stdin", data=data)
                     for path, data in contents.items()}
            blob = blobs["recipes/example.nix"]
            module.materialize({path: ("100644", oid) for path, oid in blobs.items()}
                               | {"README.md": ("100644", "f" * 40)}, root)
            self.assertEqual({str(path.relative_to(root)): path.read_bytes()
                              for path in root.rglob("*") if path.is_file()}, contents)
            for path, mode in (("recipes/link.nix", "120000"), ("recipes/../escape.nix", "100644")):
                with self.assertRaisesRegex(ValueError, "Unsupported Git path or mode"):
                    module.materialize({path: (mode, blob)}, root)
            with self.assertRaisesRegex(ValueError, "Expected a full Git object ID"):
                module.materialize({"recipes/bad.nix": ("100644", "HEAD")}, root)
            tree = git("mktree", data=f"100644 blob {blob}\texample.nix\n".encode())
            for oid in ("f" * 40, tree):
                with self.assertRaisesRegex(ValueError, "Expected a Git blob"):
                    module.materialize({"recipes/bad.nix": ("100644", oid)}, root)
            self.assertFalse((root / "recipes/bad.nix").exists())

    def test_complete_deletion_keeps_required_checks_and_reverse_builds(self):
        for dependant in (False, True):
            with self.subTest(dependant=dependant), tempfile.TemporaryDirectory() as tmp:
                module = load_inspect(Path(tmp))
                removed = {
                    "packages/he/hello/package.star": sample_metadata(),
                    "packages/he/hello/versions/2.12.2.star": sample_record(),
                }
                records, base = {}, dict(removed)
                if dependant:
                    path = "packages/ap/app/versions/1.star"
                    records = {"packages/ap/app/package.star": sample_metadata("app"),
                               path: sample_record("1")}
                    base |= records | {path: records[path] | {"dependencies": {"build": ["hello"]}}}
                changes = [{"path": path, "before": {"mode": "100644", "evaluated": value},
                            "after": None} for path, value in removed.items()]
                provenance = {"Results": [module.record(check, "hello", {}, "passed") for check in (3, 4, 5)]}
                with (
                    mock.patch.object(module, "prepare", return_value=({}, changes, 0, records, base)),
                    mock.patch.object(module, "decide", return_value={"AffectedPackages": ["hello"], "Scope": "requires_approval"}),
                    mock.patch.object(module, "vug", return_value=provenance),
                    mock.patch.object(module, "emit") as emit,
                ):
                    module.inspect({})
                emit.assert_called_once_with(changed=["hello"], targets=["app"] if dependant else [], repeat=[])
                inspection = json.loads((module.TEMP / "inspection.json").read_text())
                self.assertEqual({row["check"] for row in inspection["required_checks"]},
                                 {1, 3, 4, 5, 6, 7, 8})
                plan = json.loads(module.PLAN.read_text())
                self.assertEqual(plan["empty"], ["hello"])
                self.assertEqual(plan["reverse"], {"hello": ["app"] if dependant else []})
                for status in ("passed", "failed", "incomplete"):
                    primary = {"app": {"status": status}} if dependant and status != "incomplete" else {}
                    checks = module.isolated("hello", primary, {}, plan["reverse"], {}, plan["empty"])
                    self.assertEqual(checks, {6: "passed", 7: status if dependant else "passed", 8: "passed"})

    def test_build_resolves_overlay_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            output_file = temp_dir / "github-output.txt"
            output_file.write_text("")
            module = load_inspect(temp_dir)
            policy_digest = module.hashlib.sha256(module.POLICY.read_bytes()).hexdigest()
            identity = {
                "base_sha": PINNED,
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
                                "packages/he/hello/versions/2.12.2.star": module.plan_record(
                                    "packages/he/hello/versions/2.12.2.star", sample_record(),
                                    sample_metadata(), temp_dir,
                                )
                            }
                        },
                    }
                )
            )
            fake_path = "/nix/store/sd779x86bjaqxj2lzh2jsir4h0zjz6d1-hello-2.12.3"
            fake_drv = "/nix/store/sd779x86bjaqxj2lzh2jsir4h0zjz6d1-hello-2.12.3.drv"
            nar = "sha256-" + "A" * 43 + "="
            calls = []

            def fake_nix(*args, builds=False):
                calls.append(args)
                if args[0] == "eval":
                    return json.dumps({"drvPath": fake_drv, "outputs": {"out": fake_path},
                                       "overlayDrvPaths": [fake_drv], "redistributable": True})
                if args[0] == "path-info":
                    return json.dumps({fake_path: {"narHash": nar}})
                return ""

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value=nar),
                mock.patch.object(module, "abi", return_value=([], ["/x/bin/hello"])),
                mock.patch.object(module, "smoke", return_value=1) as smoke,
            ):
                module.build(
                    {"base_sha": PINNED, "head_sha": "b" * 40, "tree_oid": "c" * 40},
                    ["hello"],
                )

            outputs = {}
            for line in output_file.read_text().splitlines():
                key, value = line.split("=", 1)
                outputs[key] = json.loads(value)
            self.assertEqual(
                outputs["ids"]["hello"],
                {
                    "status": "passed",
                    "records": {"packages/he/hello/versions/2.12.2.star": {"out": fake_path}},
                    "nar": {fake_path: nar},
                    "executed": 1,
                    "drvs": {"packages/he/hello/versions/2.12.2.star": fake_drv},
                    "wired": {},
                    "rebuilt": False,
                },
            )
            self.assertEqual(smoke.call_args.args[1:], ([fake_path], ["/x/bin/hello"]))
            self.assertEqual(calls[0][0], "eval")
            self.assertEqual(calls[1], ("build", "--no-link", "--max-jobs", "auto", f"{fake_drv}^out"))

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value="sha256-" + "B" * 43 + "="),
                mock.patch.object(module, "abi", return_value=([], ["/x/bin/hello"])),
                mock.patch.object(module, "smoke", return_value=1),
            ):
                module.build({"base_sha": PINNED}, ["hello"])
            failed = json.loads(output_file.read_text().splitlines()[-1].split("=", 1)[1])
            self.assertEqual(failed["hello"]["status"], "failed")
            self.assertIn("NAR bytes differ", failed["hello"]["reason"])

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value=nar),
                mock.patch.object(module, "abi", return_value=(["libfoo.so.1 is not found"], [])),
            ):
                module.build({"base_sha": PINNED}, ["hello"])
            failed = json.loads(output_file.read_text().splitlines()[-1].split("=", 1)[1])
            self.assertIn("ELF ABI check failed", failed["hello"]["reason"])

            smoke_failure = subprocess.CalledProcessError(1, ["nix", "build"], stderr="hello: exit 127")
            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value=nar),
                mock.patch.object(module, "abi", return_value=([], ["/x/bin/hello"])),
                mock.patch.object(module, "smoke", side_effect=smoke_failure),
            ):
                module.build({"base_sha": PINNED}, ["hello"])
            failed = json.loads(output_file.read_text().splitlines()[-1].split("=", 1)[1])
            self.assertEqual(failed["hello"], {"status": "failed", "reason": "hello: exit 127"})

            calls.clear()
            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file), "REBUILD": "1"}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value=nar),
                mock.patch.object(module, "abi", return_value=([], ["/x/bin/hello"])),
                mock.patch.object(module, "smoke", return_value=1),
            ):
                module.build({"base_sha": PINNED}, ["hello"])
            rebuilt = json.loads(output_file.read_text().splitlines()[-1].split("=", 1)[1])
            self.assertTrue(rebuilt["hello"]["rebuilt"])
            self.assertIn(("build", "--no-link", "--rebuild", "--max-jobs", "auto",
                           f"{fake_drv}^out"), calls)


def elf_bytes(interp=None, needed=(), runpath=None, soname=None, rpath=None):
    strings = b"\0"
    offsets = {"": 0}
    for value in [*needed, runpath, soname, rpath]:
        if value and value not in offsets:
            offsets[value] = len(strings)
            strings += value.encode() + b"\0"
    dynamic = [(1, offsets[name]) for name in needed]
    if rpath is not None:
        dynamic.append((15, offsets[rpath]))
    if runpath is not None:
        dynamic.append((29, offsets[runpath]))
    if soname:
        dynamic.append((14, offsets[soname]))
    headers = 3 if interp else 2
    data_offset = 64 + 56 * headers
    interp_bytes = interp.encode() + b"\0" if interp else b""
    strtab_offset = data_offset + len(interp_bytes)
    dynamic.append((5, strtab_offset))
    dynamic.append((0, 0))
    dynamic_offset = strtab_offset + len(strings)
    dynamic_bytes = b"".join(struct.pack("<qQ", tag, value) for tag, value in dynamic)
    size = dynamic_offset + len(dynamic_bytes)
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, headers, 0, 0, 0)
    program = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, size, size, 4096)
    program += struct.pack("<IIQQQQQQ", 2, 6, dynamic_offset, dynamic_offset, 0,
                           len(dynamic_bytes), len(dynamic_bytes), 8)
    if interp:
        program += struct.pack("<IIQQQQQQ", 3, 4, data_offset, data_offset, 0,
                               len(interp_bytes), len(interp_bytes), 1)
    return header + program + interp_bytes + strings + dynamic_bytes


class IsolatedChecksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.module = load_inspect(self.root)
        self.store = self.root / "store"
        store_path = re.compile(re.escape(str(self.store)) + r"/[a-z0-9-]+")
        for module in (self.module, elf_abi):
            patch = mock.patch.object(module, "STORE_PATH", store_path)
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def abi(self, outputs, closure):
        return self.module.abi(outputs, closure)[0]

    def libraries(self):
        glibc, zlib = self.store / "glibc", self.store / "zlib"
        loader = self.write(glibc / "lib/ld.so", elf_bytes(soname="ld.so"))
        self.write(glibc / "lib/libc.so.6", elf_bytes(soname="libc.so.6"))
        self.write(zlib / "lib/libz.so.1", elf_bytes(needed=["libc.so.6"], runpath=f"{glibc}/lib",
                                                     soname="libz.so.1"))
        return glibc, zlib, loader

    def test_empty_runpath_disables_rpath(self):
        glibc, zlib, loader = self.libraries()
        app = self.store / "app"
        closure = {str(glibc), str(zlib), str(app)}
        rpath = f"{zlib}/lib:{glibc}/lib"
        self.write(app / "bin/old", elf_bytes(str(loader), ["libz.so.1", "libc.so.6"], rpath=rpath))
        self.assertIsNone(elf_abi.elf(str(app / "bin/old"))["runpath"])
        self.assertEqual(self.abi([str(app)], closure), [])
        self.write(app / "bin/old", elf_bytes(str(loader), ["libz.so.1", "libc.so.6"], runpath="",
                                              rpath=rpath))
        self.assertEqual(elf_abi.elf(str(app / "bin/old"))["runpath"], [])
        problems = self.abi([str(app)], closure)
        self.assertTrue(any("libz.so.1 needed by" in problem for problem in problems), problems)

    def test_entry_points_follow_symlinks_inside_the_closure(self):
        glibc, zlib, loader = self.libraries()
        app, tool = self.store / "app", self.store / "tool"
        closure = {str(glibc), str(zlib), str(app), str(tool)}
        good = elf_bytes(str(loader), ["libz.so.1", "libc.so.6"], f"{zlib}/lib:{glibc}/lib")
        broken = elf_bytes(str(loader), ["libmissing.so"], f"{glibc}/lib")
        self.write(tool / "bin/real", good).chmod(0o755)
        self.write(tool / "libexec/helpers/broken", broken).chmod(0o755)
        (app / "bin").mkdir(parents=True)
        (app / "bin/link").symlink_to(tool / "bin/real")
        (app / "bin/loop").symlink_to(app / "bin")
        (app / "libexec").symlink_to(tool / "libexec")
        problems, executables = self.module.abi([str(app)], closure)
        self.assertEqual(executables, [str(app / "bin/link"), str(app / "libexec/helpers/broken")])
        self.assertTrue(any("libmissing.so needed by" in problem for problem in problems), problems)
        self.assertTrue(all("loop" not in problem for problem in problems), problems)

        (tool / "libexec/helpers/broken").unlink()
        self.assertEqual(self.module.abi([str(app)], closure), ([], [str(app / "bin/link")]))
        problems, _ = self.module.abi([str(app)], closure - {str(tool)})
        self.assertTrue(any("resolves outside the closure" in problem for problem in problems), problems)
        (app / "bin/dangling").symlink_to(tool / "bin/absent")
        problems, _ = self.module.abi([str(app)], closure)
        self.assertTrue(any("dangling or cyclic symlink" in problem for problem in problems), problems)
        (app / "bin/dangling").unlink()
        (app / "bin/cycle").symlink_to(app / "bin/cycle")
        problems, _ = self.module.abi([str(app)], closure)
        self.assertTrue(any("dangling or cyclic symlink" in problem for problem in problems), problems)

    def test_interpreter_must_be_an_elf_object(self):
        glibc, zlib, _ = self.libraries()
        app = self.store / "app"
        fake = self.write(glibc / "lib/ld-fake.so", b"#!/bin/sh\n")
        self.write(app / "bin/tool", elf_bytes(str(fake), ["libc.so.6"], f"{glibc}/lib"))
        problems = self.abi([str(app)], {str(glibc), str(zlib), str(app)})
        self.assertTrue(any("is not an ELF object" in problem for problem in problems), problems)

    def test_shared_object_alias_does_not_hide_executable_entry_point(self):
        glibc, _, loader = self.libraries()
        app, dependency = self.store / "app", self.store / "dependency"
        binary = self.write(dependency / "bin/tool", elf_bytes(str(loader), ["libmissing.so"]))
        binary.chmod(0o755)
        (app / "bin").mkdir(parents=True)
        tool = app / "bin/tool"
        tool.symlink_to(binary)
        (app / "bin/a.so").symlink_to("tool")
        outputs = [str(app)]
        closure = {str(app), str(dependency), str(glibc)}
        self.assertEqual(elf_abi.entry_points(outputs, closure), ([(str(tool), str(binary))], []))
        problems, executables = self.module.abi(outputs, closure)
        self.assertEqual(executables, [str(tool)])
        self.assertTrue(any(problem.startswith(f"{tool}: libmissing.so needed by")
                            for problem in problems), problems)

    def test_interp_segment_outside_file_fails_abi_check(self):
        app = self.store / "app"
        data = bytearray(elf_bytes("/lib/ld.so"))
        interp_filesz = 64 + 2 * 56 + 32
        struct.pack_into("<Q", data, interp_filesz, len(data))
        binary = self.write(app / "bin/tool", data)
        with self.assertRaisesRegex(ValueError, "PT_INTERP segment extends beyond the file"):
            elf_abi.elf(binary)
        self.assertRegex(self.abi([str(app)], {str(app)})[0],
                         "unparseable ELF object.*PT_INTERP segment extends beyond the file")

    def test_unterminated_interp_segment_fails_abi_check(self):
        app = self.store / "app"
        interp = "/lib/ld.so"
        data = bytearray(elf_bytes(interp))
        interp_filesz = 64 + 2 * 56 + 32
        struct.pack_into("<Q", data, interp_filesz, len(interp))
        binary = self.write(app / "bin/tool", data)
        with self.assertRaisesRegex(ValueError, "PT_INTERP string is not NUL-terminated"):
            elf_abi.elf(binary)
        self.assertRegex(self.abi([str(app)], {str(app)})[0],
                         "unparseable ELF object.*PT_INTERP string is not NUL-terminated")

    def test_empty_interp_string_fails_abi_check(self):
        app = self.store / "app"
        data = bytearray(elf_bytes("/lib/ld.so"))
        data[64 + 3 * 56] = 0
        self.write(app / "bin/tool", data)
        self.assertRegex(self.abi([str(app)], {str(app)})[0],
                         "unparseable ELF object.*PT_INTERP string is empty")

    def test_smoke_runs_exactly_the_enumerated_entry_points(self):
        build = {"nixpkgs_rev": PINNED, "nix_system": "x86_64-linux"}
        paths = [str(self.store / "hello")]
        with mock.patch.object(self.module, "nix", side_effect=AssertionError("nix ran")):
            self.assertEqual(self.module.smoke(build, paths, []), 0)
            with self.assertRaisesRegex(ValueError, "newlines"):
                self.module.smoke(build, paths, [paths[0] + "/bin/a\nb"])
        count = self.write(self.root / "count", b"1\n")
        drv = str(self.store / "vug-smoke")
        replies = [json.dumps(drv), json.dumps([{"outputs": {"out": str(count)}}])]
        with mock.patch.object(self.module, "nix", side_effect=replies) as nix:
            with self.assertRaisesRegex(ValueError, "executed 1 of 2"):
                self.module.smoke(build, paths, [paths[0] + "/bin/a", paths[0] + "/bin/b"])
        request = json.loads(nix.call_args_list[0].args[nix.call_args_list[0].args.index("request") + 1])
        eval_args = nix.call_args_list[0].args
        self.assertIn("restrict-eval", eval_args)
        self.assertIn("allowed-uris", eval_args)
        self.assertIn(f"https://github.com/NixOS/nixpkgs/archive/{PINNED}.tar.gz", eval_args)
        self.assertIn(f"vug-input={self.module.SMOKE}", eval_args)
        self.assertEqual(request["executables"], [paths[0] + "/bin/a", paths[0] + "/bin/b"])
        smoke_nix = (Path(self.module.__file__).parent / "smoke.nix").read_text()
        self.assertNotIn("find", smoke_nix)
        self.assertIn("mktemp -d", smoke_nix)
        self.assertIn("--kill-after=5", smoke_nix)

    def test_elf_reader(self):
        binary = self.write(
            self.root / "a.out",
            elf_bytes("/lib/ld.so", ["libc.so.6", "libz.so.1"], "$ORIGIN/../lib:/x", "liba.so"),
        )
        self.assertEqual(
            elf_abi.elf(binary),
            {
                "interp": "/lib/ld.so",
                "needed": ["libc.so.6", "libz.so.1"],
                "soname": "liba.so",
                "rpath": [],
                "runpath": ["$ORIGIN/../lib", "/x"],
            },
        )
        self.assertIsNone(elf_abi.elf(self.write(self.root / "script", b"#!/bin/sh\n")))

    def test_process_unit_abi(self):
        glibc, zlib, other, app = (self.store / name for name in ("glibc", "zlib", "zlib-two", "app"))
        loader = self.write(glibc / "lib/ld.so", elf_bytes(soname="ld.so"))
        self.write(glibc / "lib/libc.so.6", elf_bytes(soname="libc.so.6"))
        self.write(zlib / "lib/libz.so.1", elf_bytes(needed=["libc.so.6"], soname="libz.so.1"))
        self.write(other / "lib/libz.so.1", elf_bytes(soname="libz.so.1"))
        self.write(
            other / "lib/libpng.so", elf_bytes(needed=["libz.so.1"], runpath=f"{other}/lib", soname="libpng.so")
        )
        closure = {str(path) for path in (glibc, zlib, other, app)}
        good = elf_bytes(str(loader), ["libz.so.1", "libc.so.6"], f"{zlib}/lib:{glibc}/lib")
        self.write(app / "bin/good", good)
        self.assertEqual(self.abi([str(app)], closure), [])

        problems = self.abi([str(app)], closure - {str(zlib)})
        self.assertTrue(any("outside the closure" in problem for problem in problems))

        self.write(app / "bin/missing", elf_bytes(str(loader), ["libmissing.so"], f"{glibc}/lib"))
        self.assertTrue(
            any("libmissing.so needed by" in problem for problem in self.abi([str(app)], closure))
        )
        (app / "bin/missing").unlink()

        self.write(
            app / "bin/split",
            elf_bytes(str(loader), ["libz.so.1", "libpng.so"], f"{zlib}/lib:{other}/lib:{glibc}/lib"),
        )
        problems = self.abi([str(app)], closure)
        self.assertTrue(any("libz.so.1 has two realisations" in problem for problem in problems))
        (app / "bin/split").unlink()

        self.write(app / "bin/host", elf_bytes("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"], "/usr/lib"))
        problems = self.abi([str(app)], closure)
        self.assertTrue(any("/usr/lib is outside the closure" in problem for problem in problems))
        self.assertTrue(any("interpreter /lib64" in problem for problem in problems))

    def test_shared_lib_importers_and_reverse_dependencies(self):
        candidate = self.root / "candidate"
        self.write(candidate / "lib/release.star", b"def source(): pass\n")
        self.write(candidate / "lib/gnu.star", b'load("./release.star", "source")\n')
        self.write(candidate / "lib/other.star", b"X = 1\n")
        self.write(candidate / "packages/he/hello/versions/1.star", b'load("//lib/gnu.star", "x")\n')
        self.write(candidate / "packages/gr/grep/package.star", b'load("//lib/release.star", "s")\n')
        self.write(candidate / "packages/se/sed/versions/1.star", b'load("//lib/other.star", "X")\n')
        changes = [{"path": "lib/release.star"}]
        self.assertEqual(
            self.module.lib_importers(changes, [candidate]), {"hello", "grep"}
        )
        records = {
            "packages/he/hello/versions/1.star": {"dependencies": {"build": ["zlib"]}},
            "packages/cu/curl/versions/1.star": {"dependencies": {"build": ["hello"], "run": ["sed"]}},
            "packages/gi/git/versions/1.star": {"dependencies": {"build": ["curl"]}},
            "packages/se/sed/versions/1.star": {"dependencies": {"run": ["zlib"]}},
        }
        graph = self.module.build_dependencies(records)
        self.assertEqual(
            self.module.reverse_dependencies(graph, ["zlib", "sed"]),
            {"zlib": ["curl", "git", "hello"], "sed": []},
        )

    def test_review_lists_evaluated_differences(self):
        before = {
            "packages/he/hello/versions/1.star": {
                "build": {"kind": "overlay", "recipe": "nix-package", "outputs": ["out"]},
                "source": {"url": "https://a.example/hello.tar.gz", "sha256": "1" * 64},
                "patches": [{"file": "fix.patch", "sha256": "2" * 64}],
            }
        }
        after = {
            "packages/he/hello/versions/1.star": {
                "build": {"kind": "overlay", "recipe": "unpack-elf", "outputs": ["out", "dev"]},
                "source": {"url": "https://b.example/hello.tar.gz", "sha256": "3" * 64},
                "patches": [{"file": "fix.patch", "sha256": "4" * 64}],
            }
        }
        text = self.module.review(before, after, {"hello"}, [])
        for row in (
            "| `build.recipe` | `nix-package` | `unpack-elf` |",
            "| `build.outputs` | `out` | `out, dev` |",
            "| `source.url` | `https://a.example/hello.tar.gz` | `https://b.example/hello.tar.gz` |",
            f"| `source.sha256` | `{'1' * 64}` | `{'3' * 64}` |",
            f"| `patches[fix.patch].sha256` | `{'2' * 64}` | `{'4' * 64}` |",
        ):
            self.assertIn(row, text)
        self.assertEqual(self.module.review(before, before, {"hello"}, []), "")

    def test_nar_hash_formats(self):
        digest = "sha256-Hq9I8gcQfGyRwaWQoxSOSehlcL7/AweIRZohmB1qYGo="
        self.assertEqual(self.module.sri(digest), digest)
        raw = __import__("base64").b64decode(digest[7:])
        self.assertEqual(self.module.sri("sha256:" + raw.hex()), digest)
        encoded = ""
        for n in range(52):
            bit = n * 5
            index, offset = divmod(bit, 8)
            value = raw[index] >> offset
            if index + 1 < len(raw):
                value |= raw[index + 1] << (8 - offset)
            encoded = self.module.NIX32[value & 0x1F] + encoded
        self.assertEqual(self.module.sri("sha256:" + encoded), digest)

    def test_isolated_check_statuses(self):
        row = {"status": "passed", "records": {"r": {"out": "/p"}}, "nar": {"/p": "sha256-x"},
               "executed": 1, "drvs": {}, "wired": {}, "rebuilt": False}
        again = row | {"rebuilt": True}
        failed = {"status": "failed", "reason": "cache miss"}
        isolated = self.module.isolated
        self.assertEqual(isolated("a", {"a": row}, {"a": again}, {}), {6: "passed", 7: "passed", 8: "passed"})
        self.assertEqual(isolated("a", {"a": failed}, {"a": failed}, {}), {6: "failed", 7: "failed", 8: "failed"})
        self.assertEqual(isolated("a", {}, {}, {}), {6: "incomplete", 7: "incomplete", 8: "incomplete"})
        other = {**again, "nar": {"/p": "sha256-y"}}
        self.assertEqual(isolated("a", {"a": row}, {"a": other}, {})[8], "failed")
        self.assertEqual(isolated("a", {"a": row, "b": failed}, {"a": again}, {"a": ["b"]})[7], "failed")
        self.assertEqual(isolated("a", {"a": row}, {"a": again}, {"a": ["b"]})[7], "incomplete")
        # Two runners that only fetched the same substitute prove nothing about reproducibility.
        self.assertEqual(isolated("a", {"a": row}, {"a": row}, {})[8], "incomplete")
        # Realisation and an ELF scan alone are not execution evidence.
        unexecuted = {k: v for k, v in row.items() if k != "executed"}
        self.assertEqual(isolated("a", {"a": unexecuted}, {"a": again}, {})[6], "incomplete")
        # A dependant of a changed overlay must be built against the candidate overlay.
        drv = "/nix/store/" + "d" * 32 + "-a.drv"
        other = "/nix/store/" + "e" * 32 + "-a.drv"
        checked = row | {"drvs": {"x.star": drv, "y.star": other}}
        expected = {"a": ["x.star"]}
        stale = row | {"wired": {}}
        wired = row | {"wired": {"x.star": drv}}
        drifted = row | {"wired": {"x.star": other}}
        self.assertEqual(isolated("a", {"a": checked, "b": stale}, {"a": again}, {"a": ["b"]}, expected)[7],
                         "failed")
        self.assertEqual(isolated("a", {"a": checked, "b": wired}, {"a": again}, {"a": ["b"]}, expected)[7],
                         "passed")
        # The dependant must reach the derivation the candidate itself was checked as.
        self.assertEqual(isolated("a", {"a": checked, "b": drifted}, {"a": again}, {"a": ["b"]}, expected)[7],
                         "failed")
        # Two changed records of one package are proven one derivation at a time.
        both = {"a": ["x.star", "y.star"]}
        self.assertEqual(isolated("a", {"a": checked, "b": wired}, {"a": again}, {"a": ["b"]}, both)[7],
                         "failed")
        complete = row | {"wired": {"x.star": drv, "y.star": other}}
        self.assertEqual(isolated("a", {"a": checked, "b": complete}, {"a": again}, {"a": ["b"]}, both)[7],
                         "passed")

    def overlay_build(self, url="https://ftp.gnu.org/gnu/hello/hello-2.12.2.tar.gz"):
        return {
            "recipe": "nix-package",
            "nixpkgs_rev": PINNED,
            "nix_system": "x86_64-linux",
            "nix_attribute": ["hello"],
            "outputs": ["out"],
            "version": "2.12.2",
            "source": {"url": url, "sha256": "5" * 64},
            "patches": [{"file": "fix.patch", "sha256": "6" * 64}],
        }

    def test_realise_request_is_json_data(self):
        build = self.overlay_build()
        dependant = build | {"nix_attribute": ["curl"], "outputs": ["bin"]}
        request = self.module.realise_request(dependant, [build | {"package": "hello"}])
        self.assertEqual(request["package"], {"attr": ["curl"], "outputs": ["bin"]})
        self.assertEqual(request["overlay_packages"], [{
            "attr": ["hello"],
            "version": "2.12.2",
            "recipe": "nix-package",
            "recipe_path": None,
            "recipe_sha256": None,
            "source": build["source"],
            "patches": [{"path": str(self.module.PATCHES / ("6" * 64) / "fix.patch"),
                         "sha256": "6" * 64}],
        }])
        calls = []

        def fake_nix(*args, builds=False):
            calls.append((args, builds))
            if args[0] == "eval":
                return json.dumps({"drvPath": "/nix/store/" + "a" * 32 + "-curl.drv",
                                   "overlayDrvPaths": [hello],
                                   "outputs": {"bin": "/nix/store/" + "b" * 32 + "-curl-bin"}})
            return ""

        hello = "/nix/store/" + "c" * 32 + "-hello.drv"
        requisites = mock.Mock(stdout=hello + "\n")

        store = re.compile(r"/nix/store/[a-z0-9]{32}-[A-Za-z0-9+._?=-]+")
        with (
            mock.patch.object(self.module, "nix", side_effect=fake_nix),
            mock.patch.object(self.module, "STORE_PATH", store),
            mock.patch.object(self.module, "command", return_value=requisites) as command,
        ):
            row = build | {"package": "hello", "record": "packages/he/hello/versions/2.12.2.star"}
            paths, derivation, wired = self.module.resolve(dependant, [row], rebuild=True)
            self.assertEqual(derivation, "/nix/store/" + "a" * 32 + "-curl.drv")
            self.assertEqual(wired, {"packages/he/hello/versions/2.12.2.star": hello})
            command.assert_called_once_with("nix-store", "--query", "--requisites",
                                            "/nix/store/" + "a" * 32 + "-curl.drv",
                                            capture_output=True, text=True)
            requisites.stdout = "/nix/store/" + "d" * 32 + "-other.drv\n"
            first = list(calls)
            calls.clear()
            _, _, unwired = self.module.resolve(dependant, [row])
            self.assertEqual(unwired, {})
        self.assertEqual(paths, {"bin": "/nix/store/" + "b" * 32 + "-curl-bin"})
        evaluate, realise, rebuild = first
        self.assertEqual(json.loads(evaluate[0][-2])["nixpkgs_hash"],
                         json.loads(self.module.NIXPKGS.read_text())["revisions"][PINNED])
        self.assertNotIn("--expr", evaluate[0])
        self.assertEqual(evaluate[0][:5], ("eval", "--impure", "--json", "--file", self.module.REALISE))
        self.assertEqual(evaluate[0][-1], "realised")
        self.assertEqual(json.loads(evaluate[0][-2]),
                         self.module.realise_request(dependant, [build, dependant]))
        self.assertEqual(realise, (("build", "--no-link", "--max-jobs", "auto",
                                    "/nix/store/" + "a" * 32 + "-curl.drv^bin"), True))
        self.assertIn("--rebuild", rebuild[0])

    @unittest.skipUnless(shutil.which("nix"), "needs nix")
    def test_candidate_url_cannot_inject_nix_code(self):
        nixpkgs = self.root / "nixpkgs"
        self.write(nixpkgs / "default.nix", b"""
{ ... }:
let
  lib = {
    getAttrFromPath = path: set: builtins.foldl' (s: k: s.${k}) set path;
    last = list: builtins.elemAt list (builtins.length list - 1);
    toList = value: if builtins.isList value then value else [ value ];
  };
  base = {
    inherit lib;
    fetchurl = args: { inherit (args) url sha256; };
    hello.overrideAttrs = f: let a = f { }; in {
      drvPath = "/nix/store/fake.drv";
      out.outPath = a.src.url;
    };
    appendOverlays = overlays:
      let final = builtins.foldl' (acc: o: acc // o final acc) base overlays; in final;
  };
in base
""")
        payload = 'https://example.test/${builtins.readFile "/etc/hostname"}${builtins.throw "injected"}'
        build = self.overlay_build(payload) | {"patches": []}
        request = self.module.realise_request(build, [build])
        base = ["nix", "--extra-experimental-features", "nix-command", "eval", "--impure", "--json"]
        result = subprocess.run(
            [*base, "--file", str(self.module.REALISE), "--argstr", "request", json.dumps(request),
             "--arg", "nixpkgs", str(nixpkgs), "realised"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["outputs"], {"out": payload})
        # The removed string interpolation evaluated the same payload as Nix code.
        legacy = subprocess.run([*base, "--expr", json.dumps(payload)], capture_output=True, text=True)
        self.assertNotEqual(legacy.returncode, 0)
        self.assertIn("injected", legacy.stderr)

    def test_overlay_plan_keeps_version_and_patch_names(self):
        root = self.root / "candidate"
        self.write(root / "packages/he/hello/patches/fix.patch", b"patch\n")
        digest = __import__("hashlib").sha256(b"patch\n").hexdigest()
        value = sample_record() | {"patches": [{"file": "fix.patch", "sha256": digest}]}
        metadata = sample_metadata(recipe="unpack-elf")
        path = "packages/he/hello/versions/2.12.2.star"
        row = self.module.plan_record(path, value, metadata, root)
        self.assertEqual(row["version"], "2.12.2")
        self.assertEqual((self.module.PATCHES / digest / "fix.patch").read_bytes(), b"patch\n")
        with self.assertRaises(ValueError):
            self.module.plan_record(path, value | {"version": ""}, metadata, root)

    def test_candidate_overlays_wire_reverse_dependants(self):
        root = self.root / "candidate"
        records = {
            "packages/zl/zlib/package.star": sample_metadata("zlib"),
            "packages/zl/zlib/versions/1.star": sample_record("1"),
            "packages/zl/zlib/versions/0.star": sample_record("0"),
        }
        base = records | {"packages/zl/zlib/versions/1.star": sample_record("0")}
        wired = self.module.candidate_overlays(records, base, {"zlib": ["curl", "git"]}, root)
        self.assertEqual(sorted(wired), ["curl", "git"])
        self.assertEqual([row["package"] for row in wired["curl"]], ["zlib"])
        self.assertEqual(wired["curl"][0]["nix_attribute"], ["zlib"])

    def test_starlark_load_forms(self):
        file = self.write(self.root / "a.star", b"""
load(
    "//lib/one.star",
    "x",
)
load('//lib/two.star', alias = "y")
load(\"\"\"//lib/three.star\"\"\", z = 'z')
# load("//lib/comment.star", "c")
TEXT = 'load("//lib/string.star", "s")'
""")
        self.assertEqual(starlark_loads.loads(file), ["//lib/one.star", "//lib/two.star", "//lib/three.star"])
        self.assertIsNone(starlark_loads.loads(self.write(self.root / "b.star", b"load(NAME, 'x')\n")))
        self.assertIsNone(starlark_loads.loads(self.write(self.root / "c.star", b"load(\n")))

    def test_load_paths_match_rust_vug(self):
        target = starlark_loads.load_target
        record = "packages/he/hello/versions/1.star"
        self.assertEqual(target(record, "//lib/release.star"), "lib/release.star")
        self.assertEqual(target(record, "./helper.star"), "packages/he/hello/versions/helper.star")
        self.assertEqual(target(record, "helper.star"), "packages/he/hello/versions/helper.star")
        self.assertEqual(target("lib/a.star", "b.star"), "lib/b.star")
        for bad in ("//lib/sub/x.star", "//lib/../x.star", "//lib/x.txt", "//packages/he/hello/x.star",
                    "/abs.star", "../up.star", "a/../b.star", "a//b.star", "./.", ":x.star", "a\\b.star",
                    "a\nb.star", "a\rb.star", "a\0b.star", "x.bzl", "//lib/"):
            self.assertIsNone(target(record, bad), bad)
        self.assertIsNone(target("lib/a.star", "sub/b.star"))
        root = self.root / "loads"
        self.write(root / "lib/release.star", b"")
        self.write(root / "packages/he/hello/versions/1.star", b"load('../../../../lib/release.star', 's')\n")
        self.write(root / "packages/gr/grep/versions/1.star", b"load('//lib/release.star', 's')\n")
        self.write(root / "packages/se/sed/versions/1.star", b"X = 1\n")
        self.assertEqual(self.module.lib_importers([{"path": "lib/other.star"}], [root]), {"hello"})

    def test_failed_base_evaluation_fails_closed(self):
        module = self.module
        request = {"repo": "conao3/vug-packages", "base_sha": "a" * 40, "head_sha": "b" * 40}
        with (
            mock.patch.object(module, "command"),
            mock.patch.object(module, "git", return_value="c" * 40),
            mock.patch.object(module, "tree", return_value={}),
            mock.patch.object(module, "materialize"),
            mock.patch.object(module, "check_tree", side_effect=[(1, {}), (0, {})]),
        ):
            with self.assertRaisesRegex(ValueError, "base tree does not evaluate"):
                module.prepare(request)

    def test_invalid_successful_base_evaluation_fails_closed(self):
        module = self.module
        request = {"repo": "example/packages", "base_sha": "a" * 40, "head_sha": "b" * 40}
        for stdout, error in (
            (b"not JSON", "invalid JSON"),
            (b"{}", "expected a Records object"),
            (b'{"Records": []}', "expected a Records object"),
        ):
            with (
                self.subTest(stdout=stdout),
                mock.patch.object(module, "command"),
                mock.patch.object(module, "git", return_value="c" * 40),
                mock.patch.object(module, "tree", return_value={}),
                mock.patch.object(module, "materialize"),
                mock.patch.object(module.subprocess, "run",
                                  return_value=subprocess.CompletedProcess([], 0, stdout)) as run,
            ):
                with self.assertRaisesRegex(ValueError, f"base tree evaluation.*{error}"):
                    module.prepare(request)
                run.assert_called_once()

    def test_unparseable_starlark_imports_every_changed_lib(self):
        candidate = self.root / "candidate"
        self.write(candidate / "lib/release.star", b"def source(): pass\n")
        self.write(candidate / "packages/he/hello/versions/1.star", b"load(\n")
        self.write(candidate / "packages/gr/grep/versions/1.star",
                   b"load(\n  '//lib/release.star',\n  s = 'source',\n)\n")
        self.write(candidate / "packages/se/sed/versions/1.star", b"X = 1\n")
        self.assertEqual(
            self.module.lib_importers([{"path": "lib/release.star"}], [candidate]), {"hello", "grep"}
        )

    @unittest.skipUnless(shutil.which("nix-store"), "needs nix-store")
    def test_dump_hash_reports_failed_dump(self):
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.module.dump_hash("/nix/store/" + "0" * 32 + "-missing")
        self.assertTrue(error.exception.returncode)
        self.assertTrue(error.exception.stderr)

    def test_unpinned_nixpkgs_rev_is_rejected_before_nix(self):
        forged = "f" * 40
        build = self.overlay_build() | {"nixpkgs_rev": forged, "patches": []}
        with mock.patch.object(self.module, "nix", side_effect=AssertionError("nix ran")) as nix:
            with self.assertRaisesRegex(ValueError, "not pinned"):
                self.module.plan_record("packages/he/hello/versions/1.star", build, sample_metadata(), self.root)
            with self.assertRaisesRegex(ValueError, "not pinned"):
                self.module.resolve(build)
            with self.assertRaisesRegex(ValueError, "not pinned"):
                self.module.smoke(build, ["/nix/store/" + "a" * 32 + "-hello"],
                                  ["/nix/store/" + "a" * 32 + "-hello/bin/hello"])
            nix.assert_not_called()
        self.assertEqual(self.module.plan_record("packages/he/hello/versions/1.star",
                                                  sample_record(), sample_metadata(), self.root)["nixpkgs_rev"], PINNED)

    def test_dependency_graph_keeps_base_edges(self):
        record = lambda *deps: {"dependencies": {"build": list(deps)}}
        base = {"packages/cu/curl/versions/1.star": record("zlib"),
                "packages/gi/git/versions/1.star": record("zlib")}
        candidate = {"packages/cu/curl/versions/1.star": record(),
                     "packages/zl/zlib/versions/1.star": record()}
        graph = self.module.dependency_graph(candidate, base)
        self.assertEqual(graph, {"curl": {"zlib"}, "zlib": set()})
        self.assertEqual(self.module.reverse_dependencies(graph, ["zlib"]), {"zlib": ["curl"]})

    @unittest.skipUnless(shutil.which("nix"), "needs nix")
    def test_overlay_wires_dependants_and_nested_attributes(self):
        nixpkgs = self.root / "wired-nixpkgs"
        self.write(nixpkgs / "default.nix", b"""
{ ... }:
let
  lib = {
    getAttrFromPath = path: set: builtins.foldl' (s: k: s.${k}) set path;
    last = list: builtins.elemAt list (builtins.length list - 1);
    toList = value: if builtins.isList value then value else [ value ];
  };
  mk = name: attrs: derivation ({
    inherit name;
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" "echo > $out" ];
  } // attrs) // {
    overrideAttrs = f: mk name (attrs // { marker = (f attrs).version; });
  };
  fix = f: let x = f x; in x;
  makeScope = packages: fix (self: packages self // {
    overrideScope = overlay: makeScope (sfinal: let sprev = packages sfinal; in
      sprev // overlay sfinal sprev);
  });
  make = overlays: fix (final: builtins.foldl' (acc: o: acc // o final acc) (top final) overlays);
  top = final: {
    inherit lib;
    fetchurl = args: args.url;
    zlib = mk "zlib" { };
    curl = mk "curl" { zlib = final.zlib; };
    sed = mk "sed" { };
    python3Packages = { foo = mk "foo" { }; bar = mk "bar" { dep = final.python3Packages.foo; }; };
    scope = makeScope (self: {
      leaf = mk "leaf" { };
      sibling = mk "sibling" { dep = self.leaf; };
    });
    appendOverlays = make;
  };
in make [ ]
""")
        def evaluate(package, overlays):
            dependant = self.overlay_build() | {"nix_attribute": package}
            request = self.module.realise_request(dependant, overlays)
            result = subprocess.run(
                ["nix", "--extra-experimental-features", "nix-command", "eval", "--impure", "--json",
                 "--file", str(self.module.REALISE), "--argstr", "request", json.dumps(request),
                 "--arg", "nixpkgs", str(nixpkgs), "realised"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            value = json.loads(result.stdout)
            closure = subprocess.run(["nix-store", "--query", "--requisites", value["drvPath"]],
                                     capture_output=True, text=True, check=True).stdout.split()
            return value, closure

        zlib = self.overlay_build() | {"nix_attribute": ["zlib"], "patches": [], "version": "9"}
        foo = zlib | {"nix_attribute": ["python3Packages", "foo"]}
        curl, closure = evaluate(["curl"], [zlib, foo])
        self.assertIn(curl["overlayDrvPaths"][0], closure)
        sed, closure = evaluate(["sed"], [zlib])
        self.assertNotIn(sed["overlayDrvPaths"][0], closure)
        bar, closure = evaluate(["python3Packages", "bar"], [zlib, foo])
        self.assertIn(bar["overlayDrvPaths"][1], closure)
        plain, _ = evaluate(["python3Packages", "foo"], [])
        self.assertNotIn(plain["drvPath"], closure)

        custom = self.write(self.root / "recipe.nix", b"""
{ pkgs, prev, patches, src, version }:
assert prev == null;
assert version == "9";
pkgs.zlib // { meta.license.redistributable = false; }
""")
        digest = self.module.hashlib.sha256(custom.read_bytes()).hexdigest()
        self.write(self.module.RECIPES / digest / "custom.nix", custom.read_bytes())
        overlay = zlib | {"nix_attribute": ["missing", "middle", "app"],
                          "recipe": "recipes/custom.nix", "recipe_file": "custom.nix",
                          "recipe_sha256": digest}
        custom_value, _ = evaluate(overlay["nix_attribute"], [overlay])
        self.assertFalse(custom_value["redistributable"])

        leaf = zlib | {"nix_attribute": ["scope", "leaf"]}
        sibling, closure = evaluate(["scope", "sibling"], [leaf])
        self.assertIn(sibling["overlayDrvPaths"][0], closure)
        original_leaf, _ = evaluate(["scope", "leaf"], [])
        self.assertNotIn(original_leaf["drvPath"], closure)

        # Two changed records of one package with distinct attributes, only one of which curl uses.
        first = zlib | {"package": "zlib", "record": "packages/zl/zlib/versions/9.star"}
        second = zlib | {"nix_attribute": ["sed"], "package": "zlib",
                         "record": "packages/zl/zlib/versions/9-sed.star"}
        curl, closure = evaluate(["curl"], [first, second])
        drvs = dict(zip([first["record"], second["record"]], curl["overlayDrvPaths"]))
        wired = {record: drv for record, drv in drvs.items() if drv in closure}
        self.assertEqual(list(wired), [first["record"]])
        row = {"status": "passed", "records": {}, "nar": {}, "executed": 1, "rebuilt": True}
        primary = {"zlib": row | {"drvs": drvs, "wired": {}}, "curl": row | {"drvs": {}, "wired": wired}}
        expected = {"zlib": [first["record"], second["record"]]}
        self.assertEqual(self.module.isolated("zlib", primary, primary, {"zlib": ["curl"]}, expected)[7],
                         "failed")
        primary["curl"]["wired"] = drvs
        self.assertEqual(self.module.isolated("zlib", primary, primary, {"zlib": ["curl"]}, expected)[7],
                         "passed")

    def test_duplicate_pt_interp_is_rejected(self):
        first = b"/nix/store/" + b"a" * 32 + b"-glibc/lib/ld-linux-x86-64.so.2\0"
        second = b"/nix/store/" + b"b" * 32 + b"-glibc/lib/ld-linux-x86-64.so.2\0"
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 2)
        off1 = 64 + 2 * 56
        off2 = off1 + len(first)
        ph1 = struct.pack("<IIQQQQQQ", 3, 4, off1, 0, 0, len(first), len(first), 1)
        ph2 = struct.pack("<IIQQQQQQ", 3, 4, off2, 0, 0, len(second), len(second), 1)
        bad = self.write(self.root / "dup-interp", bytes(header) + ph1 + ph2 + first + second)
        with self.assertRaisesRegex(ValueError, "multiple PT_INTERP"):
            elf_abi.elf(bad)

    @unittest.skipUnless(shutil.which("sh"), "needs sh")
    def test_dump_hash_drains_stderr(self):
        script = self.write(self.root / "bin" / "nix-store",
                            b"#!/bin/sh\nhead -c 4000000 /dev/zero >&2\nprintf data\n")
        script.chmod(0o755)
        path = f"{script.parent}:{os.environ['PATH']}"
        with mock.patch.dict(os.environ, {"PATH": path}):
            digest = self.module.dump_hash("/nix/store/" + "0" * 32 + "-x")
        self.assertEqual(digest, "sha256-" + __import__("base64").b64encode(
            __import__("hashlib").sha256(b"data").digest()).decode())

    def test_starlark_escapes_and_unused_files(self):
        candidate = self.root / "escapes"
        self.write(candidate / "lib/release.star", b"def source(): pass\n")
        self.write(candidate / "lib/other.star", b"def other(): pass\n")
        self.assertIsNone(starlark_loads.loads(self.write(candidate / "r.star", b"load(r'//lib/x.star', 'a')\n")))
        self.assertIsNone(starlark_loads.loads(self.write(candidate / "e.star", b"load('//lib/\\x41.star', 'a')\n")))
        self.write(candidate / "packages/he/hello/versions/1.star", b"load('//packages/he/hello/helper.star', 'h')\n")
        self.write(candidate / "packages/he/hello/helper.star", b"load('//lib/release.star', 's')\n")
        self.write(candidate / "packages/gr/grep/versions/1.star", b"X = 1\n")
        self.write(candidate / "packages/gr/grep/unused.star", b"load(\n")
        self.write(candidate / "packages/se/sed/versions/1.star", b"load('//lib/other.star', 'o')\n")
        self.assertEqual(self.module.lib_importers([{"path": "lib/release.star"}], [candidate]), {"hello"})

    def test_malformed_elf_fails_abi(self):
        broken = self.write(self.root / "out" / "bin" / "broken", b"\x7fELF\x02\x01" + b"\0" * 10)
        with self.assertRaisesRegex(ValueError, "unparseable ELF"):
            elf_abi.elf(str(broken))
        self.assertIsNone(elf_abi.elf(str(self.write(self.root / "out" / "bin" / "script", b"#!/bin/sh\n"))))
        problems = self.abi([str(self.root / "out")], set())
        self.assertTrue(any("unparseable ELF" in problem for problem in problems), problems)

    def test_elf_boundary_and_origin_escape_checks(self):
        short_header = self.write(self.root / "short-hdr", b"\x7fELF\x02\x01\x01" + b"\0" * 30)
        with self.assertRaisesRegex(ValueError, "truncated ELF header"):
            elf_abi.elf(short_header)

        small_phent = bytearray(elf_bytes("/lib/ld.so"))
        struct.pack_into("<H", small_phent, 54, 16)
        with self.assertRaisesRegex(ValueError, "program header entry is too small"):
            elf_abi.elf(self.write(self.root / "small-phent", small_phent))

        oob_phdr = bytearray(elf_bytes("/lib/ld.so"))
        struct.pack_into("<H", oob_phdr, 56, 200)
        with self.assertRaisesRegex(ValueError, "program header table extends beyond the file"):
            elf_abi.elf(self.write(self.root / "oob-phdr", oob_phdr))

        base_elf = bytearray(elf_bytes("/lib/ld.so", ["libc.so.6"]))
        struct.pack_into("<I", base_elf, 64 + 2 * 56, 2)
        with self.assertRaisesRegex(ValueError, "multiple PT_DYNAMIC segments"):
            elf_abi.elf(self.write(self.root / "dup-dyn", base_elf))

        oob_dyn = bytearray(elf_bytes("/lib/ld.so", ["libc.so.6"]))
        struct.pack_into("<Q", oob_dyn, 64 + 56 + 32, len(oob_dyn))
        with self.assertRaisesRegex(ValueError, "PT_DYNAMIC segment extends beyond the file"):
            elf_abi.elf(self.write(self.root / "oob-dyn", oob_dyn))

        unterm_str = bytearray(elf_bytes(None, ["libc.so.6"]))
        str_pos = unterm_str.index(b"libc.so.6\0")
        struct.pack_into("<Q", unterm_str, 64 + 32, str_pos + len(b"libc.so.6"))
        with self.assertRaisesRegex(ValueError, "DT_STRTAB string is not NUL-terminated"):
            elf_abi.elf(self.write(self.root / "unterm-str", unterm_str))

        oob_needed = bytearray(elf_bytes(None, ["libc.so.6"]))
        dyn_off = struct.unpack_from("<Q", oob_needed, 64 + 56 + 8)[0]
        struct.pack_into("<qQ", oob_needed, dyn_off, 1, len(oob_needed) + 100)
        with self.assertRaisesRegex(ValueError, "DT_STRTAB string offset is outside its PT_LOAD segment"):
            elf_abi.elf(self.write(self.root / "oob-needed", oob_needed))

        glibc, zlib, loader = self.libraries()
        app = self.store / "app"
        closure = {str(glibc), str(zlib), str(app)}
        escape = elf_bytes(
            str(loader),
            ["libc.so.6"],
            runpath=f"{glibc}/lib:$ORIGIN/../../../tmp",
        )
        self.write(app / "bin/escape", escape)
        problems = self.abi([str(app)], closure)
        self.assertTrue(
            any("search path $ORIGIN/../../../tmp is outside the closure" in p for p in problems),
            problems,
        )
        (app / "bin/escape").unlink()

        token_elf = elf_bytes(
            str(loader),
            ["libc.so.6"],
            runpath=f"{glibc}/lib:${{PLATFORM}}/lib",
        )
        self.write(app / "bin/token", token_elf)
        problems = self.abi([str(app)], closure)
        self.assertTrue(
            any("uses unsupported dynamic token" in p for p in problems),
            problems,
        )

    def test_review_sanitizes_cells_duplicates_and_truncates_utf16_lines(self):
        before = {
            "packages/he/hello/versions/1.star": {
                "note": "line1\r\nline2\rend",
                "empty": "non-empty",
                "pipe": "a|b`c",
                "patches": [
                    {"file": "dup.patch", "sha256": "1" * 64},
                    {"file": "dup.patch", "sha256": "2" * 64},
                ],
            }
        }
        after = {
            "packages/he/hello/versions/1.star": {
                "note": "clean",
                "empty": "",
                "pipe": "x",
                "patches": [
                    {"file": "dup.patch", "sha256": "1" * 64},
                    {"file": "dup.patch", "sha256": "9" * 64},
                ],
            }
        }
        rendered = self.module.review(before, after, {"hello"}, [])
        self.assertNotIn("\r", rendered)
        self.assertIn("| `note` | `line1 line2 end` | `clean` |", rendered)
        self.assertIn("| `empty` | `non-empty` | (empty) |", rendered)
        self.assertIn("| `pipe` | `a\\|b'c` | `x` |", rendered)
        self.assertIn(f"| `patches[dup.patch#2].sha256` | `{'2' * 64}` | `{'9' * 64}` |", rendered)

        many_before = {}
        many_after = {}
        for index in range(110):
            key = f"packages/he/hello/versions/{index}.star"
            many_before[key] = {"emoji": "a"}
            many_after[key] = {"emoji": "\U0001f980" * 350}
        truncated = self.module.review(many_before, many_after, {"hello"}, [])
        self.assertTrue(truncated.endswith("\n\nThe evaluated difference is truncated."))
        utf16_units = len(truncated.encode("utf-16-le")) // 2
        self.assertLessEqual(utf16_units, self.module.REVIEW_LIMIT)
        body = truncated.removesuffix("\n\nThe evaluated difference is truncated.")
        for line in body.splitlines():
            if line.startswith("|"):
                self.assertTrue(line.endswith("|"), line)
                self.assertEqual(line.count("`") % 2, 0, line)

    def test_nix32_roundtrip_and_padding_properties(self):
        rng = __import__("random").Random(20261222)

        def nix32_encode(raw: bytes) -> str:
            chars = (len(raw) * 8 + 4) // 5
            out = []
            for n in range(chars - 1, -1, -1):
                bit = n * 5
                index, offset = divmod(bit, 8)
                value = raw[index] >> offset
                if index + 1 < len(raw):
                    value |= raw[index + 1] << (8 - offset)
                out.append(self.module.NIX32[value & 0x1F])
            return "".join(out)

        samples = [b"\x00" * 32, b"\xff" * 32, b"\x00" * 20, b"\xff" * 20]
        for size in (20, 32):
            for _ in range(100):
                samples.append(rng.randbytes(size))
        for raw in samples:
            encoded = nix32_encode(raw)
            self.assertEqual(self.module.nix32_decode(encoded), raw)

        valid_32 = nix32_encode(b"\xff" * 32)
        for bad_digit in (2, 3, 4, 16, 31):
            mutated = self.module.NIX32[bad_digit] + valid_32[1:]
            with self.assertRaisesRegex(ValueError, "Invalid nix32 hash"):
                self.module.nix32_decode(mutated)
        for invalid_char in ("e", "o", "t", "u"):
            with self.assertRaises(ValueError):
                self.module.nix32_decode(invalid_char + valid_32[1:])

    def test_report_paths_and_cli_guard(self):
        output_file = self.root / "github-output.txt"
        identity = {
            "base_sha": PINNED,
            "head_sha": "b" * 40,
            "tree_oid": "c" * 40,
            "policy_digest": "d" * 64,
        }
        passed_row = {
            "status": "passed",
            "records": {"packages/he/hello/versions/2.12.2.star": {"out": "/nix/store/x"}},
            "nar": {"/nix/store/x": "sha256-x"},
            "executed": 1,
            "drvs": {},
            "wired": {},
            "rebuilt": False,
        }

        def read_outputs():
            parsed = {}
            for line in output_file.read_text().splitlines():
                key, value = line.split("=", 1)
                parsed[key] = json.loads(value)
            return parsed

        (self.module.TEMP / "inspection.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "identity": identity,
                    "core_packages": ["vug"],
                    "changes": [],
                    "required_checks": [{"check": c, "target": "hello"} for c in (1, 3, 4, 5, 6, 7, 8)],
                    "results": [
                        {"check": c, "target": "hello", "identity": identity, "status": "passed"}
                        for c in (1, 3, 4, 5)
                    ],
                }
            )
        )
        self.module.PLAN.write_text(
            json.dumps(
                {
                    "impacted": ["hello"],
                    "reverse": {"hello": []},
                    "wired": {},
                    "empty": [],
                    "review": "### Evaluated record changes",
                }
            )
        )
        output_file.write_text("")
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_OUTPUT": str(output_file),
                    "PRIMARY": json.dumps({"hello": passed_row}),
                    "REPEAT": json.dumps({"hello": passed_row | {"rebuilt": True}}),
                    "CANDIDATE": json.dumps({"id": "job-1", **identity}),
                },
            ),
            mock.patch.object(self.module, "decide", return_value={"Decision": "requires_approval"}) as decide_mock,
        ):
            self.module.report()
        self.assertEqual(
            read_outputs(),
            {"decision": "requires_approval", "review": "### Evaluated record changes"},
        )
        reported_results = decide_mock.call_args.args[0]["results"]
        self.assertTrue(
            {(row["check"], row["status"]) for row in reported_results}
            >= {(6, "passed"), (7, "passed"), (8, "passed")}
        )

        removed = {
            "packages/he/hello/package.star": sample_metadata(),
            "packages/he/hello/versions/2.12.2.star": sample_record(),
        }
        changes = [
            {"path": path, "before": {"mode": "100644", "evaluated": val}, "after": None}
            for path, val in removed.items()
        ]
        output_file.write_text("")
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_OUTPUT": str(output_file),
                    "PRIMARY": "{}",
                    "REPEAT": "{}",
                    "CANDIDATE": json.dumps({"id": "job-del", **identity}),
                },
            ),
            mock.patch.object(self.module, "prepare", return_value=(identity, changes, 0, {}, removed)),
            mock.patch.object(
                self.module,
                "decide",
                side_effect=[
                    {"AffectedPackages": ["hello"], "Scope": "requires_approval"},
                    {"Decision": "requires_approval"},
                ],
            ) as decide_del,
            mock.patch.object(
                self.module,
                "vug",
                return_value={
                    "Results": [self.module.record(c, "hello", identity, "passed") for c in (3, 4, 5)]
                },
            ),
        ):
            self.module.inspect({})
            output_file.write_text("")
            self.module.report()
        self.assertEqual(read_outputs()["decision"], "requires_approval")
        del_checks = {
            (row["check"], row["status"])
            for row in decide_del.call_args_list[1].args[0]["results"]
            if row["target"] == "hello"
        }
        self.assertTrue({(6, "passed"), (7, "passed"), (8, "passed")} <= del_checks)

        (self.module.TEMP / "inspection.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "identity": identity,
                    "core_packages": ["vug"],
                    "changes": [],
                    "required_checks": [{"check": 1, "target": "."}],
                    "results": [{"check": 1, "target": ".", "identity": identity, "status": "failed"}],
                }
            )
        )
        self.module.PLAN.write_text(json.dumps({"impacted": [], "reverse": {}, "review": ""}))
        output_file.write_text("")
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_OUTPUT": str(output_file),
                    "PRIMARY": "",
                    "REPEAT": "",
                    "CANDIDATE": json.dumps({"id": "job-fail", **identity}),
                },
            ),
            mock.patch.object(self.module, "decide", side_effect=AssertionError("decide ran")),
        ):
            self.module.report()
        self.assertEqual(read_outputs(), {"decision": "reject", "review": ""})

        output_file.write_text("")
        with mock.patch.dict(
            os.environ,
            {
                "GITHUB_OUTPUT": str(output_file),
                "PRIMARY": "",
                "REPEAT": "",
                "CANDIDATE": json.dumps(identity),
            },
        ):
            with self.assertRaises(SystemExit) as exited:
                self.module.report()
            self.assertEqual(exited.exception.code, 1)

        script_path = SCRIPTS / "gate_inspect.py"
        clean_env = {k: v for k, v in os.environ.items() if k != "CANDIDATE"}
        help_res = subprocess.run(
            [sys.executable, str(script_path), "--help"],
            env=clean_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("inspect", help_res.stdout)
        no_arg_res = subprocess.run(
            [sys.executable, str(script_path)],
            env=clean_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(no_arg_res.returncode, 2)
        self.assertNotIn("KeyError", no_arg_res.stderr)
        self.assertNotIn("IndexError", no_arg_res.stderr)

    def test_workflows_pin_matching_vug_commit_sha(self):
        repo_root = Path(__file__).resolve().parent.parent
        workflows = repo_root / ".github" / "workflows"
        pattern = re.compile(
            r"^\s*VUG:\s*(github:conao3/rust-vug/([0-9a-f]{40}))\s*$",
            re.MULTILINE,
        )
        merge_matches = pattern.findall((workflows / "merge-policy.yml").read_text())
        publish_matches = pattern.findall((workflows / "publish-cache.yml").read_text())
        self.assertEqual(len(merge_matches), 1)
        self.assertEqual(len(publish_matches), 1)
        self.assertEqual(merge_matches[0][0], publish_matches[0][0])

    def test_only_the_upload_job_receives_cache_credentials(self):
        text = (SCRIPTS.parent / ".github/workflows/publish-cache.yml").read_text()
        build, upload = text.split("\n  upload:\n")
        self.assertNotIn("secrets.", build)
        self.assertIn("scripts/publish.py build", build)
        self.assertIn("secrets.VUG_CACHE_SIGNING_KEY", upload)
        self.assertIn("scripts/publish.py upload", upload)
        for evaluation in ("nix build", "inputs.publish"):
            self.assertNotIn(evaluation, upload)


class NixRequestContractTest(unittest.TestCase):
    """The JSON requests carry exactly the attributes that the Nix expressions read."""

    def attributes(self, file, name):
        text = re.sub(r"^\s*#.*$", "", (SCRIPTS / file).read_text(), flags=re.MULTILINE)
        used = set(re.findall(rf"(?<![\w.]){name}\.([a-z_][a-z0-9_]*)", text))
        for names in re.findall(rf"inherit \({name}\)([^;]*);", text):
            used |= set(names.split())
        return used

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.module = load_inspect(Path(tmp.name))
        self.build = {
            "nixpkgs_rev": PINNED, "nix_system": "x86_64-linux", "nix_attribute": ["hello"],
            "outputs": ["out"], "version": "2.12.2", "recipe": "recipes/custom.nix",
            "recipe_file": "custom.nix", "recipe_sha256": "1" * 64,
            "source": {"url": "https://example.test/a.tar.gz", "sha256": "5" * 64},
            "patches": [{"file": "fix.patch", "sha256": "6" * 64}],
        }

    def test_realise_request(self):
        request = self.module.realise_request(self.build, [self.build])
        overlay = request["overlay_packages"][0]
        self.assertEqual(self.attributes("realise.nix", "r"), set(request))
        self.assertEqual(self.attributes("realise.nix", "o"), set(overlay))
        self.assertEqual(self.attributes("realise.nix", "p"), set(overlay["patches"][0]))
        self.assertEqual(set(overlay["source"]), {"url", "sha256"})
        self.assertEqual(set(request["package"]), {"attr", "outputs"})

    def test_smoke_request(self):
        requests = []

        def nix(*args, **kwargs):
            requests.append(json.loads(args[args.index("--argstr") + 2]))
            return json.dumps(None)

        with mock.patch.object(self.module, "nix", side_effect=nix):
            with self.assertRaisesRegex(ValueError, "Invalid smoke derivation"):
                self.module.smoke(self.build, ["/nix/store/a"], ["/nix/store/a/bin/hello"])
        self.assertEqual(self.attributes("smoke.nix", "r"), set(requests[0]))


if __name__ == "__main__":
    unittest.main()
