import importlib.util
import json
import os
from pathlib import Path
import re
import struct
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

    def test_incomplete_overlay_record_skips_isolated_plan(self):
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
            identity = {"base_sha": "a" * 40, "head_sha": "b" * 40, "tree_oid": "c" * 40,
                        "policy_digest": "d" * 64}
            grep = self.sample_record() | {"version": "3.11"}
            grep["build"] = grep["build"] | {"nix_attribute": ["gnugrep"]}
            records = {
                "packages/he/hello/versions/2.12.2.star": self.sample_record(),
                "packages/gr/grep/versions/3.11.star": grep,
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
                module.inspect({"repo": "example/packages", "base_sha": "a" * 40, "head_sha": "b" * 40})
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
            nar = "sha256-" + "A" * 43 + "="
            calls = []

            def fake_nix(*args, builds=False):
                calls.append(args)
                if args[0] == "eval":
                    return json.dumps(fake_path)
                if args[0] == "path-info":
                    return json.dumps({fake_path: {"narHash": nar}})
                return ""

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value=nar),
                mock.patch.object(module, "abi", return_value=[]),
            ):
                module.build(
                    {"base_sha": "a" * 40, "head_sha": "b" * 40, "tree_oid": "c" * 40},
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
                },
            )
            self.assertEqual(calls[0][0], "eval")
            self.assertEqual(calls[1], ("build", "--no-link", "--max-jobs", "0", fake_path))

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value="sha256-" + "B" * 43 + "="),
                mock.patch.object(module, "abi", return_value=[]),
            ):
                module.build({"base_sha": "a" * 40}, ["hello"])
            failed = json.loads(output_file.read_text().splitlines()[-1].split("=", 1)[1])
            self.assertEqual(failed["hello"]["status"], "failed")
            self.assertIn("NAR bytes differ", failed["hello"]["reason"])

            with (
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}),
                mock.patch.object(module, "nix", side_effect=fake_nix),
                mock.patch.object(module, "dump_hash", return_value=nar),
                mock.patch.object(module, "abi", return_value=["libfoo.so.1 is not found"]),
            ):
                module.build({"base_sha": "a" * 40}, ["hello"])
            failed = json.loads(output_file.read_text().splitlines()[-1].split("=", 1)[1])
            self.assertIn("ELF ABI check failed", failed["hello"]["reason"])


def elf_bytes(interp=None, needed=(), runpath=None, soname=None):
    strings = b"\0"
    offsets = {}
    for value in [*needed, runpath, soname]:
        if value and value not in offsets:
            offsets[value] = len(strings)
            strings += value.encode() + b"\0"
    dynamic = [(1, offsets[name]) for name in needed]
    if runpath:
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
        self.module.STORE_PATH = re.compile(re.escape(str(self.store)) + r"/[a-z0-9-]+")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_elf_reader(self):
        binary = self.write(
            self.root / "a.out",
            elf_bytes("/lib/ld.so", ["libc.so.6", "libz.so.1"], "$ORIGIN/../lib:/x", "liba.so"),
        )
        self.assertEqual(
            self.module.elf(binary),
            {
                "interp": "/lib/ld.so",
                "needed": ["libc.so.6", "libz.so.1"],
                "soname": "liba.so",
                "rpath": [],
                "runpath": ["$ORIGIN/../lib", "/x"],
            },
        )
        self.assertIsNone(self.module.elf(self.write(self.root / "script", b"#!/bin/sh\n")))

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
        self.assertEqual(self.module.abi([str(app)], closure), [])

        problems = self.module.abi([str(app)], closure - {str(zlib)})
        self.assertTrue(any("outside the closure" in problem for problem in problems))

        self.write(app / "bin/missing", elf_bytes(str(loader), ["libmissing.so"], f"{glibc}/lib"))
        self.assertTrue(
            any("libmissing.so needed by" in problem for problem in self.module.abi([str(app)], closure))
        )
        (app / "bin/missing").unlink()

        self.write(
            app / "bin/split",
            elf_bytes(str(loader), ["libz.so.1", "libpng.so"], f"{zlib}/lib:{other}/lib:{glibc}/lib"),
        )
        problems = self.module.abi([str(app)], closure)
        self.assertTrue(any("libz.so.1 has two realisations" in problem for problem in problems))
        (app / "bin/split").unlink()

        self.write(app / "bin/host", elf_bytes("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"], "/usr/lib"))
        problems = self.module.abi([str(app)], closure)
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
        row = {"status": "passed", "records": {"r": {"out": "/p"}}, "nar": {"/p": "sha256-x"}}
        failed = {"status": "failed", "reason": "cache miss"}
        isolated = self.module.isolated
        self.assertEqual(isolated("a", {"a": row}, {"a": row}, {}), {6: "passed", 7: "passed", 8: "passed"})
        self.assertEqual(isolated("a", {"a": failed}, {"a": failed}, {}), {6: "failed", 7: "failed", 8: "failed"})
        self.assertEqual(isolated("a", {}, {}, {}), {6: "incomplete", 7: "incomplete", 8: "incomplete"})
        other = {**row, "nar": {"/p": "sha256-y"}}
        self.assertEqual(isolated("a", {"a": row}, {"a": other}, {})[8], "failed")
        self.assertEqual(isolated("a", {"a": row, "b": failed}, {"a": row}, {"a": ["b"]})[7], "failed")
        self.assertEqual(isolated("a", {"a": row}, {"a": row}, {"a": ["b"]})[7], "incomplete")

    def test_overlay_expression(self):
        build = {
            "kind": "overlay",
            "recipe": "nix-package",
            "nixpkgs_rev": "a" * 40,
            "nix_system": "x86_64-linux",
            "nix_attribute": ["hello"],
            "outputs": ["out"],
            "source": {"url": "https://ftp.gnu.org/gnu/hello/hello-2.12.2.tar.gz", "sha256": "5" * 64},
            "patches": [{"file": "fix.patch", "sha256": "6" * 64}],
        }
        expression = self.module.overlay_expression(build)
        self.assertIn('builtins.getFlake "github:NixOS/nixpkgs/' + "a" * 40, expression)
        self.assertIn('(pkgs."hello").overrideAttrs', expression)
        self.assertIn('sha256 = "' + "5" * 64 + '"', expression)
        self.assertIn(str(self.module.PATCHES / ("6" * 64)), expression)
        unpack = self.module.overlay_expression(build | {"recipe": "unpack-elf"})
        self.assertIn("pkgs.runCommand", unpack)


if __name__ == "__main__":
    unittest.main()
