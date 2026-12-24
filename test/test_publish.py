from datetime import datetime, timezone
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from test_gate_inspect import sample_metadata, sample_record

import publish

FIRST = "/nix/store/" + "a" * 32 + "-first"
SECOND = "/nix/store/" + "b" * 32 + "-second"
FIRST_KEY = publish.narinfo_key(FIRST)
SECOND_KEY = publish.narinfo_key(SECOND)


def info(path=FIRST, nar_hash="sha256:abc", signatures=("test-key:signature",)):
    sig = "".join(f"Sig: {value}\n" for value in signatures)
    return (f"StorePath: {path}\nNarHash: {nar_hash}\n"
            f"URL: nar/abc.nar.zst\n{sig}").encode()


class PublishCacheTest(unittest.TestCase):
    def test_signs_streamed_path_style_requests_with_or_without_trailing_slash(self):
        instant = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        for suffix in ("", "/"):
            with (
                self.subTest(suffix=suffix),
                mock.patch.object(publish, "datetime") as clock,
                mock.patch.object(publish, "request_http", return_value=(200, {}, b"")) as http,
            ):
                clock.now.return_value = instant
                client = publish.R2("https://s3.example.test/cache" + suffix, "access", "secret")
                body = io.BytesIO(b"sample")
                client.request("PUT", "nar/a b.nar.zst", body, {"If-None-Match": "*"})
                method, url, headers, stream = http.call_args.args
                self.assertEqual(method, "PUT")
                self.assertEqual(url, "https://s3.example.test/cache/nar/a%20b.nar.zst")
                self.assertEqual(headers["content-length"], "6")
                self.assertEqual(headers["x-amz-content-sha256"], hashlib.sha256(b"sample").hexdigest())
                self.assertEqual(
                    headers["authorization"],
                    "AWS4-HMAC-SHA256 Credential=access/20260102/auto/s3/aws4_request, "
                    "SignedHeaders=content-length;host;if-none-match;x-amz-content-sha256;x-amz-date, "
                    "Signature=d3d3f8a92143246fa50119df5097c8a0c8f6bcb5c8ff7e511e8cc07d5053cd58",
                )
                self.assertEqual(stream.read(), b"sample")

    def test_filters_upstream_closure_and_falls_back_to_get(self):
        def response(method, url, **kwargs):
            if url.endswith(FIRST_KEY):
                return (405 if method == "HEAD" else 200), {}, b""
            return 404, {}, b""

        with mock.patch.object(publish, "request_http", side_effect=response) as http:
            self.assertEqual(publish.uncached([SECOND, FIRST]), [SECOND])
        self.assertIn(
            mock.call("GET", f"{publish.gate.CACHE}/{FIRST_KEY}", read_body=False),
            http.call_args_list,
        )
        with mock.patch.object(publish, "request_http", return_value=(503, {}, b"")):
            with self.assertRaisesRegex(ValueError, "HTTP 503"):
                publish.uncached([FIRST])

    def test_nar_skips_identical_content_and_rejects_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "example.nar.zst"
            file.write_bytes(b"nar content")
            client = mock.Mock()
            digest = hashlib.md5(file.read_bytes(), usedforsecurity=False).hexdigest()
            client.request.return_value = 200, {"ETag": f'"{digest}"'}, b""
            publish.upload_nar(client, "nar/abc.nar.zst", file)
            client.put.assert_not_called()
            client.request.return_value = 200, {"ETag": '"different"'}, b""
            with self.assertRaisesRegex(ValueError, "conflicting NAR content"):
                publish.upload_nar(client, "nar/abc.nar.zst", file)
            client.put.assert_not_called()
            client.request.return_value = 404, {}, b""
            publish.upload_nar(client, "nar/abc.nar.zst", file)
            client.put.assert_called_once_with("nar/abc.nar.zst", file, "application/x-nix-nar",
                                               ("If-None-Match", "*"))

    def test_narinfo_checks_identity_and_updates_missing_signature(self):
        client = mock.Mock()
        file = Path("example.narinfo")
        expected = publish.narinfo(info())
        client.request.return_value = 200, {}, info()
        publish.upload_narinfo(client, FIRST_KEY, file, expected, "test-key")
        client.put.assert_not_called()
        for existing, field in ((info(SECOND), "StorePath"), (info(nar_hash="sha256:other"), "NarHash")):
            client.request.return_value = 200, {}, existing
            with self.assertRaisesRegex(ValueError, f"conflicting {field}"):
                publish.upload_narinfo(client, FIRST_KEY, file, expected, "test-key")
        client.put.assert_not_called()
        client.request.return_value = 200, {"ETag": '"original"'}, info(signatures=("other:key",))
        publish.upload_narinfo(client, FIRST_KEY, file, expected, "test-key")
        client.put.assert_called_once_with(FIRST_KEY, file, "text/x-nix-narinfo", ("If-Match", '"original"'))

    def test_upload_orders_objects_and_verifies_each_published_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            (stage / "nar").mkdir()
            (stage / "nar/abc.nar.zst").write_bytes(b"nar")
            (stage / FIRST_KEY).write_bytes(info())
            (stage / SECOND_KEY).write_bytes(info(SECOND))
            (stage / "nix-cache-info").write_bytes(publish.CACHE_INFO)
            r2 = mock.Mock()
            r2.request.return_value = 404, {}, b""
            with mock.patch.object(publish, "request_http", side_effect=[
                (200, {}, publish.CACHE_INFO), (200, {}, info()),
            ]) as http:
                publish.upload_cache(stage, [FIRST], r2, "https://public.example.test", "test-key")
            self.assertEqual([call.args[0] for call in r2.put.call_args_list],
                             ["nar/abc.nar.zst", FIRST_KEY, "nix-cache-info"])
            self.assertEqual(r2.put.call_args.args[-1], "text/x-nix-cache-info")
            self.assertEqual(http.call_args_list, [
                mock.call("GET", "https://public.example.test/nix-cache-info"),
                mock.call("GET", f"https://public.example.test/{FIRST_KEY}"),
            ])

    def test_public_metadata_must_match_and_carry_our_signature(self):
        expected = {FIRST_KEY: publish.narinfo(info())}
        for status, data, reason in (
            (404, b"", "HTTP 404"),
            (200, info(SECOND), "StorePath"),
            (200, info(nar_hash="sha256:other"), "NarHash"),
            (200, info(signatures=("test-key-other:signature",)), "missing the test-key signature"),
        ):
            with self.subTest(reason=reason), mock.patch.object(
                publish, "request_http", side_effect=[(200, {}, publish.CACHE_INFO), (status, {}, data)]
            ):
                with self.assertRaisesRegex(ValueError, reason):
                    publish.verify_public("https://public.example.test", expected, "test-key")
        with mock.patch.object(publish, "request_http", return_value=(200, {}, b"wrong")):
            with self.assertRaisesRegex(ValueError, "nix-cache-info"):
                publish.verify_public("https://public.example.test", expected, "test-key")

    def test_selects_public_versions_by_explicit_package_diff_or_all(self):
        version1 = "packages/he/hello/versions/1.star"
        version2 = "packages/he/hello/versions/2.star"
        metadata = "packages/he/hello/package.star"
        patch = "packages/he/hello/patches/fix.patch"
        records = {
            metadata: sample_metadata(recipe="recipes/custom.nix"),
            version1: sample_record("1") | {"patches": [{"file": "fix.patch"}]},
            version2: sample_record("2"),
            "packages/pr/private/package.star": sample_metadata("private", visibility="private"),
            "packages/pr/private/versions/1.star": sample_record("1"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path, text in ((version1, 'load("//lib/release.star", "source")\n'),
                               (version2, "RECORD = {}\n")):
                f = root / path
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
            self.assertEqual(set(publish.select_records(records)), {version1, version2})
            self.assertEqual(set(publish.select_records(records, ["hello", "private"], [])),
                             {version1, version2})
            self.assertEqual(publish.select_records(records, [], None), {})
            for changed, selected in ((metadata, {version1, version2}),
                                      ("recipes/custom.nix", {version1, version2}),
                                      ("lib/release.star", {version1, version2}),
                                      (patch, {version1}),
                                      (version2, {version2}),
                                      ("README.md", set())):
                with self.subTest(changed=changed):
                    self.assertEqual(set(publish.select_records(
                        records, changes=[{"path": changed}], roots=(root,)
                    )), selected)

    def test_nonredistributable_record_stops_before_build_or_upload(self):
        version = "packages/he/hello/versions/1.star"
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(publish, "registry", return_value=(
                Path(tmp), {version: (sample_record("1"), sample_metadata())}
            )),
            mock.patch.object(publish.gate, "evaluate", return_value={"redistributable": False}),
            mock.patch.object(publish.gate, "nix") as nix,
            mock.patch.object(publish, "upload_cache") as upload,
        ):
            self.assertFalse(publish.build({}, Path(tmp)))
            nix.assert_not_called()
            upload.assert_not_called()

    def test_refuses_to_materialize_commit_outside_master(self):
        request = publish.payload('{"repo":"example/registry","sha":"' + "a" * 40 + '"}')
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(publish.gate, "command"),
            mock.patch.object(publish.gate, "git", side_effect=[None, subprocess.CalledProcessError(1, "git")]) as git,
            mock.patch.object(publish.gate, "materialize") as materialize,
        ):
            work = Path(tmp)
            with self.assertRaises(subprocess.CalledProcessError):
                publish.registry(request, work)
            git.assert_called_with(
                "merge-base",
                "--is-ancestor",
                "--end-of-options",
                request["sha"],
                "refs/heads/master",
                objects=work / "objects.git",
            )
            materialize.assert_not_called()

    def test_supports_optional_branch_and_rejects_invalid_refs_and_git_oids(self):
        custom = publish.payload('{"repo":"example/registry","branch":"main","sha":"' + "a" * 40 + '"}')
        self.assertEqual(custom["branch"], "main")
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(publish.gate, "command"),
            mock.patch.object(publish.gate, "git", side_effect=[None, None]) as git,
            mock.patch.object(publish.gate, "tree", return_value={}),
            mock.patch.object(publish.gate, "materialize"),
            mock.patch.object(publish.gate, "check_tree", return_value=(0, {})),
        ):
            work = Path(tmp)
            publish.registry(custom, work)
            self.assertEqual(
                git.call_args_list[0],
                mock.call("fetch", "--no-tags", "https://github.com/example/registry.git",
                          "+refs/heads/main:refs/heads/main", "a" * 40, objects=work / "objects.git"),
            )
            self.assertEqual(
                git.call_args_list[1],
                mock.call("merge-base", "--is-ancestor", "--end-of-options", "a" * 40,
                          "refs/heads/main", objects=work / "objects.git"),
            )
        for bad_branch in ("", "-option", "--upload-pack=evil", "a..b", "a//b", "foo.lock", ".hidden", "main/"):
            raw = '{"repo":"example/registry","branch":' + __import__("json").dumps(bad_branch) + ',"sha":"' + "a" * 40 + '"}'
            with self.assertRaisesRegex(ValueError, "valid Git branch"):
                publish.payload(raw)
        for bad_oid in ("--help", "-n", "not-a-sha"):
            with self.assertRaisesRegex(ValueError, "Expected a full Git"):
                publish.gate.object_bytes(bad_oid, Path("/tmp/unused"))
            with self.assertRaisesRegex(ValueError, "Expected a full Git"):
                publish.gate.tree(bad_oid, Path("/tmp/unused"))

    def test_http_body_limit_and_no_body_fallback(self):
        class FakeResponse:
            status = 200
            headers = {}

            def __init__(self, body: bytes):
                self._stream = io.BytesIO(body)
                self.read_calls = 0

            def read(self, amt=None):
                self.read_calls += 1
                return self._stream.read(amt)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        unread = FakeResponse(b"large-ignored-payload")
        with mock.patch.object(publish.HTTP, "open", return_value=unread):
            status, _, data = publish.request_http("GET", "https://cache.example.test/x", read_body=False)
            self.assertEqual((status, data, unread.read_calls), (200, b"", 0))
        with mock.patch.object(publish.HTTP, "open", return_value=FakeResponse(b"x" * 17)):
            with self.assertRaisesRegex(ValueError, "exceeds 16 bytes"):
                publish.request_http("GET", "https://cache.example.test/x", max_bytes=16)
        with mock.patch.object(publish.HTTP, "open", return_value=FakeResponse(b"x" * 16)):
            status, _, data = publish.request_http("GET", "https://cache.example.test/x", max_bytes=16)
            self.assertEqual((status, len(data)), (200, 16))

    def test_multipart_etag_and_validation_and_key_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "example.nar.zst"
            file.write_bytes(b"nar content")
            client = mock.Mock()
            mp_etag = f'"{("a" * 32)}-2"'
            client.request.return_value = 200, {"ETag": mp_etag, "Content-Length": str(len(b"nar content"))}, b""
            publish.upload_nar(client, "nar/abc.nar.zst", file)
            client.put.assert_not_called()
            client.request.return_value = 200, {"ETag": mp_etag, "Content-Length": "999"}, b""
            with self.assertRaisesRegex(ValueError, "conflicting multipart NAR size"):
                publish.upload_nar(client, "nar/abc.nar.zst", file)
            client.request.return_value = 200, {"ETag": mp_etag}, b""
            with self.assertRaisesRegex(ValueError, "missing Content-Length"):
                publish.upload_nar(client, "nar/abc.nar.zst", file)

        for bad_url in ("http://c.test", "https://u:p@c.test", "https://c.test?q=1", "https://c.test#f", "https:///nohost"):
            with self.assertRaisesRegex(ValueError, "HTTPS cache URL"):
                publish.https_url(bad_url)
        for bad_ep in ("https://s3.example.test/UPPER", "https://s3.example.test/a/b"):
            with self.assertRaisesRegex(ValueError, "optional bucket path"):
                publish.R2(bad_ep, "access", "secret")
        with self.assertRaisesRegex(ValueError, "Missing R2 credentials"):
            publish.R2("https://s3.example.test/cache", "", "secret")
        for bad_key in ("no-colon", ":abc=", "bad name:abc=", "good:not_base64!"):
            with self.assertRaisesRegex(ValueError, "standard Nix cache key"):
                publish.key_name(bad_key)

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(publish, "staged_paths", side_effect=AssertionError("stage read")),
            mock.patch.dict(os.environ, {"VUG_CACHE_SIGNING_KEY": "key-a:AAAA=", "VUG_CACHE_PUBLIC_KEY": "key-b:BBBB="}),
        ):
            with self.assertRaisesRegex(ValueError, "do not match"):
                publish.upload(Path(tmp))

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            seen = []

            def failing_nix(*args, **kwargs):
                if args[:2] == ("store", "sign"):
                    seen.append(Path(args[args.index("--key-file") + 1]))
                    self.assertTrue(seen[0].is_file())
                    raise subprocess.CalledProcessError(1, "nix store sign")
                return ""

            with mock.patch.object(publish.gate, "nix", side_effect=failing_nix):
                with self.assertRaises(subprocess.CalledProcessError):
                    publish.sign_cache([FIRST], work / "cache", "cache-1:SECRET=", work)
            self.assertEqual(len(seen), 1)
            self.assertFalse(seen[0].exists())
            self.assertEqual(list(work.iterdir()), [])

    def test_build_stages_unsigned_objects_without_credentials(self):
        version = "packages/he/hello/versions/1.star"
        derivation = "/nix/store/" + "c" * 32 + "-hello.drv"

        def copy(command, *args):
            self.assertEqual(command, "copy")
            closure = Path(args[1].removeprefix("file://").partition("?")[0])
            (closure / "nar").mkdir(parents=True)
            (closure / "nar/abc.nar.zst").write_bytes(b"nar")
            (closure / FIRST_KEY).write_bytes(info(signatures=()))
            (closure / SECOND_KEY).write_bytes(info(SECOND, signatures=()))

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(publish, "registry", return_value=(
                Path(tmp), {version: (sample_record("1"), sample_metadata())})),
            mock.patch.object(publish.gate, "resolve", return_value=({"out": FIRST}, derivation, {})),
            mock.patch.object(publish.gate, "path_info", return_value={FIRST: {}, SECOND: {}}),
            mock.patch.object(publish, "uncached", return_value=[FIRST]),
            mock.patch.object(publish.gate, "nix", side_effect=copy),
            mock.patch.dict(os.environ, {}, clear=True),
        ):
            stage = Path(tmp) / "stage"
            self.assertTrue(publish.build({}, Path(tmp), stage))
            self.assertEqual({file.name for file in stage.rglob("*") if file.is_file()},
                             {FIRST_KEY, "abc.nar.zst"})
            self.assertEqual(publish.staged_paths(stage), [FIRST])

    def test_rejects_untrusted_stage_contents(self):
        def stage_with(root, narinfo=info(signatures=()), key=FIRST_KEY):
            (root / "nar").mkdir()
            (root / "nar/abc.nar.zst").write_bytes(b"nar")
            (root / key).write_bytes(narinfo)

        for name, change, reason in (
            ("signed", lambda root: stage_with(root, info()), "already signed"),
            ("renamed", lambda root: stage_with(root, key=SECOND_KEY), "Invalid staged narinfo"),
            ("escaping", lambda root: stage_with(root, info(signatures=()).replace(
                b"nar/abc.nar.zst", b"../secret")), "Invalid staged narinfo"),
            ("empty", lambda root: None, "does not match"),
            ("extra", lambda root: (stage_with(root), (root / "nar/extra").write_bytes(b"x")),
             "does not match"),
            ("symlink", lambda root: (stage_with(root), (root / "nar/abc.nar.zst").unlink(),
                                      (root / "nar/abc.nar.zst").symlink_to("/etc/hostname")),
             "Invalid staged file"),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                change(Path(tmp))
                with self.assertRaisesRegex(ValueError, reason):
                    publish.staged_paths(Path(tmp))

    @unittest.skipUnless(shutil.which("nix"), "needs nix")
    def test_nix_verifies_and_signs_a_staged_cache(self):
        def nix(*args):
            return subprocess.run(["nix", "--extra-experimental-features", "nix-command", *args],
                                  capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "hello").write_text("hello\n")
            added = nix("store", "add", str(work / "hello"))
            if added.returncode:
                self.skipTest("needs a writable Nix store")
            path = added.stdout.strip()
            key = nix("key", "generate-secret", "--key-name", "test-key").stdout
            stage = work / "stage"
            publish.export_cache([path], stage, work)
            paths = publish.staged_paths(stage)
            self.assertEqual(paths, [path])
            publish.sign_cache(paths, stage, key, work)
            signed = publish.staged_info(stage, publish.narinfo_key(path))
            self.assertTrue(publish.signed_by(signed, "test-key"))

            other = work / "other"
            publish.export_cache([path], other, work / "again")
            file = other / publish.narinfo_key(path)
            wrong = publish.gate.nix("hash", "convert", "--hash-algo", "sha256", "--to", "nix32", "0" * 64)
            file.write_text("".join(
                f"NarHash: sha256:{wrong.strip()}\n" if line.startswith("NarHash: ") else line
                for line in file.read_text().splitlines(keepends=True)
            ))
            with self.assertRaises(subprocess.CalledProcessError):
                publish.sign_cache([path], other, key, work)
            self.assertFalse(publish.staged_info(other, file.name).get("Sig"))
