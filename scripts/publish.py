"""Publish signed exception overlay paths as a standard Nix binary cache.

`build` evaluates and builds a registry commit and stages an unsigned cache. `upload` signs and
uploads that stage and evaluates no Nix expression, so only it needs the cache credentials.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import gate_inspect as gate

STAGE = gate.TEMP / "cache"
CACHE_INFO = b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 41\n"
NAR_KEY = re.compile(r"nar/[a-z0-9]+\.nar\.zst")
BRANCH_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}")
MULTIPART_ETAG = re.compile(r"[0-9a-f]{32}-[1-9][0-9]*")


def valid_branch(name):
    return (
        isinstance(name, str)
        and bool(BRANCH_NAME.fullmatch(name))
        and not name.endswith(("/", "."))
        and ".." not in name
        and "//" not in name
        and "@{" not in name
        and not any(part.startswith(".") or part.endswith(".lock") for part in name.split("/"))
    )


def payload(raw):
    request = json.loads(raw)
    if not isinstance(request, dict):
        raise ValueError("Expected a publish object")
    repo, sha = request.get("repo"), request.get("sha")
    if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Expected a GitHub repository")
    if not isinstance(sha, str) or not gate.HEX.fullmatch(sha):
        raise ValueError("Expected a full commit SHA")
    if "base_sha" in request:
        base = request["base_sha"]
        if not isinstance(base, str) or not gate.HEX.fullmatch(base):
            raise ValueError("Expected a full base commit SHA")
    if "pr" in request and (type(request["pr"]) is not int or request["pr"] < 1):
        raise ValueError("Expected a positive pull request number")
    if "branch" in request and not valid_branch(request["branch"]):
        raise ValueError("Expected a valid Git branch name")
    if "packages" in request:
        packages = request["packages"]
        if not isinstance(packages, list) or not all(
            isinstance(name, str) and gate.PACKAGE.fullmatch(name) for name in packages
        ):
            raise ValueError("Expected a list of package names")
    return request


def registry(request, work):
    objects = work / "objects.git"
    sha, base = request["sha"], request.get("base_sha")
    branch = request.get("branch", "master")
    if not valid_branch(branch):
        raise ValueError("Expected a valid Git branch name")
    ref = f"refs/heads/{branch}"
    gate.command("git", "init", "--bare", objects, stdout=subprocess.DEVNULL)
    gate.git("fetch", "--no-tags", f"https://github.com/{request['repo']}.git",
             f"+{ref}:{ref}", sha, *([base] if base else []), objects=objects)
    gate.git("merge-base", "--is-ancestor", "--end-of-options", sha, ref, objects=objects)
    entries = gate.tree(sha, objects)
    root = work / "candidate"
    gate.materialize(entries, root, objects)
    status, records = gate.check_tree(root)
    if status:
        raise ValueError("The published registry tree does not evaluate")

    changed, base_root = None, None
    if base and "packages" not in request:
        before = gate.tree(base, objects)
        base_root = work / "base"
        gate.materialize(before, base_root, objects)
        changed = [
            {"path": path}
            for path in sorted(before.keys() | entries.keys())
            if before.get(path) != entries.get(path)
        ]
    return root, select_records(records, request.get("packages"), changed, (root, base_root))


def select_records(records, packages=None, changes=None, roots=()):
    names = set(packages) if packages is not None else None
    changed = {change["path"] for change in changes or ()}
    all_versions = set()
    if names is None and changes is not None:
        all_versions = gate.recipe_users(changes, records, {})
        all_versions |= gate.lib_importers(changes, roots)
        all_versions |= {
            gate.package_of(path) for path in changed if path.endswith("/package.star")
        }

    selected = {}
    for path, record in sorted(records.items()):
        match = gate.VERSION_RECORD.fullmatch(path)
        if not match:
            continue
        metadata = records[gate.package_record_path(path)]
        if metadata["visibility"] != "public":
            continue
        if names is not None:
            if match[1] not in names:
                continue
        elif changes is not None and match[1] not in all_versions and path not in changed:
            patch_dir = Path(path).parent.parent / "patches"
            if not any((patch_dir / patch["file"]).as_posix() in changed
                       for patch in record.get("patches", [])):
                continue
        selected[path] = (record, metadata)
    return selected


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(NoRedirect())


def request_http(method, url, headers=None, data=None, *, max_bytes=1_048_576, read_body=True):
    merged = {"User-Agent": "vug-gate-publish/1.0", **(headers or {})}
    request = Request(url, data=data, headers=merged, method=method)
    try:
        with HTTP.open(request, timeout=60) as response:
            if method != "GET" or not read_body:
                return response.status, response.headers, b""
            chunk = response.read(max_bytes + 1)
            if len(chunk) > max_bytes:
                raise ValueError(f"HTTP response from {url} exceeds {max_bytes} bytes")
            return response.status, response.headers, chunk
    except HTTPError as error:
        with error:
            return error.code, error.headers, b""


def narinfo_key(path):
    if not gate.STORE_PATH.fullmatch(path):
        raise ValueError(f"Invalid Nix store path: {path}")
    return f"{Path(path).name[:32]}.narinfo"


def uncached(paths):
    def absent(path):
        url = f"{gate.CACHE}/{narinfo_key(path)}"
        status, _, _ = request_http("HEAD", url)
        if status in (403, 405):
            status, _, _ = request_http("GET", url, read_body=False)
        if status not in (200, 404):
            raise ValueError(f"Upstream cache returned HTTP {status} for {narinfo_key(path)}")
        return status == 404

    paths = sorted(paths)
    with ThreadPoolExecutor(max_workers=8) as executor:
        return [path for path, missing in zip(paths, executor.map(absent, paths)) if missing]


def sign_headers(method, host, uri, headers, payload_hash, access_key, secret_key, now):
    timestamp = now.strftime("%Y%m%dT%H%M%SZ")
    day = timestamp[:8]
    headers = {name.lower(): " ".join(value.split()) for name, value in headers.items()}
    headers.update(host=host, **{"x-amz-date": timestamp, "x-amz-content-sha256": payload_hash})
    names = ";".join(sorted(headers))
    fields = "".join(f"{name}:{headers[name]}\n" for name in sorted(headers))
    canonical = "\n".join((method, uri, "", fields, names, payload_hash))
    scope = f"{day}/auto/s3/aws4_request"
    to_sign = "\n".join(("AWS4-HMAC-SHA256", timestamp, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()))
    key = ("AWS4" + secret_key).encode()
    for component in (day, "auto", "s3", "aws4_request"):
        key = hmac.digest(key, component.encode(), "sha256")
    signature = hmac.digest(key, to_sign.encode(), "sha256").hex()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={names}, Signature={signature}"
    )
    return headers


def https_url(url):
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.query or parts.fragment):
        raise ValueError("Expected an HTTPS cache URL without credentials, query or fragment")
    return parts


class R2:
    def __init__(self, endpoint, access_key, secret_key):
        parts = https_url(endpoint)
        self.host = parts.netloc
        bucket = unquote(parts.path.strip("/"))
        if bucket and not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", bucket):
            raise ValueError("Expected an R2 endpoint with an optional bucket path")
        self.prefix = f"/{bucket}" if bucket else ""
        if not access_key or not secret_key:
            raise ValueError("Missing R2 credentials")
        self.access_key = access_key
        self.secret_key = secret_key

    def request(self, method, key, body=None, headers=None):
        headers = dict(headers or {})
        uri = f"{self.prefix}/{quote(key, safe='/')}"
        if body is None:
            digest = hashlib.sha256(b"").hexdigest()
        else:
            digest = hashlib.file_digest(body, "sha256").hexdigest()
            headers["Content-Length"] = str(body.seek(0, os.SEEK_END))
            body.seek(0)
        signed = sign_headers(method, self.host, uri, headers, digest, self.access_key,
                              self.secret_key, datetime.now(timezone.utc))
        return request_http(method, f"https://{self.host}{uri}", signed, body)

    def put(self, key, file, content_type, condition=None):
        headers = {"Content-Type": content_type}
        if condition:
            name, value = condition
            headers[name] = value
        with file.open("rb") as body:
            status, _, _ = self.request("PUT", key, body, headers)
        if status != 200:
            raise ValueError(f"R2 PUT {key} returned HTTP {status}")


def narinfo(data):
    fields = {}
    for line in data.decode().splitlines():
        name, sep, value = line.partition(": ")
        if not sep or (name in fields and name != "Sig"):
            raise ValueError("Malformed narinfo")
        if name == "Sig":
            fields.setdefault(name, []).append(value)
        else:
            fields[name] = value
    return fields


def signed_by(info, key_name):
    return any(sig.startswith(f"{key_name}:") for sig in info.get("Sig", []))


def compare_narinfo(actual, expected, key):
    for name in ("StorePath", "NarHash"):
        if actual.get(name) != expected[name]:
            raise ValueError(f"{key}: conflicting {name}")


def upload_nar(r2, key, file):
    status, headers, _ = r2.request("HEAD", key)
    if status == 200:
        etag = headers.get("ETag", "").strip('"')
        if MULTIPART_ETAG.fullmatch(etag):
            remote_length = headers.get("Content-Length")
            if remote_length is None:
                raise ValueError(f"{key}: multipart NAR object on R2 is missing Content-Length")
            if remote_length != str(file.stat().st_size):
                raise ValueError(f"{key}: conflicting multipart NAR size on R2")
            return
        with file.open("rb") as body:
            local_md5 = hashlib.file_digest(body, lambda: hashlib.md5(usedforsecurity=False))
        if etag != local_md5.hexdigest():
            raise ValueError(f"{key}: conflicting NAR content on R2")
    elif status == 404:
        r2.put(key, file, "application/x-nix-nar", ("If-None-Match", "*"))
    else:
        raise ValueError(f"R2 HEAD {key} returned HTTP {status}")


def upload_narinfo(r2, key, file, info, key_name):
    status, headers, data = r2.request("GET", key)
    if status == 200:
        existing = narinfo(data)
        compare_narinfo(existing, info, key)
        if signed_by(existing, key_name):
            return
        if not headers.get("ETag"):
            raise ValueError(f"{key}: missing R2 ETag")
        condition = ("If-Match", headers["ETag"])
    elif status == 404:
        condition = ("If-None-Match", "*")
    else:
        raise ValueError(f"R2 GET {key} returned HTTP {status}")
    r2.put(key, file, "text/x-nix-narinfo", condition)


def verify_public(public_url, infos, key_name):
    status, _, data = request_http("GET", f"{public_url}/nix-cache-info")
    if status != 200 or set(data.splitlines()) != set(CACHE_INFO.splitlines()):
        raise ValueError(f"Public nix-cache-info does not match (HTTP {status})")
    for key, expected in infos.items():
        status, _, data = request_http("GET", f"{public_url}/{key}")
        if status != 200:
            raise ValueError(f"Public {key} returned HTTP {status}")
        actual = narinfo(data)
        compare_narinfo(actual, expected, key)
        if not signed_by(actual, key_name):
            raise ValueError(f"Public {key} is missing the {key_name} signature")


def export_cache(paths, stage, work):
    """Stage the unsigned cache objects of the selected paths."""
    # nix copy exports the entire closure. Stage just the selected paths' objects.
    closure = work / "closure"
    gate.nix("copy", "--to", f"{closure.as_uri()}?compression=zstd", *paths)
    (stage / "nar").mkdir(parents=True)
    for path in paths:
        key = narinfo_key(path)
        info = staged_info(closure, key)
        shutil.copyfile(closure / key, stage / key)
        shutil.copyfile(closure / info["URL"], stage / info["URL"])


def staged_info(stage, key):
    file = stage / key
    if file.is_symlink() or not file.is_file():
        raise ValueError(f"Invalid staged file {key}")
    info = narinfo(file.read_bytes())
    nar = info.get("URL", "")
    if (narinfo_key(info.get("StorePath", "")) != key or not info.get("NarHash")
            or not NAR_KEY.fullmatch(nar)):
        raise ValueError(f"Invalid staged narinfo {key}")
    if (stage / nar).is_symlink() or not (stage / nar).is_file():
        raise ValueError(f"Invalid staged file {nar}")
    return info


def staged_paths(stage):
    """The store paths of a stage, which must not carry signatures or unreferenced files."""
    paths, expected = [], set()
    for file in sorted(stage.glob("*.narinfo")):
        info = staged_info(stage, file.name)
        if info.get("Sig"):
            raise ValueError(f"The staged narinfo {file.name} is already signed")
        paths.append(info["StorePath"])
        expected |= {file.name, info["URL"]}
    actual = {file.relative_to(stage).as_posix() for file in stage.rglob("*")} - {"nar"}
    if not paths or actual != expected:
        raise ValueError("The staged cache does not match its narinfo files")
    return paths


def sign_cache(paths, stage, key, work):
    """Verify the staged NAR hashes, then sign the staged narinfo files."""
    store = f"{stage.as_uri()}?compression=zstd"
    gate.nix("store", "verify", "--store", store, "--no-trust", *paths)
    with tempfile.NamedTemporaryFile(mode="w", dir=work) as key_file:
        key_file.write(key + "\n")
        key_file.flush()
        gate.nix("store", "sign", "--store", store, "--key-file", key_file.name, *paths)
    (stage / "nix-cache-info").write_bytes(CACHE_INFO)


def upload_cache(stage, paths, r2, public_url, key_name):
    infos, nars = {}, set()
    for path in paths:
        key = narinfo_key(path)
        info = staged_info(stage, key)
        if info["StorePath"] != path or not signed_by(info, key_name):
            raise ValueError(f"Invalid signed local narinfo for {path}")
        infos[key] = info
        nars.add(info["URL"])
    for key in sorted(nars):
        upload_nar(r2, key, stage / key)
    for key, info in infos.items():
        upload_narinfo(r2, key, stage / key, info, key_name)
    r2.put("nix-cache-info", stage / "nix-cache-info", "text/x-nix-cache-info")
    verify_public(public_url, infos, key_name)


def key_name(key):
    name, sep, value = key.partition(":")
    if not sep or not re.fullmatch(r"[A-Za-z0-9._-]+", name) or not re.fullmatch(r"[A-Za-z0-9+/]+=*", value):
        raise ValueError("Expected a standard Nix cache key")
    return name


def build(request, work, stage=STAGE):
    """Build the selected overlays and stage their unsigned cache objects. Returns whether any exist."""
    root, selected = registry(request, work)
    if not selected:
        print("No public overlay versions to publish.")
        return False
    staging = work / "verified-inputs"
    builds = {path: gate.plan_record(path, value, metadata, root, staging)
              for path, (value, metadata) in selected.items()}
    gate.verify_staged_inputs(staging)
    outputs = set()
    for path, planned in builds.items():
        result = gate.resolve(planned, staging=staging, publish=True)
        if result is None:
            print(f"Skipping {path}: derivation is not redistributable.")
            continue
        outputs.update(result[0].values())
    paths = uncached(gate.path_info(sorted(outputs), recursive=True)) if outputs else []
    if not paths:
        print("No redistributable store paths outside cache.nixos.org to publish.")
        return False
    export_cache(paths, stage, work)
    print(f"Staged {len(paths)} unsigned store paths.")
    return True


def upload(work, stage=STAGE):
    """Sign the staged cache objects and upload them to R2."""
    signing_key = os.environ["VUG_CACHE_SIGNING_KEY"]
    name = key_name(os.environ["VUG_CACHE_PUBLIC_KEY"])
    if key_name(signing_key) != name:
        raise ValueError("The Nix signing and public key names do not match")
    public_url = https_url(os.environ["VUG_CACHE_PUBLIC_URL"]).geturl().rstrip("/")
    r2 = R2(os.environ["VUG_CACHE_S3_ENDPOINT"], os.environ["VUG_CACHE_S3_ACCESS_KEY_ID"],
            os.environ["VUG_CACHE_S3_SECRET_ACCESS_KEY"])
    paths = uncached(staged_paths(stage))
    if not paths:
        print("cache.nixos.org already serves every staged store path.")
        return
    sign_cache(paths, stage, signing_key, work)
    upload_cache(stage, paths, r2, public_url, name)
    print(f"Published and verified {len(paths)} signed store paths.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build, sign and upload the vug Nix binary cache.")
    parser.add_argument("operation", choices=("build", "upload"), help="Publishing stage to execute")
    operation = parser.parse_args(argv).operation
    try:
        with tempfile.TemporaryDirectory(prefix="vug-publish-", dir=gate.TEMP) as work:
            if operation == "build":
                gate.emit(publish=build(payload(os.environ["PUBLISH"]), Path(work)))
            else:
                upload(Path(work))
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        detail = (getattr(error, "stderr", None) or "").strip()
        print(f"Cache publishing failed: {error}" + (f": {detail}" if detail else ""), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
