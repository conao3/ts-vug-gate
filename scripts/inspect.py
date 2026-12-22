import os
import sys

if (
    __name__ == "__main__"
    and sys.path
    and os.path.abspath(sys.path[0]) == os.path.dirname(os.path.abspath(__file__))
):
    sys.path.pop(0)

import argparse
import ast
import base64
import hashlib
import json
import mmap
from pathlib import Path
import posixpath
import re
import struct
import subprocess
import tempfile

TEMP = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
OBJECTS = TEMP / "objects.git"
POLICY = Path("policy/provenance.json")
NIXPKGS = Path("policy/nixpkgs.json")
SRI_SHA256 = re.compile(r"sha256-[A-Za-z0-9+/]{43}=")
REALISE = Path(__file__).resolve().with_name("realise.nix")
SMOKE = Path(__file__).resolve().with_name("smoke.nix")
VUG = TEMP / "vug/bin/vug"
VERIFIED = TEMP / "verified-inputs"
SOURCES = VERIFIED / "sources"
PATCHES = VERIFIED / "patches"
RECIPES = VERIFIED / "recipes"
PLAN = TEMP / "plan.json"
IDENTITY = ("base_sha", "head_sha", "tree_oid", "policy_digest")
HEX = re.compile("[0-9a-f]{40}")
SHA256 = re.compile("[0-9a-f]{64}")
PACKAGE = re.compile("[a-z0-9][a-z0-9+._-]{0,63}")
VERSION_RECORD = re.compile(r"packages/[^/]+/([^/]+)/versions/[^/]+\.star")
RECORD_FILE = re.compile(r"packages/[^/]+/[^/]+/(?:package|versions/[^/]+)\.star")
OUTPUT = re.compile(r"[A-Za-z0-9_+-]+")
RECIPE = re.compile(r"recipes/([a-z0-9][a-z0-9+._-]*\.nix)")
NIX32 = "0123456789abcdfghijklmnpqrsvwxyz"
STORE_PATH = re.compile(rf"/nix/store/[{NIX32}]{{32}}-[A-Za-z0-9+._?=-]+")
CACHE = "https://cache.nixos.org"
CACHE_KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="  # gitleaks:allow
CORE = ["vug"]
LIMIT = 12
PACKAGE_CHECKS = (3, 4, 5, 6, 7, 8)
ISOLATED_CHECKS = (6, 7, 8)
REVIEW_LIMIT = 60_000


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def git(*args, objects=OBJECTS, **kwargs):
    return command("git", "--git-dir", objects, *args, **kwargs).stdout


def object_bytes(oid, objects):
    if not isinstance(oid, str) or not HEX.fullmatch(oid):
        raise ValueError("Expected a full Git object ID")
    return git("cat-file", "--end-of-options", "blob", oid, objects=objects, capture_output=True)


def tree(sha, objects=OBJECTS):
    if not isinstance(sha, str) or not HEX.fullmatch(sha):
        raise ValueError("Expected a full Git commit ID")
    data = git("ls-tree", "-r", "-z", "--end-of-options", sha, objects=objects, capture_output=True)
    entries = {}
    for row in data.split(b"\0")[:-1]:
        header, path = row.split(b"\t", 1)
        mode, _, oid = header.decode("ascii").split()
        entries[path.decode("utf-8")] = (mode, oid)
    return entries


def materialize(entries, destination, objects=OBJECTS):
    destination.mkdir(parents=True, exist_ok=True)
    for path, (mode, oid) in entries.items():
        if not path.startswith(("packages/", "lib/", "recipes/")):
            continue
        if mode not in ("100644", "100755") or not relative(path) or any(
            part.lower() in ("", ".", "..", ".git") for part in path.split("/")
        ):
            raise ValueError("Unsupported Git path or mode")
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(object_bytes(oid, objects))


def check_tree(root):
    result = subprocess.run(
        [VUG, "record", "check-tree", "--root", root, "--evaluated"],
        stdout=subprocess.PIPE,
    )
    if result.returncode != 0:
        return result.returncode, {}
    try:
        report = json.loads(result.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError(f"The {root.name} tree evaluation returned invalid JSON") from error
    if not isinstance(report, dict) or not isinstance(report.get("Records"), dict):
        raise ValueError(f"The {root.name} tree evaluation returned an invalid report: expected a Records object")
    return result.returncode, report["Records"]


def side(path, entry, records):
    if entry is None:
        return None
    mode, _ = entry
    value = {"mode": mode}
    if mode in ("100644", "100755") and RECORD_FILE.fullmatch(path) and path in records:
        value["evaluated"] = records[path]
    return value


def prepare(request):
    repo = request["repo"]
    base, head = (request[k] for k in IDENTITY[:2])
    if not re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", repo):
        raise ValueError("Expected a GitHub repository")
    if not HEX.fullmatch(base) or not HEX.fullmatch(head):
        raise ValueError("Expected full Git commit IDs")
    command("git", "init", "--bare", OBJECTS, stdout=subprocess.DEVNULL)
    git("fetch", "--no-tags", f"https://github.com/{repo}.git", base, head)
    git("merge-base", "--is-ancestor", "--end-of-options", base, head)
    tree_oid = git("rev-parse", f"{head}^{{tree}}", text=True, capture_output=True).strip()
    policy_digest = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    identity = dict(base_sha=base, head_sha=head, tree_oid=tree_oid, policy_digest=policy_digest)
    if request.get("id") and any(request[k] != v for k, v in identity.items()):
        raise ValueError("Candidate identity mismatch")
    before, after = tree(base), tree(head)
    materialize(after, TEMP / "candidate")
    materialize(before, TEMP / "base")
    base_code, base_records = check_tree(TEMP / "base")
    if base_code != 0:
        raise ValueError("The base tree does not evaluate; its dependency edges are unknown")
    code, records = check_tree(TEMP / "candidate")
    changes = [
        dict(
            path=path,
            before=side(path, before.get(path), base_records),
            after=side(path, after.get(path), records),
        )
        for path in sorted(before.keys() | after.keys())
        if before.get(path) != after.get(path)
    ]
    return identity, changes, code, records, base_records


def record(check, target, identity, status):
    return dict(check=check, target=target, identity=identity, status=status)


def vug(*args, request, path):
    path.write_text(json.dumps(request))
    result = command(VUG, "record", *args, "--input", f"file://{path}", capture_output=True)
    return json.loads(result.stdout)


def decide(data):
    return vug("decide-merge", request=data, path=TEMP / "decision-input.json")


def emit(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for key, value in values.items():
            output.write(f"{key}={json.dumps(value, separators=(',', ':'))}\n")


def package_of(path):
    parts = path.split("/")
    if len(parts) >= 4 and parts[0] == "packages" and PACKAGE.fullmatch(parts[2]):
        return parts[2]
    return None


def affected_from_changes(changes):
    return sorted({name for change in changes if (name := package_of(change["path"]))})


def loads(path):
    """Modules named by the Starlark `load` statements of a file, or None when it cannot be parsed."""
    try:
        text = path.read_text()
        tree = ast.parse(text, filename=str(path))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
        return None
    modules = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "load":
            if not node.args or not isinstance(node.args[0], ast.Constant) \
                    or not isinstance(node.args[0].value, str):
                return None
            # Python and Starlark differ on string prefixes and escapes; accept only plain literals.
            literal = ast.get_source_segment(text, node.args[0]) or ""
            if literal[:1] not in ("'", '"') or "\\" in literal:
                return None
            modules.append(node.args[0].value)
    return modules


def relative(value):
    return (not value.startswith("/") and not any(char in value for char in ":\\\0\n\r")
            and all(part not in ("", ".", "..") for part in value.split("/")))


def load_target(importer, target):
    """The file a load names, or None when rust-vug `starlark.rs` `load_path` would reject it."""
    if target.startswith("//lib/"):
        name = target.removeprefix("//lib/")
        if not relative(name) or "/" in name or not name.endswith(".star"):
            return None
        return f"lib/{name}"
    name = target.removeprefix("./")
    if not relative(name) or not name.endswith(".star"):
        return None
    path = posixpath.join(posixpath.dirname(importer), name)
    if importer.startswith("lib/"):
        return path if posixpath.dirname(path) == "lib" else None
    package = "/".join(importer.split("/")[:3])
    return path if path.startswith(package + "/") else None


def lib_importers(changes, roots):
    """Packages whose record files load a changed lib/*.star module, directly or transitively.

    Only files reachable from package and version records are read, so unused .star files are
    ignored; a reachable file that cannot be parsed counts as loading every changed module.
    """
    changed = {
        change["path"]
        for change in changes
        if change["path"].startswith("lib/") and change["path"].endswith(".star")
    }
    importers = set()
    if not changed:
        return importers
    for root in roots:
        cache = {}

        def targets(file_path):
            if file_path not in cache:
                file = root / file_path
                found = loads(file) if file.is_file() else []
                paths = None if found is None else {load_target(file_path, target) for target in found}
                cache[file_path] = None if paths is None or None in paths else paths
            return cache[file_path]

        for file in sorted(root.glob("packages/*/*/**/*.star")):
            start = file.relative_to(root).as_posix()
            if not RECORD_FILE.fullmatch(start):
                continue
            seen, queue = {start}, [start]
            while queue:
                found = targets(queue.pop())
                if found is None or found & changed:
                    importers.add(package_of(start))
                    break
                queue.extend(found - seen)
                seen |= found
    return importers


def build_dependencies(records):
    graph = {}
    for path, value in records.items():
        match = VERSION_RECORD.fullmatch(path)
        if not match or not isinstance(value, dict):
            continue
        dependencies = value.get("dependencies") or {}
        graph.setdefault(match[1], set()).update(dependencies.get("build") or [])
    return graph


def dependency_graph(records, base_records):
    """Build dependencies of candidate packages, keeping edges that exist only in the base tree."""
    graph = build_dependencies(records)
    for package, dependencies in build_dependencies(base_records).items():
        if package in graph:
            graph[package] |= dependencies
    return graph


def reverse_dependencies(graph, names):
    reverse = {}
    for package, dependencies in graph.items():
        for dependency in dependencies:
            reverse.setdefault(dependency, set()).add(package)
    result = {}
    for name in names:
        seen, queue = set(), [name]
        while queue:
            for dependant in reverse.get(queue.pop(), ()):
                if dependant != name and dependant not in seen:
                    seen.add(dependant)
                    queue.append(dependant)
        result[name] = sorted(seen)
    return result


def nixpkgs_hash(rev):
    """The pinned narHash of a trusted nixpkgs revision; any other revision is rejected before Nix runs.

    GitHub serves fork-network commits under NixOS/nixpkgs URLs, so a candidate must not choose
    the nixpkgs source: only revisions pinned with their hash in policy/nixpkgs.json are used.
    """
    data = json.loads(NIXPKGS.read_text())
    revisions = data.get("revisions") if isinstance(data, dict) and data.get("schema_version") == 1 else None
    value = revisions.get(rev) if isinstance(revisions, dict) and isinstance(rev, str) else None
    if not isinstance(rev, str) or not HEX.fullmatch(rev) or not isinstance(value, str) \
            or not SRI_SHA256.fullmatch(value):
        raise ValueError(f"nixpkgs_rev {rev} is not pinned in {NIXPKGS}")
    return value


def package_record_path(version_path):
    return str(Path(version_path).parent.parent / "package.star")


def recipe_users(changes, records, base_records):
    recipes = {change["path"] for change in changes if RECIPE.fullmatch(change["path"])}
    return {
        package_of(path)
        for tree_records in (records, base_records)
        for path, value in tree_records.items()
        if path.endswith("/package.star") and value.get("recipe") in recipes
    }


def plan_record(path, value, metadata, root, staging=VERIFIED):
    recipe = metadata["recipe"]
    attribute, outputs = metadata["nix_attribute"], metadata["outputs"]
    if (
        metadata["nix_system"] != "x86_64-linux"
        or not attribute or not all(isinstance(name, str) and name for name in attribute)
        or not outputs or not all(isinstance(name, str) and OUTPUT.fullmatch(name) for name in outputs)
    ):
        raise ValueError(f"{path}: invalid Nix system, attribute or outputs")
    nixpkgs_hash(value["nixpkgs_rev"])
    source = value["source"]
    url = source["url"]
    if not url.startswith("https://") or source.get("rev") or not SHA256.fullmatch(source["sha256"]):
        raise ValueError(f"{path}: the isolated check fetches only fixed https sources")
    if recipe == "unpack-elf" and outputs != ["out"]:
        raise ValueError(f"{path}: unpack-elf produces only the out output")

    recipe_file, recipe_sha256 = None, None
    if recipe not in ("nix-package", "unpack-elf"):
        match = RECIPE.fullmatch(recipe)
        if not match or ".." in match[1]:
            raise ValueError(f"{path}: unsupported overlay recipe")
        recipe_file = match[1]
        data = (root / recipe).read_bytes()
        recipe_sha256 = hashlib.sha256(data).hexdigest()
        stage_file(staging / "recipes", recipe_file, recipe_sha256, data)

    patches = []
    directory = Path(path).parent.parent / "patches"
    for patch in value.get("patches") or []:
        file, digest = patch["file"], patch["sha256"]
        if not relative(file) or "/" in file or not SHA256.fullmatch(digest):
            raise ValueError(f"{path}: invalid patch")
        data = (root / directory / file).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{path}: patch digest mismatch: {file}")
        stage_file(staging / "patches", file, digest, data)
        patches.append(dict(file=file, sha256=digest))
    version = value["version"]
    if not isinstance(version, str) or not version:
        raise ValueError(f"{path}: overlay records need a version")
    return dict(
        nixpkgs_rev=value["nixpkgs_rev"],
        nix_system=metadata["nix_system"],
        nix_attribute=attribute,
        outputs=outputs,
        recipe=recipe,
        recipe_file=recipe_file,
        recipe_sha256=recipe_sha256,
        visibility=metadata["visibility"],
        reason=metadata["reason"],
        version=version,
        source=dict(url=url, sha256=source["sha256"]),
        patches=patches,
    )


def stage_file(directory, file, digest, data):
    target = directory / digest / file
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def candidate_overlays(records, base_records, reverse, root, recipe_changes=()):
    """Wire changed version data, package metadata and custom recipes into reverse builds."""
    wired = {}
    for name, dependants in reverse.items():
        if not dependants:
            continue
        rows = []
        for path, value in sorted(records.items()):
            match = VERSION_RECORD.fullmatch(path)
            if not match or match[1] != name:
                continue
            package_path = package_record_path(path)
            metadata = records[package_path]
            if (value != base_records.get(path) or metadata != base_records.get(package_path)
                    or name in recipe_changes):
                rows.append(plan_record(path, value, metadata, root) | dict(package=name, record=path))
        for dependant in dependants:
            wired.setdefault(dependant, []).extend(rows)
    return wired


def nix_plan(identity, targets, records, root=None, base_records=None, reverse=None, recipe_changes=()):
    root = root or TEMP / "candidate"
    wired = candidate_overlays(records, base_records or {}, reverse or {}, root, recipe_changes)
    plan = {}
    for name in targets:
        rows = {
            path: plan_record(path, value, records[package_record_path(path)], root)
            for path, value in sorted(records.items())
            if (match := VERSION_RECORD.fullmatch(path)) and match[1] == name
        }
        plan[name] = rows
    VERIFIED.mkdir(parents=True, exist_ok=True)
    (VERIFIED / "manifest.json").write_text(
        json.dumps(dict(identity=identity, targets=targets, records=plan,
                        overlays={name: wired.get(name, []) for name in targets}))
    )
    print(f"Verified plan: {sum(len(rows) for rows in plan.values())} records")
    expected = {}
    for rows in wired.values():
        for row in rows:
            expected.setdefault(row["package"], set()).add(row["record"])
    return {package: sorted(records) for package, records in sorted(expected.items())}


def flatten(value, prefix=""):
    if isinstance(value, dict):
        rows = {}
        for key in sorted(value):
            rows |= flatten(value[key], f"{prefix}.{key}" if prefix else key)
        return rows
    if isinstance(value, list) and value and all(
        isinstance(item, dict) and "file" in item for item in value
    ):
        rows = {}
        seen_files = {}
        for item in value:
            file_key = str(item["file"])
            count = seen_files.get(file_key, 0)
            seen_files[file_key] = count + 1
            label = file_key if count == 0 else f"{file_key}#{count + 1}"
            rows |= flatten({k: v for k, v in item.items() if k != "file"},
                            f"{prefix}[{label}]")
        return rows or {prefix: "[]"}
    if isinstance(value, list):
        return {prefix: ", ".join(json.dumps(item) if not isinstance(item, str) else item
                                  for item in value) or "[]"}
    return {prefix: value if isinstance(value, str) else json.dumps(value)}


def cell(value):
    if value is None:
        return "-"
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if not text:
        return "(empty)"
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def utf16_len(text):
    return len(text.encode("utf-16-le")) // 2


def review(base_records, records, packages, changes):
    paths = {
        path
        for path in base_records.keys() | records.keys()
        if RECORD_FILE.fullmatch(path) and package_of(path) in packages
    } | {change["path"] for change in changes if RECORD_FILE.fullmatch(change["path"])}
    sections = []
    for path in sorted(paths):
        before, after = base_records.get(path), records.get(path)
        if before == after:
            continue
        left, right = flatten(before or {}), flatten(after or {})
        keys = sorted(key for key in left.keys() | right.keys() if left.get(key) != right.get(key))
        state = "added" if before is None else "removed" if after is None else "changed"
        rows = [f"#### `{path}` ({state})", "", "| Field | Base | Candidate |", "| --- | --- | --- |"]
        rows += [f"| {cell(key)} | {cell(left.get(key))} | {cell(right.get(key))} |" for key in keys]
        sections.append("\n".join(rows))
    if not sections:
        return ""
    text = "### Evaluated record changes\n\n" + "\n\n".join(sections)
    if utf16_len(text) > REVIEW_LIMIT:
        suffix = "\n\nThe evaluated difference is truncated."
        budget = REVIEW_LIMIT - utf16_len(suffix)
        kept = []
        used = 0
        for line in text.splitlines():
            extra = utf16_len(line) + (1 if kept else 0)
            if used + extra > budget:
                break
            kept.append(line)
            used += extra
        text = "\n".join(kept).rstrip() + suffix
    return text


def inspect(request):
    identity, changes, code, records, base_records = prepare(request)
    data = dict(schema_version=1, identity=identity, core_packages=CORE,
                changes=changes, required_checks=[], results=[])
    outside = any(not change["path"].startswith("packages/") for change in changes)
    recipe_changes = recipe_users(changes, records, base_records)
    if code != 0:
        changed = sorted(set(affected_from_changes(changes)) | recipe_changes)
        format_targets = changed + (["."] if outside or not changed else [])
        data["required_checks"] = [dict(check=1, target=target) for target in format_targets]
        data["results"] = [record(1, target, identity, "failed") for target in format_targets]
        for row in data["results"]:
            print(f"Check {row['check']} / {row['target']} / {row['status']}")
        (TEMP / "inspection.json").write_text(json.dumps(data))
        PLAN.write_text(json.dumps(dict(impacted=changed, reverse={}, review="")))
        emit(changed=changed, targets=[], repeat=[])
        return
    scope = decide(data)
    SOURCES.mkdir(parents=True, exist_ok=True)
    provenance = vug("verify-provenance", "--root", OBJECTS, "--policy",
                     f"file://{POLICY.resolve()}", "--source-cache-dir", SOURCES,
                     request=dict(schema_version=1, identity=identity),
                     path=TEMP / "provenance-input.json")
    provenance_targets = {row["target"] for row in provenance["Results"]}
    importers = lib_importers(changes, (TEMP / "candidate", TEMP / "base"))
    impacted = sorted(set(scope["AffectedPackages"]) | provenance_targets | importers | recipe_changes)
    format_targets = impacted + (["."] if outside or not impacted else [])
    data["required_checks"] = [
        dict(check=check, target=target)
        for target in impacted
        for check in (PACKAGE_CHECKS if target in provenance_targets
                      or target in scope["AffectedPackages"] else ISOLATED_CHECKS)
    ] + [dict(check=1, target=target) for target in format_targets]
    data["results"] = [record(1, target, identity, "passed") for target in format_targets]
    data["results"].extend(provenance["Results"])
    for row in data["results"]:
        print(f"Check {row['check']} / {row['target']} / {row['status']}")
    print(f"Check 2 / {scope['Scope']}")
    if importers:
        print(f"Shared lib importers: {', '.join(sorted(importers))}")
    reverse = reverse_dependencies(dependency_graph(records, base_records), impacted)
    active = {match[1] for path in records if (match := VERSION_RECORD.fullmatch(path))}
    empty = set(impacted) - active
    plan = sorted((set(impacted).union(*reverse.values()) if reverse else set(impacted)) & active)
    targets, wired = [], {}
    if (
        scope["Scope"] in ("passed", "requires_approval")
        and all(row["status"] in ("passed", "requires_approval") for row in data["results"])
    ):
        if plan and len(plan) <= LIMIT:
            try:
                wired = nix_plan(identity, plan, records, base_records=base_records,
                                 reverse=reverse, recipe_changes=recipe_changes)
                targets = plan
            except (KeyError, TypeError, ValueError, OSError) as error:
                print(f"Isolated checks skipped: {error}")
        elif plan:
            print(f"Isolated checks skipped: {len(plan)} packages exceed the limit of {LIMIT}")
    (TEMP / "inspection.json").write_text(json.dumps(data))
    PLAN.write_text(json.dumps(dict(
        impacted=impacted, reverse=reverse, wired=wired, empty=sorted(empty),
        review=review(base_records, records, set(impacted), changes),
    )))
    emit(changed=impacted, targets=targets, repeat=sorted(set(impacted) & set(targets)))


def nix(*args, builds=False):
    return command(
        "nix", "--extra-experimental-features", "nix-command flakes",
        "--option", "substituters", CACHE,
        "--option", "trusted-public-keys", CACHE_KEY,
        "--option", "require-sigs", "true",
        "--option", "allow-import-from-derivation", "false",
        *(("--option", "sandbox", "true") if builds else ()),
        *args, capture_output=True, text=True,
    ).stdout


def attribute_path(build):
    return ".".join(json.dumps(name) for name in build["nix_attribute"])


def realise_request(build, overlays=(), staging=VERIFIED):
    """Prepare the JSON request for the Nix evaluator."""
    return dict(
        rev=build["nixpkgs_rev"],
        nixpkgs_hash=nixpkgs_hash(build["nixpkgs_rev"]),
        system=build["nix_system"],
        allow_unfree=False,
        permitted_insecure=[],
        overlay_packages=[
            dict(
                attr=row["nix_attribute"],
                version=row["version"],
                recipe=row["recipe"],
                recipe_path=(
                    str(staging / "recipes" / row["recipe_sha256"] / row["recipe_file"])
                    if row.get("recipe_file") else None
                ),
                recipe_sha256=row.get("recipe_sha256"),
                source=row["source"],
                patches=[
                    dict(path=str(staging / "patches" / patch["sha256"] / patch["file"]),
                         sha256=patch["sha256"])
                    for patch in row["patches"]
                ],
            )
            for row in overlays
        ],
        package=dict(attr=build["nix_attribute"], outputs=build["outputs"]),
    )


def evaluate(request):
    # A custom recipe is Nix code. Limit its filesystem and evaluator network access.
    allowed = [REALISE]
    for row in request["overlay_packages"]:
        if row["recipe_path"]:
            allowed.append(row["recipe_path"])
        allowed.extend(patch["path"] for patch in row["patches"])
    search = [arg for path in allowed for arg in ("-I", f"vug-input={path}")]
    url = f"https://github.com/NixOS/nixpkgs/archive/{request['rev']}.tar.gz"
    return json.loads(nix("eval", "--impure", "--json", "--file", REALISE,
                          "--option", "restrict-eval", "true", "--option", "nix-path", "",
                          "--option", "allowed-uris", url, *search,
                          "--argstr", "request", json.dumps(request), "realised"))


def resolve(build, overlays=(), rebuild=False, *, staging=VERIFIED, publish=False):
    """Build the overlay and identify the dependency overlays in its derivation closure."""
    result = evaluate(realise_request(build, [*overlays, build], staging))
    if publish and result["redistributable"] is not True:
        return None
    paths, derivation = result["outputs"], result["drvPath"]
    overlay_drvs = result["overlayDrvPaths"][:len(overlays)]
    for output, path in paths.items():
        if not isinstance(path, str) or not STORE_PATH.fullmatch(path):
            raise ValueError(f"Invalid store path for {attribute_path(build)}.{output}")
    if (not isinstance(derivation, str) or not STORE_PATH.fullmatch(derivation)
            or not derivation.endswith(".drv")):
        raise ValueError(f"Invalid derivation for {attribute_path(build)}")
    wired = {}
    if overlays:
        if len(overlay_drvs) != len(overlays) or not all(
            isinstance(drv, str) and STORE_PATH.fullmatch(drv) and drv.endswith(".drv")
            for drv in overlay_drvs
        ):
            raise ValueError(f"Invalid overlay derivations for {attribute_path(build)}")
        requisites = set(command("nix-store", "--query", "--requisites", derivation,
                                 capture_output=True, text=True).stdout.split())
        wired = {row["record"]: drv for row, drv in zip(overlays, overlay_drvs) if drv in requisites}
    nix("build", "--no-link", "--max-jobs", "auto",
        f"{derivation}^{','.join(build['outputs'])}", builds=True)
    if rebuild:
        nix("build", "--no-link", "--rebuild", "--max-jobs", "auto",
            f"{derivation}^{','.join(build['outputs'])}", builds=True)
    return paths, derivation, wired


def smoke(build, paths, executables):
    """Check 6 execution: run the bin/ and libexec/ entry points of the outputs in the Nix sandbox."""
    if not executables:
        return 0
    if any("\n" in path for path in executables):
        raise ValueError("Executable paths must not contain newlines")
    rev = build["nixpkgs_rev"]
    request = dict(rev=rev, nixpkgs_hash=nixpkgs_hash(rev),
                   system=build["nix_system"], paths=sorted(paths), executables=executables)
    url = f"https://github.com/NixOS/nixpkgs/archive/{rev}.tar.gz"
    derivation = json.loads(nix("eval", "--impure", "--json", "--file", SMOKE,
                                "--option", "restrict-eval", "true", "--option", "nix-path", "",
                                "--option", "allowed-uris", url, "-I", f"vug-input={SMOKE}",
                                "--argstr", "request", json.dumps(request), "drvPath"))
    if not isinstance(derivation, str) or not STORE_PATH.fullmatch(derivation):
        raise ValueError("Invalid smoke derivation")
    out = json.loads(nix("build", "--no-link", "--json", "--max-jobs", "auto",
                         f"{derivation}^out", builds=True))
    count = int(Path(out[0]["outputs"]["out"]).read_text().strip())
    if count != len(executables):
        raise ValueError(f"The smoke run executed {count} of {len(executables)} entry points")
    return count


def nix32_decode(text):
    size = len(text) * 5 // 8
    out = bytearray(size)
    for n, char in enumerate(reversed(text)):
        digit = NIX32.index(char)
        bit = n * 5
        index, offset = divmod(bit, 8)
        out[index] |= (digit << offset) & 0xFF
        if index + 1 < size:
            out[index + 1] |= digit >> (8 - offset)
        elif digit >> (8 - offset):
            raise ValueError("Invalid nix32 hash")
    return bytes(out)


def sri(value):
    if value.startswith("sha256-"):
        return value
    algorithm, _, digest = value.partition(":")
    if algorithm != "sha256":
        raise ValueError(f"Unsupported hash {value}")
    raw = bytes.fromhex(digest) if len(digest) == 64 else nix32_decode(digest)
    return "sha256-" + base64.b64encode(raw).decode()


def path_info(paths, recursive=False):
    data = json.loads(nix("path-info", "--json", *(("--recursive",) if recursive else ()), *paths))
    rows = data if isinstance(data, list) else [dict(path=key, **value) for key, value in data.items()]
    return {row["path"]: row for row in rows if row}


def dump_hash(path):
    digest = hashlib.sha256()
    args = ["nix-store", "--dump", path]
    with tempfile.TemporaryFile() as errors, \
            subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors) as process:
        try:
            for chunk in iter(lambda: process.stdout.read(1 << 20), b""):
                digest.update(chunk)
        except BaseException:
            process.kill()
            raise
        returncode = process.wait()
        errors.seek(0)
        stderr = errors.read().decode(errors="replace")
    if returncode:
        raise subprocess.CalledProcessError(returncode, args, stderr=stderr)
    return "sha256-" + base64.b64encode(digest.digest()).decode()


PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NEEDED, DT_STRTAB, DT_SONAME, DT_RPATH, DT_RUNPATH = 1, 5, 14, 15, 29


def elf(path):
    """Read PT_INTERP and the DT_NEEDED, DT_SONAME, DT_RPATH and DT_RUNPATH entries.

    Returns None for a file that is not ELF and raises ValueError for a malformed ELF object.
    """
    try:
        return parse_elf(path)
    except (struct.error, IndexError, UnicodeDecodeError, OSError, ValueError) as error:
        raise ValueError(f"{path}: unparseable ELF object ({error})") from None


def parse_elf(path):
    with open(path, "rb") as file:
        if file.read(4) != b"\x7fELF":
            return None
        file.seek(0)
        data = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)
    with data:
        if len(data) < 16 or data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ValueError("unknown ELF class or byte order")
        wide, endian = data[4] == 2, "<" if data[5] == 1 else ">"
        min_header, min_phentsize = (64, 56) if wide else (52, 32)
        if len(data) < min_header:
            raise ValueError("truncated ELF header")
        header = struct.unpack_from(endian + ("HHIQQQIHHH" if wide else "HHIIIIIHHH"), data, 16)
        phoff, phentsize, phnum = header[4], header[8], header[9]
        if phnum > 0:
            if phentsize < min_phentsize:
                raise ValueError("ELF program header entry is too small")
            if phoff < 0 or phoff + phnum * phentsize > len(data):
                raise ValueError("ELF program header table extends beyond the file")
        segments = []
        for index in range(phnum):
            offset = phoff + index * phentsize
            if wide:
                kind, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(endian + "IIQQQQ", data, offset)
            else:
                kind, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(endian + "IIIII", data, offset)
            segments.append((kind, p_offset, p_vaddr, p_filesz))
        # runpath stays None without DT_RUNPATH; an empty DT_RUNPATH still disables DT_RPATH.
        info = dict(interp=None, needed=[], soname=None, rpath=[], runpath=None)
        for kind, offset, _, size in segments:
            if kind == PT_LOAD and offset + size > len(data):
                raise ValueError("PT_LOAD segment extends beyond the file")
            if kind == PT_INTERP:
                if info["interp"] is not None:
                    raise ValueError("ELF has multiple PT_INTERP segments")
                end = offset + size
                if end > len(data):
                    raise ValueError("PT_INTERP segment extends beyond the file")
                terminator = data.find(b"\0", offset, end)
                if terminator == -1:
                    raise ValueError("PT_INTERP string is not NUL-terminated")
                if terminator == offset:
                    raise ValueError("PT_INTERP string is empty")
                info["interp"] = data[offset:terminator].decode()
        dynamics = [row for row in segments if row[0] == PT_DYNAMIC]
        if len(dynamics) > 1:
            raise ValueError("ELF has multiple PT_DYNAMIC segments")
        if not dynamics:
            return info
        _, dyn_offset, _, dyn_filesz = dynamics[0]
        dyn_end = dyn_offset + dyn_filesz
        if dyn_end > len(data):
            raise ValueError("PT_DYNAMIC segment extends beyond the file")
        entries, size = [], 16 if wide else 8
        for position in range(dyn_offset, dyn_end - size + 1, size):
            tag, value = struct.unpack_from(endian + ("qQ" if wide else "iI"), data, position)
            if tag == 0:
                break
            entries.append((tag, value))
        strtab = next((value for tag, value in entries if tag == DT_STRTAB), None)
        strtab_segment = next(
            (
                (offset - vaddr + strtab, offset, offset + length)
                for kind, offset, vaddr, length in segments
                if strtab is not None
                and kind == PT_LOAD
                and vaddr <= strtab < vaddr + length
            ),
            None,
        )
        if strtab_segment is None:
            if entries:
                raise ValueError("DT_STRTAB is outside every PT_LOAD segment")
            return info
        base, seg_offset, seg_end = strtab_segment
        if not (seg_offset <= base < seg_end):
            raise ValueError("DT_STRTAB is outside every PT_LOAD segment")

        def string(offset):
            pos = base + offset
            if offset < 0 or not (seg_offset <= pos < seg_end):
                raise ValueError("DT_STRTAB string offset is outside its PT_LOAD segment")
            end = data.find(b"\0", pos, seg_end)
            if end == -1:
                raise ValueError("DT_STRTAB string is not NUL-terminated")
            return data[pos:end].decode("utf-8", "replace")

        for tag, value in entries:
            if tag == DT_NEEDED:
                info["needed"].append(string(value))
            elif tag == DT_SONAME:
                info["soname"] = string(value)
            elif tag in (DT_RPATH, DT_RUNPATH):
                key = "rpath" if tag == DT_RPATH else "runpath"
                info[key] = (info[key] or []) + [entry for entry in string(value).split(":") if entry]
        return info


def store_root(path):
    match = STORE_PATH.match(path)
    return match[0] if match else None


def search_dirs(entries, origin):
    result = []
    for entry in entries:
        expanded = entry.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
        if "$" not in expanded and expanded.startswith("/"):
            result.append(posixpath.normpath(expanded))
    return result


def check_search_paths(path, info, closure):
    origin = os.path.dirname(os.path.realpath(path))
    problems = []
    for entry in info["rpath"] + (info["runpath"] or []):
        expanded = entry.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
        if "$" in expanded:
            problems.append(f"{path}: search path {entry} uses unsupported dynamic token")
            continue
        if not expanded.startswith("/"):
            problems.append(f"{path}: search path {entry} is outside the closure")
            continue
        normalized = posixpath.normpath(expanded)
        resolved = os.path.realpath(expanded)
        if store_root(normalized) not in closure or store_root(resolved) not in closure:
            problems.append(f"{path}: search path {entry} is outside the closure")
    return problems


def process_unit(executable, info, closure):
    """Resolve the libraries one process loads and require a single realisation per SONAME."""
    problems = []
    interp = os.path.realpath(info["interp"])
    if store_root(interp) not in closure or not os.path.isfile(interp):
        return [f"{executable}: interpreter {info['interp']} is outside the closure"]
    try:
        if not elf(interp):
            return [f"{executable}: interpreter {interp} is not an ELF object"]
    except ValueError as error:
        return [f"{executable}: interpreter {error}"]
    defaults = [os.path.dirname(interp)]
    realised = {}
    queue = [(executable, info, [])]
    seen = {os.path.realpath(executable)}
    while queue:
        current, details, inherited = queue.pop()
        origin = os.path.dirname(current)
        if details["runpath"] is not None:
            directories, passed = search_dirs(details["runpath"], origin), []
        else:
            own = search_dirs(details["rpath"], origin)
            directories, passed = own + inherited, own + inherited
        for name in details["needed"]:
            candidates = [name] if "/" in name else [
                os.path.join(directory, name) for directory in directories + defaults
            ]
            found = next((path for path in candidates if os.path.isfile(path)), None)
            if not found:
                problems.append(f"{executable}: {name} needed by {current} is not found")
                continue
            real = os.path.realpath(found)
            if store_root(real) not in closure:
                problems.append(f"{executable}: {name} resolves outside the closure ({real})")
                continue
            try:
                library = elf(real)
            except ValueError as error:
                problems.append(f"{executable}: {error}")
                continue
            if not library:
                problems.append(f"{executable}: {real} is not an ELF object")
                continue
            soname = library["soname"] or name
            if realised.setdefault(soname, real) != real:
                problems.append(f"{executable}: {soname} has two realisations, "
                                f"{realised[soname]} and {real}")
            if real not in seen:
                seen.add(real)
                queue.append((real, library, passed))
    return problems


def entry_points(outputs, closure):
    """Executable files under bin/ and libexec/, following symlinks without leaving the closure.

    Returns (path, resolved path) pairs, one per resolved file, and the problems found.
    """
    found, problems, seen = [], [], set()
    for root in outputs:
        stack = [os.path.join(root, name) for name in ("libexec", "bin")]
        while stack:
            path = stack.pop()
            if not os.path.lexists(path):
                continue
            real = os.path.realpath(path)
            if store_root(real) not in closure:
                problems.append(f"{path}: resolves outside the closure ({real})")
                continue
            if real in seen:
                continue
            if os.path.isdir(real):
                seen.add(real)
                stack.extend(os.path.join(path, name) for name in sorted(os.listdir(real), reverse=True))
            elif not os.path.isfile(real):
                problems.append(f"{path}: dangling or cyclic symlink")
            elif os.access(real, os.X_OK) and not re.search(r"\.so(\.|$)", os.path.basename(path)):
                seen.add(real)
                found.append((path, real))
    return found, problems


def abi(outputs, closure):
    problems, scanned = [], set()
    for root in outputs:
        for directory, _, files in os.walk(root):
            for file in sorted(files):
                path = os.path.join(directory, file)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                scanned.add(os.path.realpath(path))
                try:
                    info = elf(path)
                except ValueError as error:
                    problems.append(str(error))
                    continue
                if not info:
                    continue
                problems += check_search_paths(path, info, closure)
                if info["interp"]:
                    problems += process_unit(path, info, closure)
    executables, found = entry_points(outputs, closure)
    problems += found
    for path, real in executables:
        if real in scanned:
            continue
        try:
            info = elf(real)
        except ValueError as error:
            problems.append(str(error))
            continue
        if info:
            problems += check_search_paths(real, info, closure)
            if info["interp"]:
                problems += process_unit(path, info, closure)
    return problems, [path for path, _ in executables]


def overlay_variants(overlays):
    """Keep distinct attributes together and test versions of the same attribute separately."""
    variants = [{}]
    for overlay in overlays:
        attribute = tuple(overlay["nix_attribute"])
        for variant in variants:
            if attribute not in variant:
                variant[attribute] = overlay
                break
        else:
            variants.append({attribute: overlay})
    return [list(variant.values()) for variant in variants]


def check_package(rows, overlays=(), rebuild=False):
    results = [check_variant(rows, variant, rebuild) for variant in overlay_variants(overlays)]
    first = results[0]
    if len(results) > 1:
        first["wired"] = {record: drv for result in results for record, drv in result["wired"].items()}
        first["variants"] = [{key: result[key] for key in ("records", "nar")} for result in results[1:]]
    return first


def check_variant(rows, overlays, rebuild):
    records, nar, local, drvs = {}, {}, {}, {}
    wired = None
    for path, build in sorted(rows.items()):
        records[path], derivation, reached = resolve(build, overlays, rebuild)
        drvs[path] = derivation
        wired = reached if wired is None else {
            record: drv for record, drv in wired.items() if reached.get(record) == drv
        }
    paths = sorted({path for outputs in records.values() for path in outputs.values()})
    info = path_info(paths)
    for path in paths:
        if path not in info or not info[path].get("narHash"):
            raise ValueError(f"{path}: missing narinfo")
        nar[path] = sri(info[path]["narHash"])
        local[path] = dump_hash(path)
        if nar[path] != local[path]:
            raise ValueError(f"{path}: NAR bytes differ from the recorded narHash")
    closure = set(path_info(paths, recursive=True))
    problems, executables = abi(paths, closure)
    if problems:
        raise ValueError("ELF ABI check failed: " + "; ".join(problems[:5]))
    executed = smoke(next(iter(rows.values())), paths, executables)
    return dict(status="passed", records=records, nar=nar, executed=executed,
                drvs=drvs, wired=wired or {}, rebuilt=rebuild)


def verify_staged_inputs(staging):
    for directory, label in (("patches", "patch"), ("recipes", "recipe")):
        for file in (staging / directory).glob("*/*"):
            if hashlib.sha256(file.read_bytes()).hexdigest() != file.parent.name:
                raise ValueError(f"Verified {label} digest mismatch")


def build(request, targets):
    manifest = json.loads((VERIFIED / "manifest.json").read_text())
    identity = manifest["identity"]
    expected = {key: request[key] for key in IDENTITY if key in request}
    expected["policy_digest"] = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    if any(identity[key] != value for key, value in expected.items()):
        raise ValueError("Verified plan identity mismatch")
    if not set(targets) <= set(manifest["targets"]):
        raise ValueError("Build targets are outside the verified plan")
    verify_staged_inputs(VERIFIED)
    rebuild = os.environ.get("REBUILD") == "1"
    results = {}
    for name in targets:
        try:
            results[name] = check_package(manifest["records"][name],
                                          manifest.get("overlays", {}).get(name, []), rebuild)
            row = results[name]
            print(f"{name}: {len(row['nar'])} outputs realised, NAR verified, ELF ABI passed, "
                  + (f"{row['executed']} executables run" if row["executed"]
                     else "no executables in bin/ or libexec/")
                  + (f", built against {len(row['wired'])} candidate overlay derivations"
                     if row["wired"] else "")
                  + (", rebuilt locally" if rebuild else ""), flush=True)
        except (subprocess.CalledProcessError, ValueError, KeyError, OSError) as error:
            reason = (getattr(error, "stderr", "") or str(error)).strip().splitlines()[-1:]
            results[name] = dict(status="failed", reason=" ".join(reason)[:500])
            print(f"{name}: failed: {results[name]['reason']}", file=sys.stderr, flush=True)
    emit(ids=results)


def status(row):
    return row["status"] if row else "incomplete"


def proven(name, first, dependant, wired):
    """Every changed overlay record of name is in the dependant's closure as the checked derivation."""
    return all(
        (dependant.get("wired") or {}).get(record) is not None
        and dependant["wired"][record] == (first.get("drvs") or {}).get(record)
        for record in (wired or {}).get(name, [])
    )


def isolated(name, primary, repeat, reverse, wired=None, empty=()):
    first, second = primary.get(name), repeat.get(name)
    dependants = [primary.get(dependant) for dependant in reverse.get(name, [])]
    if name in empty:
        check7 = ("failed" if any(status(row) == "failed" for row in dependants)
                  else "passed" if all(status(row) == "passed" for row in dependants)
                  else "incomplete")
        return {6: "passed", 7: check7, 8: "passed"}
    check6 = status(first)
    if check6 == "passed" and "executed" not in first:
        check6 = "incomplete"
    check7 = (
        "failed" if any(row and row["status"] == "failed" for row in dependants)
        else "incomplete" if not first or not all(dependants)
        else "failed" if first["status"] != "passed"
        else "failed" if not all(proven(name, first, row, wired) for row in dependants)
        else "passed"
    )
    if "failed" in (status(first), status(second)):
        check8 = "failed"
    elif not first or not second or not second.get("rebuilt"):
        check8 = "incomplete"
    else:
        same = all(first.get(key) == second.get(key) for key in ("records", "nar", "variants"))
        check8 = "passed" if same else "failed"
    return {6: check6, 7: check7, 8: check8}


def report():
    data = json.loads((TEMP / "inspection.json").read_text())
    plan = json.loads(PLAN.read_text())
    primary, repeat = (json.loads(os.environ[key] or "{}") for key in ("PRIMARY", "REPEAT"))
    for name in plan["impacted"]:
        for check, status in isolated(name, primary, repeat, plan["reverse"],
                                      plan.get("wired", {}), plan.get("empty", [])).items():
            data["results"].append(record(check, name, data["identity"], status))
            row = primary.get(name) or {}
            detail = (f" ({row['reason']})" if check == 6 and row.get("reason")
                      else " (no executables in bin/ or libexec/)"
                      if check == 6 and row.get("executed") == 0 else "")
            print(f"Check {check} / {name} / {status}{detail}")
    if any(row["check"] == 1 and row["status"] == "failed" for row in data["results"]):
        decision = "reject"
    else:
        decision = decide(data)["Decision"]
    print(f"Decision / {decision}")
    emit(decision=decision, review=plan.get("review", ""))
    if not json.loads(os.environ["CANDIDATE"]).get("id") and decision != "auto_merge":
        sys.exit(1)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Inspect, build, and report vug-gate merge policy candidates."
    )
    parser.add_argument(
        "operation",
        choices=("inspect", "build", "report"),
        help="Pipeline stage to execute",
    )
    args = parser.parse_args(argv)
    candidate = json.loads(os.environ["CANDIDATE"])
    match args.operation:
        case "inspect":
            inspect(candidate)
        case "build":
            build(candidate, json.loads(os.environ["PACKAGES"]))
        case "report":
            report()


if __name__ == "__main__":
    main()
