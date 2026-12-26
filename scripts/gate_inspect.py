"""Plan, build and report the isolated checks of a merge policy candidate."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from elf_abi import NIX32, STORE_PATH, abi
from starlark_loads import PACKAGE, RECORD_FILE, lib_importers, package_of, relative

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
VERSION_RECORD = re.compile(r"packages/[^/]+/([^/]+)/versions/[^/]+\.star")
OUTPUT = re.compile(r"[A-Za-z0-9_+-]+")
RECIPE = re.compile(r"recipes/([a-z0-9][a-z0-9+._-]*\.nix)")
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


def write_blobs(files, objects):
    """Write each (path, object ID) through one Git process, one blob in memory at a time."""
    if not files:
        return
    args = ["git", "--git-dir", objects, "cat-file", "--batch"]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        for target, oid in files:
            process.stdin.write(f"{oid}\n".encode("ascii"))
            process.stdin.flush()
            # Git reports a missing object in the header and still exits with 0.
            header = process.stdout.readline().decode("ascii").split()
            if len(header) != 3 or header[:2] != [oid, "blob"]:
                raise ValueError(f"Expected a Git blob for {oid}")
            size = int(header[2])
            data = process.stdout.read(size + 1)
            if len(data) != size + 1 or data[-1:] != b"\n":
                raise ValueError(f"Truncated Git blob {oid}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data[:-1])
    if process.returncode != 0:
        raise subprocess.CalledProcessError(process.returncode, args)


def materialize(entries, destination, objects=OBJECTS):
    destination.mkdir(parents=True, exist_ok=True)
    files = []
    for path, (mode, oid) in entries.items():
        if not path.startswith(("packages/", "lib/", "recipes/")):
            continue
        if mode not in ("100644", "100755") or not relative(path) or any(
            part.lower() in ("", ".", "..", ".git") for part in path.split("/")
        ):
            raise ValueError("Unsupported Git path or mode")
        if not isinstance(oid, str) or not HEX.fullmatch(oid):
            raise ValueError("Expected a full Git object ID")
        files.append((destination / path, oid))
    write_blobs(files, objects)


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


def affected_from_changes(changes):
    return sorted({name for change in changes if (name := package_of(change["path"]))})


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
