import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

TEMP = Path(os.environ["RUNNER_TEMP"])
OBJECTS = TEMP / "objects.git"
POLICY = Path("policy/provenance.json")
VUG = TEMP / "vug/bin/vug"
VERIFIED = TEMP / "verified-inputs"
SOURCES = VERIFIED / "sources"
IDENTITY = ("base_sha", "head_sha", "tree_oid", "policy_digest")
HEX = re.compile("[0-9a-f]{40}")
PACKAGE = re.compile("[a-z0-9][a-z0-9+._-]{0,63}")
VERSION_RECORD = re.compile(r"packages/[^/]+/([^/]+)/versions/[^/]+\.star")
RECORD_FILE = re.compile(r"packages/[^/]+/[^/]+/(?:package|versions/[^/]+)\.star")
ATTRIBUTE = re.compile(r"[A-Za-z0-9_+'-]+")
OUTPUT = re.compile(r"[a-z0-9][a-z0-9+._-]{0,63}")
SYSTEM = re.compile(r"[a-z0-9_]+-[a-z0-9_]+")
NIX32 = "0123456789abcdfghijklmnpqrsvwxyz"
STORE_PATH = re.compile(rf"/nix/store/[{NIX32}]{{32}}-[A-Za-z0-9+._?=-]+")
CACHE = "https://cache.nixos.org"
CACHE_KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="  # gitleaks:allow
CORE = ["vug"]


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def git(*args, **kwargs):
    return command("git", "--git-dir", OBJECTS, *args, **kwargs).stdout


def object_bytes(oid):
    return git("cat-file", "blob", oid, capture_output=True)


def tree(sha):
    data = git("ls-tree", "-r", "-z", sha, capture_output=True)
    entries = {}
    for row in data.split(b"\0")[:-1]:
        header, path = row.split(b"\t", 1)
        mode, _, oid = header.decode("ascii").split()
        entries[path.decode("utf-8")] = (mode, oid)
    return entries


def materialize(entries, destination):
    destination.mkdir(parents=True, exist_ok=True)
    for path, (mode, oid) in entries.items():
        if not path.startswith(("packages/", "lib/")):
            continue
        if mode not in ("100644", "100755") or any(
            part.lower() in ("", ".", "..", ".git") for part in path.split("/")
        ):
            raise ValueError("Unsupported Git path or mode")
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(object_bytes(oid))


def check_tree(root):
    result = subprocess.run(
        [VUG, "record", "check-tree", "--root", root, "--evaluated"],
        stdout=subprocess.PIPE,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        report = {}
    return result.returncode, report.get("Records", {}) if result.returncode == 0 else {}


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
    git("merge-base", "--is-ancestor", base, head)
    tree_oid = git("rev-parse", f"{head}^{{tree}}", text=True, capture_output=True).strip()
    policy_digest = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    identity = dict(base_sha=base, head_sha=head, tree_oid=tree_oid, policy_digest=policy_digest)
    if request.get("id") and any(request[k] != v for k, v in identity.items()):
        raise ValueError("Candidate identity mismatch")
    before, after = tree(base), tree(head)
    materialize(after, TEMP / "candidate")
    materialize(before, TEMP / "base")
    _, base_records = check_tree(TEMP / "base")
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
    return identity, changes, code, records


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


def nix_output(path, build):
    if not isinstance(build, dict) or build.get("kind") != "nix-output":
        raise ValueError(f"{path}: only nix-output records run isolated checks")
    attribute = build["nix_attribute"]
    outputs = build["outputs"]
    if (
        not HEX.fullmatch(build["nixpkgs_rev"])
        or not SYSTEM.fullmatch(build["nix_system"])
        or not attribute
        or not outputs
        or not all(isinstance(name, str) and ATTRIBUTE.fullmatch(name) for name in attribute)
        or not all(isinstance(name, str) and OUTPUT.fullmatch(name) for name in outputs)
    ):
        raise ValueError(f"{path}: invalid nix-output record")
    return dict(
        kind="nix-output",
        nixpkgs_rev=build["nixpkgs_rev"],
        nix_system=build["nix_system"],
        nix_attribute=list(attribute),
        outputs=list(outputs),
    )


def nix_plan(identity, targets, records):
    plan = {}
    for name in targets:
        rows = {
            path: nix_output(path, value.get("build"))
            for path, value in sorted(records.items())
            if (match := VERSION_RECORD.fullmatch(path)) and match[1] == name
        }
        if not rows:
            raise ValueError(f"{name}: no version records")
        plan[name] = rows
    VERIFIED.mkdir(parents=True, exist_ok=True)
    (VERIFIED / "manifest.json").write_text(
        json.dumps(dict(identity=identity, targets=targets, records=plan))
    )
    print(f"Verified plan: {sum(len(rows) for rows in plan.values())} nix-output records")


def affected_from_changes(changes):
    names = set()
    for change in changes:
        parts = change["path"].split("/")
        if len(parts) >= 4 and parts[0] == "packages" and PACKAGE.fullmatch(parts[2]):
            names.add(parts[2])
    return sorted(names)


def inspect(request):
    identity, changes, code, records = prepare(request)
    data = dict(schema_version=1, identity=identity, core_packages=CORE,
                changes=changes, required_checks=[], results=[])
    outside = any(not change["path"].startswith("packages/") for change in changes)
    result = "passed" if code == 0 else "failed"
    if code != 0:
        changed = affected_from_changes(changes)
        format_targets = changed + (["."] if outside or not changed else [])
        data["required_checks"] = [dict(check=1, target=target) for target in format_targets]
        data["results"] = [record(1, target, identity, "failed") for target in format_targets]
        for row in data["results"]:
            print(f"Check {row['check']} / {row['target']} / {row['status']}")
        (TEMP / "inspection.json").write_text(json.dumps(data))
        emit(changed=changed, targets=[])
        return
    scope = decide(data)
    changed = scope["AffectedPackages"]
    format_targets = changed + (["."] if outside or not changed else [])
    data["required_checks"] = [
        dict(check=check, target=target)
        for target in changed
        for check in (3, 4, 5, 6, 7, 8)
    ] + [dict(check=1, target=target) for target in format_targets]
    data["results"] = [record(1, target, identity, result) for target in format_targets]
    SOURCES.mkdir(parents=True, exist_ok=True)
    provenance = vug("verify-provenance", "--root", OBJECTS, "--policy",
                     f"file://{POLICY.resolve()}", "--source-cache-dir", SOURCES,
                     request=dict(schema_version=1, identity=identity),
                     path=TEMP / "provenance-input.json")
    data["results"].extend(provenance["Results"])
    for row in data["results"]:
        print(f"Check {row['check']} / {row['target']} / {row['status']}")
    print(f"Check 2 / {scope['Scope']}")
    targets = []
    if (
        scope["ChangeClass"] in ("record_change", "approval_change")
        and scope["Scope"] in ("passed", "requires_approval")
        and all(row["status"] in ("passed", "requires_approval") for row in data["results"])
    ):
        names = sorted(set(changed))
        if names and len(names) <= 12:
            try:
                nix_plan(identity, names, records)
                targets = names
            except (KeyError, TypeError, ValueError) as error:
                print(f"Isolated checks skipped: {error}")
    (TEMP / "inspection.json").write_text(json.dumps(data))
    emit(changed=changed, targets=targets)


def nix(*args):
    return command(
        "nix", "--extra-experimental-features", "nix-command flakes",
        "--option", "substituters", CACHE,
        "--option", "trusted-public-keys", CACHE_KEY,
        "--option", "require-sigs", "true",
        "--option", "allow-import-from-derivation", "false",
        *args, capture_output=True, text=True,
    ).stdout


def resolve(build):
    attribute = ".".join(json.dumps(name) for name in build["nix_attribute"])
    system = json.dumps(build["nix_system"])
    flake = f"github:NixOS/nixpkgs/{build['nixpkgs_rev']}"
    paths = {}
    for output in build["outputs"]:
        path = json.loads(nix(
            "eval", "--json",
            f"{flake}#legacyPackages.{system}.{attribute}.{json.dumps(output)}.outPath",
        ))
        if not isinstance(path, str) or not STORE_PATH.fullmatch(path):
            raise ValueError(f"Invalid store path for {attribute}.{output}")
        paths[output] = path
    nix("build", "--no-link", "--max-jobs", "0", *paths.values())
    return paths


def build(request, targets):
    manifest = json.loads((VERIFIED / "manifest.json").read_text())
    identity = manifest["identity"]
    expected = {key: request[key] for key in IDENTITY if key in request}
    expected["policy_digest"] = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    if any(identity[key] != value for key, value in expected.items()):
        raise ValueError("Verified plan identity mismatch")
    if not set(targets) <= set(manifest["targets"]):
        raise ValueError("Build targets are outside the verified plan")
    ids = {}
    status = 0
    for name in targets:
        try:
            outputs = {
                path: resolve(nix_output(path, build))
                for path, build in sorted(manifest["records"][name].items())
            }
        except (subprocess.CalledProcessError, ValueError) as error:
            print(f"{name}: {error}", getattr(error, "stderr", "") or "", file=sys.stderr)
            status = 1
            continue
        ids[name] = hashlib.sha256(json.dumps(outputs, sort_keys=True).encode()).hexdigest()
        print(f"{name}: {sum(len(paths) for paths in outputs.values())} signed cache outputs", flush=True)
    emit(ids=ids)
    if status:
        sys.exit(status)


def report():
    data = json.loads((TEMP / "inspection.json").read_text())
    primary, repeat = (json.loads(os.environ[key] or "{}") for key in ("PRIMARY", "REPEAT"))
    targets = json.loads(os.environ["TARGETS"])
    changed = json.loads(os.environ["CHANGED"])
    for name in changed:
        statuses = {
            6: "passed" if primary.get(name) else "incomplete",
            7: "passed" if targets and all(primary.get(t) for t in targets) else "incomplete",
            8: ("passed" if primary[name] == repeat[name] else "failed")
                if primary.get(name) and repeat.get(name) else "incomplete",
        }
        for check, status in statuses.items():
            data["results"].append(record(check, name, data["identity"], status))
            print(f"Check {check} / {name} / {status}")
    if any(row["check"] == 1 and row["status"] == "failed" for row in data["results"]):
        decision = "reject"
    else:
        decision = decide(data)["Decision"]
    print(f"Decision / {decision}")
    emit(decision=decision)
    if not json.loads(os.environ["CANDIDATE"]).get("id") and decision != "auto_merge":
        sys.exit(1)


if __name__ == "__main__":
    candidate = json.loads(os.environ["CANDIDATE"])
    match sys.argv[1]:
        case "inspect":
            inspect(candidate)
        case "build":
            build(candidate, json.loads(os.environ["PACKAGES"]))
        case "report":
            report()
        case _:
            sys.exit("Unknown operation")
