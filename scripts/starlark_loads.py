"""Resolve which package records load a shared Starlark module."""

import ast
import posixpath
import re

PACKAGE = re.compile("[a-z0-9][a-z0-9+._-]{0,63}")
RECORD_FILE = re.compile(r"packages/[^/]+/[^/]+/(?:package|versions/[^/]+)\.star")


def package_of(path):
    parts = path.split("/")
    if len(parts) >= 4 and parts[0] == "packages" and PACKAGE.fullmatch(parts[2]):
        return parts[2]
    return None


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
