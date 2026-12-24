"""Check the ELF loader, library and search path closure of realised Nix outputs."""

import mmap
import os
import posixpath
import re
import struct

NIX32 = "0123456789abcdfghijklmnpqrsvwxyz"
STORE_PATH = re.compile(rf"/nix/store/[{NIX32}]{{32}}-[A-Za-z0-9+._?=-]+")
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
