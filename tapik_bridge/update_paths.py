"""Canonical archive names shared by client and server updaters."""
import posixpath


def archive_path(name, protected_names=(), protected_dirs=(), root=""):
    name = name.replace("\\", "/")
    if name.startswith("/") or ":" in name or ".." in name.split("/"):
        return None
    name = posixpath.normpath(name)
    if root and name.startswith(root.rstrip("/") + "/"):
        name = name[len(root.rstrip("/")) + 1:]
    name = posixpath.normpath(name)
    # Windows ignores case and trailing dots/spaces in path components.
    parts = name.split("/")
    if name in ("", ".") or any(p.rstrip(" .") != p for p in parts):
        return None
    lower = name.casefold()
    if lower in {n.casefold() for n in protected_names}:
        return None
    if any(lower == d.rstrip("/").casefold() or lower.startswith(d.rstrip("/").casefold() + "/")
           for d in protected_dirs):
        return None
    return name
