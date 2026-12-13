"""A tiny, security-relevant demo module: resolve user-supplied file names inside a
base directory without allowing path traversal (CWE-22)."""
import os


def safe_join(base_dir, user_path):
    """Join *user_path* onto *base_dir*; raise ValueError if the result escapes it."""
    if "\x00" in user_path:
        raise ValueError("null byte in path")
    base = os.path.realpath(base_dir)
    target = os.path.realpath(os.path.join(base, user_path))
    if os.path.commonpath([base, target]) != base:
        raise ValueError("path escapes the base directory")
    return target
