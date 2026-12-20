from fnmatch import fnmatch
from pathlib import Path

IGNORE_FILE_NAME = ".secretscannerignore"
ALLOW_MARKER = "secret-scanner:allow"

def load_ignored_patterns(root: Path) -> list[str]:
    """Read .secretscannerignore from root, skipping black lines and comments."""
    ignore_file = root / IGNORE_FILE_NAME
    if not ignore_file.is_file():
        return []
    patterns = []
    for line in ignore_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns

def is_ignored(relative_path: Path, patterns: list[str]) -> bool:
    """True if relative_path matches any pattern, roughly like .gitignore."""
    path_str = relative_path.as_posix()
    for pattern in patterns:
        if pattern.endswith("/"):
            if path_str.startswith(pattern):
                return True
        elif "/" in pattern:
            if fnmatch(path_str, pattern):
                return True
            elif fnmatch(relative_path.name, pattern):
                return True
    return False

def is_allowed_line(line: str) -> bool:
    """True if the line has an inline allow comment."""
    return ALLOW_MARKER in line