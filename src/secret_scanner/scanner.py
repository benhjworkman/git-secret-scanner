from pathlib import Path

from secret_scanner.entropy import HIGH_ENTROPY_RULE_ID, find_high_entropy
from secret_scanner.ignore import is_allowed_line, is_ignored, load_ignore_patterns
from secret_scanner.models import Finding
from secret_scanner.rules import RULES

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "Cargo.lock"}
SKIP_SUFFIXES = (".min.js", ".min.css")
MAX_FILE_SIZE = 1_000_000


def iter_files(root: Path):
    patterns = load_ignore_patterns(root)
    files = [file for file in root.rglob('*') if file.is_file()]
    sorted_files = []
    for file in files:
        relative = file.relative_to(root)
        if set(relative.parts) & SKIP_DIRS:
            continue
        if is_ignored(relative, patterns):
            continue
        if should_skip_file(file):
            continue
        sorted_files.append(file)

    return sorted_files


def should_skip_file(path: Path) -> bool:
    if path.name in SKIP_FILES or path.name.endswith(SKIP_SUFFIXES):
        return True

    if path.stat().st_size > MAX_FILE_SIZE:
        return True

    with path.open("rb") as f:
        start = f.read(1024)
        if b"\x00" in start:
            return True

    return False


def scan_line(line: str) -> list[tuple[str, str]]:
    """Every (rule_id, value) found on one line."""
    if is_allowed_line(line):
        return []

    results = []
    for rule in RULES:
        for match in rule.pattern.finditer(line):
            value = match.group(1) if rule.pattern.groups else match.group(0)
            if rule.is_secret is not None and not rule.is_secret(value):
                continue
            results.append((rule.id, value))

    rule_values = [value for _, value in results]
    for value in find_high_entropy(line):
        if any(value in found or found in value for found in rule_values):
            continue
        results.append((HIGH_ENTROPY_RULE_ID, value))

    return results


def scan_file(path: Path) -> list[Finding]:
    findings = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line_number, line in enumerate(f, start=1):
            for rule_id, value in scan_line(line):
                findings.append(Finding(path, line_number, rule_id, value))

    return findings


def scan_path(root: Path) -> list[Finding]:
    findings = []
    if root.is_file():
        return scan_file(root)
    else:
        for file in iter_files(root):
            findings.extend(scan_file(file))

    return findings