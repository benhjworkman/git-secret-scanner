import re
from pathlib import Path
from secret_scanner.models import Finding
from secret_scanner.rules import RULES

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}
MAX_FILE_SIZE = 1_000_000

AWS_KEY_REGEX = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
AWS_RULE_ID = "aws-access-key-id"



def iter_files(root: Path):

    files = [file for file in root.rglob('*') if file.is_file()]
    sorted_files = []
    for file in files:
        dirs = file.relative_to(root).parts
        if not(set(dirs) & SKIP_DIRS) and not(should_skip_file(file)):
            sorted_files.append(file)

    return sorted_files
        

def should_skip_file(path:Path) -> bool:
    if path.stat().st_size > MAX_FILE_SIZE:
        return True

    with path.open("rb") as f:
        start = f.read(1024)
        if b"\x00" in start:
            return True

    return False

def scan_file(path: Path) -> list[Finding]:
    findings = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line_number, line in enumerate(f, start=1):
            for rule in RULES:
                for match in rule.pattern.finditer(line):
                    value = match.group(1) if rule.pattern.groups else match.group(0)
                    if rule.is_secret is not None and not rule.is_secret(value):
                        continue
                    findings.append(Finding(path, line_number, rule.id, value))

    return findings
    


def scan_path(root: Path) -> list[Finding]:
    findings = []
    if root.is_file():
        return scan_file(root)
    else:
        for file in iter_files(root):
            findings.extend(scan_file(file))

    return findings