from pathlib import Path
from rich import print
from secret_scanner.scanner import scan_path
import typer

app = typer.Typer(help="Find leaked secrets in files and Git history")

@app.callback()
def main() -> None:
    """Secret Scanner."""


@app.command()
def scan(path: Path = typer.Argument(Path("."), exists=True, help="Folder to scan")) -> None:
    """Scan a folder for secrets."""
    findings = scan_path(path)
    for f in findings:
        print(f"{f.file}:{f.line_number} {f.rule_id}")
    raise typer.Exit(code=1 if findings else 0)

