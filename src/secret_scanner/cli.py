import typer

app = typer.Typer(help="Find leaked secret in files and Git history")

@app.callback()
def main() -> None:
    """Secret Scanner."""


@app.command()
def scan() -> None:
    """Scan a folder for secrets."""
    typer.echo("Nothing to scan yet -- functionality coming soon!")