from typer.testing import CliRunner

from secret_scanner.cli import app
from secret_scanner.scanner import scan_path

def test_finds_key_on_correct_line(tmp_path, aws_key):
    file = tmp_path / "config.py"
    file.write_text(f"x=1\ny=2\nkey ='{aws_key}'\n")

    findings = scan_path(tmp_path)

    assert len(findings) == 1
    assert findings[0].line_number == 3
    assert findings[0].file == file
    assert findings[0].rule_id == "aws-access-key-id"


def test_clean_file_has_no_findings(tmp_path):
    (tmp_path / "app,py").write_text("print('Hello World')\ndef add(a, b):\n   return a + b\nprint(add(1, 2))")
    assert scan_path(tmp_path) == []


def test_finds_key_in_nested_folder(tmp_path, aws_key):
    folder = tmp_path / "a" / "b" / "c"
    folder.mkdir(parents=True)
    file = folder / "config.py"
    file.write_text(f"x=1\ny=23\nprint('test')\nkey ='{aws_key}'\n")

    findings = scan_path(tmp_path)

    assert len(findings) == 1
    assert findings[0].line_number == 4
    assert findings[0].file == file
    assert findings[0].rule_id == "aws-access-key-id"

def test_skips_binary_files(tmp_path, aws_key):
    (tmp_path / "image.bin").write_bytes(b"\x00\x01" + aws_key.encode())
    assert scan_path(tmp_path) == []

def test_exit_codes(tmp_path, aws_key):
    runner = CliRunner()

    clean = tmp_path / "clean"
    clean.mkdir(parents=True)
    file1 = tmp_path / "clean" / "config.py"
    file1.write_text("print('Hello World')\ndef add(a, b):\n   return a + b\nprint(add(1, 2))")

    dirty = tmp_path / "dirty"
    dirty.mkdir(parents=True)
    file2 = tmp_path / "dirty" / "config.py"
    file2.write_text(f"x=1\ny=23\nprint('test')\nkey ='{aws_key}'\n")

    result = runner.invoke(app, ["scan", str(dirty)])
    assert result.exit_code == 1
    assert "config.py:4" in result.output

    result = runner.invoke(app, ["scan", str(clean)])
    assert result.exit_code == 0

