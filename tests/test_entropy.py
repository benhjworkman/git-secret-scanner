import pytest

from secret_scanner.entropy import find_high_entropy, shannon_entropy
from secret_scanner.scanner import scan_path

def entropy_findings(findings):
    return [f for f in findings if f.rule_id == "high-entropy-string"]


@pytest.mark.parametrize(
    "value, expected",
[
    ("", 0.0),
    ("aaaa", 0.0),
    ("ab", 1.0),
    ("passwowrd", 2.75),
],
)

def test_known_entropy_values(value, expected):
    assert shannon_entropy(value) == pytest.approx(expected)


def test_flags_random_token(random_token):
    line = f'token = "{random_token}"'
    assert find_high_entropy(line) == [random_token]

def test_flags_unquoted_env_value(random_token):
    assert find_high_entropy(f"API_TOKEN={random_token}") == [random_token]

@pytest.mark.parametrize(
    "line",
    [
        'my_very_long_variable_name_here = compute_something()',
        'url = "https://example.com/some/long/path/to/a/page"',
        'message = "the quick brown fox jumps over the lazy dog"',
        'name = "configuration_manager_factory"',
        'id = "550e8400-e29b-41d4-a716-446655440000"',
    ],
)

def test_ignores_normal_code(line):
    assert find_high_entropy(line) == []

def test_skips_lock_files(tmp_path, random_token):
    (tmp_path / "uv.lock").write_text(f'hash = "{random_token}"\n')
    (tmp_path / "package-lock.json").write_text(f'"integrity": "{random_token}"\n')
    assert scan_path(tmp_path) == []


def test_ignore_file_skips_listed_paths(tmp_path, random_token):
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "data.py").write_text(f'token = "{random_token}"\n')
    (tmp_path / "keep.py").write_text(f'token = "{random_token}"\n')
    (tmp_path / ".secretscannerignore").write_text("# test data\nfixtures/\n")

    findings = scan_path(tmp_path)

    assert [f.file.name for f in findings] == ["keep.py"]


def test_ignore_file_supports_wildcards(tmp_path, random_token):
    (tmp_path / "a.snap").write_text(f'token = "{random_token}"\n')
    (tmp_path / ".secretscannerignore").write_text("*.snap\n")
    assert scan_path(tmp_path) == []


def test_inline_allow_silences_one_line(tmp_path, random_token):
    (tmp_path / "app.py").write_text(
        f'allowed = "{random_token}"  # secret-scanner:allow\n'
        f'flagged = "{random_token}"\n'
    )
    findings = scan_path(tmp_path)
    assert [f.line_number for f in findings] == [2]

def test_rule_match_is_not_reported_again_as_entropy(tmp_path, random_token):
    # Random characters so it is high entropy AND matches the github-pat rule
    github_token = "ghp_" + random_token[:36]
    (tmp_path / "config.py").write_text(f'token = "{github_token}"\n')

    findings = scan_path(tmp_path)

    assert [f.rule_id for f in findings] == ["github-pat"]
    assert entropy_findings(findings) == []