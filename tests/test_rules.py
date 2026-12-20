import pytest
from secret_scanner.rules import RULES
from secret_scanner.scanner import scan_path

RULE_IDS = [rule.id for rule in RULES]
RULES_BY_ID = {rule.id: rule for rule in RULES}


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_matches_positive(rule_id, rule_examples):
    positive, _ = rule_examples[rule_id]
    rule = RULES_BY_ID[rule_id]
    assert rule.pattern.search(positive), f"{rule_id} missed: {positive!r}"


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_ignores_near_miss(rule_id, rule_examples):
    _, near_miss = rule_examples[rule_id]
    rule = RULES_BY_ID[rule_id]
    assert not rule.pattern.search(near_miss), f"{rule_id} wrongly matched: {near_miss!r}"


@pytest.mark.parametrize(
    "line, expected",
    [
        ('password = "hunter2hunter2"', True), # secret-scanner:allow
        ('password = os.environ["X"]', False),
        ('password = ""', False),
        ('password = "changeme"', False),
    ],
)
def test_generic_password(tmp_path, line, expected):
    (tmp_path / "settings.py").write_text(line + "\n")
    findings = scan_path(tmp_path)
    found = any(f.rule_id == "generic-password" for f in findings)
    assert found == expected


def test_rule_ids_unique_and_described():
    assert len(RULE_IDS) == len(set(RULE_IDS)), "duplicate rule id"
    for rule in RULES:
        assert rule.description.strip(), f"{rule.id} has no description"


def test_three_secret_types_in_one_file(tmp_path, rule_examples):
    chosen = ["aws-access-key-id", "github-pat", "stripe-live-key"]
    lines = [rule_examples[rule_id][0] for rule_id in chosen]
    (tmp_path / "config.py").write_text("\n".join(lines) + "\n")

    findings = scan_path(tmp_path)

    assert len(findings) == 3
    assert {f.rule_id for f in findings} == set(chosen)