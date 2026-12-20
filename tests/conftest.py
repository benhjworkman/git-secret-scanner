import pytest

@pytest.fixture
def aws_key() -> str:
    return "AKIA" + "T3ST" *4

@pytest.fixture
def rule_examples() -> dict[str, tuple[str, str]]:
    """rule id : (a line that should match, a near miss that should not). """
    return {
        "aws-access-key-id": (
            "AKIA" + "T3ST" * 4,               # AKIA + 16
            "AKIA" + "T3ST" * 3 + "XYZ",       # AKIA + 15: one short
        ),
        "aws-secret-access-key": (
            "aws_secret_access_key = " + "a1B/" * 10,   # 40 chars after the name
            "aws_secret_access_key = " + "a1B/" * 9,    # only 36
        ),
        "github-pat": (
            "ghp_" + "a1B2" * 9,               # 36 after ghp_
            "ghp_" + "a1B2" * 8,               # 32: too short
        ),
        "github-oauth-app-refresh": (
            "gho_" + "a1B2" * 9,
            "ghx_" + "a1B2" * 9,               # x isn't one of o, u, s, r
        ),
        "github-fine-grained-token": (
            "github_" + "pat_" + "a1B2" * 20 + "_x",    # 80 + 2 = 82
            "github_" + "pat_" + "a1B2" * 10,           # 40: too short
        ),
        "private-key": (
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "-----BEGIN " + "PUBLIC KEY-----",
        ),
        "stripe-live-key": (
            "sk_" + "live_" + "a1B2" * 6,      # 24 chars
            "sk_" + "test_" + "a1B2" * 6,      # test key, not live
        ),
        "slack-tokens": (
            "xox" + "b-" + "1234567890-abcdEFGH",
            "xox" + "z-" + "1234567890-abcdEFGH",   # z isn't a Slack token type
        ),
        "slack-webhook-url": (
            "https://hooks.slack.com/services/" + "T0000/B0000/" + "a1B2" * 6,
            "https://hooks.slack.com/services/" + "T0000/B0000/" + "short",
        ),
        "google-api-key": (
            "AIza" + "a1B2c" * 7,              # 35 after AIza
            "AIza" + "a1B2c" * 6,              # 30: too short
        ),
        "json-web-token": (
            "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxIn0" + ".abc_DEF-123",
            "eyJ" + "hbGciOiJIUzI1NiJ9" + ".notajwt.abc",   # 2nd part doesn't start eyJ
        ),
        "sendgrid-api-key": (
            "SG." + "a" * 22 + "." + "b" * 43,
            "SG." + "a" * 21 + "." + "b" * 43,   # first part one short
        ),
        "npm-token": (
            "npm_" + "a1B2" * 9,
            "npm_" + "a1B2" * 8,
        ),
        "database-url-password": (
            "postgres://admin:" + "s3cretPw" + "@db.example.com:5432/app",
            "postgres://localhost:5432/app",     # no user:password@
        ),
        "generic-password": (
            'password = "' + "hunter2" * 2 + '"',
            'password = "' + "short" + '"',      # under 8 characters
        ),
    }


@pytest.fixture
def random_token() -> str:
    """Fake 40-character token that looks random but matches non rule:
    
    random.Random(1234) always produces the same, so the test gets the same token every run."""

    import random
    import string

    alphabet = string.ascii_letters + string.digits
    return "".join(random.Random(1234).choices(alphabet, k=40))