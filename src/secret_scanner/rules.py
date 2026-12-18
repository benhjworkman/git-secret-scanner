import re
from collections.abc import Callable
from dataclasses import dataclass

@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    pattern: re.Pattern
    is_secret: Callable[[str], bool] | None = None

PLACEHOLDERS = {"changeme", "password", "<your-password>", "example", "xxxxxxxx"}


def _looks_like_real_password(value: str) -> bool:
    v = value.lower()
    if v in PLACEHOLDERS:
        return False
    if (v.startswith("<") and v.endswith(">")) or v.startswith("${"):
        return False
    return True

RULES: list[Rule] = [
    Rule(
        id="aws-access-key-id",
        description="AWS access key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    Rule(
        id="aws-secret-access-key",
        description="AWS secret access key",
        pattern=re.compile(r"""(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"""),
    ),
    Rule(
        id="github-pat",
        description="GitHub personal access token",
        pattern=re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    ),
    Rule(
        id="github-oauth-app-refresh",
        description="GitHub OAuth, app and refresh tokens",
        pattern=re.compile(r"\bgh[ousr]_[A-Za-z0-9]{36}\b"),
    ),
    Rule(
        id="github-fine-grained-token",
        description="GitHub fine-grained token",
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    ),
    Rule(
        id="private-key",
        description="Private key block",
        pattern=re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    ),
    Rule(
        id="stripe-live-key",
        description="Stripe live keys",
        pattern=re.compile(r"\b[sr]k_live_[A-Za-z0-9]{24,99}\b"),
    ),
    Rule(
        id="slack-tokens",
        description="Slack tokens",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    ),
    Rule(
        id="slack-webhook-url",
        description="Slack webhook URL",
        pattern=re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    ),
    Rule(
        id="google-api-key",
        description="Google API key",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    ),
    Rule(
        id="json-web-token",
        description="JSON Web Token",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ),
    Rule(
        id="sendgrid-api-key",
        description="SendGrid API key",
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ),
    Rule(
        id="npm-token",
        description="npm token",
        pattern=re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    ),
    Rule(
        id="database-url-password",
        description="Database URL with a password",
        pattern=re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:@\s/]+:[^@\s/]+@[^\s/]+"),
    ),
    Rule(
        id="generic-password",
        description="Generic password",
        pattern=re.compile(r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*["']([^"']{8,})["']"""),
        is_secret=_looks_like_real_password,
    ),
]