import re
from collections.abc import Callable
from dataclasses import dataclass

@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    pattern: re.Pattern
    is_secret: Callable[[str], bool] | None = None

RULES: list[Rule] = [
    Rule(
        id="aws-access-key-id",
        description="AWS access key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    Rule(
        id="aws-secret-access-key",
        description="AWS secret access key",
        pattern=re.compile(r""),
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
        pattern=re.compile(r""),
    ),
    Rule(
        id="private-key",
        description="Private key block",
        pattern=re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    ),
    # TODO: the other 11
    Rule(
        id="stripe-live-key",
        description="Stripe live keys",
        pattern=re.compile(r""),
    ),
    Rule(
        id="slack-tokens",
        description="Slack tokens",
        pattern=re.compile(r""),
    ),
]