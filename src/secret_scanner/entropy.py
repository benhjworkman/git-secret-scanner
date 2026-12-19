import math
import re
from collections import Counter

HIGH_ENTROPY_RULE_ID = "high-entropy-string"

MIN_LENGTH = 20
BASE64_THRESHOLD = 4.5
HEX_THRESHOLD = 3.0

QUOTED_TEXT_RE = re.compile(r"""["']([A-Za-z0-0+/=_-]{20,})["']""")
ASSIGNED_TEXT_RE = re.compile(r"""[:=]\s*([A-Za-z0-9+/=_-]{20,})""")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

def shannon_entropy(s: str) -> float:
    """Average bits of information per character in s."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())

def candidates(line:str) -> list[str]:
    """Strings on this line that are worth an entropy check."""
    if "data:" in line and ";base64," in line:
        return []
    found = []
    for regex in (QUOTED_TEXT_RE, ASSIGNED_TEXT_RE):
        for m in regex.finditer(line):
            value = m.group(1)
            if value not in found:
                found.append(value)
    return found

def is_high_entropy(value: str) -> bool:
    """True if value looks like a random, generated secret."""
    if len(value) < MIN_LENGTH or UUID_RE.match(value):
        return False
    if HEX_RE.match(value):
        return shannon_entropy(value) >= HEX_THRESHOLD
    return shannon_entropy(value) >= BASE64_THRESHOLD


def find_high_entropy(line: str) -> list[str]:
    """Every high-entropy candidate on a line."""
    return [value for value in candidates(line) if is_high_entropy(value)]