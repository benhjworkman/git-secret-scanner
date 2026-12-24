import hashlib
from dataclasses import dataclass
from pathlib import Path

'''
dataclass lets python write __init__, __repr__ and __eq__ for me
frozen=True can't be changed after creation (safer)

file - which file
line_number - integer (make it 1-based)
rule_id - what sort of key it is
match - the matched text we've found
'''
@dataclass(frozen=True)
class Finding:
    file: Path
    line_number: int
    rule_id: str
    match: str

    #for history scans
    commit: str = ""
    author: str = ""
    date: str = ""

    @property
    def masked(self) -> str:
        #mask a found secret
        return mask(self.match)

    @property
    def fingerprint(self) -> str:
        #SHA-256 hash of the secret: identifies without revealing it
        return fingerprint(self.match)



def mask(secret: str, visible: int = 4) -> str:
    if len(secret) <= visible:
        return "*" * len(secret)
    return secret[:visible] + "*" * (len(secret) - visible)

def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()
