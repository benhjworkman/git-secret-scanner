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
