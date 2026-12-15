import pytest

@pytest.fixture
def aws_key() -> str:
    return "AKIA" + "T3ST" *4