import shutil
from datetime import date
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "acme"
TODAY = date(2027, 1, 15)


@pytest.fixture
def acme(tmp_path) -> Path:
    """A fresh copy of the deliberately vulnerable example organisation."""
    dst = tmp_path / "acme"
    shutil.copytree(EXAMPLE, dst, ignore=shutil.ignore_patterns(".ai-safety-agent"))
    return dst


def write_engagement(root: Path, extra_targets: str = "", actions: str = '"scan", "propose", "apply"',
                     valid_until: str = "2027-12-31", approvers: str = '["Jane Citizen"]') -> Path:
    p = root / "engagement.toml"
    p.write_text(f"""
[engagement]
id = "T-1"
organisation = "Test Org"
authorised_by = "Jane Citizen"
authoriser_role = "CTO"
authorisation_reference = "test"
valid_from = 2026-01-01
valid_until = {valid_until}
allowed_actions = [{actions}]
approvers = {approvers}

[[targets]]
id = "repo"
type = "repository"
path = "repo"
apply_allowed = true
{extra_targets}
""")
    (root / "repo").mkdir(exist_ok=True)
    return p
