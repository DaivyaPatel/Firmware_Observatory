import json
from pathlib import Path

import pytest

from observatory.schemas import MODELS, VERSION, contract

ROOT = Path(__file__).resolve().parents[2] / "schemas" / VERSION


def test_frozen_contract_set() -> None:
    assert {p.name for p in ROOT.glob("*.schema.json")} == {
        f"{name}.schema.json" for name in MODELS
    }


@pytest.mark.parametrize("name", MODELS)
def test_serialization_matches_frozen_contract(name: str) -> None:
    frozen = json.loads((ROOT / f"{name}.schema.json").read_bytes())
    assert contract(name) == frozen
    assert "schema_version" in frozen["required"]
    assert frozen["properties"]["schema_version"]["const"] == VERSION.rsplit(".", 1)[0]
    if name in {"HardwareInteractions", "DriverBehaviors", "StaticDiff"}:
        fields = frozen["$defs"]["HardwareAccessRecord"]["properties"]
        assert "register" in fields
        assert "register_name" not in fields
