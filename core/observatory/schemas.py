"""Export versioned JSON Schema contracts for persisted analysis artifacts."""

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from observatory.diff.static import StaticDiff
from observatory.driver_analysis.hardware import HardwareInteractions
from observatory.driver_analysis.report import DriverBehaviorReport
from observatory.emulation.bundle import FailureBundle
from observatory.loader import MemoryModel

VERSION = "1.0.0"
MODELS: dict[str, type[BaseModel]] = {
    "MemoryModel": MemoryModel,
    "HardwareInteractions": HardwareInteractions,
    "DriverBehaviors": DriverBehaviorReport,
    "StaticDiff": StaticDiff,
    "FailureBundle": FailureBundle,
}


def contract(name: str) -> dict[str, Any]:
    schema = MODELS[name].model_json_schema(mode="serialization", by_alias=True)
    wire_version = VERSION.rsplit(".", 1)[0]
    if schema["properties"]["schema_version"]["const"] != wire_version:
        raise ValueError(f"{name} has an incompatible schema version")
    # Writers always serialize this field, even when the reader supplies a default.
    schema["required"] = sorted(set(schema.get("required", [])) | {"schema_version"})
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"urn:firmware-observatory:{name}:{VERSION}",
        **schema,
    }


def export(directory: Path) -> None:
    contracts = {name: contract(name) for name in MODELS}
    directory.mkdir(parents=True, exist_ok=False)
    for name, schema in contracts.items():
        path = directory / f"{name}.schema.json"
        path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    export(Path("schemas") / VERSION)
