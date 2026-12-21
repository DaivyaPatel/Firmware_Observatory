"""ProgramCFG artifact shape and consistency checks."""

import hashlib

import pytest
from pydantic import ValidationError

from observatory.ghidra_bridge import ProgramCFG


def test_program_cfg_validates_function_and_edge_counts() -> None:
    payload = {
        "program_name": "gateway.bin",
        "binary_sha256": hashlib.sha256(b"gateway").hexdigest(),
        "ghidra_function_count": 1,
        "functions": [
            {
                "entry": 0x08000100,
                "size": 4,
                "name": "Reset_Handler",
                "auto_named": False,
                "calling_convention": "default",
                "stack_frame_size": 0,
                "blocks": [
                    {
                        "start": 0x08000100,
                        "end": 0x08000103,
                        "edges": [{"kind": "return", "destination": None}],
                        "instructions": [
                            {
                                "address": 0x08000100,
                                "mnemonic": "mov",
                                "constants": [1],
                                "string_references": [],
                            }
                        ],
                    }
                ],
            }
        ],
    }
    artifact = ProgramCFG.model_validate(payload)
    assert artifact.functions[0].blocks[0].edges[0].kind == "return"
    with pytest.raises(ValidationError, match="function count"):
        ProgramCFG.model_validate({**payload, "ghidra_function_count": 2})
    with pytest.raises(ValidationError, match="only return edges"):
        ProgramCFG.model_validate(
            {
                **payload,
                "functions": [
                    {
                        **payload["functions"][0],
                        "blocks": [
                            {
                                **payload["functions"][0]["blocks"][0],
                                "edges": [{"kind": "branch", "destination": None}],
                            }
                        ],
                    }
                ],
            }
        )
