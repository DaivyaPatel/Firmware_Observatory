# ruff: noqa: F821
# Verify both analysis inputs passed by the headless runner.
# @category Firmware Observatory

import os

args = getScriptArgs()  # type: ignore[name-defined]
if len(args) != 2:
    raise ValueError("expected MemoryModel JSON and TargetProfile paths")
model_path, profile_path = args
if not os.path.isfile(model_path) or not os.path.isfile(profile_path):
    raise ValueError("analysis input path does not exist")
with open(model_path) as source:
    payload = source.read()
if '"known_facts"' not in payload or '"inferred_config"' not in payload:
    raise ValueError("MemoryModel JSON is missing required sections")
println("Firmware analysis inputs verified")  # type: ignore[name-defined]
