"""Run a fixed pair of firmware regressions and persist the evidence."""

import json
import shutil
from hashlib import sha256
from pathlib import Path

from observatory import __version__
from observatory.emulation.bundle import digest
from observatory.emulation.compare import differential_result
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import ObservableTrace, TraceNormalizer
from observatory.emulation.scenario import ScenarioSpec, run_scenario
from observatory.loader import hash_binary
from observatory.storage.artifacts import artifact_path, put_artifact
from observatory.storage.index import index_run, open_index
from observatory.svd.profile import load_target_profile


def _digest(value: object) -> str:
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def run_pair(
    left: Path,
    right: Path,
    profile: Path,
    scenario: Path,
    policy: Path,
    store: Path,
    renode: str,
    timeout_s: float,
) -> dict[str, object]:
    target = load_target_profile(profile)
    spec = ScenarioSpec.load(scenario)
    rules = Policy.load(policy)
    a, b = hash_binary(left, target), hash_binary(right, target)
    executable = shutil.which(renode)
    if not executable:
        raise ValueError(f"Renode executable not found: {renode}")
    executable = str(Path(executable).resolve())
    environment = _digest([__version__, digest(Path(executable))])

    def observe(path: Path) -> ObservableTrace:
        log = run_scenario(spec, profile, path, renode=executable, timeout_s=timeout_s)
        return TraceNormalizer().normalize(log)

    first, second = observe(left), observe(right)
    for trace, source in ((first, a), (second, b)):
        if (
            trace.binary_sha256 != source.binary_sha256
            or trace.profile_sha256 != source.profile_sha256
            or trace.scenario != spec
        ):
            raise ValueError("trace provenance mismatch")
    result = differential_result(first, second, rules)
    if not target.renode_repl_path:
        raise ValueError("missing Renode platform")
    settings = _digest(
        [
            spec.model_dump(),
            rules.model_dump(),
            first.emulator_assumptions.model_dump(),
            first.cpu_mips,
            digest(profile.parent / target.renode_repl_path),
        ]
    )
    artifacts = store / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    with open_index(artifacts / "runs.sqlite") as db:
        key = index_run(db, a, b, environment_sha256=environment, settings_sha256=settings)

        def save(trace: ObservableTrace) -> str:
            blob = put_artifact(db, store, key, "emulation_results", trace.model_dump(mode="json"))
            return str(artifact_path(store, blob))

        paths = [save(first), save(second)]
        report = put_artifact(db, store, key, "diff_findings", result.model_dump(mode="json"))
    passed = not result.differences and all(
        check.status == "pass"
        for side in (result.invariants.left, result.invariants.right)
        for check in side.outcomes.values()
    )
    return {
        "run_id": key,
        "passed": passed,
        "differences": len(result.differences),
        "traces": paths,
        "report": str(artifact_path(store, report)),
    }
