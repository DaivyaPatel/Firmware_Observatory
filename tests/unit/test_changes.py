import pytest

from observatory.diff.changes import Kind, classify
from observatory.diff.matching import Match
from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions

PAIR = Match(10, 100, 1.0, "exact")


def site(pc, *, read=False, **kwargs):
    return HardwareAccessRecord.model_validate(
        dict(
            function_address=10 if pc < 100 else 100,
            function_name="fixture",
            instruction=pc,
            sequence=0,
            source="raw",
            access_type="READ" if read else "WRITE",
            width_bytes=4,
            address=0x40004400,
            confidence="EXACT",
            expression=None,
            call_contexts=[],
            peripheral="USART2",
            register="SR",
            register_address=0x40004400,
            tested_mask=0,
            modified_mask=None,
            bitfields_tested=[],
            bitfields_modified=[],
            store_source=None,
            branch_addresses=[],
            controls_branch=False,
            flows_to_ram_buffer=False,
            isr_reachable=False,
            reaching_vectors=[],
        )
        | kwargs
    )


def hw(*records):
    return HardwareInteractions(
        binary_sha256="a" * 64, profile_sha256="b" * 64, svd_sha256="c" * 64, records=list(records)
    )


def test_writes_are_matched_by_register_and_width_across_relocation():
    old = hw(site(10), site(12), site(14, read=True))
    new = hw(site(100), site(102, width_bytes=1), site(104, confidence="BOUNDED_VSA"))
    added, removed = classify(old, new, [PAIR])
    assert added.kind == Kind.WRITE_ADDED and added.after[0].instruction == 102
    assert removed.kind == Kind.WRITE_REMOVED and len(removed.before) == 2
    assert not classify(old, new, [])
    assert not classify(hw(site(10)), hw(site(108)), [PAIR])


def test_reject_incompatible_evidence():
    with pytest.raises(ValueError, match="one-to-one"):
        classify(hw(), hw(), [PAIR, PAIR])
    with pytest.raises(ValueError, match="SVD"):
        classify(hw(), hw().model_copy(update={"svd_sha256": "d" * 64}), [PAIR])


def test_status_masks_ignore_repeated_reads():
    a = hw(site(10, read=True, tested_mask=32), site(12, read=True, tested_mask=32))
    assert not classify(a, hw(site(100, read=True, tested_mask=32)), [PAIR])
    (result,) = classify(a, hw(site(100, read=True, tested_mask=40)), [PAIR])
    assert result.kind == Kind.STATUS_MASK_CHANGED


def test_rmw_direction_and_constant_values():
    def bits(pc, kind):
        return site(
            pc,
            access_type="RMW",
            modified_mask=8,
            store_source=dict(kind=kind, mask=8, load_instruction=pc - 2, load_sequence=1),
        )

    old = hw(bits(12, "RMW_SET_BITS"))
    assert not classify(old, hw(bits(102, "RMW_SET_BITS")), [PAIR])
    (result,) = classify(old, hw(bits(102, "RMW_CLEAR_BITS")), [PAIR])
    assert result.kind == Kind.CONTROL_MASK_CHANGED
    assert not classify(old, hw(site(100, store_source=dict(kind="DYNAMIC_WRITE"))), [PAIR])
    (change,) = classify(
        hw(site(10, store_source=dict(kind="CONST_WRITE", value=1))),
        hw(site(100, store_source=dict(kind="CONST_WRITE", value=0))),
        [PAIR],
    )
    assert change.kind == Kind.WRITE_VALUE_CHANGED


def reports(base, *, bounded=True, step=1):
    from observatory.driver_analysis.polling import BoundEvidence
    from observatory.driver_analysis.report import Behavior, DriverBehaviorReport
    from observatory.ghidra_bridge.cfg import ProgramCFG

    behavior = Behavior(
        kind="TIMEOUT_BOUNDED" if bounded else "NO_EXIT_BOUND_IDENTIFIED",
        confidence="HIGH",
        accesses=[site(base, read=True)],
        branch=base + 2,
        loop_headers=[base],
        stores=[],
        comparisons=[],
        bounds=[BoundEvidence("counter", base + 4, base + 6)] if bounded else [],
    )
    report = DriverBehaviorReport(**hw().model_dump(exclude={"records"}), behaviors=[behavior])
    cfg = ProgramCFG.model_validate(
        dict(
            program_name="test",
            binary_sha256=report.binary_sha256,
            profile_sha256=report.profile_sha256,
            ghidra_function_count=1,
            functions=[
                dict(
                    entry=base,
                    name="poll",
                    size=8,
                    auto_named=False,
                    stack_frame_size=0,
                    blocks=[
                        dict(
                            start=base,
                            end=base + 7,
                            instructions=[
                                dict(address=base + offset, mnemonic=name, constants=constants)
                                for offset, name, constants in [
                                    (0, "ldr", []),
                                    (2, "beq", [base]),
                                    (4, "subs", [step]),
                                    (6, "bne", [base]),
                                ]
                            ],
                        )
                    ],
                )
            ],
        )
    )
    return report, cfg


def test_polling_evidence_compares_checks_not_addresses():
    from observatory.diff.behavior import compare_behaviors

    a, cfg = reports(10)
    b, other = reports(100)
    assert not compare_behaviors(a, b, cfg, other, [PAIR])
    for options in (dict(bounded=False), dict(step=2)):
        b, other = reports(100, **options)
        (change,) = compare_behaviors(a, b, cfg, other, [PAIR])
        assert change.kind == Kind.POLLING_EXIT_CHANGED
        assert change.old_checks != change.new_checks
    b.behaviors.clear()
    assert not compare_behaviors(a, b, cfg, other, [PAIR])


def test_ingestion_compares_only_reported_sites():
    from observatory.diff.behavior import compare_behaviors

    a, cfg = reports(10)
    b, other = reports(100)
    for report, base, graph in ((a, 10, cfg), (b, 100, other)):
        item = report.behaviors[0]
        item.kind = "RAM_INGESTION"
        item.branch = None
        item.bounds = []
        item.comparisons = [base + 4]
        graph.functions[0].blocks[0].instructions[2].mnemonic = "cmp"
    assert not compare_behaviors(a, b, cfg, other, [PAIR])
    other.functions[0].blocks[0].instructions[2].constants = [2]
    (change,) = compare_behaviors(a, b, cfg, other, [PAIR])
    assert change.kind == Kind.INGESTION_COMPARISON_CHANGED
    assert change.new_checks == ((104, "cmp 2"),)
    b.behaviors[0].comparisons = []
    assert compare_behaviors(a, b, cfg, other, [PAIR])[0].new_checks == ()
    b.behaviors[0].comparisons = [999]
    with pytest.raises(ValueError, match="missing comparison"):
        compare_behaviors(a, b, cfg, other, [PAIR])


def test_isr_vectors_and_changed_match():
    def irq(pc, vector):
        return site(pc, isr_reachable=True, reaching_vectors=[vector])

    a = hw(irq(10, "USART2_IRQHandler"))
    b = hw(irq(100, "USART2_IRQHandler"))
    assert not classify(a, b, [PAIR])
    (change,) = classify(a, b, [Match(10, 100, 0.8, "assignment")])
    assert change.kind == Kind.ISR_FUNCTION_CHANGED and change.interrupt
    (change,) = classify(a, hw(irq(100, "TIM2_IRQHandler")), [PAIR])
    assert change.kind == Kind.ISR_REACHABILITY_CHANGED
    assert not classify(hw(site(10, reaching_vectors=["Reset_Handler"])), hw(site(100)), [PAIR])


def test_error_branch_counts_require_named_error_fields():
    def status(pc, fields):
        return site(
            pc, read=True, bitfields_tested=fields, branch_addresses=[pc + 2], controls_branch=True
        )

    old = hw(status(10, ["RXNE", "ORE"]))
    assert not classify(old, hw(status(100, ["RXNE", "ORE"])), [PAIR])
    (change,) = classify(old, hw(status(100, ["RXNE"])), [PAIR])
    assert change.kind == Kind.ERROR_BRANCH_REMOVED
    assert change.old_checks == ((12, "ORE"),) and not change.new_checks
    assert not classify(hw(status(10, ["RXNE"])), hw(site(100, read=True)), [PAIR])


def test_interrupt_context_promotes_config_review():
    from observatory.diff.priority import prioritize

    (item,) = prioritize(
        classify(hw(), hw(site(100, isr_reachable=True, reaching_vectors=["IRQ_1"])), [PAIR])[:1]
    )
    assert item.score >= 90
    ranked = prioritize(
        classify(hw(), hw(site(100, isr_reachable=True, reaching_vectors=["IRQ_1"])), [PAIR])
    )
    assert ranked[0].finding.kind == Kind.WRITE_ADDED and ranked[0].score > 90


def test_static_diff_cli_preserves_ambiguity_and_requires_instruction_evidence():
    import json
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from typer.testing import CliRunner

    from observatory.cli import app
    from observatory.diff.static import StaticDiff

    with TemporaryDirectory(dir=Path.cwd()) as directory:
        root = Path(directory)
        matches = root / "matches.json"
        comparison = dict(
            schema_version="1.0",
            left_sha256="a" * 64,
            right_sha256="d" * 64,
            hardware_context=True,
            threshold=0.58,
            margin=0.04,
            top_k=3,
            matches=[dict(left=10, right=100, score=0.8, method="assignment")],
            unmatched_left=[],
            unmatched_right=[200],
            ambiguous=[
                dict(
                    side="left",
                    entry=20,
                    candidates=[
                        dict(entry=100, similarity=0.7, delta=0.0, evidence="POSSIBLE_INLINE")
                    ],
                )
            ],
        )
        matches.write_text(json.dumps(comparison), encoding="utf-8")
        args = ["static-diff", str(matches)]
        for name, entry, digest in [("old", 10, "a" * 64), ("new", 100, "d" * 64)]:
            folder = root / name
            folder.mkdir()
            cfg = folder / "ProgramCFG.json"
            args.append(str(cfg))
            functions = [
                dict(
                    entry=i,
                    name="fixture",
                    size=2,
                    auto_named=False,
                    stack_frame_size=0,
                    blocks=[
                        dict(start=i, end=i + 1, instructions=[dict(address=i, mnemonic="str")])
                    ],
                )
                for i in (entry, entry * 2)
            ]
            cfg.write_text(
                json.dumps(
                    dict(
                        program_name=name,
                        binary_sha256=digest,
                        profile_sha256="b" * 64,
                        ghidra_function_count=2,
                        functions=functions,
                    )
                ),
                encoding="utf-8",
            )
            hardware = hw(site(10)) if name == "old" else hw()
            hardware.binary_sha256 = digest
            (folder / "HardwareInteractions.json").write_text(
                hardware.model_dump_json(by_alias=True), encoding="utf-8"
            )
            (folder / "DriverBehaviors.json").write_text(
                json.dumps(
                    dict(
                        binary_sha256=digest,
                        profile_sha256="b" * 64,
                        svd_sha256="c" * 64,
                        behaviors=[],
                    )
                ),
                encoding="utf-8",
            )

        runner = CliRunner()
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        output = root / "StaticDiff.json"
        raw = output.read_bytes()
        report = StaticDiff.model_validate_json(raw)
        assert report.comparison.unmatched_right == [200]
        assert report.comparison.ambiguous[0].entry == 20
        (change,) = report.changes
        assert change.finding.kind == Kind.WRITE_REMOVED
        assert change.finding.before[0].register_name == "SR"
        assert change.old_instructions[0].mnemonic == "str" and not change.new_instructions
        invalid = json.loads(raw)
        invalid["changes"][0]["old_instructions"] = []
        with pytest.raises(ValueError, match="instruction evidence mismatch"):
            StaticDiff.model_validate_json(json.dumps(invalid))
        (root / "old" / "HardwareInteractions.json").write_text(
            hw(site(12)).model_dump_json(by_alias=True), encoding="utf-8"
        )
        assert "missing CFG instruction" in runner.invoke(app, args).output
        comparison["unmatched_left"] = [10]
        matches.write_text(json.dumps(comparison), encoding="utf-8")
        assert "function coverage" in runner.invoke(app, args).output
        assert output.read_bytes() == raw
