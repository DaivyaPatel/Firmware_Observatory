"""Exercise the packaged Jython walker with deterministic decompiler results."""

import json
import runpy
import sys
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from pydantic import ValidationError

from observatory.ghidra_bridge import ProgramPcode


def _op(opcode: int) -> Mock:
    op = Mock()
    op.getOpcode.return_value = opcode
    op.getInputs.return_value = []
    op.getOutput.return_value = None
    seq = op.getSeqnum.return_value
    seq.getTarget.return_value.getOffset.return_value = 0x8000100
    seq.getTime.return_value = 3
    space, pointer, value = Mock(), Mock(), Mock()
    space.getOffset.return_value = 1
    pointer.getAddress.return_value.getAddressSpace.return_value.getName.return_value = "register"
    pointer.getOffset.return_value = 12
    pointer.getSize.return_value = 4
    pointer.getUniqueId.return_value = 7
    pointer.isConstant.return_value = False
    pointer.isAddress.return_value = False
    pointer.getDef.return_value = None
    pointer.isInput.return_value = False
    value.getSize.return_value = 2
    op.getInput.side_effect = [space, pointer, value].__getitem__
    op.getOutput.return_value = value
    return op


@pytest.mark.parametrize("failure", ["timeout", "incomplete", "exception"])
def test_fallback_is_local_to_failed_function(failure: str) -> None:
    program = Mock()
    program.getExecutableSHA256.return_value = "a" * 64
    manager = program.getFunctionManager.return_value
    functions = [Mock(), Mock()]
    for i, function in enumerate(functions):
        function.getEntryPoint.return_value.getOffset.return_value = 0x8000100 + i * 16
        function.isExternal.return_value = False
        function.getName.return_value = f"helper_{i}"
        function.getCalledFunctions.return_value = functions[i + 1 :]
    manager.getFunctions.return_value = functions
    manager.getFunctionCount.return_value = 2
    instruction = Mock()
    instruction.getFlowType.return_value.isJump.return_value = False
    instruction.getAddress.return_value.getOffset.return_value = 0x8000100
    instruction.getPcode.return_value = [_op(0), _op(3)]
    program.getListing.return_value.getInstructions.return_value = [instruction]
    api = Mock()
    decompiler = api.DecompInterface.return_value
    failed, success = Mock(), Mock()
    failed.isTimedOut.return_value = failure == "timeout"
    failed.decompileCompleted.return_value = False
    failed.getErrorMessage.return_value = "incomplete"
    success.isTimedOut.return_value = False
    high = success.getHighFunction.return_value
    high.getFunctionPrototype.return_value.getNumParams.return_value = 0
    success.getHighFunction.return_value.getPcodeOps.return_value = [_op(2)]
    decompiler.decompileFunction.side_effect = [
        RuntimeError("failed") if failure == "exception" else failed,
        success,
    ]
    modules = {
        "ghidra.app.decompiler": api,
        "ghidra.program.model.pcode": Mock(PcodeOp=Mock(LOAD=2, STORE=3)),
        "java.lang": Mock(Exception=Exception),
    }
    source = Mock()
    source.getParentFile.return_value.getAbsolutePath.return_value = str(
        Path("core/observatory/ghidra_bridge/scripts").resolve()
    )
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder, patch.dict(sys.modules, modules):
        output = Path(folder) / "ProgramPcode.json"
        runpy.run_path(
            "core/observatory/ghidra_bridge/scripts/ExportPcode.py",
            init_globals={
                "currentProgram": program,
                "getSourceFile": lambda: source,
                "monitor": Mock(),
                "println": Mock(),
                "getScriptArgs": lambda: [str(output), "5", "none"],
            },
        )
        payload = json.loads(output.read_bytes())
    first, second = ProgramPcode.model_validate(payload).functions
    assert first.source == "raw" and failure in first.fallback_reason
    assert first.callees == [second.entry] and second.callees == []
    assert second.source == "high" and second.fallback_reason is None
    assert [op.opcode for op in first.operations] == ["STORE"]
    assert second.operations[0].opcode == "LOAD"
    assert first.operations[0].address.offset == 12
    for function in (first, second):
        assert function.operations[0].classification == "UNRESOLVED_MMIO"
        assert function.operations[0].expression
    assert second.operations[0].width == 2
    assert [call.args[1] for call in decompiler.decompileFunction.call_args_list] == [5, 5]
    decompiler.dispose.assert_called_once()
    payload["functions"][0]["fallback_reason"] = None
    with pytest.raises(ValidationError, match="fallback reason"):
        ProgramPcode.model_validate(payload)
