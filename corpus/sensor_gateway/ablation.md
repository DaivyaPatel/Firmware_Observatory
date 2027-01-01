# Does hardware context improve stripped firmware matching?

Across 45 Sensor Gateway build pairs, adding hardware features to the
matcher changed **zero rankings**. This measures the incremental value of
context during matching. Both modes still classify hardware changes and
use the same structural fallback for prioritization.

## Experiment

Ten raw images span v1.0 and v1.1 at O0, O1, O2, Os and O2 with LTO.
Each unordered pair runs twice. Only after ranking do we consult the
corresponding ELF for unique function names at unique recovered entries.
Recall therefore measures comparable recovered functions. Inlined or
unrecovered functions can disappear from the denominator.

| Metric per mode | Structural | With hardware context |
|---|---:|---:|
| Correct scored matches | 437/437 | 437/437 |
| Comparable functions matched | 437/491 | 437/491 |
| Matches without usable labels | 45 | 45 |
| Ambiguous entries across both sides | 140/1296 | 140/1296 |
| First relevant result in top 1 | 0/25 | 0/25 |
| In top 3 or in top 5 | 6/25 | 6/25 |
| Mean reciprocal rank | 0.1467 | 0.1467 |

The last three rows use only cross-version pairs. The reviewed change
is bounded diagnostic instrumentation in `protocol_feed` and
`protocol_reset`. Six pairs ranked the first relevant function second,
four ranked it sixth and fifteen had no hit. Thus (6/2 + 4/6)/25 = 0.1467.
High match precision alone did little to put this change first. Builds
share source and are correlated. There is no v1.5 control in this sample,
so the false-positive rate remains unknown.

## One O2 pair under Renode 1.17.1

Both queues begin with `main`, `protocol_feed`, `protocol_feed_timed`.
The ELF places `protocol_feed` at 0x08000454 and 0x08000458 respectively.
The USART2 handler stays at 0x08000344. The stock UART smoke scenario sends
AA 00 01 07. Each normalized recording contains 22 events. Startup times
and some instruction counts differ. These selected observations agree:

| Virtual us | PC | Event | Value |
|---:|---|---|---|
| 1173.76 | 0x08000358 | USART2.DR read at 0x40004404 | 0xAA |
| 1347.51 | 0x08000358 | USART2.DR read at 0x40004404 | 0x00 |
| 1521.26 | 0x08000358 | USART2.DR read at 0x40004404 | 0x01 |
| 1695.02 | 0x08000350 | USART2.SR read at 0x40004400 | 0xE0 |
| 1695.02 | 0x08000358 | USART2.DR read at 0x40004404 | 0x07 |
| 1695.26 | | PD12 high | 1 |

The valid frame exercises the common receive path. It gives no evidence
about oversized input or physical UART timing. The matcher consumes static
exports only. The replay independently checks the register interpretation.

## Reproduce

Use Bash in the repository root with the editable installation, GNU Make,
Clang/LLD and LLVM utilities (O2 manifest reports Clang 21.1.8), Ghidra
11.3.1 in `GHIDRA_INSTALL_DIR` and Renode on PATH. Start in a clean build
directory. The standard matrix omits O1, so override its flags and output
directory separately. Skip build and export if the ten exports already exist.

```bash
set -e
root=corpus/sensor_gateway/build/llvm
make -C corpus/sensor_gateway TOOLCHAIN=llvm matrix
for v in v1.0 v1.1; do
  make -C corpus/sensor_gateway TOOLCHAIN=llvm VERSION="$v" OPT_FLAGS=-O1 BUILD_DIR="build/llvm/$v/O1"
done
python - <<'PY'
import os
from pathlib import Path
from observatory.ghidra_bridge import GhidraHeadlessRunner
from observatory.loader import MemoryModel, load_bin
from observatory.svd.profile import load_target_profile

root = Path("corpus/sensor_gateway/build/llvm")
path = Path("profiles/stm32f407vg.yaml")
profile = load_target_profile(path)
runner = GhidraHeadlessRunner(Path(os.environ["GHIDRA_INSTALL_DIR"]), root / "projects")
for binary in sorted(root.glob("v*/*/gateway.bin")):
    model = MemoryModel.from_raw(load_bin(binary.read_bytes(), profile), profile)
    runner.run(binary, memory_model=model, target_profile_path=path,
               cfg_output=binary.with_name("ProgramCFG.json"),
               pcode_output=binary.with_name("ProgramPcode.json"))
PY
for p in "$root"/v*/*/ProgramPcode.json; do
  observatory export-hardware "$p" --profile profiles/stm32f407vg.yaml
done
python -m observatory.ablation "$root" results.json
for v in v1.0 v1.1; do
  observatory run-scenario emulation/scenarios/gateway_smoke.yaml profiles/stm32f407vg.yaml "$root/$v/O2/gateway.bin" > "$v.run.json"
  observatory analyze "$v.run.json" --json > "$v.trace.json"
done
```

Use a fresh results path. Check the pair count before comparing metrics.
The recorded O2 binary SHA-256 values in version order are

```text
7abde72803a7639d1098a9c8dc11397c20e2529ec56f35b3029bef57a5105d07
22b5b25281efec807018852b62763ae493273d14287f9056f9b552a1eaa9fcee
```
