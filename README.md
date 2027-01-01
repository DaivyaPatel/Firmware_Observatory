# Firmware Observatory

Binary-level hardware behavior recovery and regression testing for embedded firmware.

Firmware Observatory analyzes compiled ARM Cortex-M firmware images alongside microcontroller peripheral descriptions (CMSIS-SVD) to recover hardware interactions, find behaviorally significant differences between firmware versions, and verify regressions through deterministic Renode emulation and physical hardware validation.

---

## Architecture

```mermaid
flowchart LR
    Images[ARM ELF or BIN] --> Loader[Memory model and vectors]
    Profile[Target profile] --> Loader
    Loader --> Static[Ghidra P-Code and SVD analysis]
    Static --> Diff[Driver behaviors and static diff]
    Images --> Replay[Renode scenario replay]
    Profile --> Replay
    Replay --> Traces[Normalized traces]
    Traces --> Checks[Policy checks and trace diff]
    Checks --> Bundle[Failure bundle]
    Bundle --> Report[Offline report]
    Bundle --> Pi[Optional Pi and STM32 verification]
```

## Installation (Development)

From the repository root, use **Python 3.11+**. Run the activation command for your shell.

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

python -m pip install -e ".[dev]"
observatory --version
observatory doctor
```

Missing external tools in `doctor` are expected on a Python-only setup.
Use `doctor --strict` to require the full toolchain.

## Offline quickstart

These synthetic recordings exercise timeout recovery without firmware builds,
Ghidra, Renode or hardware. In Bash or PowerShell 7.4+, run

```bash
observatory analyze tests/fixtures/regression/recovered.json --json > recovered.trace.json
observatory analyze tests/fixtures/regression/silent.json --json > silent.trace.json
observatory test emulation/invariants/truncated_frame_timeout.yaml recovered.trace.json recovered.trace.json --summary
observatory test emulation/invariants/truncated_frame_timeout.yaml recovered.trace.json silent.trace.json --summary
```

The control exits 0. The last command intentionally exits 1. The right
recording lacks the PD12 response within 2 virtual milliseconds after the
valid frame, so both recovery and response timing fail. Older Windows
PowerShell versions can use `cmd /c "observatory analyze ... > ..."` for
each redirection to preserve UTF-8.

### Command output

Use `--json` after any subcommand for machine-readable results. Interactive
commands show Rich tables. Redirected output retains the existing JSON or
file-write message by default. File writers return paths and available counts
with `--json`. Diagnostics go to stderr.

### Paired regression

From the repository root with Renode on PATH, run

```bash
observatory run-all a.bin b.bin --profile profiles/stm32f407vg.yaml
```

The default Sensor Gateway timeout scenario and policy can be replaced
together with `--scenario` and `--policy`. Each image runs in a fresh Renode
process. The result points to normalized traces and a comparison report
under `<store>/artifacts` alongside `runs.sqlite`. Pass `--store` to change the
root. Exit codes are 0 for matching passes, 1 for differences or unmet
checks, and 2 for execution errors.

Use `load` for raw image inspection, `analyze` to normalize a recorded log,
`diff` to compare traces and `test` to check a policy. `fuzz` groups existing
differential reports offline without generating inputs. `hw-verify BUNDLE`
checks serial eligibility. Add `--report FILE` to recompute verdicts from
saved Pi captures. Hardware programming remains a separate Pi command.

### Offline HTML reports

```bash
observatory report artifacts/case --output report.html
```

Supply a verified failure bundle and a new HTML path. Add `--queue
TestingPriorityQueue.json` for static changes or `--hardware
HardwareValidationResult.json` for saved Pi verdicts. The report checks
queue provenance and recomputes hardware comparisons before rendering.
Open the result offline. It contains trace details and local replay paths,
so review it before sharing. Replay still requires the bundle and Renode.

## Artifact contracts

[JSON Schemas](schemas/1.0.0) describe the serialized memory model,
hardware interactions, driver behaviors, static diff and failure manifest.
Contract release `1.0.0` uses the existing `schema_version` value `"1.0"`.
The application version is independent. Use the Python readers for
cross-field validation and file digest checks.

Keep released directories immutable. Patch releases clarify documentation
without changing accepted data. Minor releases add optional fields and
retain a reader for previous data. Breaking changes require a major release.
Strict readers can reject unknown fields, so select a reader by wire version.
After updating the models and contract version, run
`python -m observatory.schemas` from the repository root. It refuses to
overwrite existing snapshots. The baseline uses Pydantic 2.14.4 and JSON
Schema Draft 2020-12. Review any generator drift before publishing.

## Local storage

Use `observatory.storage.index.open_index(path)` as a context manager.
It migrates SQLite metadata on open. `index_run` reuses the ordered binary
pair only for matching profile, environment and settings digests.
`list_runs` returns newest entries first and accepts a profile digest.

`observatory.storage.artifacts.put_artifact` publishes JSON under
`<root>/artifacts/<prefix>/<sha256>.json` using filesystem hard links.
Pass the same root to `get_findings_for_run` to verify and load findings.
Back up the database and artifact directory together. A rolled-back write
can leave an unreferenced file.

## Limitations and trust boundaries

- The reference target is bare-metal STM32F407VG. FreeRTOS support covers
  selected task and interrupt patterns. ESP32, MIPS and Linux systems are
  outside the supported targets. Supply unpacked images and a reviewed
  memory map. Encrypted or obfuscated image unpacking, automatic protocol
  reconstruction and general vulnerability discovery are outside scope.
- Wrong load addresses, incomplete SVDs, inlining and indirect calls can
  hide or misidentify register accesses. Review candidate matches against
  the disassembly. An empty diff cannot establish equivalence.
- A pass covers the supplied stimuli, policy and observation window.
  Treat missing observations as inconclusive. Renode virtual time, UART
  buffering and interrupt timing can differ from silicon. Confirm physical
  behavior with independent board captures.
- Digest checks detect mismatched files. They cannot authenticate the
  author. Review profiles, REPL includes, scripts and peripheral sources
  before replay. Isolate unfamiliar inputs and tools from credentials,
  debug probes and production devices. Use a dedicated test board for
  flashing, which can overwrite its existing firmware.

## Extending the target

See [profiles and Renode hooks](profiles/README.md) for a worked GPIOD example.

## Primary Target

The sensor gateway targets the STM32F407VG on the STM32F4 Discovery board.
The [target profile](profiles/stm32f407vg.yaml) links a vendored CMSIS-SVD and a
[Renode platform](emulation/platforms/stm32f407vg.repl) with 1 MiB flash, 128 KiB
SRAM, 64 KiB CCM data RAM and 4 KiB backup SRAM. Paths in the profile are relative
to the YAML file. The boot alias assumes main-flash boot.
The platform inherits USART, timer and watchdog models from Renode's STM32F4
definition and overrides the generic memory sizes. Peripheral behavior and clock
timing require runtime validation.
The integration checks resolve the platform includes and overlay registrations,
compare every modeled peripheral base with the SVD and profile MMIO ranges, and
check explicit expected addresses for memory windows, option bytes, bit-band
aliases and the Cortex-M system controller. Unknown bus registration syntax
fails validation. This checks address alignment against the vendored SVD.
Physical validation requires access to a Discovery board and uses a Raspberry Pi 4B as the controller.

---

## Repository Structure

```text
Firmware_Observatory/
├── core/
│   └── observatory/          # Python analysis, diffing, emulation, and CLI packages
│       ├── loader/           # Binary loading & Cortex-M vector table recovery
│       ├── svd/              # Target profiles & CMSIS-SVD parser/index
│       ├── ghidra_bridge/    # Ghidra headless orchestration & export ingestion
│       ├── driver_analysis/  # Driver pattern & timeout reconstruction
│       ├── diff/             # Hardware-aware function matching & change prioritization
│       ├── emulation/        # Renode scenario runner, trace normalizer & invariants
│       ├── fuzzer/           # Change-guided fault injection & replay bundling
│       ├── hw_validation/    # Hardware-in-the-loop validation orchestration
│       ├── storage/          # SQLite metadata index & artifact store
│       └── reporting/        # Report generation
├── ghidra_ext/               # Java/Gradle Ghidra headless extension for P-Code analysis
├── emulation/                # Renode platform templates, scenarios & custom C# peripherals
├── hw_controller/            # Raspberry Pi 4B controller & SWD debug probe scripts
├── corpus/                   # Evaluation firmware targets & test builds
├── profiles/                 # Declarative MCU target profiles & CMSIS-SVD files
└── tests/                    # Unit, integration, and fixture test suites
```

---

## Sensor Gateway Firmware

The STM32F407VG [linker script](corpus/sensor_gateway/memory.ld) uses 1 MiB flash
and 128 KiB main SRAM, with a 4 KiB stack reservation. Startup uses
`_sidata`, `_sdata`, `_edata`, `_sbss`, `_ebss` and `_estack`.
Place `--defsym=_stack_size=<bytes>` before `-T` to change the stack reservation.
Link assertions reject a missing vector table and static RAM overlapping the stack.
The [startup assembly](corpus/sensor_gateway/startup.s) installs the vector table
in VTOR, copies initialized data, clears BSS, and calls application-provided
`SystemInit` and `main`. Initialization runs before `SystemInit`, which may use
static RAM. Returning from `main` enters the default trap. Exception and IRQ
handlers are weak Thumb aliases that application handlers can override.
The vector order follows the [ST device definition](https://github.com/STMicroelectronics/cmsis-device-f4/blob/master/Source/Templates/gcc/startup_stm32f407xx.s).


Build the gateway firmware with GNU Make and the ARM GNU toolchain. The
`matrix` target builds v1.0 and v1.1 at `-O0`, `-O2`, `-Os`, and `-O2 -flto`.

```bash
make -C corpus/sensor_gateway VERSION=v1.0
make -C corpus/sensor_gateway VERSION=v1.1
make -C corpus/sensor_gateway matrix
make -C corpus/sensor_gateway verify-matrix
```

Use `OPT=O0`, `OPT=O2`, `OPT=Os`, or `OPT=lto` for an individual build.
Clang/LLD builds use `TOOLCHAIN=llvm`; on Windows, `mingw32-make` can replace
`make`. Outputs are `build/<toolchain>/<version>/<opt>/gateway.elf`,
`gateway.bin`, and `gateway.map` inside the firmware directory. The defaults
are GCC, v1.0, and `-Os`. `verify-matrix` checks the artifacts, ARM vector
entries, and allocated flash/RAM sections using pyelftools. It writes a local
`manifest.json` beside each build with compiler version, build options, and
SHA-256 hashes of inputs and outputs. Version v1.1 simulates a missing payload guard by recording a boundary
violation, rejected offset, buffer capacity, and frame length when an oversized length arrives. Both versions
reject oversized lengths before copying payload. Native tests verify all
oversized byte lengths, payload preservation and subsequent valid frames.
The simulation supports defensive regression checks. Actual RAM-corruption
and Renode reproduction criteria remain pending. The firmware selects the 16 MHz HSI clock,
uses divide-by-one bus prescalers, and toggles the Discovery green LED on PD12
using atomic BSRR writes. Clock startup waits are bounded and enter the default
trap on failure. The busy-loop LED delay has no calibrated time guarantee.
USART2 receive interrupts use PA3/AF7 at 115200 baud, 8N1. The receive ring holds
255 bytes with one ISR producer and one main-loop consumer. Full buffers drop
the newest byte. Errored bytes are discarded after the SR/DR clear sequence.
The driver exposes error and overflow event counts. Each queued byte also carries
a discontinuity flag when an error or overflow occurred immediately before it,
so parser recovery follows the byte stream's order. The main loop drains the receive ring and toggles PD12 for each valid frame.
Frames use `AA len cmd payload[len] crc8`, with 0 to 64 payload bytes.
CRC-8/SMBUS uses polynomial `0x07`, initial value zero, no reflection and no
final XOR, covering length, command and payload. Oversized lengths and invalid
checksums reset parsing. A sync byte inside payload is ordinary data.
Run `make -C corpus/sensor_gateway test` or `python scripts/test_firmware.py`
for native parser and UART queue tests. Local CI runs these tests alongside the
Python checks. A native C compiler is required (GCC or Clang with LLD on Windows).
Linux tests enable AddressSanitizer and UndefinedBehaviorSanitizer.
TIM2 counts milliseconds from the 16 MHz APB1 timer clock. The UART ISR
timestamps queued bytes. An inter-byte gap of at least 100 ms resets an
incomplete frame, including gaps within a queued burst. The main loop also
expires incomplete frames while idle. Unsigned subtraction handles counter
wrap provided processing continues within one counter period (about 49 days).
The independent watchdog uses LSI with a /32 prescaler and reload value 1999,
giving a nominal two-second timeout at 32 kHz. Actual duration varies with LSI
frequency. The main loop services it on each iteration, including idle polls.
Invalid configuration or a stuck update flag enters the default trap. An
already-started watchdog then resets the device.
Versioned defaults are retained in the flash `.gateway_config` section and copied
to `gateway_settings` in RAM at boot. Changes to RAM configuration are volatile.
Renode 1.17.1 boots the v1.0 O2 ELF and stripped BIN with matching reset
registers and matching PC and SP after 1 ms of virtual time. Its USART2 model
reports an unhandled EIE write. UART, timer and watchdog validation remain pending.

### Renode boot scripts

```bash
observatory renode-boot profiles/stm32f407vg.yaml corpus/sensor_gateway/build/gateway.elf --output artifacts/boot.resc
```

Use an ARM ELF or a raw `.bin` linked for main flash. The generator checks the
initial stack pointer and Thumb reset address against the profile and loaded
bytes. The script uses absolute paths and leaves the CPU paused. Regenerate
it when the image or platform changes. In the Renode monitor, run
`include @artifacts/boot.resc` from the repository root, then `start`.

Use a fresh emulation for each run. The script sets the global virtual-time
quantum to 100 microseconds and the random seed to 1 by default. Override
these with `--quantum-us` (1 to 1000000) and `--seed` (0 to 2147483647).

### Scenario replay

```bash
observatory run-scenario emulation/scenarios/gateway_smoke.yaml profiles/stm32f407vg.yaml corpus/sensor_gateway/build/gateway.bin
```

Supply `--renode PATH` if Renode is outside PATH. Each run starts a fresh
headless monitor. The [example](emulation/scenarios/gateway_smoke.yaml)
drives PA0 and USART2. Only `delay_ms` advances virtual time. A `send_bytes`
step delivers one burst while paused. Use separate steps with delays for
spaced bytes.

The timeline must fit `max_virtual_ms` and `max_instructions`. The runner
reserves 100,000 instructions per millisecond at 100 MIPS, even if the CPU
sleeps. The independent wall-clock deadline (`--timeout-s`) defaults to 60 s.
JSON output includes input hashes, the schedule and measured virtual time,
instruction count and PC at boot and after each step. These checkpoints
verify replay timing. Peripheral behavior needs separate assertions.

Set `setup.usart2_model` to `gateway` for the STM32F407VG single-byte
receiver with overrun handling. The default is `stock`. See the
[peripheral checks](emulation/peripherals/README.md) for the model scope.
Execution log schema 1.2 includes `emulator_assumptions` with receiver
semantics, limitations and the custom C# source digest when enabled.
Scenario YAML remains at version 1.0.

The ordered `events` array records Renode virtual nanoseconds, UART TX
bytes, GPIO output transitions, fault entries, resets and selected MMIO
accesses. Fault hooks use the initial vector table and active exception
number. A single reset with a matching watchdog warning is labeled IWDG.
Multiple resets retain the generic system label.

The STM32F407VG profile maps Renode peripheral names to physical bases in
`trace_mmio`. The default captures USART2 doubleword reads and writes
with address, value and PC. Set `trace_mmio: {}` to disable MMIO capture.
Regenerate artifacts after changing the profile. High-frequency polling
can substantially increase trace size and runtime.

### Normalized traces

Save the JSON from `run-scenario` to `run.json`, then run
`observatory normalize-trace run.json` to print an `ObservableTrace`.
Adjacent reads with identical peripheral, address, PC and value share a
single event with a `count` and first and last measurements. Writes and
other events always break a run.

`virtual_time_us` comes from Renode virtual nanoseconds. `instruction_count`
comes from the CPU counter. Pass `--measure-wall-clock` to `run-scenario`
to include elapsed host milliseconds since hook setup in `wall_clock_ms`.
Host timing varies across replays. Unavailable measurements are null.

### Behavioral checks

```bash
observatory check-invariants emulation/invariants/oversized_length.yaml a.trace.json b.trace.json
```

Add `--summary` to list failures followed by inconclusive checks on stderr.
The JSON report stays on stdout. Either outcome returns exit code 1.

Supply normalized traces from the oversized-length scenario. Each side
uses its own timeline. The example requires PD12 high within 2 virtual ms
of the valid retry, rejects an early acknowledgement, and allows at most
12 USART2 entries per sliding millisecond. Faults and resets fail the
policy. Missing IRQ coverage or insufficient response time can produce
an inconclusive result. Exit codes are 0 for all passes, 1 for failed or
inconclusive checks and 2 for invalid input.

### Differential replay

```bash
observatory compare-traces emulation/invariants/oversized_length.yaml a.trace.json b.trace.json
```

Use matching scenarios, profiles, CPU rates and emulator assumptions.
`DifferentialResult.json` is written beside the left trace unless `--output`
is supplied. It records the first mismatch per channel, the earliest
divergence and nearby stimulus steps with zero-based indices. Timing
establishes order only. Simultaneous inputs can have multiple candidates.
The comparison uses invariant statuses, per-UART bytes, per-pin transitions,
faults, resets and compressed MMIO operations. PC, poll counts and timing
differences alone do not trigger a mismatch. Inspect both sets of checks
even when traces agree, since both builds can fail the same rule.

### Group saved failures

```bash
observatory group-failures run-a/DifferentialResult.json run-b/DifferentialResult.json
```

The JSON summary lists each report once per signature. Each failed rule
is grouped by rule name, reported fault PC and first differing observable
channel, or `invariant` if both streams agree. Additional channel differences
are grouped separately. The first channel indicates ordering only.
Current Renode logs leave the fault PC null. Reports with the same rule
and channel can therefore share a group even if the underlying causes differ.

### Replay a recorded regression

```bash
observatory bundle-failure artifacts/case profiles/stm32f407vg.yaml emulation/invariants/oversized_length.yaml a.bin b.bin a.trace.json b.trace.json
observatory replay artifacts/case
```

Use a new destination and completed normalized traces with a failed rule
or divergence. The directory contains both images, full traces, profile,
platform dependencies, policy, scenario, model assumptions and a hashed
file inventory. Treat bundles as sensitive firmware artifacts.

Replay trusted local bundles with Renode 1.17.1 (use `--renode PATH` if
needed). Replay checks file hashes and pinned platform code before running
each image. It compares the full normalized traces including virtual time
and CPU checkpoints, excluding host timing. Exit codes are 0 for reproduction,
1 for a mismatch and 2 for invalid inputs or execution errors. File hashes
do not authenticate a bundle's origin.

The [valid frame baseline](emulation/scenarios/valid_frame_echo.yaml)
sends command 1 with an empty payload and CRC-8. The gateway acknowledges
acceptance by toggling PD12. It does not echo bytes over UART.
The [regression library](emulation/scenarios) also covers timeout,
oversized-length rejection and overrun recovery. Each ends with the
baseline frame. The gateway-only `set_usart2_irq` action disables or
enables NVIC IRQ 38 so two bytes can arrive before service.

## Loader API

`observatory.loader.hash_binary(path, profile)` records the input SHA-256,
validated target profile SHA-256, and byte count. It rejects empty images and
limits input to 64 MiB by default; callers can set `max_size` in bytes.
`observatory.loader.parse_elf(data)` extracts the entry point, `PT_LOAD`
byte views, key sections, and available static symbols from ELF32 ARM images.
`observatory.loader.load_bin(data, profile, load_addr=...)` maps raw bytes to
profile flash and returns one loadable segment with provenance. The CLI command
`observatory inspect-bin firmware.bin --profile profiles/stm32f407vg.yaml`
reports its placement; `--load-addr 0x08004000` overrides the default flash base.
`MemoryModel.from_elf(...)` and `MemoryModel.from_raw(...)` produce JSON-ready
records with source data under `known_facts` and scanner guesses under
`inferred_config`. Segment bytes stay in the parsed image; the model stores
their addresses, sizes, flags, and SHA-256 digests.
Executable segments must fit wholly within one flash or RAM region in the
target profile, using the segment's virtual address and memory size.
Incompatible ELF targets and load ranges raise `UnsupportedTargetError` with
the detected architecture or offending address range.
`scan_vector_tables(segments, profile, vtor_addresses=...)` returns unranked
vector candidates at 128, 256, and 512 byte flash boundaries, including
bootloader offsets. Only file-backed bytes are read; supplied VTOR addresses
are marked when they match a candidate.
`score_initial_sp(candidate, profile)` checks RAM stack bounds and 8-byte
alignment, including the valid one-past-the-end initial stack pointer.
`score_core_vectors(candidate, segments, profile)` checks Reset, NMI,
HardFault, and SysTick pointers for Thumb state and mapped executable bytes.
`score_irq_vectors(candidate, segments, profile, irq_count=...)` measures IRQ
pointer density and reports repeated versus distinct handlers. It samples 32
IRQ entries by default; pass the device's known IRQ count for full coverage.
`disassemble_candidate(candidate, segments, irq_count=...)` uses Capstone Thumb
mode to decode up to 24 instructions at Reset and the first three distinct IRQ
targets by default. The instruction count can be set from 16 to 32.
`assess_candidate_sanity(...)` penalizes undefined entry instructions, zero
padding, and ASCII-like entry bytes before candidates are ranked.
`rank_vector_tables(segments, profile, irq_count=...)` returns hypotheses in
score order with a per-heuristic breakdown and readable evidence. Low
disassembly sanity directly reduces the final score.

### Code Quality Checks

```bash
ruff check core tests
ruff format --check core tests
mypy core
pytest
```

Optional pre-commit hooks are configured in `.pre-commit-config.yaml`.

### Ghidra Extension (`ghidra_ext/`)

The static P-Code analysis extension targets **Java 17+** and **Ghidra 11.3.1** (pinned in `ghidra_ext/gradle.properties`), compiling against Ghidra's `Utility`, `Generic`, `Project`, `SoftwareModeling`, `Decompiler`, and `Base` JARs, with JUnit 5 for unit testing.

`GhidraHeadlessRunner(ghidra_install_dir, project_root).run(binary, timeout_s=...)`
imports a firmware image in a disposable project beneath `project_root`, using
`WorkerRunner` for the deadline and process-tree cleanup. It returns captured
tool output and removes the project on success, failure, or timeout.
Pass `memory_model` and `target_profile_path` together to write the model JSON
inside that project and hand both absolute paths to a pre-analysis script.
Ghidra script errors are reported even if the process exits with code 0.
Raw `.bin` imports select the Cortex-M language and flash load address from the
memory model. A pre-analysis script enables the Aggressive Instruction Finder
for raw images, keeps it disabled for ELF imports, and verifies the ARM entry
point and execute-flag analysis options. Each run removes its temporary project.
With a memory model, the runner seeds flash, RAM, SVD register windows, and the
Cortex-M System Control Space before auto-analysis. Flash is read/execute, RAM
is read/write, and device windows are read/write and volatile. It ranks raw
vector tables, types their pointers, sets Thumb context, creates handler
functions, and labels core and IRQ entries. The SVD bounds device mapping so
large bus apertures do not slow Ghidra analysis.
Pass `cfg_output=Path("ProgramCFG.json")` to export analyzed functions, basic
blocks, typed control-flow edges, normalized mnemonics, scalar constants, and
string references. The runner validates the versioned `ProgramCFG` schema,
input hashes, and Ghidra function count before writing the artifact.

`observatory.driver_analysis.loops.analyze_loops(program)` accepts a
`ProgramCFG` and returns immediate dominators, unreachable blocks and natural
loops keyed by function entry. Each loop records its header, latch and body.
Only reachable intraprocedural branches and fallthroughs participate. A
shared header retains one loop per back-edge.

Pass `pcode_output=Path("ProgramPcode.json")` to export Ghidra `LOAD` and
`STORE` operations with instruction addresses, access widths and address
varnodes. Each function uses high P-Code unless decompilation fails or exceeds
`decompile_timeout_s` (default 30 seconds). The export records the fallback
reason and uses raw instruction P-Code for that function. Decompilation can
simplify memory accesses, so counts differ between the two representations.
When both exports are requested, their function entries must match.

P-Code schema 1.1 adds `resolved_address` (null when unknown). A forward
worklist tracks constants within each function, including Thumb split
immediates and literal words in initialized, read-only, nonvolatile memory.
Each function's `resolved_raw` lists direct accesses from instruction P-Code
even when decompilation removed the original operation. Treat it as a separate
view of the same code to avoid counting accesses twice.

Schema 1.2 tracks up to 16 distinct values through control-flow joins, casts,
byte extraction and indexed loads. Larger sets become unknown. With a target
profile, ambiguous operations list possible addresses in `mmio_candidates`
and leave `resolved_address` null. The `candidate_raw` list preserves these
accesses from instruction P-Code. Candidates identify possible register
addresses within profile MMIO ranges. They do not prove a runtime access.

Schema 1.3 records fixed offsets from `r0` through `r3` in `parameter`.
For direct calls, `call_contexts` keeps each MMIO address with the call sites
that supplied its base. Analysis stops after three calls or 16 contexts.
Use the target profile to classify complete access ranges. An
`UNRESOLVED_MMIO` record retains a partial P-Code expression and can also
represent ordinary memory. Set `GHIDRA_INSTALL_DIR` to run the indexed channel
and helper fixtures in pytest.

Schema 1.4 adds `load_slice` for peripheral reads. Each use records the
instruction, P-Code sequence, input index, constant operand when known, and
`source_mask` in the original load's bit positions. `branch_addresses` lists
conditional branches whose condition depends on the read within the function.
These are static dependencies. Arithmetic and control-flow joins can include
bits from multiple possible paths.

Schema 1.5 adds `store_source` to peripheral writes. `CONST_WRITE` records
the value. `RMW_SET_BITS` and `RMW_CLEAR_BITS` record the changed bit mask
and the source load's instruction and P-Code sequence. Both require a read
of the same register at the same width. Mixed updates and uncertain sources
use `DYNAMIC_WRITE`. These masks describe the written expression, independent
of the peripheral's hardware write semantics.

Schema 1.6 adds direct callees and sorted `reaching_vectors` to the headless
P-Code export. A reset-only path leaves `isr_reachable` false. Shared handlers
retain all seeded vectors. Unresolved indirect calls can leave paths unreported.
`flows_to_ram_buffer` marks a possible SVD `DR` or `RDR` read whose value
reaches a RAM store within the same function and P-Code representation.
Using the read only to compute the destination address does not count.

### Hardware interactions

Join a schema 1.6 P-Code export with the target's CMSIS-SVD definitions.

```bash
observatory export-hardware ProgramPcode.json --profile profiles/stm32f407vg.yaml
```

The command writes `HardwareInteractions.json` beside the input unless
`--output` specifies another path. Schema 1.0 includes binary, profile and
SVD hashes. Each record identifies an instruction and its function, access
width, interrupt paths and address evidence. Direct addresses use `EXACT`,
bounded candidates use `BOUNDED_VSA`, and helper targets use `HELPER_SUMMARY`
with call sites. `UNRESOLVED` preserves the pointer expression.

Masks are relative to the access width. Tested fields come from branch
dependencies. Modified fields describe the write footprint, including zero
bits in constant writes. Dynamic writes have no inferred modification mask.

### Polling loops

`observatory.driver_analysis.polling.analyze_polling(cfg, hardware, image,
load_address=base)` joins a `ProgramCFG`, `HardwareInteractions` and the
matching raw Thumb image. Each result links a status read to its loop exit
and records any secondary counter or timer checks. `TIMEOUT_BOUNDED` denotes
static evidence of a bound. `NO_EXIT_BOUND_IDENTIFIED` leaves termination
unknown. Optimizations and unresolved register addresses can hide checks.

### Driver behaviors

```bash
observatory driver-behaviors gateway.bin ProgramCFG.json HardwareInteractions.json --profile profiles/stm32f407vg.yaml
```

This writes `DriverBehaviors.json` beside the hardware export. It links
polling, setup, watchdog and receive patterns to instructions and registers.
Confidence reflects static evidence. Loop and timer contexts suggest repeated
service without establishing its frequency. Indexed stores identify a RAM
base and candidate comparisons, leaving the index range unverified.

### Function comparison

```bash
observatory match-functions old.bin old/ProgramCFG.json new.bin new/ProgramCFG.json --no-hw-context
```

The command emits JSON on stdout. Raw Thumb images default to `0x08000000`.
Use `--left-base` and `--right-base` to override placement. Signatures normalize
branch targets, stack offsets and PC-relative literals. Matching uses unique
digests, call neighborhoods and a weighted bipartite assignment. When builds
share distinctive constants, operation sets help tolerate register changes
and loop unrolling. Clear mutual matches support nearby callers and callees
for up to three passes. Supply
`--left-hardware` and `--right-hardware` with matching `HardwareInteractions.json`
files to compare register sets, tested and modified masks, interrupt vectors
and register access order. Unique exact matches stay fixed. For other pairs,
hardware contributes up to half the score. The order term uses the longest
common subsequence of exact accesses in instruction order, including repeats.
This describes static code layout. Use `--no-hw-context` for the structural baseline.

The structural threshold defaults to 0.58. Close alternatives within
`--margin` (0.04) and possible inline or split relationships appear as
`AMBIGUOUS_MATCH` records with up to `--top-k` candidates (3 by default).
Each delta is the difference from the best candidate on that side.
Fragment coverage suggests possible compiler transformations without proving them.

### Static comparison and regression tests

Save the JSON from `match-functions` as `matches.json`, then run

```bash
observatory static-diff matches.json old/ProgramCFG.json new/ProgramCFG.json
observatory testing-queue matches.json old/ProgramCFG.json new/ProgramCFG.json
```

Each CFG directory should contain `HardwareInteractions.json` and
`DriverBehaviors.json`. Use `--left-reports` and `--right-reports` for separate
directories. Both commands write beside the match file by default.

`StaticDiff.json` preserves confirmed pairs, unmatched functions and ambiguous
candidates. Only confirmed pairs contribute hardware findings. Each finding
includes the source accesses and corresponding CFG instructions. Register
names and fields come from the hardware reports identified by the SVD digest.
An absent observation does not establish a runtime behavior change.

`TestingPriorityQueue.json` also includes structural differences. Scores order regression
checks by interrupt context, polling and error handling, input comparisons,
configuration and structural changes. Scenario and mutator names are suggestions.
Missing static evidence can reflect compiler or analysis differences.

### Ghidra extension build

Set `GHIDRA_INSTALL_DIR` before building or running tests:

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.3.1_PUBLIC
# Windows PowerShell: $env:GHIDRA_INSTALL_DIR = "C:\tools\ghidra_11.3.1_PUBLIC"

cd ghidra_ext
gradle build
gradle test
```

### Regression checks

Run `python -m pytest tests/unit/test_recorded_regression.py` for synthetic
JSON checks without Renode or Ghidra. Set `GATEWAY_SMOKE_BUNDLE` to a
directory with distinct `left.bin` and `right.bin` images for a local smoke run.
Set `RENODE_EXE` if Renode is outside PATH.

The manual Sensor Gateway release regression workflow takes a build run ID
from this repository. Its reviewed `gateway-regression` artifact must contain
`v1.0.bin`, `v1.3.bin`, `v1.5.bin` and `sha256.json` mapping the three version
labels (without extensions) to distinct lowercase SHA-256 digests.
For local runs set `GATEWAY_RELEASE_DIR` to the extracted directory and run
`python -m pytest tests/integration/test_pair_pipeline.py`.
Both candidates must match the baseline and pass the fixed timeout recovery
policy twice. The suite checks trace identity, report consistency and SQLite reuse.

### Direct MMIO evaluation

Run `python -m observatory.mmio_eval BUILD_ROOT ground_truth.json OUTPUT`.
The evaluator reads `HardwareInteractions.json` from O0, O2, Os and lto
subdirectories. Keep the labels separate from analysis. Each corresponding
JSON key holds `binary_sha256`, optional `reviewed` (default false) and
`sites` containing unique integer PC, integer register address and READ
or WRITE triples. Mark reviewed only after independent verification.

The CSV and Markdown tables score unique EXACT sites. RMW stores count as
writes. Unresolved pointer reads and writes explain misses only at matching
reference PCs and directions. Other misses lack this evidence. Undefined
ratios display NA. Provisional labels can omit sites and bias the scores.

### Performance benchmarking

Run `python -m observatory.benchmarks BUILD_ROOT OUTPUT` to measure per-module
wall-clock time and peak RSS. The collector runs Loading and Diffing by
default. Add `--ghidra-dir`, `--renode` and `--fuzz-report` to include Ghidra,
Renode and Fuzzing. `--tool-limit` limits tool stages to distinct binary
sizes and `--repeats` sets Python stage repeats. The output directory gets
`benchmarks.json`, `benchmarks.csv` and `benchmarks.md`. See
`docs/BENCHMARKS.md` for the measured profile and its limits.

### Function matching ablation

See the [matching case study](corpus/sensor_gateway/ablation.md) for the
ten-build comparison and normalized USART2 observations.

Run `python -m observatory.ablation corpus/sensor_gateway/build/llvm results.json`
with a new output path. Every pair of exported builds runs twice. Only the
matcher receives optional hardware context. Both modes use the same direct
hardware change classifier and structural fallback. Unique ELF names score
confirmed matches after ranking. Ambiguity counts entries on both sides.

The default v1.1 labels cover the bounded instrumentation change in
`protocol_feed` and `protocol_reset`. Supply `--labels changes.json` to replace
them with reviewed version-to-function-list mappings. MRR and top-k use
the first correctly matched changed function per baseline comparison.
Missing or inlined targets score zero. Missing labels or builds yield null.
The v1.5 false-positive rate counts baseline pairs with any hardware change.

### FreeRTOS task analysis

Run `python -m observatory.freertos gateway.elf` on a symbol-bearing Thumb
ELF linked at 0x08000000. The JSON lists SVC, PendSV and SysTick handlers,
task roots, direct callees and candidate peripheral accesses. The analyzer
tracks constant first arguments at direct xTaskCreate calls. Indirect calls,
inlined creation, runtime pointer arithmetic and stripped names limit coverage.
Review unresolved calls and confirm candidate accesses against the disassembly.

### FreeRTOS Sensor Gateway

Use Clang, LLD, llvm-objcopy and an extracted FreeRTOS-Kernel V11.1.0
source tree. From the repository root in PowerShell, run

```powershell
$env:FREERTOS_KERNEL = (Resolve-Path artifacts/FreeRTOS-Kernel-11.1.0).Path
$env:RENODE_EXE = (Get-Command renode).Source
python -m pytest tests/integration/test_freertos_gateway.py
```

The test builds both images under `corpus/sensor_gateway/build/freertos`.
For a build alone, run `python corpus/sensor_gateway/freertos/build.py $env:FREERTOS_KERNEL`.
The Cortex-M4F port runs at 16 MHz with a 1 kHz tick. The RX task moves
timestamped USART2 bytes from the interrupt ring into a 32-entry queue.
The parser task handles gaps, frame expiry, watchdog service and PD12.

With Renode 1.17.1, the valid retry at 110 ms produced a PD12 rising edge
after 1.21 ms in the baseline and 5.20 ms with a four-tick LED delay.
The two-millisecond policy flags both response and recovery because they
share that edge. The later edge confirms that the delayed build processed
the frame. These are virtual timings using the stock USART model.
