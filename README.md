# Firmware Observatory

Binary analysis and hardware regression testing for ARM Cortex-M firmware.

Given two compiled firmware images and a target MCU description (CMSIS-SVD), Firmware Observatory recovers memory-mapped register accesses, flags hardware-relevant changes between builds, and tests behavioral differences in Renode and on physical STM32 hardware.

## How It Works

1. **Load & Vector Recovery**: Parse ELF or raw `.bin` images into Flash/RAM/MMIO regions and locate candidate Cortex-M vector tables.
2. **MMIO Recovery (Ghidra P-Code)**: Recover peripheral register accesses, bitmasks, and interrupt reachability mapped to CMSIS-SVD definitions.
3. **Driver Patterns**: Identify polling loops, timeout bounds, peripheral init, watchdog servicing, and RX buffer ingestion paths.
4. **Version Diffing**: Match functions across builds and prioritize changes in registers, bitmasks, timeouts, buffer bounds, and ISRs.
5. **Renode Testing & Fault Injection**: Run deterministic scenarios and change-guided fuzzing campaigns in Renode and compare observable traces.
6. **Hardware Replay**: Reproduce eligible failures on a physical STM32 board using a Raspberry Pi 4B controller and SWD debug probe.

## Layout

```text
Firmware_Observatory/
├── core/observatory/    # Python analysis, diffing, emulation, storage, and CLI
├── ghidra_ext/          # Java/Gradle Ghidra headless P-Code extension
├── emulation/           # Renode platform templates, scenarios, and C# models
├── hw_controller/       # Raspberry Pi 4B controller and OpenOCD/pyOCD scripts
├── corpus/              # Evaluation firmware targets
├── profiles/            # MCU target profiles and CMSIS-SVD files
└── tests/               # Unit and integration tests
```

## Setup

Python 3.11+ is required:

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
observatory --version
```

Run lint, type-check, and tests:

```bash
ruff check core tests
ruff format --check core tests
mypy core
pytest
```

### Ghidra Extension

Requires Java 17+ and Ghidra 11.3.1 (pinned in `ghidra_ext/gradle.properties`):

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_11.3.1_PUBLIC
# Windows PowerShell: $env:GHIDRA_INSTALL_DIR = "C:\tools\ghidra_11.3.1_PUBLIC"

cd ghidra_ext
gradle build
gradle test
```
