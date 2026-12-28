# Raspberry Pi 4B and STM32F407 Discovery bench

This is a proposed bench layout. Record measurements on the actual hardware
before marking it verified. Match the board revision and header labels against
[ST UM1472](https://www.st.com/content/ccc/resource/technical/document/user_manual/70/fe/4a/3f/e7/e1/4f/7d/DM00039084.pdf/files/DM00039084.pdf/jcr%3Acontent/translations/en.DM00039084.pdf)
and check the [Pi UART configuration](https://www.raspberrypi.com/documentation/computers/configuration.html#configure-uarts).

## Connections

Use BCM numbers for software. The physical column refers to the Pi 40-pin header.

| Pi function | Physical | Discovery endpoint | Direction |
| --- | --- | --- | --- |
| GND | 6 | GND | Common reference |
| GPIO14 TX | 8 | PA3 USART2 RX | Pi to target |
| GPIO15 RX | 10 | PA2 USART2 TX | Leave disconnected for this receive-only firmware |
| GPIO27 input | 13 | PD12 green LD4 | Target to Pi |
| GPIO17 | 11 | Optional open-drain buffer to NRST | Prefer ST-LINK reset |

1. Disconnect power before wiring. Check orientation, ground continuity and
   absence of shorts. Leave Pi and target power rails separate. Never connect
   5 V or RS-232 signaling to Pi GPIO. Avoid driving an unpowered device.
2. Power the Pi normally. Use the Discovery ST-LINK USB connector CN1 with
   a data cable to the Pi. Fit both CN3 jumpers for onboard SWD. Leave CN2
   unused. Do not attach a second SWD driver. For an external probe, consult
   the exact board schematic for isolation, voltage reference and reset routing.
3. Before connecting signal wires, verify logic levels against common ground
   with a meter or scope. Confirm Pi TX idles high near 3.3 V and target output
   levels are compatible with Pi 3.3 V inputs. Stop on unexpected voltages.
   Check PA3 has no other active driver, including a virtual COM bridge.
4. Power down and connect the verified signals. GPIO27 must remain an input.
   Do not wire a push-pull GPIO directly to NRST. For optional GPIO reset use
   a rated open-drain stage that defaults to released at power-up. Verify
   NRST returns high when released before using it with the debugger.

## Bench acceptance

Disable the Pi serial login console and enable the UART using raspi-config.
Reboot after changes. Check /dev/serial0 and confirm no console owns it.
Use 115200 baud, 8N1, no flow control. Record board revision, Pi OS version,
probe ID, voltage readings and firmware hash. On an authorized test board
with a backed-up image, verify the flash contents with the probe, reset,
and confirm LD4 starts low. Send the baseline bytes AA 00 01 07 in hex.
Expect one PD12 transition per valid frame. Repeat across resets and record
each result. This checks reception only. A separate TX-enabled test image
and a verified PA2 connection are needed to confirm the return path.

## Pi software

Use Raspberry Pi OS with system Python 3.11 or newer. From the project
root on the Pi, run the read-only check first.

```sh
/usr/bin/python3 hw_controller/rpi_agent/setup_pi.py
/usr/bin/python3 hw_controller/rpi_agent/setup_pi.py --install
```

For offline review on any host, run `python hw_controller/rpi_agent/setup_pi.py --plan`.
It prints the installation commands without checking hardware or installing packages.

The second command above uses sudo and apt to install pyserial, libgpiod tools
and Python bindings, and OpenOCD. Review apt's proposed changes. Both modes
check the pyserial and libgpiod v2 APIs, OpenOCD, GPIO discovery and the
serial and gpiochip0 device nodes. Run the check again with the controller
interpreter if it differs from the system Python. Neither
changes boot configuration, requests GPIO lines, opens UART nor flashes a board.

## ST-LINK operations

Run from the repository root with the Python project installed. Use OpenOCD
0.12 with the ST-LINK HLA driver, SWD and a connected NRST line. Pass the
adapter serial to select one probe, or connect only one. Verify the target
and back up its contents first. Programming erases whole affected sectors.

```python
from pathlib import Path
from hw_controller.probe.openocd import OpenOcdProbe

probe = OpenOcdProbe(serial="REPLACE_WITH_ADAPTER_SERIAL")
probe.flash_firmware(Path("gateway.bin"), 0x08000000)
probe.hard_reset()
```

Programming validates the raw image size and initial vectors, stages a
private copy and requests readback verification. Reset is a separate
operation. If OpenOCD times out, check the board state before retrying.

### Halted snapshots

Call `state = probe.read_cortex_m_state()` before resetting a stalled target.
The probe requests a halt and leaves the CPU halted. The returned object
contains `pc`, `lr`, `xpsr`, `cfsr`, `hfsr`, `mmfar`, `bfar` and `usart_sr`
as unsigned 32-bit values. PC is the current halt location and may be
inside a handler. Interpret fault addresses only when their corresponding
valid bits are set. The final read samples USART2 SR without reading DR.
Reading SR can affect a later flag-clearing sequence. Peripheral reads
are sequential and peripherals can keep running while the CPU is halted.

The adapter uses [OpenOCD register and memory commands](https://openocd.org/doc/html/General-Commands.html).
Bench verification still requires a connected target and independent
comparison of the reported registers with debugger readings.

## Pi controller

From the project root on the Pi, validate a trusted local bundle and
print its UART schedule without opening any hardware.

```sh
python3 -m hw_controller.rpi_agent.controller artifacts/case
```

The controller accepts USART2 bursts and delays. It rejects unsupported
steps and schedules that cannot fit on a 115200 baud 8N1 link. Byte
offsets are relative to the start of playback. The bundle must be
present on the Pi. No network listener is needed.

For physical playback use a Pi environment with the project, pyserial and
libgpiod Python bindings v2. Check the installed bindings because older
distribution packages can provide v1. Confirm BCM27 on gpiochip0 and the
wiring above. The target must already be flashed and running. This command
does not verify the identity of the installed firmware or reset the board.

```sh
ssh pi-bench 'cd Firmware_Observatory && python3 -m hw_controller.rpi_agent.controller artifacts/case --run'
```

Replace the SSH alias and paths for the bench. The JSON result records
GPIO27's initial level, edges, RX chunks, requested TX bursts and actual
host write times. Monotonic offsets are anchored to a Unix timestamp in
nanoseconds. GPIO edges use kernel timestamps. RX timestamps mark reads,
not individual byte arrivals. Linux scheduling and UART buffering limit
precision. Inspect TX lateness and verify wire timing with a logic analyzer.
The controller rejects missed transmission windows, partial writes and
detected GPIO sequence gaps. Keep Pi RX at a defined idle level if target
TX is disconnected.

## Compare a verified bundle on the Pi

Run `python3 -m hw_controller.rpi_agent.validation artifacts/case` to inspect
eligibility without touching the board. Adding `--flash-pair --serial SERIAL`
erases and programs the selected target twice for eligible raw binaries.
It leaves the second image installed. Redirect stdout to save the JSON
report and both captures. Register-only schedules skip the probe.

Each differing USART2 byte stream or PD12 edge sequence counts once.
Response and recovery checks use host write offsets and the policy deadline.
HW_CONFIRMED means both sides match Renode. EMULATOR_ARTIFACT means a
measurable mismatch and does not establish its cause. Check wiring and
timing before attributing it to the emulator. Internal channels, inconclusive
windows, two empty streams and two failed response checks are excluded
as NOT_ELIGIBLE_FOR_SERIAL_REPLAY. The confirmation rate is the fraction
of eligible findings confirmed, or null when none qualify.

## Optional independent timing capture

On the Pi, install sigrok-cli and check that
`sigrok-cli -d fx2lafw --show` lists D0, D1 and D2. Use one analyzer.
Monitor Pi TX on D0, target TX on D1 and PD12 on D2 with a shared ground.
Keep an unused D1 at idle high. Use inputs compatible with the bench voltage.

Append `--sigrok artifacts/new-session` to the flash-pair command.
The parent must exist and the session directory must be new. Acquisition
starts after each reset with a one-second startup allowance before playback.
This changes reset-to-stimulus timing. The first falling edge on D0 triggers
2 MHz sampling for the plan duration plus 10 ms.

Each side produces a .sr session and a CSV of UART start samples (8N1,
decimal bytes), initial PD12 level and transitions. Offsets are relative
to capture start. Compare inter-byte and response intervals with the Pi
events in HardwareValidationResult.json. The analyzer does not change
the confirmation rate. Short captures, framing errors and unexpected Pi
TX bytes abort the run. Partial sessions may remain for inspection.
