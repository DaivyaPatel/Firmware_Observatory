# Target profiles and Renode hooks

Start with a copy of [stm32f407vg.yaml](stm32f407vg.yaml) in this directory.
For a new MCU, set its name, family and Cortex-M core. Keep schema version
`"1.0"`, little-endian Thumb execution and `arm-cortex-m`. Choose a power
of two of at least 128 bytes for vector alignment. The F407 uses 512 to
cover 98 four-byte entries.

1. Map flash, RAM, MMIO and system ranges from the device manual. Use unique
   names, byte sizes and non-overlapping 32-bit ranges. Name physical
   executable flash `flash` when also mapping a boot alias. Include writable
   RAM for the initial stack. The reset vector must select loaded Thumb code.
2. Resolve `svd_path` and `renode_repl_path` relative to the YAML. Compare
   the SVD register bases with the peripherals registered in the platform,
   including any imported REPL. Check interrupt numbers, clocks and aliases
   separately. YAML validation cannot check the wiring.
3. Run the following from the repository root, substituting the new path.

```bash
python -c "from pathlib import Path; from observatory.svd.profile import load_target_profile; print(load_target_profile(Path('profiles/stm32f407vg.yaml')).profile_sha256)"
```

## Observe a peripheral

For a working example, copy the original profile to `profiles/gpio.yaml`
and replace its existing mapping with

```yaml
trace_mmio:
  usart2: 0x40004400
  gpioPortD: 0x40020C00
```

Use the case-sensitive name after `sysbus.` in Renode and the word-aligned
base inside an MMIO region. The SVD calls this peripheral GPIOD.
With a built gateway and Renode on PATH, run in Bash

```bash
observatory run-scenario emulation/scenarios/gateway_smoke.yaml profiles/gpio.yaml corpus/sensor_gateway/build/llvm/v1.0/O2/gateway.bin > gpio-run.json
observatory analyze gpio-run.json --json > gpio-trace.json
```

Look for an `mmio_write` from `gpioPortD` at `0x40020C18` (BSRR) with
value `0x1000`, followed by a high PD12 event. A quiet peripheral can
produce no records. Check the access width and the firmware path first.

## Extend the hook code

[hooks()](../core/observatory/emulation/observe.py) registers UInt32 taps
after reads and before writes. For another width, import its System type
in the monitor setup and register the corresponding overload for the
selected device. For example, after importing UInt16 and defining `tap`:

```python
dev = m['sysbus.gpioPortD']
bus.SetHookBeforePeripheralWrite[UInt16](dev, tap('write', 'gpioPortD', 0x40020C00), None)
```

Keep the callback return value unchanged. Use the device offset plus base,
PC and virtual timestamp from the existing tap. Avoid extra register reads
that could clear flags. Check the same scenario with and without the tap
and compare GPIO and UART output. A new event kind also needs parser and
normalization tests.

The default hooks expect the F407 UARTs, GPIO ports A through K, CPU,
NVIC and IRQ range. Adapt these bindings before replaying another platform.
For device behavior changes, see [gateway_usart_script](../core/observatory/emulation/controller.py)
and [GatewayUsart.cs](../emulation/peripherals/GatewayUsart.cs). This model
replaces USART2 on the stm32f407vg profile only. Review monitor commands,
platform includes and C# sources as executable code.
