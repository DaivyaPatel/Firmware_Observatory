"""Built-in ARM Cortex-M System Control Space (SCS) peripheral definitions."""

from __future__ import annotations

from observatory.svd.models import AccessMode, SvdField, SvdPeripheral, SvdRegister


def _field(
    name: str,
    lsb: int,
    width: int = 1,
    access: AccessMode | None = None,
    description: str = "",
) -> SvdField:
    return SvdField(
        name=name,
        description=description,
        bit_offset=lsb,
        bit_width=width,
        access=access,
    )


def _systick_peripheral() -> SvdPeripheral:
    return SvdPeripheral(
        name="SysTick",
        description="ARM Cortex-M System Timer",
        base_address=0xE000_E010,
        group_name="SCS",
        registers=[
            SvdRegister(
                name="CTRL",
                description="SysTick Control and Status Register",
                address_offset=0x00,
                access="read-write",
                reset_value=0x0000_0000,
                fields=[
                    _field("ENABLE", 0, 1, "read-write"),
                    _field("TICKINT", 1, 1, "read-write"),
                    _field("CLKSOURCE", 2, 1, "read-write"),
                    _field("COUNTFLAG", 16, 1, "read-only"),
                ],
            ),
            SvdRegister(
                name="LOAD",
                description="SysTick Reload Value Register",
                address_offset=0x04,
                access="read-write",
                fields=[_field("RELOAD", 0, 24, "read-write")],
            ),
            SvdRegister(
                name="VAL",
                description="SysTick Current Value Register",
                address_offset=0x08,
                access="read-write",
                fields=[_field("CURRENT", 0, 24, "read-write")],
            ),
            SvdRegister(
                name="CALIB",
                description="SysTick Calibration Value Register",
                address_offset=0x0C,
                access="read-only",
                fields=[
                    _field("TENMS", 0, 24, "read-only"),
                    _field("SKEW", 30, 1, "read-only"),
                    _field("NOREF", 31, 1, "read-only"),
                ],
            ),
        ],
    )


def _nvic_peripheral() -> SvdPeripheral:
    registers: list[SvdRegister] = []
    banks = [
        ("ISER", 0x000, "Interrupt Set-Enable Register"),
        ("ICER", 0x080, "Interrupt Clear-Enable Register"),
        ("ISPR", 0x100, "Interrupt Set-Pending Register"),
        ("ICPR", 0x180, "Interrupt Clear-Pending Register"),
        ("IABR", 0x200, "Interrupt Active Bit Register"),
    ]
    for prefix, base_off, desc in banks:
        access: AccessMode = "read-only" if prefix == "IABR" else "read-write"
        for idx in range(8):
            registers.append(
                SvdRegister(
                    name=f"{prefix}{idx}",
                    description=f"{desc} {idx}",
                    address_offset=base_off + idx * 4,
                    access=access,
                    reset_value=0x0000_0000,
                )
            )

    for idx in range(60):
        registers.append(
            SvdRegister(
                name=f"IPR{idx}",
                description=f"Interrupt Priority Register {idx}",
                address_offset=0x300 + idx * 4,
                access="read-write",
                reset_value=0x0000_0000,
            )
        )

    registers.append(
        SvdRegister(
            name="STIR",
            description="Software Trigger Interrupt Register",
            address_offset=0xE00,
            access="write-only",
            fields=[_field("INTID", 0, 9, "write-only")],
        )
    )

    return SvdPeripheral(
        name="NVIC",
        description="Nested Vectored Interrupt Controller",
        base_address=0xE000_E100,
        group_name="SCS",
        registers=registers,
    )


def _scb_peripheral() -> SvdPeripheral:
    return SvdPeripheral(
        name="SCB",
        description="ARM Cortex-M System Control Block",
        base_address=0xE000_ED00,
        group_name="SCS",
        registers=[
            SvdRegister(
                name="CPUID",
                description="CPUID Base Register",
                address_offset=0x00,
                access="read-only",
                fields=[
                    _field("REVISION", 0, 4, "read-only"),
                    _field("PARTNO", 4, 12, "read-only"),
                    _field("CONSTANT", 16, 4, "read-only"),
                    _field("VARIANT", 20, 4, "read-only"),
                    _field("IMPLEMENTER", 24, 8, "read-only"),
                ],
            ),
            SvdRegister(
                name="ICSR",
                description="Interrupt Control and State Register",
                address_offset=0x04,
                access="read-write",
                fields=[
                    _field("VECTACTIVE", 0, 9, "read-only"),
                    _field("RETTOBASE", 11, 1, "read-only"),
                    _field("VECTPENDING", 12, 9, "read-only"),
                    _field("ISRPENDING", 22, 1, "read-only"),
                    _field("PENDSTCLR", 25, 1, "write-only"),
                    _field("PENDSTSET", 26, 1, "read-write"),
                    _field("PENDSVCLR", 27, 1, "write-only"),
                    _field("PENDSVSET", 28, 1, "read-write"),
                    _field("NMIPENDSET", 31, 1, "read-write"),
                ],
            ),
            SvdRegister(
                name="VTOR",
                description="Vector Table Offset Register",
                address_offset=0x08,
                access="read-write",
                reset_value=0x0000_0000,
                fields=[_field("TBLOFF", 7, 25, "read-write")],
            ),
            SvdRegister(
                name="AIRCR",
                description="Application Interrupt and Reset Control Register",
                address_offset=0x0C,
                access="read-write",
                fields=[
                    _field("VECTRESET", 0, 1, "write-only"),
                    _field("VECTCLRACTIVE", 1, 1, "write-only"),
                    _field("SYSRESETREQ", 2, 1, "write-only"),
                    _field("PRIGROUP", 8, 3, "read-write"),
                    _field("ENDIANNESS", 15, 1, "read-only"),
                    _field("VECTKEY", 16, 16, "read-write"),
                ],
            ),
            SvdRegister(
                name="SCR",
                description="System Control Register",
                address_offset=0x10,
                access="read-write",
                fields=[
                    _field("SLEEPONEXIT", 1, 1, "read-write"),
                    _field("SLEEPDEEP", 2, 1, "read-write"),
                    _field("SEVONPEND", 4, 1, "read-write"),
                ],
            ),
            SvdRegister(
                name="CCR",
                description="Configuration and Control Register",
                address_offset=0x14,
                access="read-write",
                fields=[
                    _field("NONBASETHRDENA", 0, 1, "read-write"),
                    _field("USERSETMPEND", 1, 1, "read-write"),
                    _field("UNALIGN_TRP", 3, 1, "read-write"),
                    _field("DIV_0_TRP", 4, 1, "read-write"),
                    _field("BFHFNMIGN", 8, 1, "read-write"),
                    _field("STKALIGN", 9, 1, "read-write"),
                ],
            ),
            SvdRegister(name="SHPR1", address_offset=0x18, access="read-write"),
            SvdRegister(name="SHPR2", address_offset=0x1C, access="read-write"),
            SvdRegister(name="SHPR3", address_offset=0x20, access="read-write"),
            SvdRegister(
                name="SHCSR",
                description="System Handler Control and State Register",
                address_offset=0x24,
                access="read-write",
                fields=[
                    _field("MEMFAULTENA", 16, 1, "read-write"),
                    _field("BUSFAULTENA", 17, 1, "read-write"),
                    _field("USGFAULTENA", 18, 1, "read-write"),
                ],
            ),
            SvdRegister(
                name="CFSR",
                description="Configurable Fault Status Register",
                address_offset=0x28,
                access="read-write",
                fields=[
                    _field("IACCVIOL", 0, 1, "writeOnce"),
                    _field("DACCVIOL", 1, 1, "writeOnce"),
                    _field("MUNSTKERR", 3, 1, "writeOnce"),
                    _field("MSTKERR", 4, 1, "writeOnce"),
                    _field("MMARVALID", 7, 1, "read-write"),
                    _field("IBUSERR", 8, 1, "writeOnce"),
                    _field("PRECISERR", 9, 1, "writeOnce"),
                    _field("IMPRECISERR", 10, 1, "writeOnce"),
                    _field("UNSTKERR", 11, 1, "writeOnce"),
                    _field("STKERR", 12, 1, "writeOnce"),
                    _field("BFARVALID", 15, 1, "read-write"),
                    _field("UNDEFINSTR", 16, 1, "writeOnce"),
                    _field("INVSTATE", 17, 1, "writeOnce"),
                    _field("INVPC", 18, 1, "writeOnce"),
                    _field("NOCP", 19, 1, "writeOnce"),
                    _field("UNALIGNED", 24, 1, "writeOnce"),
                    _field("DIVBYZERO", 25, 1, "writeOnce"),
                ],
            ),
            SvdRegister(
                name="HFSR",
                description="HardFault Status Register",
                address_offset=0x2C,
                access="read-write",
                fields=[
                    _field("VECTTBL", 1, 1, "writeOnce"),
                    _field("FORCED", 30, 1, "writeOnce"),
                    _field("DEBUGEVT", 31, 1, "writeOnce"),
                ],
            ),
            SvdRegister(name="DFSR", address_offset=0x30, access="read-write"),
            SvdRegister(name="MMFAR", address_offset=0x34, access="read-write"),
            SvdRegister(name="BFAR", address_offset=0x38, access="read-write"),
            SvdRegister(name="AFSR", address_offset=0x3C, access="read-write"),
            SvdRegister(
                name="CPACR",
                description="Coprocessor Access Control Register",
                address_offset=0x88,
                access="read-write",
                fields=[
                    _field("CP10", 20, 2, "read-write"),
                    _field("CP11", 22, 2, "read-write"),
                ],
            ),
        ],
    )


def build_cortex_m_scs_peripherals() -> list[SvdPeripheral]:
    """Return built-in SysTick, NVIC, and SCB peripheral definitions for ARM Cortex-M."""
    return [
        _systick_peripheral(),
        _nvic_peripheral(),
        _scb_peripheral(),
    ]
