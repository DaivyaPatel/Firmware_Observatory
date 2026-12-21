# ruff: noqa: F821
# mypy: ignore-errors
# Configure analyzers before headless auto-analysis begins.
# @category Firmware Observatory

args = getScriptArgs()
if len(args) != 1 or args[0] not in ("raw", "elf"):
    raise ValueError("expected raw or elf analysis mode")

language = str(currentProgram.getLanguageID())
if language != "ARM:LE:32:Cortex":
    raise ValueError("expected ARM:LE:32:Cortex, got " + language)

options = getCurrentAnalysisOptionsAndValues(currentProgram)
required = (
    "Aggressive Instruction Finder",
    "Aggressive Instruction Finder.Create Analysis Bookmarks",
    "Disassemble Entry Points",
    "Disassemble Entry Points.Respect Execute Flag",
    "Data Reference.Respect Execute Flag",
)
for name in required:
    if not options.containsKey(name):
        raise ValueError("required ARM analysis option is missing: " + name)

setAnalysisOption(
    currentProgram,
    "Aggressive Instruction Finder",
    "true" if args[0] == "raw" else "false",
)
setAnalysisOption(
    currentProgram,
    "Aggressive Instruction Finder.Create Analysis Bookmarks",
    "false",
)
setAnalysisOption(currentProgram, "Disassemble Entry Points", "true")
setAnalysisOption(
    currentProgram,
    "Disassemble Entry Points.Respect Execute Flag",
    "true",
)
setAnalysisOption(
    currentProgram,
    "Data Reference.Respect Execute Flag",
    "true",
)

non_arm = ("x86", "mips", "powerpc", "sparc", "avr", "risc-v", "dalvik")
disabled = 0
for name in options.keySet():
    if any(token in name.lower() for token in non_arm) and options.get(name) == "true":
        setAnalysisOption(currentProgram, name, "false")
        disabled += 1
configured = getCurrentAnalysisOptionsAndValues(currentProgram)
expected = {
    "Aggressive Instruction Finder": "true" if args[0] == "raw" else "false",
    "Aggressive Instruction Finder.Create Analysis Bookmarks": "false",
    "Disassemble Entry Points": "true",
    "Disassemble Entry Points.Respect Execute Flag": "true",
    "Data Reference.Respect Execute Flag": "true",
}
for name, value in expected.items():
    if str(configured.get(name)).lower() != value:
        raise ValueError("failed to set ARM analysis option: " + name)
println(
    "Cortex-M analysis configured: " + args[0] + "; non-ARM analyzers disabled: " + str(disabled)
)
