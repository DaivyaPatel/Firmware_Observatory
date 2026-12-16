VERSION ?= v1.0
ifeq ($(VERSION),v1.0)
VARIANT_FLAGS =
else ifeq ($(VERSION),v1.1)
VARIANT_FLAGS = -DGATEWAY_VARIANT_V11
else
$(error Unsupported VERSION '$(VERSION)')
endif
OPT ?= Os
TOOLCHAIN ?= gcc
ifeq ($(OPT),O0)
OPT_FLAGS = -O0
else ifeq ($(OPT),O2)
OPT_FLAGS = -O2
else ifeq ($(OPT),Os)
OPT_FLAGS = -Os
else ifeq ($(OPT),lto)
OPT_FLAGS = -O2 -flto
else
$(error Unsupported OPT '$(OPT)')
endif
BUILD_DIR = build/$(TOOLCHAIN)/$(VERSION)/$(OPT)

CROSS_COMPILE ?= arm-none-eabi-
ifeq ($(TOOLCHAIN),llvm)
CC = clang
OBJCOPY = llvm-objcopy
SIZE = llvm-size
TARGET_FLAGS = --target=arm-none-eabi
LINKER_FLAGS = -fuse-ld=lld
else
CC = $(CROSS_COMPILE)gcc
OBJCOPY = $(CROSS_COMPILE)objcopy
SIZE = $(CROSS_COMPILE)size
endif
CFLAGS = $(TARGET_FLAGS) -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -std=c11 $(OPT_FLAGS) -g3
CFLAGS += -ffreestanding -fno-common -ffunction-sections -fdata-sections
CFLAGS += -Wall -Wextra -Werror
LDFLAGS = $(LINKER_FLAGS) -nostdlib $(OPT_FLAGS) -Wl,--gc-sections -Wl,-Map,$(BUILD_DIR)/gateway.map -T memory.ld

.PHONY: all matrix verify-matrix
all: $(BUILD_DIR)/gateway.bin

matrix:
	$(MAKE) VERSION=v1.0 OPT=O0 TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.0 OPT=O2 TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.0 OPT=Os TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.0 OPT=lto TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.1 OPT=O0 TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.1 OPT=O2 TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.1 OPT=Os TOOLCHAIN=$(TOOLCHAIN)
	$(MAKE) VERSION=v1.1 OPT=lto TOOLCHAIN=$(TOOLCHAIN)

verify-matrix: matrix
	$(PYTHON) ../../scripts/verify_firmware.py --toolchain $(TOOLCHAIN) --compiler $(CC)

$(BUILD_DIR):
	$(if $(filter Windows_NT,$(OS)),mkdir $(subst /,\,$(BUILD_DIR)),mkdir -p $(BUILD_DIR))

$(BUILD_DIR)/main.o: main.c uart_rx.h protocol.h frame_clock.h config.h watchdog.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/uart_rx.o: uart_rx.c uart_rx.h frame_clock.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/protocol.o: protocol.c protocol.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/frame_clock.o: frame_clock.c frame_clock.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/config.o: config.c config.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/watchdog.o: watchdog.c watchdog.h config.h frame_clock.h Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/startup.o: startup.s Makefile | $(BUILD_DIR)
	$(CC) $(TARGET_FLAGS) -mcpu=cortex-m4 -mthumb -c $< -o $@

$(BUILD_DIR)/gateway.elf: $(BUILD_DIR)/main.o $(BUILD_DIR)/uart_rx.o $(BUILD_DIR)/protocol.o $(BUILD_DIR)/frame_clock.o $(BUILD_DIR)/config.o $(BUILD_DIR)/watchdog.o $(BUILD_DIR)/startup.o memory.ld
	$(CC) $(CFLAGS) $(LDFLAGS) $(BUILD_DIR)/main.o $(BUILD_DIR)/uart_rx.o $(BUILD_DIR)/protocol.o $(BUILD_DIR)/frame_clock.o $(BUILD_DIR)/config.o $(BUILD_DIR)/watchdog.o $(BUILD_DIR)/startup.o -o $@
	$(SIZE) $@

$(BUILD_DIR)/gateway.bin: $(BUILD_DIR)/gateway.elf
	$(OBJCOPY) -O binary $< $@

ifeq ($(OS),Windows_NT)
PYTHON ?= python
else
PYTHON ?= python3
endif
.PHONY: test
test:
	$(PYTHON) ../../scripts/test_firmware.py
