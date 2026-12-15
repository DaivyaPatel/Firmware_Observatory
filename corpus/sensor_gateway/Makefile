VERSION ?= v1.0
ifeq ($(VERSION),v1.0)
VARIANT_FLAGS =
else ifeq ($(VERSION),v1.1)
VARIANT_FLAGS = -DGATEWAY_VARIANT_V11
else
$(error Unsupported VERSION '$(VERSION)')
endif
BUILD_DIR = build/$(VERSION)

CROSS_COMPILE ?= arm-none-eabi-
CC = $(CROSS_COMPILE)gcc
OBJCOPY = $(CROSS_COMPILE)objcopy
SIZE = $(CROSS_COMPILE)size
CFLAGS = -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -std=c11 -Os -g3
CFLAGS += -ffreestanding -fno-common -ffunction-sections -fdata-sections
CFLAGS += -Wall -Wextra -Werror
LDFLAGS = -nostdlib -Wl,--gc-sections -Wl,-Map,$(BUILD_DIR)/gateway.map -T memory.ld

.PHONY: all
all: $(BUILD_DIR)/gateway.bin

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/main.o: main.c uart_rx.h protocol.h frame_clock.h config.h watchdog.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/uart_rx.o: uart_rx.c uart_rx.h frame_clock.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/protocol.o: protocol.c protocol.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/frame_clock.o: frame_clock.c frame_clock.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/config.o: config.c config.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/watchdog.o: watchdog.c watchdog.h config.h frame_clock.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(VARIANT_FLAGS) -c $< -o $@

$(BUILD_DIR)/startup.o: startup.s | $(BUILD_DIR)
	$(CC) -mcpu=cortex-m4 -mthumb -c $< -o $@

$(BUILD_DIR)/gateway.elf: $(BUILD_DIR)/main.o $(BUILD_DIR)/uart_rx.o $(BUILD_DIR)/protocol.o $(BUILD_DIR)/frame_clock.o $(BUILD_DIR)/config.o $(BUILD_DIR)/watchdog.o $(BUILD_DIR)/startup.o memory.ld
	$(CC) $(CFLAGS) $(LDFLAGS) $(BUILD_DIR)/main.o $(BUILD_DIR)/uart_rx.o $(BUILD_DIR)/protocol.o $(BUILD_DIR)/frame_clock.o $(BUILD_DIR)/config.o $(BUILD_DIR)/watchdog.o $(BUILD_DIR)/startup.o -o $@
	$(SIZE) $@

$(BUILD_DIR)/gateway.bin: $(BUILD_DIR)/gateway.elf
	$(OBJCOPY) -O binary $< $@

PYTHON ?= python3
.PHONY: test
test:
	$(PYTHON) ../../scripts/test_firmware.py
