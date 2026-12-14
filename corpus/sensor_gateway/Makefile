CROSS_COMPILE ?= arm-none-eabi-
CC = $(CROSS_COMPILE)gcc
OBJCOPY = $(CROSS_COMPILE)objcopy
SIZE = $(CROSS_COMPILE)size
CFLAGS = -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -std=c11 -Os -g3          -ffreestanding -fno-common -ffunction-sections -fdata-sections          -Wall -Wextra -Werror
LDFLAGS = -nostdlib -Wl,--gc-sections -Wl,-Map,build/gateway.map -T memory.ld

.PHONY: all
all: build/gateway.bin

build:
	mkdir -p build

build/main.o: main.c uart_rx.h protocol.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/uart_rx.o: uart_rx.c uart_rx.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/protocol.o: protocol.c protocol.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/startup.o: startup.s | build
	$(CC) -mcpu=cortex-m4 -mthumb -c $< -o $@

build/gateway.elf: build/main.o build/uart_rx.o build/protocol.o build/startup.o memory.ld
	$(CC) $(CFLAGS) $(LDFLAGS) build/main.o build/uart_rx.o build/protocol.o build/startup.o -o $@
	$(SIZE) $@

build/gateway.bin: build/gateway.elf
	$(OBJCOPY) -O binary $< $@

HOST_CC ?= cc
.PHONY: test
test: | build
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -I. ../../tests/firmware/test_protocol.c protocol.c -o build/test_protocol
	./build/test_protocol
