.PHONY: all clean

ifndef KERNEL_SRC
$(error KERNEL_SRC not defined)
endif

KERNEL_CC ?= gcc
OBFUSCATE ?= ../../scripts/obfuscate.py

KERNEL_CFLAGS = -std=gnu11 -Os -fno-PIE -D__KERNEL__ -nostdinc \
    -mno-red-zone -mcmodel=kernel -mgeneral-regs-only \
	-fno-asynchronous-unwind-tables \
	-fno-reorder-functions \
	-Wno-address-of-packed-member \
	-fcf-protection \
	-fno-stack-protector \
	-DCC_USING_FENTRY \
    -I$(KERNEL_SRC)/arch/x86/include \
    -I$(KERNEL_SRC)/arch/x86/include/generated \
    -I$(KERNEL_SRC)/include \
    -I$(KERNEL_SRC)/arch/x86/include/uapi \
    -I$(KERNEL_SRC)/arch/x86/include/generated/uapi \
    -I$(KERNEL_SRC)/include/uapi \
    -I$(KERNEL_SRC)/include/generated/uapi \
    -include $(KERNEL_SRC)/include/linux/kconfig.h \
    -include $(KERNEL_SRC)/include/linux/compiler_types.h \
    -include $(KERNEL_SRC)/include/linux/compiler-version.h

all: rk.inc

rk.o: rk.c
	$(KERNEL_CC) $(KERNEL_CFLAGS) -c $< -o $@
	strip --strip-unneeded rk.o

rk.inc: rk.o
	python3 $(OBFUSCATE) $< $@

clean:
	rm -f rk.inc rk.o
