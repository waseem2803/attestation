export V?=0

# If _HOST or _TA specific compilers are not specified, then use CROSS_COMPILE
HOST_CROSS_COMPILE ?= $(CROSS_COMPILE)
TA_CROSS_COMPILE ?= $(CROSS_COMPILE)

.PHONY: all
all: ta

.PHONY: ta
ta:
	$(MAKE) -C ta CROSS_COMPILE="$(TA_CROSS_COMPILE)" \
		LDFLAGS="" \
		PLATFORM=vexpress-qemu_armv8a \
		TA_DEV_KIT_DIR=$(TA_DEV_KIT_DIR)

.PHONY: clean
clean:
	$(MAKE) -C ta clean
