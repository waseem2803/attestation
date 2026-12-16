BASE ?= /home/mohammed/waseem/fyp
OPTEE ?= $(BASE)/optee
SYSROOT ?= $(OPTEE)/out-br/host/aarch64-buildroot-linux-gnu/sysroot
CROSS_COMPILE ?= $(OPTEE)/out-br/host/bin/aarch64-linux-gnu-

CC_ARM64 = $(CROSS_COMPILE)gcc
CFLAGS_ARM64 = --sysroot=$(SYSROOT) -Wall -Wextra -I$(SYSROOT)/usr/include
LDFLAGS_ARM64 = --sysroot=$(SYSROOT) -L$(SYSROOT)/usr/lib
LDLIBS = -lcurl -lssl -lcrypto

CC_HOST ?= gcc
CFLAGS_HOST = -Wall -Wextra -I$(SYSROOT)/usr/include
LDFLAGS_HOST = /usr/lib/x86_64-linux-gnu/libcurl.so.4 -lssl -lcrypto

BINARY = qemu_security_test

.PHONY: all arm64 host clean install

all: arm64

arm64: $(BINARY)

$(BINARY): qemu_security_test.c
	$(CC_ARM64) $(CFLAGS_ARM64) -o $@ $< $(LDFLAGS_ARM64) $(LDLIBS)

host: qemu_security_test_host

qemu_security_test_host: qemu_security_test.c
	$(CC_HOST) $(CFLAGS_HOST) -o $@ $< $(LDFLAGS_HOST)

clean:
	rm -f $(BINARY) qemu_security_test_host

install: arm64
	mkdir -p $(OPTEE)/build/br-ext/board/qemu/overlay/usr/bin
	install -m 0755 $(BINARY) $(OPTEE)/build/br-ext/board/qemu/overlay/usr/bin/
	mkdir -p $(OPTEE)/out-br/target/usr/bin
	install -m 0755 $(BINARY) $(OPTEE)/out-br/target/usr/bin/
