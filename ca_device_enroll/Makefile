CC ?= aarch64-linux-gnu-gcc

OPTEE_CLIENT_DIR ?= /home/mohammed/waseem/fyp/optee/optee_client
TEEC_INCLUDE := $(OPTEE_CLIENT_DIR)/libteec/include
TEEC_LIB := $(OPTEE_CLIENT_DIR)/out/libteec/libteec.a

SYSROOT ?= /home/mohammed/waseem/fyp/optee/out-br/host/aarch64-buildroot-linux-gnu/sysroot

CFLAGS += --sysroot=$(SYSROOT)
CFLAGS += -Wall
CFLAGS += -I../ta_attestation/include
CFLAGS += -I$(TEEC_INCLUDE)
CFLAGS += -I$(SYSROOT)/usr/include

LDFLAGS += --sysroot=$(SYSROOT)
LDFLAGS += -L$(SYSROOT)/usr/lib
LDFLAGS += -L$(OPTEE_CLIENT_DIR)/out/libteec

LDLIBS += -lcurl
LDLIBS += -lssl
LDLIBS += -lcrypto
LDLIBS += -lteec

BINARY = device_enroll_client

.PHONY: all clean install

all: $(BINARY)

$(BINARY): device_enroll_client.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

clean:
	rm -f $(BINARY)

install: all
	mkdir -p $(DESTDIR)/usr/bin
	install -m 0755 $(BINARY) $(DESTDIR)/usr/bin/
