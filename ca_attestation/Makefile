export V?=0

CC ?= $(CROSS_COMPILE)gcc

OPTEE_CLIENT_DIR ?= /home/mohammed/waseem/fyp/optee/optee_client
TEEC_INCLUDE := $(OPTEE_CLIENT_DIR)/libteec/include
TEEC_LIB := $(OPTEE_CLIENT_DIR)/out/libteec/libteec.a

CFLAGS += -Wall
CFLAGS += -I../ta_attestation/include
CFLAGS += -I$(TEEC_INCLUDE)

BINARY = attestation_client

.PHONY: all
all: $(BINARY)

$(BINARY): attestation_client.c
	$(CC) $(CFLAGS) -o $@ $< $(TEEC_LIB)

.PHONY: clean
clean:
	rm -f $(BINARY)

.PHONY: install
install: all
	mkdir -p $(DESTDIR)/usr/bin
	install -m 0755 $(BINARY) $(DESTDIR)/usr/bin
