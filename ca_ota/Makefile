CC ?= aarch64-linux-gnu-gcc

SYSROOT ?= $(HOME)/waseem/fyp/optee/out-br/host/aarch64-buildroot-linux-gnu/sysroot

CFLAGS += --sysroot=$(SYSROOT)
CFLAGS += -I$(SYSROOT)/usr/include
CFLAGS += -Wall -Wextra

LDFLAGS += --sysroot=$(SYSROOT)
LDFLAGS += -L$(SYSROOT)/usr/lib

LDLIBS += -lteec
LDLIBS += -lcrypto

TARGET = ota_test_client

all: $(TARGET)

$(TARGET): ota_test_client.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS) $(LDLIBS)

clean:
	rm -f $(TARGET)