CC ?= aarch64-linux-gnu-gcc

OPTEE_CLIENT = $(HOME)/waseem/fyp/optee/optee_client
SYSROOT = $(HOME)/waseem/fyp/optee/out-br/host/aarch64-buildroot-linux-gnu/sysroot

CFLAGS += --sysroot=$(SYSROOT)
CFLAGS += -I$(OPTEE_CLIENT)/out/export/usr/include
CFLAGS += -I../kms_ta/include

LDFLAGS += --sysroot=$(SYSROOT)
LDFLAGS += -L$(OPTEE_CLIENT)/out/export/usr/lib
LDFLAGS += -lteec

TARGET = kms_client

all: $(TARGET)

$(TARGET): kms_client.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f $(TARGET)