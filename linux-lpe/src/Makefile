CC ?= gcc
CFLAGS ?= -O2 -pthread -static -Iinclude
TARGET := lpe_poc
SRCS := core/main.c core/util.c core/userns.c net/netlink.c dirty/dirty.c race/race.c

all: $(TARGET)

$(TARGET): $(SRCS) include/poc.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
