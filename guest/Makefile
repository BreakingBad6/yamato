YAMATO_HOME ?= $(HOME)/yamato-data
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11
LDFLAGS ?= -no-pie
OUT ?= $(YAMATO_HOME)/build/guest
all: $(OUT)/yainit $(OUT)/yaagent $(OUT)/yapark $(OUT)/bin/yakick $(OUT)/lib/libnvram.so $(OUT)/lib/libyastub.so
host:
	$(MAKE) OUT=$(YAMATO_HOME)/build/guest-host CC=cc
$(OUT)/yainit: yainit.c
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -static -o $@ $< $(LDFLAGS)
$(OUT)/yaagent: yaagent.c
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -static -o $@ $< $(LDFLAGS)
$(OUT)/yapark: yapark.c
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -static -o $@ $< $(LDFLAGS)
$(OUT)/bin/yakick: yakick.c
	@mkdir -p $(OUT)/bin
	$(CC) $(CFLAGS) -static -o $@ $< $(LDFLAGS)
$(OUT)/lib/libnvram.so: libnvram.c
	@mkdir -p $(OUT)/lib
	$(CC) $(CFLAGS) -fPIC -shared -nostdlib -o $@ $<
$(OUT)/lib/libyastub.so: libyastub.c
	@mkdir -p $(OUT)/lib
	$(CC) $(CFLAGS) -fPIC -shared -nostdlib -o $@ $<
.PHONY: all host
