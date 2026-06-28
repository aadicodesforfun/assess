# Makefile for assess - works on Linux and macOS

CC       ?= cc
CFLAGS   ?= -Wall -Wextra -Wpedantic -O2 -std=gnu11
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
LDFLAGS  ?=
LDLIBS   ?= -lcurl

# Vendor cJSON to avoid -dev package dependency on minimal systems
OBJ = assess.o cJSON.o

PREFIX ?= /usr/local

all: assess

assess: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

# assess.o also depends on cJSON.h
assess.o: assess.c cJSON.h

install: assess
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 assess $(DESTDIR)$(PREFIX)/bin/assess
	@echo "Installed to $(DESTDIR)$(PREFIX)/bin/assess"

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/assess

clean:
	rm -f assess $(OBJ)

.PHONY: all install uninstall clean
