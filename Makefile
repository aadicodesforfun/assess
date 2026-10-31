CC       ?= cc
CFLAGS   ?= -Wall -Wextra -Wpedantic -O2 -std=gnu11
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
LDFLAGS  ?=
LDLIBS   ?= -lcurl

OBJ = main.o safety.o exec.o config.o ai.o cJSON.o

PREFIX ?= /usr/local

all: assess

assess: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

main.o:   main.c   common.h ai.h safety.h exec.h config.h
safety.o: safety.c common.h safety.h
exec.o:   exec.c   common.h exec.h
config.o: config.c common.h config.h
ai.o:     ai.c     common.h ai.h safety.h exec.h config.h cJSON.h

install: assess
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 assess $(DESTDIR)$(PREFIX)/bin/assess
	@echo "Installed to $(DESTDIR)$(PREFIX)/bin/assess"

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/assess

clean:
	rm -f assess $(OBJ)

.PHONY: all install uninstall clean