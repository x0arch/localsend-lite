CC ?= cc
CPPFLAGS += -D_GNU_SOURCE
CFLAGS ?= -O2
CFLAGS += -flto=auto -fdata-sections -ffunction-sections -std=gnu11 -Wall -Wextra -Wshadow -fstack-protector-strong -pthread
LDFLAGS += -flto=auto -Wl,--gc-sections -s -pthread
LDLIBS = -lssl -lcrypto -pthread

PREFIX ?= /usr/local

SRCS_CORE = json.c crypto.c net.c daemon.c client.c
HDRS = localsend.h

.PHONY: all test install clean

all: send

send: main.c $(SRCS_CORE) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) main.c $(SRCS_CORE) $(LDFLAGS) $(LDLIBS) -o $@

test-localsend: test-localsend.c $(SRCS_CORE) $(HDRS)
	$(CC) $(CPPFLAGS) -O2 -g -std=gnu11 -Wall -Wextra -Wshadow -fstack-protector-strong -pthread test-localsend.c $(SRCS_CORE) $(LDLIBS) -o $@

test: test-localsend
	./test-localsend

install: send
	install -Dm755 send $(DESTDIR)$(PREFIX)/bin/send

clean:
	rm -f send test-localsend
