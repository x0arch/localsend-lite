CC ?= cc

ifeq ($(OS),Windows_NT)
  TARGET_OS ?= Windows
else
  UNAME_S := $(shell uname -s 2>/dev/null)
  ifeq ($(UNAME_S),Darwin)
    TARGET_OS ?= Darwin
  else
    TARGET_OS ?= Linux
  endif
endif

CFLAGS ?= -O2
CFLAGS_COMMON = -fdata-sections -ffunction-sections -std=c11 -Wall -Wextra -Wshadow

ifeq ($(TARGET_OS),Windows)
  EXE = .exe
  PLATFORM_SRC = platform_win32.c
  CFLAGS_OS =
  LDFLAGS_OS = -Wl,--gc-sections -s
  ifneq ($(strip $(OPENSSL_STATIC_LIBS)),)
    LDLIBS_SSL = $(OPENSSL_STATIC_LIBS)
  else
    LDLIBS_SSL = -lssl -lcrypto
  endif
  LDLIBS_OS = $(LDLIBS_SSL) -lws2_32 -liphlpapi -ladvapi32 -lpsapi -lshell32 -lole32 -luser32 -lcrypt32 -lbcrypt -luuid
else ifeq ($(TARGET_OS),Darwin)
  EXE =
  PLATFORM_SRC = platform_macos.c
  OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null)
  ifneq ($(strip $(OPENSSL_PREFIX)),)
    CPPFLAGS += -I$(OPENSSL_PREFIX)/include
    LDFLAGS += -L$(OPENSSL_PREFIX)/lib
  endif
  CFLAGS_OS = -flto -fstack-protector-strong -pthread
  LDFLAGS_OS = -flto -Wl,-dead_strip -pthread
  LDLIBS_OS = -lssl -lcrypto -pthread
else
  EXE =
  PLATFORM_SRC = platform_linux.c
  CPPFLAGS += -D_GNU_SOURCE
  CFLAGS_OS = -flto=auto -fstack-protector-strong -pthread
  LDFLAGS_OS = -flto=auto -Wl,--gc-sections -s -pthread
  LDLIBS_OS = -lssl -lcrypto -pthread
endif

PREFIX ?= /usr/local

SRCS_CORE = json.c crypto.c net.c daemon.c client.c $(PLATFORM_SRC)
HDRS = localsend.h platform.h

.PHONY: all test install clean

all: send$(EXE)

send$(EXE): main.c $(SRCS_CORE) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_COMMON) $(CFLAGS_OS) main.c $(SRCS_CORE) $(LDFLAGS) $(LDFLAGS_OS) $(LDLIBS_OS) -o $@

test-localsend$(EXE): test-localsend.c $(SRCS_CORE) $(HDRS)
	$(CC) $(CPPFLAGS) $(filter-out -flto%,$(CFLAGS)) -O2 -g -UNDEBUG $(CFLAGS_COMMON) $(filter-out -flto%,$(CFLAGS_OS)) test-localsend.c $(SRCS_CORE) $(LDFLAGS) $(LDLIBS_OS) -o $@

test: test-localsend$(EXE)
	./test-localsend$(EXE)

install: send$(EXE)
	mkdir -p "$(DESTDIR)$(PREFIX)/bin"
	install -m755 send$(EXE) "$(DESTDIR)$(PREFIX)/bin/send$(EXE)"

clean:
	rm -f send send.exe test-localsend test-localsend.exe *.pdb
