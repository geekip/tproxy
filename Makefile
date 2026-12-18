CC ?= gcc
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MAIN_NAME = tproxy
ANYTLS ?= 1
IPSET_PATH ?= /sbin/ipset

SRCS = src/main.c src/ctx.c src/netutils.c src/socks5.c \
       src/fakedns.c src/fakedns_server.c \
       src/logutils.c src/mempool.c src/udp_proxy.c src/tcp_proxy.c \
       src/udp_lrucache.c src/nd_dns.c src/nd_upstream.c src/nd_ipset.c src/nd_wire.c

BUILD_MODE := release
CPPFLAGS   := -D_GNU_SOURCE -DXXH_INLINE_ALL -MMD -MP -I./uthash -I./xxhash $(EXTRA_CPPFLAGS)
CFLAGS     := -std=c99 -Wall -Wextra -Wvla -pthread -fno-strict-aliasing \
              -ffunction-sections -fdata-sections $(EXTRA_CFLAGS)
LDFLAGS    := -pthread -Wl,--gc-sections $(EXTRA_LDFLAGS)
LDLIBS     := -lm
CPPFLAGS   += -DND_IPSET_PATH='"$(IPSET_PATH)"'

ifeq ($(DEBUG), 1)
    BUILD_MODE := debug
    CPPFLAGS   += -DFAKEDNS_MRU_STATS
    CFLAGS     += -O0 -g -fsanitize=address,undefined -Wsign-conversion -Wconversion
    LDFLAGS    += -g -fsanitize=address,undefined
else
    CPPFLAGS   += -DNDEBUG
    LTO_FLAGS ?= -flto=auto
    CFLAGS     += -O3 $(LTO_FLAGS)
    LDFLAGS    += -O3 $(LTO_FLAGS) -s
endif

ifeq ($(STATIC), 1)
    BUILD_MODE := $(BUILD_MODE)-static
    LDFLAGS    += -static
endif

# DoH needs the target libcurl (HTTPS backend and CA trust store).
# With STATIC=1 use CURL_LIBS from the target's pkg-config --static.
ifeq ($(DOH),1)
    BUILD_MODE := $(BUILD_MODE)-doh
    CPPFLAGS += -DND_WITH_DOH $(CURL_CFLAGS)
    CURL_LIBS ?= -lcurl
    LDLIBS += $(CURL_LIBS)
endif
ifeq ($(IPSET_CLI),1)
    BUILD_MODE := $(BUILD_MODE)-cli
    CPPFLAGS += -DND_IPSET_USE_CLI
endif

# Separate object trees so toggling the transport never reuses stale objects.
ifeq ($(ANYTLS),1)
    SRCS += src/anytls.c src/at_wire.c src/at_padding.c
    CPPFLAGS += -DWITH_ANYTLS $(OPENSSL_CFLAGS)
    OPENSSL_LIBS ?= -lssl -lcrypto
    LDLIBS += $(OPENSSL_LIBS)
else ifeq ($(ANYTLS),0)
    BUILD_MODE := $(BUILD_MODE)-noanytls
else
    $(error ANYTLS must be 0 or 1)
endif

BUILD_DIR := build/$(BUILD_MODE)

MAIN = $(BUILD_DIR)/$(MAIN_NAME)
OBJS = $(patsubst %.c,$(BUILD_DIR)/%.o,$(SRCS)) $(BUILD_DIR)/libev/ev.o
DEPS = $(OBJS:.o=.d)

.PHONY: all install uninstall clean help

all: $(MAIN)

.PHONY: check check-network
check:
	ANYTLS=$(ANYTLS) DOH=$(DOH) SAN=$(SAN) sh tests/check.sh
check-network:
	ANYTLS=$(ANYTLS) DOH=$(DOH) SAN=$(SAN) NETWORK=1 sh tests/check.sh

help:
	@echo "Usage: make [TARGET] [OPTIONS]"
	@echo ""
	@echo "Targets:"
	@echo "  all        Build $(MAIN_NAME) (default)"
	@echo "  install    Install $(MAIN_NAME) to \$$(DESTDIR)\$$(BINDIR) (default: $(BINDIR))"
	@echo "  uninstall  Remove $(MAIN_NAME) from \$$(DESTDIR)\$$(BINDIR)"
	@echo "  clean      Remove all build artifacts (build/)"
	@echo "  help       Show this help message"
	@echo ""
	@echo "Options:"
	@echo "  ANYTLS=0   Disable AnyTLS (default: 1, requires target OpenSSL)"
	@echo "  OPENSSL_CFLAGS=... OPENSSL_LIBS=...  Override OpenSSL compile/link flags"
	@echo "  DOH=1      Enable DNS over HTTPS (requires target libcurl)"
	@echo "  IPSET_CLI=1  Use ipset CLI for dynamic updates instead of netlink"
	@echo "  DEBUG=1    Build with debug symbols and sanitizers (default: 0)"
	@echo "  STATIC=1   Link statically (default: 0)"
	@echo "  CC=...     C compiler to use (default: gcc)"
	@echo "  PREFIX=... Installation prefix (default: /usr/local)"
	@echo ""
	@echo "Examples:"
	@echo "  make"
	@echo "  make DEBUG=1"
	@echo "  make STATIC=1"
	@echo "  make install PREFIX=/usr"

$(MAIN): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/src/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/libev/ev.o: libev/ev.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fno-sanitize=undefined -include src/libev_config.h -w -c $< -o $@

install: all
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(MAIN) $(DESTDIR)$(BINDIR)/$(MAIN_NAME)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(MAIN_NAME)

clean:
	rm -rf build

-include $(DEPS)
