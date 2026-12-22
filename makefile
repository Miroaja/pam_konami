PREFIX       ?= /usr
LIBDIR       ?= $(PREFIX)/lib
SECURITY_DIR ?= $(LIBDIR)/security
DOC_DIR      ?= $(PREFIX)/share/doc/pam_konami
DESTDIR      ?=
BUILD_DIR    ?= build

# Packagers can set WERROR= to not stop the build on new compiler warnings.
WERROR   ?= -Werror
CXXFLAGS ?= -O2

PKGS       := libevdev libudev libargon2
PKG_CFLAGS := $(shell pkg-config --cflags $(PKGS))
PKG_LIBS   := $(shell pkg-config --libs $(PKGS))

COMPILE = $(CXX) -std=c++23 -fPIC -Isrc -Wall -Wextra -Wpedantic $(WERROR) \
          $(PKG_CFLAGS) $(CPPFLAGS) $(CXXFLAGS)

HEADERS := $(wildcard src/*.hpp)

.PHONY: all install uninstall clean

all: $(BUILD_DIR)/pam_konami.so

$(BUILD_DIR)/pam_konami.so: src/pam_konami.cpp $(HEADERS)
	@mkdir -p $(@D)
	$(COMPILE) -shared $(LDFLAGS) $< -o $@ $(PKG_LIBS) -lpam

install: all
	install -Dm755 $(BUILD_DIR)/pam_konami.so $(DESTDIR)$(SECURITY_DIR)/pam_konami.so
	install -Dm644 README.md $(DESTDIR)$(DOC_DIR)/README.md

uninstall:
	rm -f $(DESTDIR)$(SECURITY_DIR)/pam_konami.so
	rm -f $(DESTDIR)$(DOC_DIR)/README.md
	-rmdir $(DESTDIR)$(DOC_DIR)

clean:
	rm -rf $(BUILD_DIR)

# Local test targets. This file is not in the repository.
-include test.mk
