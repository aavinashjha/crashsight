# SPDX-License-Identifier: LGPL-2.1-or-later

CC ?= cc
CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS := -g -O0 -fno-omit-frame-pointer -fno-optimize-sibling-calls -Wall -Wextra -Werror
LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf)
LIBBPF_LIBS := $(shell pkg-config --libs libbpf)

.DELETE_ON_ERROR:
.PHONY: all test prerequisites clean
all: prerequisites capture.bpf.o probe worker-alpha worker-beta libunresolved.so

prerequisites:
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "CrashSight currently supports x86_64 Linux" >&2; exit 1; }
	@test -r /sys/kernel/btf/vmlinux || { echo "Missing readable kernel BTF" >&2; exit 1; }
	@pkg-config --exists libbpf || { echo "Missing libbpf development package" >&2; exit 1; }
	@$(CLANG) --version >/dev/null
	@$(BPFTOOL) version >/dev/null

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

capture.bpf.o: capture.bpf.c capture.h vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -isystem . -c $< -o $@
	$(CLANG) -dumpversion > clang-version.txt

probe: probe.c capture.h
	$(CC) $(CFLAGS) $(LIBBPF_CFLAGS) -Wl,--build-id=sha1 $< -o $@ $(LIBBPF_LIBS) -ldl -pthread

worker-alpha worker-beta: probe
	cp probe $@

libunresolved.so: unresolved.c
	$(CC) $(CFLAGS) -fPIC -shared -Wl,--build-id=none $< -o $@

test: all
	sudo python3 ../../tests/collector_scenarios.py run 1

clean:
	rm -f capture.bpf.o clang-version.txt libunresolved.so probe vmlinux.h worker-alpha worker-beta
