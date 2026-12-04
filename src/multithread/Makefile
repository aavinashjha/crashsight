# SPDX-License-Identifier: LGPL-2.1-or-later

CC ?= cc
CLANG ?= clang
BPFTOOL ?= bpftool
THREAD_LIMIT ?= 8
FRAME_COUNT ?= 16
CFLAGS := -g -O0 -fno-omit-frame-pointer -fno-optimize-sibling-calls -Wall -Wextra -Werror

.DELETE_ON_ERROR:
.PHONY: all prerequisites clean FORCE
all: prerequisites limits.h capture.bpf.o loader fixture

prerequisites:
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "This scenario requires x86_64 Linux" >&2; exit 1; }
	@test -r /sys/kernel/btf/vmlinux || { echo "Missing readable kernel BTF" >&2; exit 1; }
	@pkg-config --exists libbpf || { echo "Missing libbpf development package" >&2; exit 1; }
	@$(CLANG) --version >/dev/null
	@$(BPFTOOL) version >/dev/null
	@case "$(THREAD_LIMIT)" in *[!0-9]*|'') echo "THREAD_LIMIT must be an integer" >&2; exit 1;; esac
	@case "$(FRAME_COUNT)" in *[!0-9]*|'') echo "FRAME_COUNT must be an integer" >&2; exit 1;; esac
	@test "$(THREAD_LIMIT)" -ge 1 -a "$(THREAD_LIMIT)" -le 32 || { echo "THREAD_LIMIT must be 1-32" >&2; exit 1; }
	@test "$(FRAME_COUNT)" -ge 1 -a "$(FRAME_COUNT)" -le 32 || { echo "FRAME_COUNT must be 1-32" >&2; exit 1; }

limits.h: FORCE
	@printf '%s\n' \
		'#ifndef CRASHSIGHT_GENERATED_LIMITS_H' \
		'#define CRASHSIGHT_GENERATED_LIMITS_H' \
		'#define THREAD_LIMIT $(THREAD_LIMIT)' \
		'#define FRAME_COUNT $(FRAME_COUNT)' \
		'#endif' > $@.tmp
	@if test -f $@ && cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

capture.bpf.o: capture.bpf.c capture.h limits.h vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -isystem . -c $< -o $@

loader: loader.c
	$(CC) $(CFLAGS) $(shell pkg-config --cflags libbpf) $< -o $@ $(shell pkg-config --libs libbpf)

fixture: fixture.c
	$(CC) $(CFLAGS) -Wl,--build-id=sha1 $< -o $@ -pthread

clean:
	rm -f capture.bpf.o fixture limits.h limits.h.tmp loader vmlinux.h

FORCE:
