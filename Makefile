# SPDX-License-Identifier: Dual BSD/GPL
# entropy-guard: CO-RE eBPF probe + libbpf userspace reader

CLANG ?= clang
CC ?= gcc
LLVM_STRIP ?= llvm-strip
PYTHON ?= python3

HOST_ARCH := $(shell uname -m)
ifeq ($(HOST_ARCH),x86_64)
BPF_ARCH := x86
else ifeq ($(HOST_ARCH),aarch64)
BPF_ARCH := arm64
else
BPF_ARCH := $(HOST_ARCH)
endif

CFLAGS ?= -O2 -g -Wall -Wextra
LDFLAGS ?= -lbpf -lelf -lz

# System headers as -idirafter so they do not override BPF-targeted includes.
CLANG_BPF_SYS_INCLUDES := $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')

BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) \
	-fno-stack-protector -Wall \
	-I src/bpf $(CLANG_BPF_SYS_INCLUDES)

BPF_SRC := src/bpf/entropy.bpf.c
BPF_OBJ := src/bpf/entropy.bpf.o
EMBED_C := src/userspace/entropy.bpf.embed.c
USER_SRC := src/userspace/entropy-guard.c
BIN := entropy-guard

.PHONY: all clean help

all: $(BIN)

$(BPF_OBJ): $(BPF_SRC) src/bpf/entropy.h src/bpf/log2_q16.h
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $@
	-@$(LLVM_STRIP) -g $@ 2>/dev/null || true

$(EMBED_C): $(BPF_OBJ) scripts/embed.py
	$(PYTHON) scripts/embed.py $(BPF_OBJ) $@ entropy_bpf_o

$(BIN): $(USER_SRC) $(EMBED_C) src/bpf/entropy.h
	$(CC) $(CFLAGS) -I src/bpf -o $@ $(USER_SRC) $(EMBED_C) $(LDFLAGS)

clean:
	rm -f $(BIN) $(BPF_OBJ) $(EMBED_C)

help:
	@echo "make          build ./entropy-guard"
	@echo "make clean    remove build outputs"
	@echo "sudo ./entropy-guard                 # text logs on stdout"
	@echo "sudo ./entropy-guard --jsonl out.jsonl"
