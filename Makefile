# SPDX-License-Identifier: Dual BSD/GPL
# entropy-guard: CO-RE eBPF probe + libbpf userspace reader

CLANG ?= clang
CC ?= gcc
LLVM_STRIP ?= llvm-strip
PYTHON ?= python3
PKG_CONFIG ?= pkg-config

HOST_ARCH := $(shell uname -m)
ifeq ($(HOST_ARCH),x86_64)
BPF_ARCH := x86
else ifeq ($(HOST_ARCH),aarch64)
BPF_ARCH := arm64
else
BPF_ARCH := $(HOST_ARCH)
endif

CFLAGS ?= -O2 -g -Wall -Wextra
SYSTEMD_CFLAGS := $(shell $(PKG_CONFIG) --cflags libsystemd 2>/dev/null)
SYSTEMD_LIBS := $(shell $(PKG_CONFIG) --libs libsystemd 2>/dev/null)
ifeq ($(SYSTEMD_LIBS),)
SYSTEMD_LIBS := -lsystemd
endif
LDFLAGS ?= -lbpf -lelf -lz -pthread $(SYSTEMD_LIBS)

# System headers as -idirafter so they do not override BPF-targeted includes.
CLANG_BPF_SYS_INCLUDES := $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')

BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) \
	-fno-stack-protector -Wall \
	-I src/bpf $(CLANG_BPF_SYS_INCLUDES)

BPF_SRC := src/bpf/entropy.bpf.c
BPF_OBJ := src/bpf/entropy.bpf.o
EMBED_C := src/userspace/entropy.bpf.embed.c
LSM_BPF_SRC := src/bpf/lsm.bpf.c
LSM_BPF_OBJ := src/bpf/lsm.bpf.o
LSM_EMBED_C := src/userspace/lsm.bpf.embed.c
USER_SRC := src/userspace/entropy-guard.c src/userspace/lsm-attach.c \
	src/userspace/canary.c src/userspace/freeze.c \
	src/userspace/metrics.c src/userspace/scope_load.c \
	src/userspace/proc_cache.c src/userspace/ledger.c \
	src/userspace/dashboard.c src/userspace/policy.c
BIN := entropy-guard

TEST_SHANNON := tests/test_shannon
TEST_WINDOW := tests/test_window
TEST_SAMPLE := tests/test_sample
TEST_BPF_LOAD := tests/test_bpf_load
TEST_SCORE := tests/test_score
TEST_CANARY := tests/test_canary
TEST_FREEZE := tests/test_freeze
TEST_MAGIC := tests/test_magic
TEST_SCOPE := tests/test_scope
TEST_TELEM := tests/test_telemetry
TEST_CGROUP := tests/test_cgroup
TEST_PWRITE := tests/test_pwritev2
TEST_PROC := tests/test_proc
TEST_LEDGER := tests/test_ledger
TEST_DASH := tests/test_dashboard
TEST_METRICS := tests/test_metrics
TEST_POLICY := tests/test_policy
TEST_BINS := $(TEST_SHANNON) $(TEST_WINDOW) $(TEST_SAMPLE) $(TEST_BPF_LOAD) \
	$(TEST_SCORE) $(TEST_CANARY) $(TEST_FREEZE) \
	$(TEST_MAGIC) $(TEST_SCOPE) $(TEST_TELEM) $(TEST_CGROUP) $(TEST_PWRITE) \
	$(TEST_PROC) $(TEST_LEDGER) $(TEST_DASH) $(TEST_METRICS) $(TEST_POLICY)

.PHONY: all clean help test smoke smoke-podman

all: $(BIN)

$(BPF_OBJ): $(BPF_SRC) src/bpf/entropy.h src/bpf/log2_q16.h src/bpf/shannon.h \
		src/bpf/sample.h src/bpf/magic.h src/bpf/scope.h src/bpf/proc.h
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $@
	-@$(LLVM_STRIP) -g $@ 2>/dev/null || true

$(LSM_BPF_OBJ): $(LSM_BPF_SRC) src/bpf/lsm.h src/bpf/lsm_policy.h src/bpf/proc.h \
		src/bpf/scope.h src/bpf/entropy.h
	$(CLANG) $(BPF_CFLAGS) -c $(LSM_BPF_SRC) -o $@
	-@$(LLVM_STRIP) -g $@ 2>/dev/null || true

$(EMBED_C): $(BPF_OBJ) scripts/embed.py
	$(PYTHON) scripts/embed.py $(BPF_OBJ) $@ entropy_bpf_o

$(LSM_EMBED_C): $(LSM_BPF_OBJ) scripts/embed.py
	$(PYTHON) scripts/embed.py $(LSM_BPF_OBJ) $@ lsm_bpf_o

$(BIN): $(USER_SRC) $(EMBED_C) $(LSM_EMBED_C) src/bpf/entropy.h src/bpf/lsm.h \
		src/bpf/magic.h src/bpf/scope.h \
		src/userspace/lsm-attach.h src/userspace/score.h \
		src/userspace/agg.h src/userspace/canary.h src/userspace/freeze.h \
		src/userspace/telemetry.h src/userspace/metrics.h \
		src/userspace/scope_parse.h src/userspace/scope_load.h \
		src/userspace/proc_cache.h src/userspace/ledger.h src/bpf/proc.h \
		src/userspace/dashboard.h src/userspace/policy.h src/bpf/lsm_policy.h
	$(CC) $(CFLAGS) $(SYSTEMD_CFLAGS) -I src/bpf -I src/userspace -o $@ \
		$(USER_SRC) $(EMBED_C) $(LSM_EMBED_C) $(LDFLAGS)

$(TEST_SHANNON): tests/test_shannon.c tests/check.h src/bpf/shannon.h \
		src/bpf/log2_q16.h src/bpf/entropy.h
	$(CC) $(CFLAGS) -I src/bpf -I tests -o $@ tests/test_shannon.c -lm

$(TEST_WINDOW): tests/test_window.c tests/check.h src/userspace/tgid_window.h \
		src/bpf/entropy.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ tests/test_window.c

$(TEST_SAMPLE): tests/test_sample.c tests/check.h src/bpf/sample.h src/bpf/entropy.h
	$(CC) $(CFLAGS) -I src/bpf -I tests -o $@ tests/test_sample.c

$(TEST_BPF_LOAD): tests/test_bpf_load.c $(EMBED_C) $(LSM_EMBED_C) src/bpf/proc.h \
		src/bpf/lsm_policy.h
	$(CC) $(CFLAGS) -I src/bpf -o $@ tests/test_bpf_load.c $(EMBED_C) $(LSM_EMBED_C) $(LDFLAGS)

$(TEST_SCORE): tests/test_score.c tests/check.h src/userspace/score.h \
		src/userspace/agg.h src/userspace/cgroup_path.h \
		src/bpf/entropy.h src/bpf/lsm.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ tests/test_score.c

$(TEST_CANARY): tests/test_canary.c tests/check.h src/userspace/canary.c \
		src/userspace/canary.h src/bpf/lsm.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ \
		tests/test_canary.c src/userspace/canary.c

$(TEST_FREEZE): tests/test_freeze.c tests/check.h src/userspace/freeze.c \
		src/userspace/freeze.h
	$(CC) $(CFLAGS) -I src/userspace -I tests -o $@ \
		tests/test_freeze.c src/userspace/freeze.c

$(TEST_MAGIC): tests/test_magic.c tests/check.h src/bpf/magic.h src/bpf/entropy.h
	$(CC) $(CFLAGS) -I src/bpf -I tests -o $@ tests/test_magic.c

$(TEST_SCOPE): tests/test_scope.c tests/check.h src/userspace/scope_parse.h \
		src/bpf/scope.h src/bpf/magic.h src/bpf/entropy.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ tests/test_scope.c

$(TEST_TELEM): tests/test_telemetry.c tests/check.h src/userspace/telemetry.h \
		src/bpf/entropy.h src/bpf/magic.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ tests/test_telemetry.c

$(TEST_CGROUP): tests/test_cgroup.c tests/check.h src/userspace/cgroup_path.h \
		src/userspace/container.h src/userspace/uidns.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ tests/test_cgroup.c

$(TEST_PWRITE): tests/test_pwritev2.c tests/check.h src/userspace/iov_sample.h
	$(CC) $(CFLAGS) -I src/userspace -I tests -o $@ tests/test_pwritev2.c

$(TEST_PROC): tests/test_proc.c tests/check.h src/userspace/proc_cache.c \
		src/userspace/proc_cache.h src/bpf/proc.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ \
		tests/test_proc.c src/userspace/proc_cache.c -lbpf -lelf -lz

$(TEST_LEDGER): tests/test_ledger.c tests/check.h src/userspace/ledger.c \
		src/userspace/ledger.h src/bpf/lsm.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ \
		tests/test_ledger.c src/userspace/ledger.c

$(TEST_DASH): tests/test_dashboard.c tests/check.h src/userspace/dashboard.c \
		src/userspace/dashboard.h
	$(CC) $(CFLAGS) -I src/userspace -I tests -o $@ \
		tests/test_dashboard.c src/userspace/dashboard.c

$(TEST_METRICS): tests/test_metrics.c tests/check.h src/userspace/metrics.c \
		src/userspace/metrics.h src/userspace/dashboard.c \
		src/userspace/dashboard.h src/userspace/telemetry.h \
		src/bpf/entropy.h src/bpf/magic.h src/bpf/proc.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ \
		tests/test_metrics.c src/userspace/metrics.c \
		src/userspace/dashboard.c -pthread

$(TEST_POLICY): tests/test_policy.c tests/check.h src/userspace/policy.c \
		src/userspace/policy.h src/userspace/scope_parse.h \
		src/bpf/scope.h src/bpf/magic.h src/bpf/entropy.h \
		src/bpf/lsm_policy.h
	$(CC) $(CFLAGS) -I src/bpf -I src/userspace -I tests -o $@ \
		tests/test_policy.c src/userspace/policy.c

test: $(TEST_BINS) $(BIN)
	$(TEST_SHANNON)
	$(TEST_WINDOW)
	$(TEST_SAMPLE)
	$(TEST_SCORE)
	$(TEST_CANARY)
	$(TEST_FREEZE)
	$(TEST_MAGIC)
	$(TEST_SCOPE)
	$(TEST_TELEM)
	$(TEST_CGROUP)
	$(TEST_PWRITE)
	$(TEST_PROC)
	$(TEST_LEDGER)
	$(TEST_DASH)
	$(TEST_METRICS)
	$(TEST_POLICY)
	@if [ "$$(id -u)" -eq 0 ]; then \
		$(TEST_BPF_LOAD); \
	elif sudo -n true >/dev/null 2>&1; then \
		sudo -n $(TEST_BPF_LOAD); \
	else \
		$(TEST_BPF_LOAD); \
	fi

smoke: $(BIN)
	./scripts/smoke.sh

smoke-podman: $(BIN)
	sh ./scripts/smoke-podman.sh

clean:
	rm -f $(BIN) $(BPF_OBJ) $(LSM_BPF_OBJ) $(EMBED_C) $(LSM_EMBED_C) $(TEST_BINS)

help:
	@echo "make          build ./entropy-guard"
	@echo "make test     userspace units + BPF load (no attach; skips without BTF/priv)"
	@echo "make smoke    attach probe + benign urandom/zero writes (needs root + BTF)"
	@echo "make clean    remove build outputs"
	@echo "sudo ./entropy-guard                 # balanced sampling + journald + /var/log"
	@echo "sudo ./entropy-guard --profile detect   # Shannon every write"
	@echo "sudo ./entropy-guard --profile perf     # thinner sampling"
	@echo "sudo ./entropy-guard --no-lsm"
	@echo "sudo ./entropy-guard --canary-dir /tmp --freeze   # after tuning"
