/*
 * Userspace reader for the log-only entropy-guard probe.
 * Loads the embedded CO-RE object, attaches fentry/vfs_write, logs windows.
 * BPF LSM is a separate object: observe-only unless --lsm-deny.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <systemd/sd-journal.h>

#include "entropy.h"
#include "sample.h"
#include "magic.h"
#include "lsm-attach.h"
#include "score.h"
#include "agg.h"
#include "canary.h"
#include "freeze.h"
#include "scope_parse.h"
#include "scope_load.h"
#include "telemetry.h"
#include "metrics.h"
#include "container.h"
#include "uidns.h"
#include "proc_cache.h"
#include "ledger.h"
#include "policy.h"

#define DEFAULT_LOG_DIR "/var/log/entropy-guard"
#define MAX_BPF_LINKS 12

extern const unsigned char entropy_bpf_o[];
extern const unsigned int entropy_bpf_o_len;

static volatile sig_atomic_t exiting;

static FILE *jsonl_fp;
static FILE *text_fp;
static bool text_out = true;
static bool journal_out = true;
static __u32 self_tgid;
static unsigned long max_events;
static unsigned long event_count;
static struct eg_container_cache g_ctr;
static struct eg_ctr_allow g_callow[EG_CTR_ALLOW];
static int n_callow;
static int canary_writer_fd = -1;
static int ino_rules_fd = -1;
static int scope_cfg_fd = -1;

enum {
	OPT_NO_JOURNAL = 1,
	OPT_NO_LSM = 1000,
	OPT_LSM_DENY,
	OPT_LSM_DENY_TGID,
	OPT_LSM_EVERY,
	OPT_PROFILE,
	OPT_SAMPLE_FIRST_K,
	OPT_SAMPLE_INODE_CAP,
	OPT_SAMPLE_EVERY,
	OPT_ESCALATE_BITS,
	OPT_SAMPLE_ALL,
	OPT_SCORE_WARN,
	OPT_SCORE_ACTION,
	OPT_ENTROPY_MAX_BITS,
	OPT_ENTROPY_MEAN_BITS,
	OPT_WRITES_HOT,
	OPT_INODES_HOT,
	OPT_WEIGHT_ENTROPY,
	OPT_WEIGHT_WRITE_RATE,
	OPT_WEIGHT_INODE_RATE,
	OPT_WEIGHT_REWRITE,
	OPT_WEIGHT_RENAME,
	OPT_WEIGHT_RENAME_EXT,
	OPT_WEIGHT_UNLINK,
	OPT_WEIGHT_UNLINK_HOT,
	OPT_WEIGHT_READ_OVERWRITE,
	OPT_WEIGHT_MMAP,
	OPT_CANARY_DIR,
	OPT_CANARY_COUNT,
	OPT_FREEZE,
	OPT_CGROUP_FREEZE,
	OPT_FREEZE_DENY,
	OPT_WATCH,
	OPT_IGNORE,
	OPT_ALLOW_COMM,
	OPT_ALLOW_EXE,
	OPT_ALLOW_CGROUP,
	OPT_CONFIG,
	OPT_SCOPE,
	OPT_MAGIC_HIGH,
	OPT_WEIGHT_MAGIC,
	OPT_METRICS,
	OPT_NO_METRICS,
	OPT_ALLOW_CONTAINER,
	OPT_HIGH_ENTROPY_BITS,
	OPT_POLICY,
	OPT_AREA,
};

#define MAX_CLI_PATHS 24
#define MAX_CLI_PROCS 16

#define MAX_CANARY_DIRS 8

struct eg_ctx {
	struct score_cfg score;
	struct score_table table;
	struct agg_table aggs;
	struct canary_set canaries;
	struct freeze_opts freeze;
	bool freeze_deny;
	bool lsm_deny;
	struct lsm_state *lsm;
};

static struct eg_ctx g_ctx;
static struct scope_set g_scope;
static struct policy_set g_policy;
static struct telemetry g_telem;
static struct proc_cache g_proc;
static struct ledger g_ledger;
static const char *metrics_addr = METRICS_DEFAULT_ADDR;
static int metrics_on = 1;
static char g_jsonl_path[512];
static char g_ledger_path[512];
static pthread_mutex_t telem_mu = PTHREAD_MUTEX_INITIALIZER;
static int drops_fd = -1;
static struct ring_buffer *g_rb;

static __u64 mono_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static void telem_lock(void)
{
	pthread_mutex_lock(&telem_mu);
}

static void telem_unlock(void)
{
	pthread_mutex_unlock(&telem_mu);
}

static void telem_fill_ledger_proc(void);
static void telem_refresh_ident(void);
static void emit_record(const char *text, const char *json, int priority);
static void json_escape(const char *in, char *out, size_t out_sz);
static void ident_lookup(void *user, __u32 tgid, char *exe, size_t exe_sz,
			 __u32 *ppid);

static void telem_fill_scores(void)
{
	unsigned order[SCORE_SLOTS];
	unsigned n = 0, i, a, b, shown;
	unsigned ctr_order[AGG_SLOTS];
	unsigned nc = 0;

	telemetry_clear_scores(&g_telem);
	for (i = 0; i < SCORE_SLOTS; i++) {
		if (g_ctx.table.slots[i].in_use)
			order[n++] = i;
	}
	for (a = 0; a + 1 < n; a++) {
		for (b = a + 1; b < n; b++) {
			if (g_ctx.table.slots[order[b]].score >
			    g_ctx.table.slots[order[a]].score) {
				unsigned tmp = order[a];

				order[a] = order[b];
				order[b] = tmp;
			}
		}
	}
	shown = n > TELEM_TOP ? TELEM_TOP : n;
	for (i = 0; i < shown; i++) {
		const struct tgid_score *s = &g_ctx.table.slots[order[i]];

		telemetry_set_tgid_score(&g_telem, i, s->tgid, s->score, s->comm);
	}
	for (i = 0; i < AGG_SLOTS; i++) {
		if (g_ctx.aggs.slots[i].in_use &&
		    g_ctx.aggs.slots[i].kind == AGG_KIND_CONTAINER)
			ctr_order[nc++] = i;
	}
	for (a = 0; a + 1 < nc; a++) {
		for (b = a + 1; b < nc; b++) {
			if (g_ctx.aggs.slots[ctr_order[b]].score >
			    g_ctx.aggs.slots[ctr_order[a]].score) {
				unsigned tmp = ctr_order[a];

				ctr_order[a] = ctr_order[b];
				ctr_order[b] = tmp;
			}
		}
	}
	shown = nc > TELEM_TOP ? TELEM_TOP : nc;
	for (i = 0; i < shown; i++) {
		const struct agg_score *s = &g_ctx.aggs.slots[ctr_order[i]];

		telemetry_set_ctr_score(&g_telem, i, s->score,
					s->label[0] ? s->label : "-", NULL, NULL);
	}
	telem_fill_ledger_proc();
}

static void telem_fill_ledger_proc(void)
{
	struct ledger_tgid top[LEDGER_TOP];
	unsigned nt = ledger_top(&g_ledger, top, LEDGER_TOP);
	unsigned i;

	telemetry_clear_ledger_top(&g_telem);
	for (i = 0; i < nt; i++)
		telemetry_set_ledger_top(&g_telem, i, top[i].tgid, top[i].n,
					 top[i].comm);
	telemetry_set_proc_cache(&g_telem, proc_cache_count(&g_proc),
				 g_proc.nlive);
}

static const struct tgid_score *score_find(__u32 tgid)
{
	unsigned i;

	for (i = 0; i < SCORE_SLOTS; i++) {
		if (g_ctx.table.slots[i].in_use &&
		    g_ctx.table.slots[i].tgid == tgid)
			return &g_ctx.table.slots[i];
	}
	return NULL;
}

/* Snapshot hot tgids under the lock, then resolve binary/parent/cgroup
 * without holding telem_mu. Score crossings do not refresh identity.
 */
static void telem_refresh_ident(void)
{
	struct telem_ident ids[TELEM_IDENT];
	__u32 tgids[TELEM_IDENT];
	__u32 uids[TELEM_IDENT];
	__u64 cgroups[TELEM_IDENT];
	unsigned order[TELEM_TGIDS];
	unsigned n = 0, i, shown;

	memset(ids, 0, sizeof(ids));
	telem_lock();
	telem_rank(&g_telem, order, &n);
	shown = n > TELEM_TOP ? TELEM_TOP : n;
	if (shown > TELEM_IDENT)
		shown = TELEM_IDENT;
	for (i = 0; i < shown; i++) {
		const struct telem_proc *p = &g_telem.procs[order[i]];

		tgids[i] = p->tgid;
		uids[i] = p->uid;
		cgroups[i] = p->cgroup_id;
	}
	telem_unlock();

	for (i = 0; i < shown; i++) {
		const struct tgid_score *s = score_find(tgids[i]);
		char exe[EG_PROC_EXE_LEN];
		__u32 ppid = 0;
		__u64 cg = cgroups[i];
		struct eg_container *c = NULL;

		char pexe[EG_PROC_EXE_LEN];

		exe[0] = '\0';
		pexe[0] = '\0';
		ident_lookup(NULL, tgids[i], exe, sizeof(exe), &ppid);
		if (s) {
			if (!cg)
				cg = s->cgroup_id;
			if (!ppid)
				ppid = s->ppid;
		}
		if (ppid)
			ident_lookup(NULL, ppid, pexe, sizeof(pexe), NULL);
		if (cg)
			c = eg_container_resolve(&g_ctr, cg,
						 g_proc.proc_fs_ok ? tgids[i] : 0);
		ids[i].in_use = 1;
		ids[i].tgid = tgids[i];
		ids[i].ppid = ppid;
		ids[i].uid = uids[i];
		ids[i].cgroup_id = cg;
		snprintf(ids[i].exe, sizeof(ids[i].exe), "%s", exe);
		snprintf(ids[i].pexe, sizeof(ids[i].pexe), "%s", pexe);
		if (c && c->id[0])
			snprintf(ids[i].container_id, sizeof(ids[i].container_id),
				 "%s", c->id);
		if (c && c->name[0])
			snprintf(ids[i].container_name,
				 sizeof(ids[i].container_name), "%s", c->name);
		if (c && c->image[0])
			snprintf(ids[i].container_image,
				 sizeof(ids[i].container_image), "%s", c->image);
	}

	telem_lock();
	telemetry_clear_ident(&g_telem);
	for (i = 0; i < shown; i++)
		g_telem.idents[i] = ids[i];
	telem_unlock();
}

static void ident_lookup(void *user, __u32 tgid, char *exe, size_t exe_sz,
			 __u32 *ppid)
{
	const struct eg_proc_ident *id;

	(void)user;
	if (exe && exe_sz)
		exe[0] = '\0';
	if (ppid)
		*ppid = 0;
	id = proc_cache_resolve(&g_proc, tgid);
	if (!id)
		return;
	if (exe && exe_sz && id->exe[0])
		snprintf(exe, exe_sz, "%s", id->exe);
	if (ppid)
		*ppid = id->ppid;
}

static __u8 lsm_policy_hook(__u16 op)
{
	switch (op) {
	case LSM_OP_FILE_PERMISSION:
		return EG_HOOK_REWRITE;
	case LSM_OP_INODE_RENAME:
		return EG_HOOK_RENAME;
	case LSM_OP_INODE_UNLINK:
		return EG_HOOK_UNLINK;
	case LSM_OP_FILE_OPEN:
		return EG_HOOK_OPEN;
	case LSM_OP_READ_OVERWRITE:
		return EG_HOOK_READ_OVERWRITE;
	case LSM_OP_MMAP_FILE:
		return EG_HOOK_MMAP;
	default:
		return EG_HOOK_ANY;
	}
}

/* binary/container pointers must outlive the match. */
struct policy_scratch {
	char binary[EG_PROC_EXE_LEN];
	char path[EG_POLICY_PATH];
	char container[EG_POLICY_CTR];
	char cgroup_path[EG_POLICY_CG];
	struct eg_ino_key anc[EG_POLICY_ANC];
	__u32 nanc;
};

static void policy_scratch_fill(struct policy_scratch *sc, struct policy_event *ev,
				__u32 tgid, __u32 uid, __u64 cgroup_id, __u64 ino,
				__u32 dev, const char *path_hint)
{
	struct eg_container *c;
	__u32 ppid = 0;

	memset(sc, 0, sizeof(*sc));
	memset(ev, 0, sizeof(*ev));
	ev->tgid = tgid;
	ev->uid = uid;
	ev->have_uid = 1;
	ev->cgroup_id = cgroup_id;
	ev->have_cgroup = cgroup_id ? 1 : 0;
	ident_lookup(NULL, tgid, sc->binary, sizeof(sc->binary), &ppid);
	if (sc->binary[0])
		ev->binary = sc->binary;
	c = eg_container_resolve(&g_ctr, cgroup_id,
				 g_proc.proc_fs_ok ? tgid : 0);
	if (c && c->id[0]) {
		snprintf(sc->container, sizeof(sc->container), "%s", c->id);
		ev->container_id = sc->container;
	}
	if (c && c->cgroup[0]) {
		snprintf(sc->cgroup_path, sizeof(sc->cgroup_path), "%s",
			 c->cgroup);
		ev->cgroup_path = sc->cgroup_path;
	} else if (g_proc.proc_fs_ok && tgid &&
		   eg_proc_cgroup(tgid, sc->cgroup_path,
				  sizeof(sc->cgroup_path)) == 0 &&
		   sc->cgroup_path[0]) {
		ev->cgroup_path = sc->cgroup_path;
	}
	if (path_hint && path_hint[0] == '/')
		snprintf(sc->path, sizeof(sc->path), "%s", path_hint);
	else if (g_proc.proc_fs_ok && tgid && ino)
		(void)policy_resolve_fd_path(tgid, ino, dev, sc->path,
					     sizeof(sc->path));
	if (sc->path[0] == '/') {
		ev->path = sc->path;
		if (policy_ancestors_from_path(sc->path, sc->anc, &sc->nanc,
					       EG_POLICY_ANC) == 0) {
			ev->anc = sc->anc;
			ev->nanc = sc->nanc;
		}
	}
	if (ino) {
		ev->ino = ino;
		ev->dev = dev;
		ev->have_ino = 1;
	}
}

static int policy_deny_live(void)
{
	/* --freeze-deny without --freeze stays dry-run, same as score action. */
	return g_ctx.lsm_deny || (g_ctx.freeze_deny && g_ctx.freeze.enable);
}

static int policy_decide(__u8 hook, __u32 tgid, __u32 uid, __u64 cgroup_id,
			 __u64 ino, __u32 dev, const char *path_hint,
			 __u32 unique_inodes, int unique_capped, int have_unique,
			 struct policy_match *out)
{
	struct policy_scratch sc;
	struct policy_event ev;
	int freeze_on = g_ctx.freeze.enable;
	int deny_on = policy_deny_live();

	if (!g_policy.nrules) {
		if (out) {
			memset(out, 0, sizeof(*out));
			out->effective = EG_ACT_SCORE;
		}
		return 0;
	}
	policy_scratch_fill(&sc, &ev, tgid, uid, cgroup_id, ino, dev, path_hint);
	ev.hook = hook;
	if (have_unique) {
		ev.have_unique = 1;
		ev.unique_inodes = unique_inodes;
		ev.unique_capped = unique_capped ? 1 : 0;
	}
	if (g_ctx.lsm && ev.cgroup_id)
		(void)lsm_policy_note_cgroup(g_ctx.lsm, &g_policy, ev.cgroup_id,
					     ev.cgroup_path, ev.container_id);
	return policy_match(&g_policy, &ev, freeze_on, deny_on, out);
}

static int policy_selector_hard(const struct policy_match *m)
{
	const struct eg_policy_rule *r;

	if (!m || !m->matched || m->index >= g_policy.nrules)
		return 0;
	r = &g_policy.rules[m->index];
	return r->has_binary || r->has_cgroup || r->has_uid || r->has_container;
}

static void emit_policy(const struct policy_match *m, __u8 hook, __u32 tgid)
{
	char text[512];
	char json[640];
	char name[EG_POLICY_NAME * 2];

	if (!m || !m->matched)
		return;
	/* score is the default observe path and stays quiet.
	 * log still scores, and records that the named rule fired.
	 */
	if (m->effective == EG_ACT_SCORE && m->action != EG_ACT_LOG)
		return;
	json_escape(m->name ? m->name : "-", name, sizeof(name));
	snprintf(text, sizeof(text),
		 "policy name=%s hook=%s action=%s effective=%s inert=%u tgid=%u",
		 m->name ? m->name : "-", policy_hook_name(hook),
		 policy_action_name(m->action), policy_action_name(m->effective),
		 m->inert, tgid);
	snprintf(json, sizeof(json),
		 "{\"kind\":\"policy\",\"name\":\"%s\",\"hook\":\"%s\",\"action\":\"%s\",\"effective\":\"%s\",\"inert\":%s,\"tgid\":%u}",
		 name, policy_hook_name(hook),
		 policy_action_name(m->action), policy_action_name(m->effective),
		 m->inert ? "true" : "false", tgid);
	emit_record(text, json, 4);
}

static void policy_apply_deny(const struct policy_match *m, __u32 tgid)
{
	if (!m || !m->matched || m->action != EG_ACT_DENY)
		return;
	if (!g_ctx.lsm || !g_ctx.lsm->attached)
		return;
	if (g_ctx.freeze_deny && !g_ctx.freeze.enable && !g_ctx.lsm_deny) {
		char text[256], json[320];

		snprintf(text, sizeof(text),
			 "freeze-deny dry_run tgid=%u (would enable scoped LSM -EPERM for %ds)",
			 tgid, FREEZE_DENY_SEC);
		snprintf(json, sizeof(json),
			 "{\"kind\":\"lsm_deny\",\"mode\":\"dry_run\",\"tgid\":%u,\"sec\":%d}",
			 tgid, FREEZE_DENY_SEC);
		emit_record(text, json, 4);
		return;
	}
	/* In-kernel policy maps return -EPERM on the matching write /
	 * unlink / rename. Do not widen a path, binary, or cgroup rule
	 * into a tgid-wide deny_tgids entry.
	 */
	(void)tgid;
}

static void fill_parent_from_cache(struct tgid_score *s, __u32 tgid)
{
	const struct eg_proc_ident *id;

	if (!s || tgid == 0)
		return;
	id = proc_cache_resolve(&g_proc, tgid);
	if (id && id->ppid)
		s->ppid = id->ppid;
	if (!s->ppid && !s->pgrp && g_proc.proc_fs_ok)
		(void)freeze_ppid_pgrp(tgid, &s->ppid, &s->pgrp);
}

static void telem_snap(struct telemetry *dst, void *user, int scrape)
{
	(void)user;
	telem_lock();
	if (scrape)
		g_telem.last_scrape_s = telem_now_s();
	if (dst)
		*dst = g_telem;
	telem_unlock();
}

/* Comm is checked every time. Exe and cgroup are read from /proc when those
 * rules exist. IGNORE drops scoring; NOFREEZE still scores. */
static int scope_kind_for(__u32 tgid, const char *comm, int *comm_only,
			  int *nofreeze, struct eg_match_desc *match)
{
	char exe_path[512];
	char proc[64];
	struct eg_walk exe;
	int have_exe = 0;
	__u64 cg = 0;
	int have_cg = 0;
	ssize_t n;

	if (match)
		memset(match, 0, sizeof(*match));
	if (g_scope.cfg.nproc == 0) {
		if (comm_only)
			*comm_only = 0;
		if (nofreeze)
			*nofreeze = 0;
		return EG_PROC_TRACK;
	}
	if (g_scope.cfg.check_exe && tgid) {
		const struct eg_proc_ident *id = proc_cache_resolve(&g_proc, tgid);

		if (id && id->exe[0] == '/' &&
		    eg_walk_from_path(id->exe, &exe) == 0) {
			have_exe = 1;
		} else if (g_proc.proc_fs_ok) {
			snprintf(proc, sizeof(proc), "/proc/%u/exe", tgid);
			n = readlink(proc, exe_path, sizeof(exe_path) - 1);
			if (n > 0) {
				exe_path[n] = '\0';
				if (eg_walk_from_path(exe_path, &exe) == 0)
					have_exe = 1;
			}
		}
	}
	if (g_scope.cfg.check_cgroup && tgid && g_proc.proc_fs_ok) {
		FILE *fp;
		char line[512];

		snprintf(proc, sizeof(proc), "/proc/%u/cgroup", tgid);
		fp = fopen(proc, "r");
		if (fp) {
			if (fgets(line, sizeof(line), fp)) {
				char *path = strstr(line, "::");
				char full[640];
				struct stat st;

				if (path && path[2] == '/') {
					snprintf(full, sizeof(full), "/sys/fs/cgroup%s",
						 path + 2);
					/* strip trailing newline */
					{
						size_t L = strlen(full);

						if (L && full[L - 1] == '\n')
							full[L - 1] = '\0';
					}
					if (stat(full, &st) == 0) {
						cg = (__u64)st.st_ino;
						have_cg = 1;
					}
				}
			}
			fclose(fp);
		}
	}
	if (comm_only)
		*comm_only = scope_ignore_is_comm_only(
			&g_scope, comm ? comm : "", have_exe ? &exe : NULL,
			have_exe, cg, have_cg);
	if (nofreeze)
		*nofreeze = scope_nofreeze_applies(
			&g_scope, comm ? comm : "", have_exe ? &exe : NULL,
			have_exe, cg, have_cg);
	if (match)
		(void)scope_match_desc(&g_scope, comm ? comm : "",
				       have_exe ? &exe : NULL, have_exe, cg,
				       have_cg, match);
	return scope_proc_kind(&g_scope, comm ? comm : "",
			       have_exe ? &exe : NULL, have_exe, cg, have_cg);
}

static int scope_kind_event(__u32 tgid, const char *comm, int nofreeze,
			    struct eg_match_desc *match)
{
	int kind = scope_kind_for(tgid, comm, NULL, NULL, match);

	if (nofreeze)
		kind = eg_proc_combine(kind, EG_PROC_NOFREEZE);
	if (nofreeze && match && !match->via[0]) {
		snprintf(match->via, sizeof(match->via), "allow");
		snprintf(match->action, sizeof(match->action), "nofreeze");
	}
	return kind;
}

static __u32 kernel_tgid_of_self(struct bpf_object *obj)
{
	struct bpf_program *prog;
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	prog = obj ? bpf_object__find_program_by_name(obj, "entropy_kernel_tgid")
		   : NULL;
	if (!prog)
		return (__u32)getpid();
	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (err || opts.retval <= 0)
		return (__u32)getpid();
	return (__u32)opts.retval;
}

static void on_signal(int sig)
{
	(void)sig;
	exiting = 1;
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level > LIBBPF_WARN)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static void emit_record(const char *text, const char *json, int priority)
{
	if (text_out) {
		fputs(text, stdout);
		fputc('\n', stdout);
		fflush(stdout);
	}
	if (text_fp) {
		fputs(text, text_fp);
		fputc('\n', text_fp);
		fflush(text_fp);
	}
	if (jsonl_fp) {
		fputs(json, jsonl_fp);
		fputc('\n', jsonl_fp);
		fflush(jsonl_fp);
	}
	if (journal_out) {
		sd_journal_send("MESSAGE=%s", text, "PRIORITY=%d", priority,
				"SYSLOG_IDENTIFIER=entropy-guard", NULL);
	}
}

static int parse_bits_opt(const char *optarg, __u16 *out)
{
	char *end = NULL;
	double bits = strtod(optarg, &end);

	if (!end || end == optarg || *end != '\0' || bits < 0.0 || bits > 8.0)
		return -1;
	*out = (__u16)(bits * 1000.0 + 0.5);
	if (*out > ENTROPY_MAX_MBIT)
		*out = ENTROPY_MAX_MBIT;
	return 0;
}

static void emit_agg_score(const struct agg_score *a, const char *level)
{
	char members[AGG_MEMBERS_FMT];
	char sigbuf[160];
	char text[896];
	char json[1024];
	int prio = (strcmp(level, "action") == 0) ? 3 : 4;

	agg_members_format(a, members, sizeof(members));
	score_sigs_format(a->last_sigs, sigbuf, sizeof(sigbuf));
	snprintf(text, sizeof(text),
		 "score level=%s agg=%s key=%llu members=%s score=%u peak=%u delta=%u signals=%s",
		 level, agg_kind_name(a->kind), (unsigned long long)a->key,
		 members[0] ? members : "-", a->score, a->peak, a->last_delta,
		 sigbuf[0] ? sigbuf : "-");
	snprintf(json, sizeof(json),
		 "{\"kind\":\"score\",\"level\":\"%s\",\"agg\":\"%s\",\"key\":%llu,\"members\":\"%s\",\"score\":%u,\"peak\":%u,\"delta\":%u,\"signals\":\"%s\"}",
		 level, agg_kind_name(a->kind), (unsigned long long)a->key,
		 members, a->score, a->peak, a->last_delta, sigbuf);
	emit_record(text, json, prio);
}

static void emit_score(const struct tgid_score *s, const char *level,
		       __u32 sigs)
{
	char comm[ENTROPY_COMM_LEN * 2];
	char sigbuf[160];
	char text[1024];
	char json[1280];
	int prio = (strcmp(level, "action") == 0) ? 3 : 4;

	json_escape(s->comm, comm, sizeof(comm));
	score_sigs_format(sigs, sigbuf, sizeof(sigbuf));
	{
		char exe[EG_PROC_EXE_LEN * 2];
		char exe_raw[EG_PROC_EXE_LEN];
		__u32 ppid = 0;

		exe_raw[0] = '\0';
		ident_lookup(NULL, s->tgid, exe_raw, sizeof(exe_raw), &ppid);
		json_escape(exe_raw, exe, sizeof(exe));
		snprintf(text, sizeof(text),
			 "score level=%s tgid=%u ppid=%u uid=%u comm=%s exe=%s score=%u peak=%u delta=%u signals=%s",
			 level, s->tgid, ppid, s->uid, comm[0] ? comm : s->comm,
			 exe_raw[0] ? exe_raw : "-", s->score, s->peak,
			 s->last_delta, sigbuf[0] ? sigbuf : "-");
		snprintf(json, sizeof(json),
			 "{\"kind\":\"score\",\"level\":\"%s\",\"tgid\":%u,\"ppid\":%u,\"uid\":%u,\"comm\":\"%s\",\"exe\":\"%s\",\"score\":%u,\"peak\":%u,\"delta\":%u,\"signals\":\"%s\"}",
			 level, s->tgid, ppid, s->uid, comm, exe, s->score,
			 s->peak, s->last_delta, sigbuf);
	}
	emit_record(text, json, prio);
}

static void emit_canary(const struct canary *c, __u32 tgid, const char *comm,
			const char *via)
{
	char cj[ENTROPY_COMM_LEN * 2];
	char path[CANARY_PATH_LEN * 2];
	char text[1280];
	char json[1536];

	{
		char exe[EG_PROC_EXE_LEN * 2];
		char exe_raw[EG_PROC_EXE_LEN];
		__u32 ppid = 0;

		exe_raw[0] = '\0';
		ident_lookup(NULL, tgid, exe_raw, sizeof(exe_raw), &ppid);
		json_escape(comm ? comm : "", cj, sizeof(cj));
		json_escape(c->path, path, sizeof(path));
		json_escape(exe_raw, exe, sizeof(exe));
		snprintf(text, sizeof(text),
			 "canary trip via=%s tgid=%u ppid=%u comm=%s exe=%s path=%s inode=%llu",
			 via, tgid, ppid, cj[0] ? cj : "-",
			 exe_raw[0] ? exe_raw : "-", path,
			 (unsigned long long)c->ino);
		snprintf(json, sizeof(json),
			 "{\"kind\":\"canary\",\"via\":\"%s\",\"tgid\":%u,\"ppid\":%u,\"comm\":\"%s\",\"exe\":\"%s\",\"path\":\"%s\",\"inode\":%llu}",
			 via, tgid, ppid, cj, exe, path,
			 (unsigned long long)c->ino);
	}
	emit_record(text, json, 3);
}

static void emit_freeze(const struct tgid_score *s, const struct freeze_result *r,
			const char *reason)
{
	char comm[ENTROPY_COMM_LEN * 2];
	char tgt[640];
	char text[1280];
	char json[1600];
	const char *mode;

	json_escape(s->comm, comm, sizeof(comm));
	json_escape(r->target, tgt, sizeof(tgt));
	if (r->skipped_self)
		mode = "skipped_self";
	else if (r->refused)
		mode = r->why ? r->why : "refused";
	else if (r->dry_run)
		mode = "dry_run";
	else
		mode = "frozen";
	snprintf(text, sizeof(text),
		 "freeze mode=%s reason=%s tgid=%u comm=%s score=%u target=%s sigstop_err=%d cgroup_err=%d",
		 mode, reason, s->tgid, comm[0] ? comm : s->comm, s->score,
		 tgt[0] ? tgt : "-", r->sigstop_err, r->cgroup_err);
	snprintf(json, sizeof(json),
		 "{\"kind\":\"freeze\",\"mode\":\"%s\",\"reason\":\"%s\",\"tgid\":%u,\"comm\":\"%s\",\"score\":%u,\"target\":\"%s\",\"sigstop_err\":%d,\"cgroup_err\":%d,\"cgroup\":%s}",
		 mode, reason, s->tgid, comm, s->score, tgt, r->sigstop_err,
		 r->cgroup_err, g_ctx.freeze.cgroup ? "true" : "false");
	emit_record(text, json, 3);
}

static struct eg_container *observe_container(struct tgid_score *s, __u32 tgid,
					     __u64 cgid)
{
	struct eg_container *c = eg_container_resolve(&g_ctr, cgid,
						     g_proc.proc_fs_ok ? tgid : 0);

	if (!s)
		return c;
	if (cgid)
		s->cgroup_id = cgid;
	else if (c && c->cgroup_id)
		s->cgroup_id = c->cgroup_id;
	return c;
}

static int container_ignored(const struct eg_container *c, struct tgid_score *s)
{
	unsigned char kind = eg_ctr_allow_kind(g_callow, n_callow, c);

	if (kind == EG_PROC_IGNORE)
		return 1;
	if (kind == EG_PROC_NOFREEZE && s)
		s->nofreeze = 1;
	return 0;
}

/* Reused tgid: drop score, deny, and any freeze tracking. Returns 1 if
 * the slot was cleared (caller must look it up again).
 */
static int note_identity(struct tgid_score *s, __u32 tgid)
{
	__u64 ticks;

	if (!s || tgid == 0)
		return 0;
	if (g_proc.proc_fs_ok) {
		ticks = freeze_start_ticks(tgid);
	} else {
		const struct eg_proc_ident *id = proc_cache_resolve(&g_proc, tgid);

		ticks = id ? id->start_ns : 0;
	}
	if (!ticks)
		return 0;
	if (s->start_ticks && s->start_ticks != ticks) {
		score_forget(&g_ctx.table, tgid);
		if (g_ctx.lsm)
			(void)lsm_deny_del(g_ctx.lsm, tgid);
		freeze_forget(tgid);
		return 1;
	}
	s->start_ticks = ticks;
	return 0;
}

static void act_on_tgid(struct tgid_score *s, const char *reason,
			int override_comm_ignore)
{
	struct freeze_result fr;
	int err;
	int kind;

	if (!s || s->tgid == 0 || s->tgid == self_tgid)
		return;
	if (s->frozen)
		return;

	kind = scope_kind_event(s->tgid, s->comm, s->nofreeze, NULL);
	if (override_comm_ignore && kind == EG_PROC_IGNORE)
		kind = s->nofreeze ? EG_PROC_NOFREEZE : EG_PROC_TRACK;
	if (kind != EG_PROC_TRACK) {
		char comm[ENTROPY_COMM_LEN * 2];
		char text[512];
		char json[640];

		json_escape(s->comm, comm, sizeof(comm));
		snprintf(text, sizeof(text),
			 "freeze mode=allowlist reason=%s tgid=%u comm=%s score=%u",
			 reason, s->tgid, comm[0] ? comm : s->comm, s->score);
		snprintf(json, sizeof(json),
			 "{\"kind\":\"freeze\",\"mode\":\"allowlist\",\"reason\":\"%s\",\"tgid\":%u,\"comm\":\"%s\",\"score\":%u}",
			 reason, s->tgid, comm, s->score);
		emit_record(text, json, 4);
		telem_lock();
		telemetry_on_freeze(&g_telem, 2);
		telem_unlock();
		return;
	}

	g_ctx.freeze.cgroup_path[0] = '\0';
	if (g_ctx.freeze.cgroup) {
		char raw[512];
		struct eg_cg_info live;

		/* Live /proc cgroup, not the cache. Empty path: pidfd only. */
		if (g_proc.proc_fs_ok &&
		    eg_proc_cgroup(s->tgid, raw, sizeof(raw)) == 0 &&
		    eg_cgroup_parse(raw, &live) == 0 && live.container &&
		    live.id[0] && live.path[0]) {
			int mismatch = 0;

			if (s->cgroup_id) {
				struct eg_container *c =
					eg_container_resolve(&g_ctr, s->cgroup_id, 0);

				if (c && c->id[0] && strcmp(c->id, live.id) != 0)
					mismatch = 1;
			}
			if (!mismatch)
				snprintf(g_ctx.freeze.cgroup_path,
					 sizeof(g_ctx.freeze.cgroup_path), "%s",
					 live.path);
		}
	}
	freeze_tgid(&g_ctx.freeze, s->tgid, s->comm, s->start_ticks, &fr);
	emit_freeze(s, &fr, reason);
	if (fr.refused) {
		telem_lock();
		telemetry_on_freeze_denied(&g_telem, fr.why ? fr.why : "refused");
		telem_unlock();
	}
	if (!fr.skipped_self && !fr.refused) {
		telem_lock();
		if (fr.dry_run)
			telemetry_on_freeze(&g_telem, 0);
		else
			telemetry_on_freeze(&g_telem, 1);
		telem_unlock();
	}
	if (!fr.skipped_self && !fr.refused && !fr.dry_run && fr.sigstop_err == 0)
		s->frozen = 1;
	if (fr.dry_run || fr.refused)
		s->frozen = 0;

	if (g_ctx.freeze_deny && g_ctx.lsm && g_ctx.lsm->attached &&
	    !fr.skipped_self && !fr.refused) {
		if (!g_ctx.freeze.enable) {
			char text[256], json[320];

			snprintf(text, sizeof(text),
				 "freeze-deny dry_run tgid=%u (would enable scoped LSM -EPERM for %ds)",
				 s->tgid, FREEZE_DENY_SEC);
			snprintf(json, sizeof(json),
				 "{\"kind\":\"lsm_deny\",\"mode\":\"dry_run\",\"tgid\":%u,\"sec\":%d}",
				 s->tgid, FREEZE_DENY_SEC);
			emit_record(text, json, 4);
		} else {
			__u64 exp = mono_ns() +
				    (unsigned long long)FREEZE_DENY_SEC *
					    1000000000ULL;

			err = lsm_deny_add(g_ctx.lsm, s->tgid, exp);
			if (err) {
				fprintf(stderr,
					"lsm_deny_add(%u) failed: %s\n",
					s->tgid, strerror(-err));
			}
		}
	}
}

static void after_score(struct tgid_score *s)
{
	enum score_level lvl = score_level_for(s, &g_ctx.score);

	if (lvl >= SCORE_LEVEL_WARN && !s->warned) {
		s->warned = 1;
		telem_lock();
		telemetry_on_warn(&g_telem, s->tgid);
		telem_unlock();
		emit_score(s, "warn", s->last_sigs);
	}
	if (lvl >= SCORE_LEVEL_ACTION && !s->actioned) {
		s->actioned = 1;
		telem_lock();
		telemetry_on_action(&g_telem, s->tgid);
		telem_unlock();
		emit_score(s, "action", s->last_sigs);
		act_on_tgid(s, "score", 0);
	}
	telem_lock();
	telem_fill_scores();
	telem_unlock();
}

static void act_on_agg(struct agg_score *a, const char *reason)
{
	struct freeze_opts opts;
	struct freeze_result fr;
	struct tgid_score tmp;
	__u32 target = 0;

	if (!a)
		return;
	memset(&tmp, 0, sizeof(tmp));
	opts = g_ctx.freeze;
	if (a->kind == AGG_KIND_CONTAINER) {
		if (a->n_members)
			target = a->members[0];
		if (a->cgroup_path[0]) {
			snprintf(opts.cgroup_path, sizeof(opts.cgroup_path), "%s",
				 a->cgroup_path);
			if (!opts.enable)
				opts.cgroup = true;
		}
	} else {
		target = (__u32)a->key;
		opts.cgroup = false;
		opts.cgroup_path[0] = '\0';
	}
	if (!target || target == self_tgid || target == 1)
		return;
	tmp.tgid = target;
	tmp.score = a->score;
	score_copy_comm(tmp.comm, agg_kind_name(a->kind), sizeof(tmp.comm));
	if (scope_kind_event(target, tmp.comm, 0, NULL) != EG_PROC_TRACK) {
		telem_lock();
		telemetry_on_freeze(&g_telem, 2);
		telem_unlock();
		return;
	}
	freeze_tgid(&opts, target, tmp.comm, 0, &fr);
	emit_freeze(&tmp, &fr, reason);
	if (fr.refused) {
		telem_lock();
		telemetry_on_freeze_denied(&g_telem, fr.why ? fr.why : "refused");
		telem_unlock();
	} else if (!fr.skipped_self) {
		telem_lock();
		telemetry_on_freeze(&g_telem, fr.dry_run ? 0 : 1);
		telem_unlock();
	}
}

static void after_agg(struct agg_score *a)
{
	enum score_level lvl;

	if (!a)
		return;
	lvl = agg_level_for(a, &g_ctx.score);
	if (lvl >= SCORE_LEVEL_WARN && !a->warned) {
		a->warned = 1;
		telem_lock();
		g_telem.warns++;
		telem_unlock();
		emit_agg_score(a, "warn");
	}
	if (lvl >= SCORE_LEVEL_ACTION && !a->actioned) {
		a->actioned = 1;
		telem_lock();
		g_telem.actions++;
		telem_unlock();
		emit_agg_score(a, "action");
		act_on_agg(a, "agg");
	}
	telem_lock();
	telem_fill_scores();
	telem_unlock();
}

static void fold_agg(struct tgid_score *s, __u32 pts, __u32 sigs, __u64 now_ns,
		     const struct eg_container *c)
{
	struct agg_score *a;

	if (!s || !pts)
		return;
	if (s->cgroup_id) {
		a = agg_get(&g_ctx.aggs, AGG_KIND_CONTAINER, s->cgroup_id);
		if (a) {
			if (c) {
				if (c->id[0] && !a->label[0])
					snprintf(a->label, sizeof(a->label), "%s",
						 c->id);
				if (c->cgroup[0] && !a->cgroup_path[0])
					snprintf(a->cgroup_path, sizeof(a->cgroup_path),
						 "%s", c->cgroup);
			}
			agg_add(a, &g_ctx.score, pts, sigs, now_ns, s->tgid);
			after_agg(a);
		}
	}
	if (s->ppid > 1 && s->ppid != self_tgid) {
		a = agg_get(&g_ctx.aggs, AGG_KIND_PARENT, s->ppid);
		if (a) {
			agg_add(a, &g_ctx.score, pts, sigs, now_ns, s->tgid);
			after_agg(a);
		}
	} else if (s->pgrp && s->pgrp != s->tgid && s->pgrp != self_tgid) {
		a = agg_get(&g_ctx.aggs, AGG_KIND_PGRP, s->pgrp);
		if (a) {
			agg_add(a, &g_ctx.score, pts, sigs, now_ns, s->tgid);
			after_agg(a);
		}
	}
}

static void on_window_score(const struct entropy_event *e)
{
	struct tgid_score *s;
	struct eg_match_desc allow;
	struct policy_match pm;
	__u32 sigs = 0;
	__u32 pts;
	int kind;

	memset(&allow, 0, sizeof(allow));
	memset(&pm, 0, sizeof(pm));
	kind = scope_kind_event(e->tgid, e->comm, e->nofreeze, &allow);
	if (kind == EG_PROC_IGNORE)
		return;
	if (policy_decide(EG_HOOK_WRITE, e->tgid, e->uid, e->cgroup_id,
			  e->last_ino, e->last_dev, NULL, e->unique_inodes,
			  e->unique_capped, 1, &pm) &&
	    pm.effective == EG_ACT_IGNORE) {
		emit_policy(&pm, EG_HOOK_WRITE, e->tgid);
		return;
	}
	if (pm.matched && pm.effective == EG_ACT_NOFREEZE)
		kind = EG_PROC_NOFREEZE;
	if (pm.matched)
		emit_policy(&pm, EG_HOOK_WRITE, e->tgid);
	telem_lock();
	telemetry_on_window(&g_telem, e);
	if (pm.matched)
		telemetry_set_rule(&g_telem, e->tgid, "policy",
				   pm.name ? pm.name : "",
				   policy_action_name(pm.action), pm.inert);
	if (allow.via[0])
		telemetry_set_allow(&g_telem, e->tgid, allow.via, allow.name,
				    allow.action);
	telem_unlock();
	s = score_get(&g_ctx.table, e->tgid);
	if (!s)
		return;
	if (note_identity(s, e->tgid)) {
		s = score_get(&g_ctx.table, e->tgid);
		if (!s)
			return;
		(void)note_identity(s, e->tgid);
	}
	if (kind == EG_PROC_NOFREEZE)
		s->nofreeze = 1;
	fill_parent_from_cache(s, e->tgid);
	{
		struct eg_container *c = observe_container(s, e->tgid, e->cgroup_id);

		if (c) {
			telem_lock();
			telemetry_note_container(&g_telem, c->id, c->name, c->image);
			telem_unlock();
		}
		if (!allow.via[0] && c) {
			char cvia[24], cname[96], cact[16];

			if (eg_ctr_allow_label(g_callow, n_callow, c, cvia,
					       sizeof(cvia), cname, sizeof(cname),
					       cact, sizeof(cact)) == 0) {
				telem_lock();
				telemetry_fill_allow(&g_telem, e->tgid, cvia, cname,
						     cact);
				telem_unlock();
			}
		}
		if (container_ignored(c, s))
			return;
		pts = score_from_window(e, &g_ctx.score, &sigs);
		score_apply_window(s, &g_ctx.score, pts, sigs, e->ktime_ns, e->uid,
				   e->comm);
		if (sigs & (SCORE_SIG_ENTROPY_MAX | SCORE_SIG_ENTROPY_MEAN |
			    SCORE_SIG_ESCALATED))
			s->hot_ttl = SCORE_HOT_TTL;
		if (pts || e->magic_flips)
			after_score(s);
		fold_agg(s, pts, sigs, e->ktime_ns, c);
		policy_apply_deny(&pm, e->tgid);
		if (pm.matched && pm.effective == EG_ACT_FREEZE &&
		    g_ctx.freeze.enable)
			act_on_tgid(s, "policy", 0);
	}
}

static void trip_canary(struct canary *c, __u32 tgid, const char *comm,
			const char *via)
{
	struct tgid_score *s;
	__u32 id = tgid ? tgid : c->last_tgid;

	if (id && id == self_tgid)
		return;
	c->tripped = 1;
	if (c->acted)
		return;
	c->acted = 1;
	{
		const struct eg_proc_ident *pid = id ? proc_cache_resolve(&g_proc, id) : NULL;
		const char *ccomm = comm;

		if ((!ccomm || !ccomm[0]) && pid && pid->comm[0])
			ccomm = pid->comm;
		emit_canary(c, id, ccomm, via);
		ledger_note(&g_ledger, id, c->ino, c->dev, c->path, "",
			    LEDGER_OP_CANARY, mono_ns(), ccomm);
		telem_lock();
		telemetry_on_ledger(&g_telem, id, c->ino, c->dev, LEDGER_OP_CANARY,
				    c->path);
		telem_unlock();
	}
	telem_lock();
	telemetry_on_canary(&g_telem);
	telem_unlock();
	if (!id)
		return;
	{
		int comm_only = 0;
		int nofreeze = 0;
		int kind = scope_kind_for(id, comm, &comm_only, &nofreeze, NULL);

		/* Hard ignore (exe or cgroup) still suppresses the trip.
		 * A comm-only ignore is spoofable and must not hide a canary.
		 */
		if (kind == EG_PROC_IGNORE && !comm_only)
			return;
		{
			struct policy_match pm;
			const struct tgid_score *known = score_find(id);
			const struct eg_proc_ident *pid =
				proc_cache_resolve(&g_proc, id);
			__u32 uid = known ? known->uid : (pid ? pid->uid : 0);
			__u64 cg = known ? known->cgroup_id : 0;

			policy_decide(EG_HOOK_CANARY, id, uid, cg, c->ino, c->dev,
				      c->path, 0, 0, 0, &pm);
			if (pm.matched && pm.effective == EG_ACT_IGNORE &&
			    policy_selector_hard(&pm)) {
				emit_policy(&pm, EG_HOOK_CANARY, id);
				return;
			}
			if (pm.matched && pm.effective == EG_ACT_NOFREEZE)
				nofreeze = 1;
			if (pm.matched)
				emit_policy(&pm, EG_HOOK_CANARY, id);
		}
		s = score_get(&g_ctx.table, id);
		if (!s)
			return;
		if (note_identity(s, id)) {
			s = score_get(&g_ctx.table, id);
			if (!s)
				return;
			(void)note_identity(s, id);
		}
		score_add(s, &g_ctx.score, g_ctx.score.w_canary, SCORE_SIG_CANARY,
			  mono_ns(), s->uid, comm);
		fill_parent_from_cache(s, id);
		if (kind == EG_PROC_NOFREEZE || nofreeze)
			s->nofreeze = 1;
		s->actioned = 1;
		s->warned = 1;
		telem_lock();
		telemetry_on_action(&g_telem, id);
		telem_unlock();
		emit_score(s, "action", SCORE_SIG_CANARY);
		act_on_tgid(s, "canary", comm_only);
		fold_agg(s, g_ctx.score.w_canary, SCORE_SIG_CANARY, mono_ns(),
			 observe_container(s, id, s->cgroup_id));
	}
}

static void on_lsm_score(void *user, const struct lsm_event *e)
{
	struct tgid_score *s, *prior;
	struct canary *c;
	__u32 sigs = 0;
	__u32 pts;

	(void)user;
	if (!e || e->tgid == self_tgid)
		return;

	/* A mere open of a decoy is not a trip and must not stamp last_tgid.
	 * canary_match_inode records the tgid even when the caller skips the trip.
	 */
	if (e->op != LSM_OP_FILE_OPEN) {
		c = canary_match_inode(&g_ctx.canaries, e->inode, e->dev, e->tgid,
				       e->name[0] ? e->name : NULL);
		if (c)
			trip_canary(c, e->tgid, e->comm, "lsm");
	}

	(void)ledger_from_lsm(&g_ledger, e);
	{
		__u8 lop = 0;

		if (e->op == LSM_OP_FILE_PERMISSION)
			lop = LEDGER_OP_REWRITE;
		else if (e->op == LSM_OP_INODE_RENAME)
			lop = LEDGER_OP_RENAME;
		else if (e->op == LSM_OP_INODE_UNLINK)
			lop = LEDGER_OP_UNLINK;
		else if (e->op == LSM_OP_FILE_OPEN)
			lop = LEDGER_OP_OPEN;
		else if (e->op == LSM_OP_READ_OVERWRITE)
			lop = LEDGER_OP_READ_OVERWRITE;
		else if (e->op == LSM_OP_MMAP_FILE)
			lop = LEDGER_OP_MMAP;
		if (lop) {
			telem_lock();
			telemetry_on_ledger(&g_telem, e->tgid, e->inode, e->dev, lop,
					    e->name[0] ? e->name : "");
			telem_unlock();
		}
	}

	if (e->op == LSM_OP_FILE_OPEN || e->op == LSM_OP_READ_OVERWRITE) {
		telem_lock();
		telemetry_note_interest(&g_telem, e->tgid, e->ktime_ns,
					e->op == LSM_OP_FILE_OPEN ? 1 : 0,
					e->op == LSM_OP_READ_OVERWRITE ? 1 : 0);
		telem_unlock();
	}

	{
		struct eg_match_desc allow;

		memset(&allow, 0, sizeof(allow));
		if (scope_kind_for(e->tgid, e->comm, NULL, NULL, &allow) ==
		    EG_PROC_IGNORE) {
			if (allow.via[0]) {
				telem_lock();
				telemetry_set_allow(&g_telem, e->tgid, allow.via,
						    allow.name, allow.action);
				telem_unlock();
			}
			return;
		}

		{
			struct policy_match pm;
			__u8 hook = lsm_policy_hook(e->op);

			policy_decide(hook, e->tgid, e->uid, e->cgroup_id, e->inode,
				      e->dev, NULL, 0, 0, 0, &pm);
			if (pm.matched && pm.effective == EG_ACT_IGNORE) {
				emit_policy(&pm, hook, e->tgid);
				telem_lock();
				telemetry_set_rule(&g_telem, e->tgid, "policy",
						   pm.name ? pm.name : "",
						   policy_action_name(pm.action),
						   pm.inert);
				if (allow.via[0])
					telemetry_set_allow(&g_telem, e->tgid,
							    allow.via, allow.name,
							    allow.action);
				telem_unlock();
				return;
			}
			if (pm.matched)
				emit_policy(&pm, hook, e->tgid);
			telem_lock();
			if (pm.matched)
				telemetry_set_rule(&g_telem, e->tgid, "policy",
						   pm.name ? pm.name : "",
						   policy_action_name(pm.action),
						   pm.inert);
			if (allow.via[0])
				telemetry_set_allow(&g_telem, e->tgid, allow.via,
						    allow.name, allow.action);
			telem_unlock();
		policy_apply_deny(&pm, e->tgid);
		if (pm.matched && pm.effective == EG_ACT_NOFREEZE) {
			s = score_get(&g_ctx.table, e->tgid);
			if (s)
				s->nofreeze = 1;
		}
		if (pm.matched && pm.effective == EG_ACT_FREEZE &&
		    g_ctx.freeze.enable) {
			s = score_get(&g_ctx.table, e->tgid);
			if (s) {
				if (note_identity(s, e->tgid)) {
					s = score_get(&g_ctx.table, e->tgid);
					if (s)
						(void)note_identity(s, e->tgid);
				}
				if (s)
					act_on_tgid(s, "policy", 0);
			}
		}
	}
	}

	s = score_get(&g_ctx.table, e->tgid);
	if (!s)
		return;
	if (note_identity(s, e->tgid)) {
		s = score_get(&g_ctx.table, e->tgid);
		if (!s)
			return;
		(void)note_identity(s, e->tgid);
	}
	{
		struct eg_container *ctr = observe_container(s, e->tgid, e->cgroup_id);
		char cvia[24], cname[96], cact[16];

		if (ctr && eg_ctr_allow_label(g_callow, n_callow, ctr, cvia,
					      sizeof(cvia), cname, sizeof(cname),
					      cact, sizeof(cact)) == 0) {
			telem_lock();
			telemetry_fill_allow(&g_telem, e->tgid, cvia, cname, cact);
			telem_unlock();
		}
		if (container_ignored(ctr, s))
			return;
	}
	prior = s;
	pts = score_from_lsm(e, prior, &g_ctx.score, &sigs);
	if (!pts)
		return;
	score_add(s, &g_ctx.score, pts, sigs, e->ktime_ns, e->uid, e->comm);
	after_score(s);
	fill_parent_from_cache(s, e->tgid);
	fold_agg(s, pts, sigs, e->ktime_ns, observe_container(s, e->tgid, e->cgroup_id));
}

static void json_escape(const char *in, char *out, size_t out_sz)
{
	size_t o = 0;

	for (; *in && o + 2 < out_sz; in++) {
		unsigned char c = (unsigned char)*in;

		if (c == '\\' || c == '"') {
			if (o + 3 >= out_sz)
				break;
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c >= 0x20 && c != 0x7f) {
			out[o++] = (char)c;
		}
	}
	out[o] = '\0';
}

static int ensure_log_dir(const char *dir)
{
	struct stat st;

	if (stat(dir, &st) == 0) {
		if (S_ISDIR(st.st_mode))
			return 0;
		errno = ENOTDIR;
		return -1;
	}
	if (mkdir(dir, 0750) && errno != EEXIST)
		return -1;
	return 0;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	const struct entropy_event *e = data;
	char comm[ENTROPY_COMM_LEN * 2];
	char text[2048];
	char json[2560];
	char cid[160], cname[160], cimage[288];
	const char *comm_out;
	struct eg_container *ctr;
	unsigned uid_ns = 0;
	int in_ns = 0;

	(void)ctx;
	if (data_sz < sizeof(*e))
		return 0;

	/* Leader exit: drop score and scoped deny so a reused tgid starts clean. */
	if (e->_pad2 == 1 && e->writes == 0) {
		score_forget(&g_ctx.table, e->tgid);
		if (g_ctx.lsm)
			(void)lsm_deny_del(g_ctx.lsm, e->tgid);
		freeze_forget(e->tgid);
		proc_cache_note_exit(&g_proc, e->tgid);
		return 0;
	}

	/* Break a feedback loop if JSONL/text is itself a regular file.
	 * Self-skip is the daemon tgid only. comm is spoofable.
	 */
	if (e->tgid == self_tgid)
		return 0;
	if (scope_kind_event(e->tgid, e->comm, e->nofreeze, NULL) == EG_PROC_IGNORE)
		return 0;
	{
		struct policy_match pm;

		policy_decide(EG_HOOK_WRITE, e->tgid, e->uid, e->cgroup_id,
			      e->last_ino, e->last_dev, NULL, e->unique_inodes,
			      e->unique_capped, 1, &pm);
		if (pm.matched && pm.effective == EG_ACT_IGNORE) {
			emit_policy(&pm, EG_HOOK_WRITE, e->tgid);
			return 0;
		}
	}

	if (max_events && event_count >= max_events) {
		exiting = 1;
		return 0;
	}
	event_count++;

	json_escape(e->comm, comm, sizeof(comm));
	comm_out = comm[0] ? comm : e->comm;
	(void)proc_cache_resolve(&g_proc, e->tgid);
	ctr = eg_container_resolve(&g_ctr, e->cgroup_id,
				   g_proc.proc_fs_ok ? e->tgid : 0);
	uid_ns = e->uid;
	in_ns = e->in_userns;
	{
		unsigned mapped = e->uid;
		int mapped_ns = 0;

		if (g_proc.proc_fs_ok &&
		    eg_uid_map_of_tgid(e->tgid, e->uid, &mapped, &mapped_ns) == 0) {
			uid_ns = mapped;
			in_ns = e->in_userns || mapped_ns;
		}
	}
	json_escape(ctr && ctr->id[0] ? ctr->id : "", cid, sizeof(cid));
	json_escape(ctr && ctr->name[0] ? ctr->name : "", cname, sizeof(cname));
	json_escape(ctr && ctr->image[0] ? ctr->image : "", cimage, sizeof(cimage));

	{
		char exe_raw[EG_PROC_EXE_LEN];
		char exe_j[EG_PROC_EXE_LEN * 2];
		__u32 ppid = 0;

		exe_raw[0] = '\0';
		ident_lookup(NULL, e->tgid, exe_raw, sizeof(exe_raw), &ppid);
		json_escape(exe_raw, exe_j, sizeof(exe_j));
		snprintf(text, sizeof(text),
			 "ktime_ns=%llu window_ns=%llu pid=%u tgid=%u ppid=%u uid=%u uid_ns=%u in_userns=%d comm=%s exe=%s bytes=%llu writes=%u samples=%u unique_inodes=%u unique_capped=%u escalated=%u entropy_max=%u.%03u entropy_mean=%u.%03u magic_flips=%u magic_from=%s magic_to=%s magic_ino=%llu nofreeze=%u cgroup=%llu container=%s name=%s image=%s",
			 (unsigned long long)e->ktime_ns,
			 (unsigned long long)e->window_ns, e->pid, e->tgid, ppid,
			 e->uid, uid_ns, in_ns, comm_out,
			 exe_raw[0] ? exe_raw : "-",
			 (unsigned long long)e->bytes, e->writes, e->samples,
			 e->unique_inodes, e->unique_capped, e->escalated,
			 e->entropy_max_mbit / 1000, e->entropy_max_mbit % 1000,
			 e->entropy_mean_mbit / 1000, e->entropy_mean_mbit % 1000,
			 e->magic_flips, eg_magic_name(e->magic_from),
			 eg_magic_name(e->magic_to),
			 (unsigned long long)e->magic_ino, e->nofreeze,
			 (unsigned long long)e->cgroup_id, cid[0] ? cid : "-",
			 cname[0] ? cname : "-", cimage[0] ? cimage : "-");

		snprintf(json, sizeof(json),
			 "{\"kind\":\"window\",\"ktime_ns\":%llu,\"window_ns\":%llu,\"pid\":%u,\"tgid\":%u,\"ppid\":%u,\"uid\":%u,\"uid_ns\":%u,\"in_userns\":%s,\"comm\":\"%s\",\"exe\":\"%s\",\"bytes\":%llu,\"writes\":%u,\"samples\":%u,\"unique_inodes\":%u,\"unique_capped\":%s,\"escalated\":%s,\"entropy_max\":%u.%03u,\"entropy_mean\":%u.%03u,\"magic_flips\":%u,\"magic_from\":\"%s\",\"magic_to\":\"%s\",\"magic_ino\":%llu,\"nofreeze\":%s,\"cgroup_id\":%llu,\"container_id\":\"%s\",\"container_name\":\"%s\",\"container_image\":\"%s\"}",
			 (unsigned long long)e->ktime_ns,
			 (unsigned long long)e->window_ns, e->pid, e->tgid, ppid,
			 e->uid, uid_ns, in_ns ? "true" : "false", comm, exe_j,
			 (unsigned long long)e->bytes, e->writes, e->samples,
			 e->unique_inodes, e->unique_capped ? "true" : "false",
			 e->escalated ? "true" : "false",
			 e->entropy_max_mbit / 1000, e->entropy_max_mbit % 1000,
			 e->entropy_mean_mbit / 1000, e->entropy_mean_mbit % 1000,
			 e->magic_flips, eg_magic_name(e->magic_from),
			 eg_magic_name(e->magic_to),
			 (unsigned long long)e->magic_ino,
			 e->nofreeze ? "true" : "false",
			 (unsigned long long)e->cgroup_id, cid, cname, cimage);
	}

	if (text_out) {
		fputs(text, stdout);
		fputc('\n', stdout);
		fflush(stdout);
	}
	if (text_fp) {
		fputs(text, text_fp);
		fputc('\n', text_fp);
		fflush(text_fp);
	}
	if (jsonl_fp) {
		fputs(json, jsonl_fp);
		fputc('\n', jsonl_fp);
		fflush(jsonl_fp);
	}
	if (journal_out) {
		sd_journal_send("MESSAGE=%s", text, "PRIORITY=6",
				"SYSLOG_IDENTIFIER=entropy-guard",
				"EG_TGID=%u", e->tgid, "EG_PID=%u", e->pid,
				"EG_UID=%u", e->uid, "EG_COMM=%s", comm_out,
				"EG_BYTES=%llu", (unsigned long long)e->bytes,
				"EG_WRITES=%u", e->writes, "EG_SAMPLES=%u",
				e->samples, "EG_UNIQUE_INODES=%u",
				e->unique_inodes, "EG_ESCALATED=%u",
				e->escalated, "EG_ENTROPY_MAX_MBIT=%u",
				e->entropy_max_mbit, "EG_ENTROPY_MEAN_MBIT=%u",
				e->entropy_mean_mbit, NULL);
	}

	if (e->magic_flips) {
		char mtext[512];
		char mjson[640];

		snprintf(mtext, sizeof(mtext),
			 "magic tgid=%u comm=%s flips=%u from=%s to=%s ino=%llu entropy_max_mbit=%u",
			 e->tgid, comm_out, e->magic_flips,
			 eg_magic_name(e->magic_from), eg_magic_name(e->magic_to),
			 (unsigned long long)e->magic_ino, e->entropy_max_mbit);
		snprintf(mjson, sizeof(mjson),
			 "{\"kind\":\"magic\",\"tgid\":%u,\"comm\":\"%s\",\"flips\":%u,\"from\":\"%s\",\"to\":\"%s\",\"inode\":%llu,\"entropy_max_mbit\":%u}",
			 e->tgid, comm, e->magic_flips, eg_magic_name(e->magic_from),
			 eg_magic_name(e->magic_to), (unsigned long long)e->magic_ino,
			 e->entropy_max_mbit);
		emit_record(mtext, mjson, 4);
	}

	on_window_score(e);
	return 0;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  Entropy windows + LSM observe by default. Scoring is userspace.\n"
		"  Freeze/deny stay off until --freeze / --freeze-deny / --lsm-deny.\n\n"
		"  -j, --jsonl PATH         JSONL path ('-' = JSONL on stdout). Default: <log-dir>/events.jsonl\n"
		"  -d, --log-dir PATH       File logs directory (default %s)\n"
		"  -F, --no-file            Do not write under --log-dir\n"
		"      --no-journal         Do not send to journald\n"
		"  -w, --window-ms N        Per-tgid window length in milliseconds (default 1000)\n"
		"  -n, --max-events N       Stop after N logged windows (0 = unlimited; LSM not counted)\n"
		"  -q, --quiet              Do not print text lines to stdout\n"
		"      --profile NAME       balanced (default), detect (every write), perf (thinner)\n"
		"      --sample-first-k N   Shannon first N writes in a window (default 2; 0 = off)\n"
		"      --sample-inode-cap N Shannon first write to new inodes, up to N (default 32; 0 = off)\n"
		"      --sample-every N     Shannon every Nth write (default 16; 0 = off, 1 = every write)\n"
		"      --escalate-bits X    Every-write Shannon after a sample >= X bits/byte (default 6.0; 0 = never)\n"
		"      --sample-all         Shannon every vfs_write (same as --profile detect)\n"
		"      --no-lsm             Do not attach BPF LSM (vfs_write entropy only)\n"
		"      --lsm-every          Log every LSM file_permission/open/mmap (default: 1s/tgid)\n"
		"      --lsm-deny           Return -EPERM (off by default). Needs --lsm-deny-tgid,\n"
		"                           or a loaded policy that names a scoped deny rule.\n"
		"      --lsm-deny-tgid PID  Kernel tgid to deny (from logs; blanket deny refused)\n"
		"      --score-warn N       Rolling-score warn threshold (default 40)\n"
		"      --score-action N     Rolling-score action threshold (default 80)\n"
		"      --entropy-max-bits X Window entropy_max hot threshold (default 7.0)\n"
		"      --entropy-mean-bits X Window entropy_mean hot threshold (default 5.5)\n"
		"      --writes-hot N       Writes/window treated as high rate (default 8)\n"
		"      --inodes-hot N       Unique inodes/window treated as high rate (default 4)\n"
		"      --weight-entropy N   Points if max+mean hot (default 30)\n"
		"      --weight-write-rate N  (default 15)\n"
		"      --weight-inode-rate N  (default 15)\n"
		"      --weight-rewrite N   LSM MAY_WRITE points (default 6)\n"
		"      --weight-rename N    Same-ext rename (default 4)\n"
		"      --weight-rename-ext N Extension-changing rename (default 18)\n"
		"      --weight-unlink N    Unlink (default 8)\n"
		"      --weight-unlink-hot N Unlink after high-entropy (default 22)\n"
		"      --weight-read-overwrite N  Read-then-overwrite (default 12)\n"
		"      --weight-mmap N      Writable shared mmap (default 6)\n"
		"      --canary-dir PATH    Plant decoy canaries (repeatable; not real files)\n"
		"      --canary-count N     Canaries per --canary-dir (default 2)\n"
		"      --freeze             SIGSTOP tgid on action/canary (default: log would-freeze)\n"
		"      --cgroup-freeze      Freeze the writer's container cgroup (cgroup.freeze).\n"
		"                           Refuses root, user@.service, session, and system cgroups.\n"
		"      --freeze-deny        With --freeze, scoped LSM -EPERM for that tgid (else dry-run)\n"
		"      --watch PATH         Score only these directory trees (repeatable)\n"
		"      --ignore PATH        Drop writes under PATH (canary dirs still count)\n"
		"      --allow-comm NAME=MODE   MODE is ignore or nofreeze\n"
		"      --allow-exe PATH=MODE    Full executable path (trailing / is a directory prefix)\n"
		"      --allow-cgroup ID|PATH=MODE  cgroup id, or a cgroup directory\n"
		"      --allow-container SPEC   id=FULL:ignore|nofreeze, or name|image=VALUE:nofreeze\n"
		"      --config FILE        Scope file (watch/ignore/allow-*; see examples/)\n"
		"      --scope NAME         workstation or server (examples/*.conf)\n"
		"      --policy FILE        Host policy (hook/selector/action; see examples/policy.yaml)\n"
		"      --area NAME          Compile an area preset into that policy (repeatable).\n"
		"                           documents, etc, service-data, scratch. Observe-only.\n"
		"      --high-entropy-bits X  High-entropy window counter (default 7.0; 256-byte samples rarely exceed ~7.3)\n"
		"      --magic-high-bits X  Unknown header counts as a flip at/above X (default 7.0)\n"
		"      --weight-magic N     Points per magic flip, capped at 3/window (default 25)\n"
		"      --metrics ADDR       Localhost dashboard, Prometheus, and status (default %s)\n"
		"      --no-metrics         Do not listen\n"
		"  status [--metrics ADDR]  Print hot tgids (binary, parent, ledger, rule)\n"
		"  policy [--area NAME...] [FILE]\n"
		"                           List file rules and/or compiled area presets\n"
		"  thaw TGID                SIGCONT a tgid this host can see (pidfd + starttime)\n"
		"  -h, --help               Show this help\n",
		argv0, DEFAULT_LOG_DIR, METRICS_DEFAULT_ADDR);
}

static int status_main(int argc, char **argv)
{
	const char *addr = METRICS_DEFAULT_ADDR;
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--metrics") == 0 && i + 1 < argc) {
			addr = argv[++i];
		} else {
			fprintf(stderr, "usage: %s status [--metrics 127.0.0.1:PORT]\n",
				argv[0]);
			return 1;
		}
	}
	return metrics_fetch_status(addr);
}

static int area_load_fail(int err)
{
	if (err == -EINVAL)
		fprintf(stderr,
			"unknown --area (documents, etc, service-data, scratch)\n");
	else if (err == -EEXIST)
		fprintf(stderr, "duplicate --area\n");
	else if (err == -ENOSPC)
		fprintf(stderr, "area preset: policy rule cap (%u) exceeded\n",
			EG_POLICY_RULES);
	else
		fprintf(stderr, "area preset: %s\n", strerror(-err));
	return 1;
}

static int policy_main(int argc, char **argv)
{
	struct policy_set p;
	const char *areas[EG_AREA_COUNT];
	const char *file = NULL;
	unsigned nareas = 0;
	unsigned i;
	int err;

	for (i = 2; (int)i < argc; i++) {
		if (strcmp(argv[i], "--area") == 0) {
			if ((int)i + 1 >= argc || nareas >= EG_AREA_COUNT) {
				fprintf(stderr,
					"usage: %s policy [--area NAME...] [FILE]\n",
					argv[0]);
				return 1;
			}
			areas[nareas++] = argv[++i];
		} else if (argv[i][0] == '-') {
			fprintf(stderr, "usage: %s policy [--area NAME...] [FILE]\n",
				argv[0]);
			return 1;
		} else if (file) {
			fprintf(stderr, "usage: %s policy [--area NAME...] [FILE]\n",
				argv[0]);
			return 1;
		} else {
			file = argv[i];
		}
	}
	if (!file && nareas == 0) {
		fprintf(stderr, "usage: %s policy [--area NAME...] [FILE]\n",
			argv[0]);
		return 1;
	}
	for (i = 0; i < nareas; i++) {
		if (policy_area_id(areas[i]) < 0) {
			fprintf(stderr,
				"unknown --area %s (documents, etc, service-data, scratch)\n",
				areas[i]);
			return 1;
		}
	}
	policy_set_init(&p);
	if (file) {
		err = policy_parse_file(&p, file);
		if (err) {
			fprintf(stderr, "policy %s: %s\n", file, strerror(-err));
			return 1;
		}
	}
	if (nareas) {
		err = policy_compile_areas(&p, areas, nareas);
		if (err)
			return area_load_fail(err);
	}
	(void)policy_bind_inos(&p);
	for (i = 0; i < p.nrules; i++) {
		char line[2048];

		if (policy_format_rule(&p.rules[i], line, sizeof(line)) < 0) {
			fprintf(stderr, "policy list overflow\n");
			return 1;
		}
		fputs(line, stdout);
	}
	return 0;
}

static int thaw_main(int argc, char **argv)
{
	__u32 tgid;
	char *end = NULL;
	int err;

	if (argc != 3) {
		fprintf(stderr, "usage: %s thaw TGID\n", argv[0]);
		return 1;
	}
	tgid = (__u32)strtoul(argv[2], &end, 10);
	if (!end || *end || tgid == 0) {
		fprintf(stderr, "thaw: TGID must be a positive integer\n");
		return 1;
	}
	err = thaw_tgid(tgid, 0);
	if (err) {
		fprintf(stderr, "thaw %u: %s\n", tgid, strerror(-err));
		return 1;
	}
	printf("thawed tgid=%u\n", tgid);
	return 0;
}

static int parse_allow_spec(const char *spec, char *name, size_t name_sz,
			    __u8 *kind)
{
	const char *eq;
	size_t n;

	if (!spec || !name || !kind)
		return -EINVAL;
	eq = strrchr(spec, '=');
	if (!eq || eq == spec || !eq[1])
		return -EINVAL;
	n = (size_t)(eq - spec);
	if (n + 1 > name_sz)
		return -ENAMETOOLONG;
	memcpy(name, spec, n);
	name[n] = '\0';
	return scope_parse_mode(eq + 1, kind);
}

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{ "jsonl", required_argument, NULL, 'j' },
		{ "log-dir", required_argument, NULL, 'd' },
		{ "no-file", no_argument, NULL, 'F' },
		{ "no-journal", no_argument, NULL, OPT_NO_JOURNAL },
		{ "window-ms", required_argument, NULL, 'w' },
		{ "max-events", required_argument, NULL, 'n' },
		{ "quiet", no_argument, NULL, 'q' },
		{ "no-lsm", no_argument, NULL, OPT_NO_LSM },
		{ "lsm-deny", no_argument, NULL, OPT_LSM_DENY },
		{ "lsm-deny-tgid", required_argument, NULL, OPT_LSM_DENY_TGID },
		{ "lsm-every", no_argument, NULL, OPT_LSM_EVERY },
		{ "profile", required_argument, NULL, OPT_PROFILE },
		{ "sample-first-k", required_argument, NULL, OPT_SAMPLE_FIRST_K },
		{ "sample-inode-cap", required_argument, NULL, OPT_SAMPLE_INODE_CAP },
		{ "sample-every", required_argument, NULL, OPT_SAMPLE_EVERY },
		{ "escalate-bits", required_argument, NULL, OPT_ESCALATE_BITS },
		{ "sample-all", no_argument, NULL, OPT_SAMPLE_ALL },
		{ "score-warn", required_argument, NULL, OPT_SCORE_WARN },
		{ "score-action", required_argument, NULL, OPT_SCORE_ACTION },
		{ "entropy-max-bits", required_argument, NULL, OPT_ENTROPY_MAX_BITS },
		{ "entropy-mean-bits", required_argument, NULL, OPT_ENTROPY_MEAN_BITS },
		{ "writes-hot", required_argument, NULL, OPT_WRITES_HOT },
		{ "inodes-hot", required_argument, NULL, OPT_INODES_HOT },
		{ "weight-entropy", required_argument, NULL, OPT_WEIGHT_ENTROPY },
		{ "weight-write-rate", required_argument, NULL, OPT_WEIGHT_WRITE_RATE },
		{ "weight-inode-rate", required_argument, NULL, OPT_WEIGHT_INODE_RATE },
		{ "weight-rewrite", required_argument, NULL, OPT_WEIGHT_REWRITE },
		{ "weight-rename", required_argument, NULL, OPT_WEIGHT_RENAME },
		{ "weight-rename-ext", required_argument, NULL, OPT_WEIGHT_RENAME_EXT },
		{ "weight-unlink", required_argument, NULL, OPT_WEIGHT_UNLINK },
		{ "weight-unlink-hot", required_argument, NULL, OPT_WEIGHT_UNLINK_HOT },
		{ "weight-read-overwrite", required_argument, NULL, OPT_WEIGHT_READ_OVERWRITE },
		{ "weight-mmap", required_argument, NULL, OPT_WEIGHT_MMAP },
		{ "canary-dir", required_argument, NULL, OPT_CANARY_DIR },
		{ "canary-count", required_argument, NULL, OPT_CANARY_COUNT },
		{ "freeze", no_argument, NULL, OPT_FREEZE },
		{ "cgroup-freeze", no_argument, NULL, OPT_CGROUP_FREEZE },
		{ "freeze-deny", no_argument, NULL, OPT_FREEZE_DENY },
		{ "watch", required_argument, NULL, OPT_WATCH },
		{ "ignore", required_argument, NULL, OPT_IGNORE },
		{ "allow-comm", required_argument, NULL, OPT_ALLOW_COMM },
		{ "allow-exe", required_argument, NULL, OPT_ALLOW_EXE },
		{ "allow-cgroup", required_argument, NULL, OPT_ALLOW_CGROUP },
		{ "allow-container", required_argument, NULL, OPT_ALLOW_CONTAINER },
		{ "config", required_argument, NULL, OPT_CONFIG },
		{ "scope", required_argument, NULL, OPT_SCOPE },
		{ "magic-high-bits", required_argument, NULL, OPT_MAGIC_HIGH },
		{ "weight-magic", required_argument, NULL, OPT_WEIGHT_MAGIC },
		{ "metrics", required_argument, NULL, OPT_METRICS },
		{ "no-metrics", no_argument, NULL, OPT_NO_METRICS },
		{ "high-entropy-bits", required_argument, NULL, OPT_HIGH_ENTROPY_BITS },
		{ "policy", required_argument, NULL, OPT_POLICY },
		{ "area", required_argument, NULL, OPT_AREA },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct bpf_link *links[MAX_BPF_LINKS];
	int nlinks = 0;
	struct bpf_map *events_map, *skip_map, *window_map, *sample_map;
	struct ring_buffer *rb = NULL;
	struct lsm_state lsm;
	struct lsm_opts lsm_opts = {
		.enable = true,
		.proc_ident_fd = -1,
	};
	struct rlimit rlim = {
		.rlim_cur = RLIM_INFINITY,
		.rlim_max = RLIM_INFINITY,
	};
	const char *jsonl_path = NULL;
	const char *log_dir = DEFAULT_LOG_DIR;
	bool file_out = true;
	unsigned long window_ms = 1000;
	struct entropy_sample_cfg sample = entropy_sample_cfg_balanced();
	const char *profile = "balanced";
	int have_first_k = 0, have_inode_cap = 0, have_every = 0;
	int have_escalate = 0, have_all = 0;
	__u32 first_k = 0, inode_cap = 0, every_n = 0;
	__u16 escalate_mbit = 0;
	__u32 key = 0;
	__u64 window_ns;
	char path[512];
	int err = 0;
	int opt;

	const char *canary_dirs[MAX_CANARY_DIRS];
	int n_canary_dirs = 0;
	unsigned canary_count = CANARY_DEFAULT_COUNT;
	const char *cli_watch[MAX_CLI_PATHS];
	const char *cli_ignore[MAX_CLI_PATHS];
	const char *cli_comm[MAX_CLI_PROCS];
	const char *cli_exe[MAX_CLI_PROCS];
	const char *cli_cgroup[MAX_CLI_PROCS];
	const char *cli_ctr[EG_CTR_ALLOW];
	int n_watch = 0, n_ignore = 0, n_comm = 0, n_exe = 0, n_cgroup = 0;
	int n_ctr = 0;
	const char *config_path = NULL;
	const char *policy_path = NULL;
	const char *areas[EG_AREA_COUNT];
	unsigned n_areas = 0;
	int use_workstation = 0;
	int use_server = 0;
	int have_magic_high = 0;
	__u16 magic_high = EG_MAGIC_HIGH_MBIT;
	int i;

	if (argc >= 2 && strcmp(argv[1], "status") == 0)
		return status_main(argc, argv);
	if (argc >= 2 && strcmp(argv[1], "thaw") == 0)
		return thaw_main(argc, argv);
	if (argc >= 2 && strcmp(argv[1], "policy") == 0)
		return policy_main(argc, argv);

	memset(links, 0, sizeof(links));
	memset(&lsm, 0, sizeof(lsm));
	memset(&g_ctx, 0, sizeof(g_ctx));
	g_ctx.score = score_cfg_default();
	score_table_init(&g_ctx.table);
	agg_table_init(&g_ctx.aggs);
	canary_set_init(&g_ctx.canaries);
	scope_set_init(&g_scope);
	policy_set_init(&g_policy);
	telemetry_init(&g_telem);
	eg_container_cache_init(&g_ctr);
	proc_cache_init(&g_proc);
	ledger_init(&g_ledger);

	while ((opt = getopt_long(argc, argv, "j:d:Fw:n:qh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'j':
			jsonl_path = optarg;
			break;
		case 'd':
			log_dir = optarg;
			break;
		case 'F':
			file_out = false;
			break;
		case OPT_NO_JOURNAL:
			journal_out = false;
			break;
		case 'w':
			window_ms = strtoul(optarg, NULL, 10);
			if (window_ms == 0) {
				fprintf(stderr, "window-ms must be > 0\n");
				return 1;
			}
			break;
		case 'n':
			max_events = strtoul(optarg, NULL, 10);
			break;
		case 'q':
			text_out = false;
			break;
		case OPT_NO_LSM:
			lsm_opts.enable = false;
			break;
		case OPT_LSM_DENY:
			lsm_opts.deny = true;
			g_ctx.lsm_deny = true;
			break;
		case OPT_LSM_DENY_TGID:
			lsm_opts.deny_tgid = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_LSM_EVERY:
			lsm_opts.log_every = true;
			break;
		case OPT_PROFILE:
			profile = optarg;
			break;
		case OPT_SAMPLE_FIRST_K:
			have_first_k = 1;
			first_k = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_SAMPLE_INODE_CAP:
			have_inode_cap = 1;
			inode_cap = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_SAMPLE_EVERY:
			have_every = 1;
			every_n = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_ESCALATE_BITS: {
			char *end = NULL;
			double bits = strtod(optarg, &end);

			if (!end || end == optarg || *end != '\0' || bits < 0.0 ||
			    bits > 8.0) {
				fprintf(stderr,
					"escalate-bits must be 0..8 (bits/byte)\n");
				return 1;
			}
			have_escalate = 1;
			escalate_mbit = (__u16)(bits * 1000.0 + 0.5);
			if (escalate_mbit > ENTROPY_MAX_MBIT)
				escalate_mbit = ENTROPY_MAX_MBIT;
			break;
		}
		case OPT_SAMPLE_ALL:
			have_all = 1;
			break;
		case OPT_SCORE_WARN:
			g_ctx.score.warn = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_SCORE_ACTION:
			g_ctx.score.action = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_ENTROPY_MAX_BITS:
			if (parse_bits_opt(optarg, &g_ctx.score.entropy_max_mbit) != 0) {
				fprintf(stderr, "entropy-max-bits must be 0..8\n");
				return 1;
			}
			break;
		case OPT_ENTROPY_MEAN_BITS:
			if (parse_bits_opt(optarg, &g_ctx.score.entropy_mean_mbit) != 0) {
				fprintf(stderr, "entropy-mean-bits must be 0..8\n");
				return 1;
			}
			break;
		case OPT_WRITES_HOT:
			g_ctx.score.writes_hot = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_INODES_HOT:
			g_ctx.score.inodes_hot = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_ENTROPY:
			g_ctx.score.w_entropy = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_WRITE_RATE:
			g_ctx.score.w_write_rate = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_INODE_RATE:
			g_ctx.score.w_inode_rate = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_REWRITE:
			g_ctx.score.w_rewrite = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_RENAME:
			g_ctx.score.w_rename = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_RENAME_EXT:
			g_ctx.score.w_rename_ext = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_UNLINK:
			g_ctx.score.w_unlink = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_UNLINK_HOT:
			g_ctx.score.w_unlink_hot = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_READ_OVERWRITE:
			g_ctx.score.w_read_overwrite = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_WEIGHT_MMAP:
			g_ctx.score.w_mmap = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_CANARY_DIR:
			if (n_canary_dirs >= MAX_CANARY_DIRS) {
				fprintf(stderr, "too many --canary-dir (max %d)\n",
					MAX_CANARY_DIRS);
				return 1;
			}
			canary_dirs[n_canary_dirs++] = optarg;
			break;
		case OPT_CANARY_COUNT:
			canary_count = (unsigned)strtoul(optarg, NULL, 10);
			if (canary_count == 0)
				canary_count = 1;
			break;
		case OPT_FREEZE:
			g_ctx.freeze.enable = true;
			break;
		case OPT_CGROUP_FREEZE:
			g_ctx.freeze.cgroup = true;
			break;
		case OPT_FREEZE_DENY:
			g_ctx.freeze_deny = true;
			break;
		case OPT_WATCH:
			if (n_watch >= MAX_CLI_PATHS) {
				fprintf(stderr, "too many --watch\n");
				return 1;
			}
			cli_watch[n_watch++] = optarg;
			break;
		case OPT_IGNORE:
			if (n_ignore >= MAX_CLI_PATHS) {
				fprintf(stderr, "too many --ignore\n");
				return 1;
			}
			cli_ignore[n_ignore++] = optarg;
			break;
		case OPT_ALLOW_COMM:
			if (n_comm >= MAX_CLI_PROCS) {
				fprintf(stderr, "too many --allow-comm\n");
				return 1;
			}
			cli_comm[n_comm++] = optarg;
			break;
		case OPT_ALLOW_EXE:
			if (n_exe >= MAX_CLI_PROCS) {
				fprintf(stderr, "too many --allow-exe\n");
				return 1;
			}
			cli_exe[n_exe++] = optarg;
			break;
		case OPT_ALLOW_CGROUP:
			if (n_cgroup >= MAX_CLI_PROCS) {
				fprintf(stderr, "too many --allow-cgroup\n");
				return 1;
			}
			cli_cgroup[n_cgroup++] = optarg;
			break;
		case OPT_ALLOW_CONTAINER:
			if (n_ctr >= EG_CTR_ALLOW) {
				fprintf(stderr, "too many --allow-container\n");
				return 1;
			}
			cli_ctr[n_ctr++] = optarg;
			break;
		case OPT_CONFIG:
			config_path = optarg;
			break;
		case OPT_POLICY:
			policy_path = optarg;
			break;
		case OPT_AREA:
			if (n_areas >= EG_AREA_COUNT) {
				fprintf(stderr, "too many --area\n");
				return 1;
			}
			if (policy_area_id(optarg) < 0) {
				fprintf(stderr,
					"unknown --area %s (documents, etc, service-data, scratch)\n",
					optarg);
				return 1;
			}
			areas[n_areas++] = optarg;
			break;
		case OPT_SCOPE:
			if (strcmp(optarg, "workstation") == 0) {
				use_workstation = 1;
			} else if (strcmp(optarg, "server") == 0) {
				use_server = 1;
			} else {
				fprintf(stderr,
					"unknown --scope %s (use workstation or server)\n",
					optarg);
				return 1;
			}
			break;
		case OPT_HIGH_ENTROPY_BITS:
			if (parse_bits_opt(optarg, &g_telem.high_entropy_mbit) != 0) {
				fprintf(stderr, "high-entropy-bits must be 0..8\n");
				return 1;
			}
			break;
		case OPT_MAGIC_HIGH:
			if (parse_bits_opt(optarg, &magic_high) != 0) {
				fprintf(stderr, "magic-high-bits must be 0..8\n");
				return 1;
			}
			have_magic_high = 1;
			break;
		case OPT_WEIGHT_MAGIC:
			g_ctx.score.w_magic = (__u32)strtoul(optarg, NULL, 10);
			break;
		case OPT_METRICS:
			metrics_addr = optarg;
			metrics_on = 1;
			break;
		case OPT_NO_METRICS:
			metrics_on = 0;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (lsm_opts.deny_tgid && !lsm_opts.deny) {
		fprintf(stderr,
			"--lsm-deny-tgid requires --lsm-deny (deny is off by default)\n");
		return 1;
	}
	if (lsm_opts.deny && !lsm_opts.enable) {
		fprintf(stderr, "--lsm-deny cannot be combined with --no-lsm\n");
		return 1;
	}
	if (g_ctx.freeze_deny && !lsm_opts.enable) {
		fprintf(stderr, "--freeze-deny cannot be combined with --no-lsm\n");
		return 1;
	}
	if (g_ctx.score.action == 0) {
		fprintf(stderr, "score-action must be > 0\n");
		return 1;
	}
	if (g_ctx.score.warn > g_ctx.score.action) {
		fprintf(stderr, "score-warn must be <= score-action\n");
		return 1;
	}

	if (use_workstation && use_server) {
		fprintf(stderr, "--scope workstation and --scope server are exclusive\n");
		return 1;
	}
	if (use_workstation) {
		err = scope_apply_workstation(&g_scope);
		if (err) {
			fprintf(stderr, "workstation scope: %s\n", strerror(-err));
			return 1;
		}
	}
	if (use_server) {
		err = scope_apply_server(&g_scope);
		if (err) {
			fprintf(stderr, "server scope: %s\n", strerror(-err));
			return 1;
		}
	}
	if (config_path) {
		err = scope_parse_file(&g_scope, config_path);
		if (err) {
			fprintf(stderr, "config %s: %s\n", config_path, strerror(-err));
			return 1;
		}
	}
	if (policy_path) {
		err = policy_parse_file(&g_policy, policy_path);
		if (err) {
			fprintf(stderr, "policy %s: %s\n", policy_path,
				strerror(-err));
			return 1;
		}
	}
	if (n_areas) {
		unsigned a;

		err = policy_compile_areas(&g_policy, areas, n_areas);
		if (err)
			return area_load_fail(err);
		fprintf(stderr, "entropy-guard: areas");
		for (a = 0; a < EG_AREA_COUNT; a++) {
			unsigned j;

			for (j = 0; j < n_areas; j++) {
				if (policy_area_id(areas[j]) == (int)a) {
					fprintf(stderr, " %s", policy_area_name((int)a));
					break;
				}
			}
		}
		fprintf(stderr, "\n");
	}
	if (lsm_opts.deny && lsm_opts.deny_tgid == 0 &&
	    !policy_has_action(&g_policy, EG_ACT_DENY)) {
		fprintf(stderr,
			"--lsm-deny requires --lsm-deny-tgid PID or a policy deny rule (blanket -EPERM is refused)\n");
		return 1;
	}
	for (i = 0; i < n_watch; i++) {
		err = scope_add_path(&g_scope, EG_PATH_WATCH, cli_watch[i]);
		if (err) {
			fprintf(stderr, "watch %s: %s\n", cli_watch[i], strerror(-err));
			return 1;
		}
	}
	for (i = 0; i < n_ignore; i++) {
		err = scope_add_path(&g_scope, EG_PATH_IGNORE, cli_ignore[i]);
		if (err) {
			fprintf(stderr, "ignore %s: %s\n", cli_ignore[i], strerror(-err));
			return 1;
		}
	}
	for (i = 0; i < n_comm; i++) {
		char name[EG_COMM_LEN];
		__u8 kind = 0;

		err = parse_allow_spec(cli_comm[i], name, sizeof(name), &kind);
		if (!err)
			err = scope_add_comm(&g_scope, kind, name);
		if (err) {
			fprintf(stderr, "allow-comm %s: %s\n", cli_comm[i],
				strerror(-err));
			return 1;
		}
	}
	for (i = 0; i < n_exe; i++) {
		char path[512];
		__u8 kind = 0;

		err = parse_allow_spec(cli_exe[i], path, sizeof(path), &kind);
		if (!err)
			err = scope_add_exe(&g_scope, kind, path);
		if (err) {
			fprintf(stderr, "allow-exe %s: %s\n", cli_exe[i], strerror(-err));
			return 1;
		}
	}
	for (i = 0; i < n_cgroup; i++) {
		char spec[512];
		__u8 kind = 0;

		err = parse_allow_spec(cli_cgroup[i], spec, sizeof(spec), &kind);
		if (!err)
			err = scope_add_cgroup_spec(&g_scope, kind, spec);
		if (err) {
			fprintf(stderr, "allow-cgroup %s: %s\n", cli_cgroup[i],
				strerror(-err));
			return 1;
		}
	}
	for (i = 0; i < n_ctr; i++) {
		if (eg_ctr_allow_add(g_callow, &n_callow, EG_CTR_ALLOW, cli_ctr[i]) != 0) {
			fprintf(stderr,
				"allow-container %s: id=FULL:ignore|nofreeze, or name|image=VALUE:nofreeze\n",
				cli_ctr[i]);
			return 1;
		}
		if (n_callow > 0 && g_callow[n_callow - 1].which != 1)
			fprintf(stderr,
				"allow-container %s: name and image are spoofable; prefer a full id\n",
				cli_ctr[i]);
	}
	for (i = 0; i < n_canary_dirs; i++) {
		err = scope_add_path(&g_scope, EG_PATH_CANARY, canary_dirs[i]);
		if (err) {
			fprintf(stderr, "canary scope %s: %s\n", canary_dirs[i],
				strerror(-err));
			return 1;
		}
	}
	if (have_magic_high)
		g_scope.cfg.magic_high_mbit = magic_high;

	if (strcmp(profile, "balanced") == 0)
		sample = entropy_sample_cfg_balanced();
	else if (strcmp(profile, "detect") == 0)
		sample = entropy_sample_cfg_detect();
	else if (strcmp(profile, "perf") == 0)
		sample = entropy_sample_cfg_perf();
	else {
		fprintf(stderr,
			"unknown --profile %s (use balanced, detect, or perf)\n",
			profile);
		return 1;
	}
	if (have_first_k)
		sample.first_k = first_k;
	if (have_inode_cap)
		sample.inode_cap = inode_cap;
	if (have_every)
		sample.every_n = every_n;
	if (have_escalate)
		sample.escalate_mbit = escalate_mbit;
	if (have_all) {
		sample.sample_all = 1;
		profile = "detect";
	}

	g_jsonl_path[0] = '\0';
	g_ledger_path[0] = '\0';
	if (jsonl_path) {
		if (strcmp(jsonl_path, "-") == 0) {
			jsonl_fp = stdout;
			text_out = false;
		} else {
			jsonl_fp = fopen(jsonl_path, "a");
			if (!jsonl_fp) {
				fprintf(stderr, "fopen %s: %s\n", jsonl_path,
					strerror(errno));
				return 1;
			}
			snprintf(g_jsonl_path, sizeof(g_jsonl_path), "%s",
				 jsonl_path);
		}
	}

	if (file_out) {
		if (ensure_log_dir(log_dir) != 0) {
			fprintf(stderr,
				"warning: cannot use log dir %s (%s); continuing without default files\n",
				log_dir, strerror(errno));
		} else {
			if (!jsonl_fp) {
				snprintf(path, sizeof(path), "%s/events.jsonl",
					 log_dir);
				jsonl_fp = fopen(path, "a");
				if (!jsonl_fp)
					fprintf(stderr, "warning: fopen %s: %s\n",
						path, strerror(errno));
				else
					snprintf(g_jsonl_path, sizeof(g_jsonl_path),
						 "%s", path);
			}
			snprintf(path, sizeof(path), "%s/events.log", log_dir);
			text_fp = fopen(path, "a");
			if (!text_fp)
				fprintf(stderr, "warning: fopen %s: %s\n", path,
					strerror(errno));
			snprintf(path, sizeof(path), "%s/ledger.jsonl", log_dir);
			if (ledger_open(&g_ledger, path) != 0)
				fprintf(stderr, "warning: fopen %s: %s\n", path,
					strerror(errno));
			else
				snprintf(g_ledger_path, sizeof(g_ledger_path),
					 "%s", path);
		}
	}

	libbpf_set_print(libbpf_print);
	(void)setrlimit(RLIMIT_MEMLOCK, &rlim);

	obj = bpf_object__open_mem(entropy_bpf_o, entropy_bpf_o_len, NULL);
	if (!obj) {
		err = -errno;
		fprintf(stderr, "failed to open BPF object: %s\n", strerror(-err));
		goto out;
	}

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr,
			"failed to load BPF object (%d): %s\n"
			"Need CONFIG_DEBUG_INFO_BTF=y (/sys/kernel/btf/vmlinux) and privileges\n"
			"(root, or CAP_BPF + CAP_PERFMON + CAP_SYS_ADMIN).\n",
			err, strerror(-err));
		goto out;
	}

	self_tgid = kernel_tgid_of_self(obj);
	proc_cache_set_proc_fs(&g_proc, self_tgid == (__u32)getpid());
	if (self_tgid != (__u32)getpid())
		fprintf(stderr,
			"entropy-guard: kernel tgid %u differs from getpid() %u (pid namespace); skip uses the kernel tgid\n",
			self_tgid, (unsigned)getpid());
	g_ctx.freeze.skip_tgid = self_tgid;
	g_ctx.canaries.skip_tgid = self_tgid;
	freeze_arm(&g_ctx.freeze);
	freeze_thaw_recorded();
	if (g_ctx.freeze.enable && !g_ctx.freeze.init_pidns) {
		fprintf(stderr,
			"refusing --freeze: this process is not in the init pid namespace\n");
		err = -EPERM;
		goto out;
	}
	skip_map = bpf_object__find_map_by_name(obj, "skip_tgid");
	if (!skip_map) {
		fprintf(stderr, "skip_tgid map missing\n");
		err = -ENOENT;
		goto out;
	}
	err = bpf_map__update_elem(skip_map, &key, sizeof(key), &self_tgid,
				   sizeof(self_tgid), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set skip_tgid: %s\n", strerror(-err));
		goto out;
	}
	{
		__u32 got = 0;

		err = bpf_map__lookup_elem(skip_map, &key, sizeof(key), &got,
					   sizeof(got), 0);
		if (err || got != self_tgid) {
			fprintf(stderr,
				"skip_tgid readback failed (err=%d got=%u expected=%u)\n",
				err, got, self_tgid);
			err = err ? err : -EIO;
			goto out;
		}
	}

	window_map = bpf_object__find_map_by_name(obj, "window_ns_map");
	if (!window_map) {
		fprintf(stderr, "window_ns_map missing\n");
		err = -ENOENT;
		goto out;
	}
	window_ns = window_ms * 1000000ULL;
	err = bpf_map__update_elem(window_map, &key, sizeof(key), &window_ns,
				   sizeof(window_ns), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set window_ns: %s\n", strerror(-err));
		goto out;
	}

	sample_map = bpf_object__find_map_by_name(obj, "sample_cfg");
	if (!sample_map) {
		fprintf(stderr, "sample_cfg map missing\n");
		err = -ENOENT;
		goto out;
	}
	err = bpf_map__update_elem(sample_map, &key, sizeof(key), &sample,
				   sizeof(sample), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set sample_cfg: %s\n", strerror(-err));
		goto out;
	}

	{
		int bound = scope_bind_inos(&g_scope);

		if ((g_scope.cfg.npath || g_scope.ndeep) && bound <= 0)
			fprintf(stderr,
				"warning: watch paths did not resolve to a host dev+inode; those rules fail open\n");
	}
	if (g_policy.nrules) {
		int bound = policy_bind_inos(&g_policy);

		if (bound < 0)
			fprintf(stderr, "warning: policy path bind failed\n");
	}
	err = scope_install(obj, &g_scope);
	if (err) {
		fprintf(stderr, "failed to install scope maps: %s\n", strerror(-err));
		goto out;
	}
	{
		struct bpf_map *m;

		m = bpf_object__find_map_by_name(obj, "ino_rules");
		if (m)
			ino_rules_fd = bpf_map__fd(m);
		m = bpf_object__find_map_by_name(obj, "scope_cfg");
		if (m)
			scope_cfg_fd = bpf_map__fd(m);
		m = bpf_object__find_map_by_name(obj, "canary_writer");
		if (m)
			canary_writer_fd = bpf_map__fd(m);
		m = bpf_object__find_map_by_name(obj, "proc_ident");
		if (m)
			proc_cache_bind_map(&g_proc, bpf_map__fd(m));
	}

	bpf_object__for_each_program(prog, obj) {
		const char *name = bpf_program__name(prog);
		struct bpf_link *link;

		if (name && strcmp(name, "entropy_kernel_tgid") == 0)
			continue;
		if (nlinks >= MAX_BPF_LINKS) {
			fprintf(stderr, "too many BPF programs to attach\n");
			err = -E2BIG;
			goto out;
		}
		link = bpf_program__attach(prog);
		if (!link) {
			err = -errno;
			if (name && (strcmp(name, "entropy_task_exit") == 0 ||
				     strcmp(name, "entropy_task_exec") == 0 ||
				     strcmp(name, "entropy_task_fork") == 0)) {
				fprintf(stderr,
					"warning: %s not attached (%s); process cache falls back to /proc on a miss\n",
					name, strerror(-err));
				err = 0;
				continue;
			}
			fprintf(stderr,
				"failed to attach %s: %s\n"
				"vfs_write must be a BTF-exported kernel function (typical on 5.8+ with BTF).\n",
				name ? name : "(unknown)", strerror(-err));
			goto out;
		}
		links[nlinks++] = link;
	}

	{
		struct bpf_map *dm = bpf_object__find_map_by_name(obj, "event_drops");

		if (dm)
			drops_fd = bpf_map__fd(dm);
	}

	events_map = bpf_object__find_map_by_name(obj, "events");
	if (!events_map) {
		fprintf(stderr, "events map missing\n");
		err = -ENOENT;
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(events_map), handle_event, NULL, NULL);
	g_rb = rb;
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %s\n",
			strerror(-err));
		goto out;
	}

	lsm_opts.skip_tgid = self_tgid;
	lsm_opts.text_out = text_out;
	lsm_opts.jsonl_fp = jsonl_fp;
	lsm_opts.on_event = on_lsm_score;
	lsm_opts.on_event_user = &g_ctx;
	lsm_opts.ident = ident_lookup;
	lsm_opts.ident_user = NULL;
	lsm_opts.proc_ident_fd = g_proc.map_fd;
	lsm_opts.proc_ok = g_proc.proc_fs_ok;
	if (policy_deny_live())
		lsm_opts.deny = true;
	err = lsm_setup(&lsm, &lsm_opts);
	if (err)
		goto out;
	g_ctx.lsm = &lsm;
	if (lsm.attached && g_policy.nrules) {
		int armed = policy_deny_live() &&
			    policy_has_action(&g_policy, EG_ACT_DENY);

		err = lsm_policy_install(&lsm, &g_policy, armed);
		if (err) {
			fprintf(stderr, "failed to install policy deny maps: %s\n",
				strerror(-err));
			goto out;
		}
		if (armed)
			fprintf(stderr,
				"entropy-guard: policy deny armed (LSM -EPERM on matching write/unlink/rename)\n");
		else if (policy_has_action(&g_policy, EG_ACT_DENY))
			fprintf(stderr,
				"entropy-guard: policy deny rules loaded but inert (pass --lsm-deny, or --freeze-deny with --freeze)\n");
	} else if (policy_deny_live() &&
		   policy_has_action(&g_policy, EG_ACT_DENY)) {
		fprintf(stderr,
			"warning: policy deny needs BPF LSM; writes stay allowed\n");
	}
	if (lsm.proc_fd >= 0)
		proc_cache_bind_map2(&g_proc, lsm.proc_fd);
	(void)proc_cache_seed_proc(&g_proc);

	for (i = 0; i < n_canary_dirs; i++) {
		if (canary_add_dir(&g_ctx.canaries, canary_dirs[i],
				   canary_count) != 0) {
			err = -errno;
			goto out;
		}
	}
	for (i = 0; i < (int)g_ctx.canaries.n; i++) {
		struct canary *c = &g_ctx.canaries.items[i];
		char dir[CANARY_PATH_LEN];
		char *slash;
		__u32 dev = 0;
		__u64 ino = 0;

		(void)scope_note_canary(ino_rules_fd, scope_cfg_fd, c->dev, c->ino);
		snprintf(dir, sizeof(dir), "%s", c->path);
		slash = strrchr(dir, '/');
		if (!slash || slash == dir)
			continue;
		*slash = '\0';
		if (scope_stat_ino(dir, &dev, &ino) == 0)
			(void)scope_note_canary(ino_rules_fd, scope_cfg_fd, dev, ino);
	}
	if (g_ctx.canaries.n && canary_arm(&g_ctx.canaries) != 0) {
		fprintf(stderr, "warning: canary watches not armed (%s)\n",
			strerror(errno));
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	if (metrics_on) {
		int merr;

		metrics_set_logs(g_jsonl_path, g_ledger_path);
		merr = metrics_start(metrics_addr, telem_snap, NULL);

		if (merr < 0) {
			fprintf(stderr,
				"warning: metrics %s not bound (%s); continuing without /metrics\n",
				metrics_addr, strerror(-merr));
			metrics_on = 0;
		}
	}

	fprintf(stderr,
		"entropy-guard: 256-byte samples, %lums windows, profile=%s first_k=%u inode_cap=%u every=%u escalate=%u.%03u sample_all=%u score warn=%u action=%u freeze=%s cgroup=%s freeze_deny=%s canaries=%u paths=%u procs=%u policy=%u magic_high=%u.%03u metrics=%s proc_cache=%u (skip tgid=%u). Default is observe/log; --freeze to SIGSTOP. Ctrl-C to stop.\n",
		window_ms, profile, sample.first_k, sample.inode_cap,
		sample.every_n, sample.escalate_mbit / 1000,
		sample.escalate_mbit % 1000, sample.sample_all,
		g_ctx.score.warn, g_ctx.score.action,
		g_ctx.freeze.enable ? "on" : "dry-run",
		g_ctx.freeze.cgroup ? "on" : "off",
		g_ctx.freeze_deny ? "on" : "off", g_ctx.canaries.n,
		g_scope.cfg.npath, g_scope.cfg.nproc, g_policy.nrules,
		g_scope.cfg.magic_high_mbit / 1000,
		g_scope.cfg.magic_high_mbit % 1000,
		metrics_on ? metrics_addr : "off", proc_cache_count(&g_proc),
		self_tgid);

	while (!exiting) {
		struct canary *hit;

		err = ring_buffer__poll(rb, 50);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring_buffer__poll: %s\n", strerror(-err));
			break;
		}
		err = lsm_poll(&lsm, 50);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "lsm ring_buffer__poll: %s\n",
				strerror(-err));
			break;
		}
		while ((hit = canary_poll_path(&g_ctx.canaries)) != NULL) {
			__u32 tgid = hit->last_tgid;

			/* inotify has no writer. The write hook recorded one
			 * when it sampled the canary inode. mmap_file LSM can
			 * also name the writer. splice may still leave tgid 0
			 * when the path never enters vfs_write or LSM.
			 */
			if (tgid == self_tgid)
				continue;
			if (!tgid && canary_writer_fd >= 0) {
				struct eg_ino_key key;
				__u32 got = 0;

				memset(&key, 0, sizeof(key));
				key.ino = hit->ino;
				key.dev = hit->dev;
				if (bpf_map_lookup_elem(canary_writer_fd, &key, &got) == 0 &&
				    got) {
					if (got == self_tgid)
						continue;
					tgid = got;
				}
			}
			trip_canary(hit, tgid, "", "path");
		}
		{
			__u32 dk = 0;
			__u64 ent = 0, lsm_d = 0;

			if (drops_fd >= 0)
				(void)bpf_map_lookup_elem(drops_fd, &dk, &ent);
			if (g_ctx.lsm)
				(void)lsm_drops_read(g_ctx.lsm, &lsm_d);
			telem_refresh_ident();
			telem_lock();
			telem_fill_ledger_proc();
			if (drops_fd >= 0 || g_ctx.lsm)
				g_telem.ringbuf_drops = ent + lsm_d;
			if (g_rb) {
				struct ring *rg = ring_buffer__ring(g_rb, 0);

				if (rg)
					g_telem.ringbuf_lag_bytes =
						ring__avail_data_size(rg);
			}
			telem_unlock();
		}
		err = 0;
	}

	freeze_thaw_all();
	metrics_stop();

out:
	canary_teardown(&g_ctx.canaries);
	lsm_teardown(&lsm);
	ring_buffer__free(rb);
	for (i = 0; i < nlinks; i++)
		bpf_link__destroy(links[i]);
	bpf_object__close(obj);
	if (jsonl_fp && jsonl_fp != stdout)
		fclose(jsonl_fp);
	if (text_fp)
		fclose(text_fp);
	ledger_close(&g_ledger);
	return err ? 1 : 0;
}
