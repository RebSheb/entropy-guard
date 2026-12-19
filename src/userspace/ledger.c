/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Observe-only file ledger.
 *
 * Copyright (c) 2026. All rights reserved. Personal project; not open source.
 */

#include <string.h>

#include "ledger.h"

static void copy_path(char *dst, size_t dst_sz, const char *src)
{
	size_t i;

	if (!dst || dst_sz == 0)
		return;
	dst[0] = '\0';
	if (!src)
		return;
	for (i = 0; i + 1 < dst_sz && src[i]; i++)
		dst[i] = src[i];
	dst[i] = '\0';
}

static void json_escape(const char *in, char *out, size_t out_sz)
{
	size_t o = 0;

	if (!out || out_sz == 0)
		return;
	if (!in)
		in = "";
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

void ledger_init(struct ledger *l)
{
	if (!l)
		return;
	memset(l, 0, sizeof(*l));
}

int ledger_open(struct ledger *l, const char *path)
{
	if (!l || !path || !path[0])
		return -1;
	ledger_close(l);
	l->fp = fopen(path, "a");
	return l->fp ? 0 : -1;
}

void ledger_close(struct ledger *l)
{
	if (!l)
		return;
	if (l->fp) {
		fclose(l->fp);
		l->fp = NULL;
	}
}

const char *ledger_op_name(__u8 op)
{
	switch (op) {
	case LEDGER_OP_REWRITE:
		return "rewrite";
	case LEDGER_OP_RENAME:
		return "rename";
	case LEDGER_OP_UNLINK:
		return "unlink";
	case LEDGER_OP_CANARY:
		return "canary";
	case LEDGER_OP_OPEN:
		return "open";
	case LEDGER_OP_READ_OVERWRITE:
		return "read_overwrite";
	case LEDGER_OP_MMAP:
		return "mmap";
	default:
		return "unknown";
	}
}

static struct ledger_tgid *tgid_slot(struct ledger *l, __u32 tgid)
{
	unsigned i, victim = 0;

	if (!l || tgid == 0)
		return NULL;
	for (i = 0; i < LEDGER_TGIDS; i++) {
		if (l->tgids[i].in_use && l->tgids[i].tgid == tgid)
			return &l->tgids[i];
	}
	for (i = 0; i < LEDGER_TGIDS; i++) {
		if (!l->tgids[i].in_use) {
			memset(&l->tgids[i], 0, sizeof(l->tgids[i]));
			l->tgids[i].in_use = 1;
			l->tgids[i].tgid = tgid;
			return &l->tgids[i];
		}
	}
	victim = 0;
	for (i = 1; i < LEDGER_TGIDS; i++) {
		if (l->tgids[i].n < l->tgids[victim].n)
			victim = i;
	}
	memset(&l->tgids[victim], 0, sizeof(l->tgids[victim]));
	l->tgids[victim].in_use = 1;
	l->tgids[victim].tgid = tgid;
	return &l->tgids[victim];
}

int ledger_note(struct ledger *l, __u32 tgid, __u64 inode, __u32 dev,
		const char *path, const char *path2, __u8 op, __u64 ktime_ns,
		const char *comm)
{
	struct ledger_ent *e;
	struct ledger_tgid *slot;
	char jpath[LEDGER_PATH_LEN * 2];
	char jpath2[LEDGER_PATH_LEN * 2];

	if (!l || op < LEDGER_OP_REWRITE || op > LEDGER_OP_MMAP)
		return -1;

	e = &l->recent[l->head % LEDGER_RECENT];
	memset(e, 0, sizeof(*e));
	e->ktime_ns = ktime_ns;
	e->inode = inode;
	e->tgid = tgid;
	e->dev = dev;
	e->op = op;
	copy_path(e->path, sizeof(e->path), path);
	copy_path(e->path2, sizeof(e->path2), path2);
	l->head = (l->head + 1) % LEDGER_RECENT;
	if (l->nrecent < LEDGER_RECENT)
		l->nrecent++;

	l->total++;
	if (op == LEDGER_OP_REWRITE)
		l->rewrites++;
	else if (op == LEDGER_OP_RENAME)
		l->renames++;
	else if (op == LEDGER_OP_UNLINK)
		l->unlinks++;
	else if (op == LEDGER_OP_CANARY)
		l->canaries++;
	else if (op == LEDGER_OP_OPEN)
		l->opens++;
	else if (op == LEDGER_OP_READ_OVERWRITE)
		l->read_overwrites++;
	else
		l->mmaps++;

	slot = tgid_slot(l, tgid);
	if (slot) {
		slot->n++;
		if (comm && comm[0])
			copy_path(slot->comm, sizeof(slot->comm), comm);
	}

	if (l->fp) {
		json_escape(e->path, jpath, sizeof(jpath));
		json_escape(e->path2, jpath2, sizeof(jpath2));
		fprintf(l->fp,
			"{\"kind\":\"ledger\",\"ktime_ns\":%llu,\"tgid\":%u,\"inode\":%llu,\"dev\":%u,\"path\":\"%s\",\"path2\":\"%s\",\"op\":\"%s\"}\n",
			(unsigned long long)e->ktime_ns, e->tgid,
			(unsigned long long)e->inode, e->dev, jpath, jpath2,
			ledger_op_name(e->op));
		fflush(l->fp);
	}
	return 0;
}

int ledger_from_lsm(struct ledger *l, const struct lsm_event *e)
{
	__u8 op;

	if (!l || !e)
		return -1;
	if (e->op == LSM_OP_FILE_PERMISSION)
		op = LEDGER_OP_REWRITE;
	else if (e->op == LSM_OP_INODE_RENAME)
		op = LEDGER_OP_RENAME;
	else if (e->op == LSM_OP_INODE_UNLINK)
		op = LEDGER_OP_UNLINK;
	else if (e->op == LSM_OP_FILE_OPEN)
		op = LEDGER_OP_OPEN;
	else if (e->op == LSM_OP_READ_OVERWRITE)
		op = LEDGER_OP_READ_OVERWRITE;
	else if (e->op == LSM_OP_MMAP_FILE)
		op = LEDGER_OP_MMAP;
	else
		return -1;
	return ledger_note(l, e->tgid, e->inode, e->dev,
			   e->name[0] ? e->name : "",
			   e->name2[0] ? e->name2 : "", op, e->ktime_ns,
			   e->comm);
}

unsigned ledger_top(const struct ledger *l, struct ledger_tgid *out,
		    unsigned cap)
{
	unsigned order[LEDGER_TGIDS];
	unsigned n = 0, i, a, b, shown;

	if (!l || !out || cap == 0)
		return 0;
	for (i = 0; i < LEDGER_TGIDS; i++) {
		if (l->tgids[i].in_use)
			order[n++] = i;
	}
	for (a = 0; a + 1 < n; a++) {
		for (b = a + 1; b < n; b++) {
			if (l->tgids[order[b]].n > l->tgids[order[a]].n) {
				unsigned tmp = order[a];

				order[a] = order[b];
				order[b] = tmp;
			}
		}
	}
	shown = n > cap ? cap : n;
	if (shown > LEDGER_TOP)
		shown = LEDGER_TOP;
	for (i = 0; i < shown; i++)
		out[i] = l->tgids[order[i]];
	return shown;
}
