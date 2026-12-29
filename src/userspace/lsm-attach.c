// SPDX-License-Identifier: Dual BSD/GPL
/*
 * Userspace loader for the BPF LSM object.
 * Attach is best-effort: vfs_write entropy still runs if LSM is missing.
 */

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "lsm-attach.h"
#include "lsm_policy.h"
#include "container.h"
#include "scope_parse.h"
#include "uidns.h"

static struct eg_container_cache lsm_ctr;

extern const unsigned char lsm_bpf_o[];
extern const unsigned int lsm_bpf_o_len;

static const char *op_name(__u16 op)
{
	switch (op) {
	case LSM_OP_FILE_PERMISSION:
		return "file_permission";
	case LSM_OP_INODE_UNLINK:
		return "inode_unlink";
	case LSM_OP_INODE_RENAME:
		return "inode_rename";
	case LSM_OP_FILE_OPEN:
		return "file_open";
	case LSM_OP_READ_OVERWRITE:
		return "read_overwrite";
	case LSM_OP_MMAP_FILE:
		return "mmap_file";
	default:
		return "unknown";
	}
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

static unsigned dev_major(uint32_t dev)
{
	return (dev & 0xfff00) >> 8;
}

static unsigned dev_minor(uint32_t dev)
{
	return (dev & 0xff) | ((dev >> 12) & 0xfff00);
}

static int lsm_on_list(void)
{
	char buf[256];
	FILE *fp = fopen("/sys/kernel/security/lsm", "r");
	size_t n;

	if (!fp)
		return 0;
	n = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	if (n == 0)
		return 0;
	buf[n] = '\0';
	return strstr(buf, "bpf") != NULL;
}

static void lsm_attach_hint(int err)
{
	fprintf(stderr,
		"LSM attach failed (%s). Entropy stays on fentry/vfs_write.\n"
		"BPF LSM needs CONFIG_BPF_LSM=y and bpf on the LSM list:\n"
		"  grep CONFIG_BPF_LSM /boot/config-$(uname -r)\n"
		"  cat /sys/kernel/security/lsm          # must include bpf\n"
		"Some distros need lsm=lockdown,capability,...,bpf on the cmdline.\n",
		strerror(-err));
	if (!lsm_on_list())
		fprintf(stderr,
			"This kernel's /sys/kernel/security/lsm does not list bpf.\n");
}

static int handle_lsm_event(void *ctx, void *data, size_t data_sz)
{
	struct lsm_state *st = ctx;
	const struct lsm_event *e = data;
	char comm[LSM_COMM_LEN * 2];
	unsigned maj, min;

	if (data_sz < sizeof(*e))
		return 0;
	if (st->skip_tgid && e->tgid == st->skip_tgid)
		return 0;

	maj = dev_major(e->dev);
	min = dev_minor(e->dev);
	json_escape(e->comm, comm, sizeof(comm));
	{
		struct eg_container *c =
			eg_container_resolve(&lsm_ctr, e->cgroup_id,
					     st->proc_ok ? e->tgid : 0);
		unsigned uid_ns = e->uid;
		int in_ns = e->in_userns;
		unsigned mapped = e->uid;
		int mapped_ns = 0;
		const char *cid = c && c->id[0] ? c->id : "";
		const char *cname = c && c->name[0] ? c->name : "";
		const char *cimage = c && c->image[0] ? c->image : "";
		char exe[128];
		char exe_j[256];
		__u32 ppid = 0;

		exe[0] = '\0';
		if (st->ident)
			st->ident(st->ident_user, e->tgid, exe, sizeof(exe), &ppid);

		if (st->proc_ok &&
		    eg_uid_map_of_tgid(e->tgid, e->uid, &mapped, &mapped_ns) == 0) {
			uid_ns = mapped;
			in_ns = e->in_userns || mapped_ns;
		}

		if (st->text_out) {
			printf("lsm ktime_ns=%llu op=%s pid=%u tgid=%u ppid=%u uid=%u uid_ns=%u in_userns=%d comm=%s exe=%s mask=0x%x inode=%llu inode2=%llu dev=%u:%u denied=%u name=%s name2=%s cgroup=%llu container=%s image=%s\n",
			       (unsigned long long)e->ktime_ns, op_name(e->op),
			       e->pid, e->tgid, ppid, e->uid, uid_ns, in_ns,
			       comm[0] ? comm : e->comm, exe[0] ? exe : "-",
			       e->mask, (unsigned long long)e->inode,
			       (unsigned long long)e->inode2, maj, min, e->denied,
			       e->name[0] ? e->name : "-",
			       e->name2[0] ? e->name2 : "-",
			       (unsigned long long)e->cgroup_id,
			       cid[0] ? cid : "-", cimage[0] ? cimage : "-");
			fflush(stdout);
		}

		if (st->jsonl_fp) {
			char n1[LSM_NAME_LEN * 2], n2[LSM_NAME_LEN * 2];
			char jid[160], jname[160], jimage[288];

			json_escape(e->name, n1, sizeof(n1));
			json_escape(e->name2, n2, sizeof(n2));
			json_escape(cid, jid, sizeof(jid));
			json_escape(cname, jname, sizeof(jname));
			json_escape(cimage, jimage, sizeof(jimage));
			json_escape(exe, exe_j, sizeof(exe_j));
			fprintf(st->jsonl_fp,
				"{\"kind\":\"lsm\",\"ktime_ns\":%llu,\"op\":\"%s\",\"pid\":%u,\"tgid\":%u,\"ppid\":%u,\"uid\":%u,\"uid_ns\":%u,\"in_userns\":%s,\"comm\":\"%s\",\"exe\":\"%s\",\"mask\":%u,\"inode\":%llu,\"inode2\":%llu,\"dev\":\"%u:%u\",\"denied\":%u,\"name\":\"%s\",\"name2\":\"%s\",\"cgroup_id\":%llu,\"container_id\":\"%s\",\"container_name\":\"%s\",\"container_image\":\"%s\"}\n",
				(unsigned long long)e->ktime_ns, op_name(e->op),
				e->pid, e->tgid, ppid, e->uid, uid_ns,
				in_ns ? "true" : "false", comm, exe_j, e->mask,
				(unsigned long long)e->inode,
				(unsigned long long)e->inode2, maj, min, e->denied,
				n1, n2, (unsigned long long)e->cgroup_id, jid,
				jname, jimage);
			fflush(st->jsonl_fp);
		}
	}

	if (st->on_event)
		st->on_event(st->on_event_user, e);

	return 0;
}

static void destroy_links(struct lsm_state *st)
{
	int i;

	for (i = 0; i < st->nlinks; i++) {
		bpf_link__destroy(st->links[i]);
		st->links[i] = NULL;
	}
	st->nlinks = 0;
}

int lsm_setup(struct lsm_state *st, const struct lsm_opts *opts)
{
	struct bpf_program *prog;
	struct bpf_map *cfg_map, *events_map;
	struct lsm_cfg cfg = { 0 };
	__u32 key = 0;
	int err;

	memset(st, 0, sizeof(*st));
	st->cfg_fd = -1;
	st->deny_fd = -1;
	st->drops_fd = -1;
	st->proc_fd = -1;
	st->pol_cfg_fd = -1;
	st->pol_rules_fd = -1;
	st->pol_inos_fd = -1;
	st->pol_cgroups_fd = -1;
	st->pol_ctr_fd = -1;
	if (!opts->enable)
		return 0;

	st->text_out = opts->text_out;
	st->jsonl_fp = opts->jsonl_fp;
	st->on_event = opts->on_event;
	st->on_event_user = opts->on_event_user;
	st->ident = opts->ident;
	st->ident_user = opts->ident_user;
	st->skip_tgid = opts->skip_tgid;
	st->proc_ok = opts->proc_ok;

	st->obj = bpf_object__open_mem(lsm_bpf_o, lsm_bpf_o_len, NULL);
	if (!st->obj) {
		err = -errno;
		fprintf(stderr, "failed to open LSM BPF object: %s\n",
			strerror(-err));
		return err;
	}

	if (opts->proc_ident_fd >= 0) {
		struct bpf_map *proc_map =
			bpf_object__find_map_by_name(st->obj, "proc_ident");

		if (proc_map &&
		    bpf_map__reuse_fd(proc_map, opts->proc_ident_fd) != 0) {
			fprintf(stderr,
				"warning: LSM proc_ident reuse failed; using a separate map\n");
		}
	}

	err = bpf_object__load(st->obj);
	if (err) {
		fprintf(stderr, "failed to load LSM BPF object (%d): %s\n", err,
			strerror(-err));
		lsm_attach_hint(err);
		bpf_object__close(st->obj);
		st->obj = NULL;
		return 0; /* non-fatal: continue with vfs_write only */
	}

	cfg.skip_tgid = opts->skip_tgid;
	cfg.deny = opts->deny ? 1 : 0;
	cfg.deny_tgid = 0;
	cfg.log_every = opts->log_every ? 1 : 0;

	cfg_map = bpf_object__find_map_by_name(st->obj, "lsm_cfg");
	if (!cfg_map) {
		fprintf(stderr, "lsm_cfg map missing\n");
		err = -ENOENT;
		goto fail;
	}
	err = bpf_map__update_elem(cfg_map, &key, sizeof(key), &cfg,
				   sizeof(cfg), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set lsm_cfg: %s\n", strerror(-err));
		goto fail;
	}
	st->cfg_fd = bpf_map__fd(cfg_map);
	{
		struct lsm_cfg got = { 0 };

		err = bpf_map__lookup_elem(cfg_map, &key, sizeof(key), &got,
					   sizeof(got), 0);
		if (err || got.deny != cfg.deny) {
			fprintf(stderr,
				"lsm_cfg readback failed (err=%d deny=%u/%u)\n",
				err, got.deny, cfg.deny);
			err = err ? err : -EIO;
			goto fail;
		}
	}

	bpf_object__for_each_program(prog, st->obj) {
		struct bpf_link *link;

		if (st->nlinks >= LSM_MAX_LINKS) {
			fprintf(stderr, "too many LSM programs\n");
			err = -E2BIG;
			goto fail;
		}
		link = bpf_program__attach(prog);
		if (!link) {
			err = -errno;
			fprintf(stderr, "failed to attach %s: %s\n",
				bpf_program__name(prog), strerror(-err));
			lsm_attach_hint(err);
			destroy_links(st);
			bpf_object__close(st->obj);
			st->obj = NULL;
			st->cfg_fd = -1;
			return 0; /* non-fatal */
		}
		st->links[st->nlinks++] = link;
	}

	events_map = bpf_object__find_map_by_name(st->obj, "lsm_events");
	if (!events_map) {
		fprintf(stderr, "lsm_events map missing\n");
		err = -ENOENT;
		goto fail;
	}
	st->rb = ring_buffer__new(bpf_map__fd(events_map), handle_lsm_event, st,
				  NULL);
	if (!st->rb) {
		err = -errno;
		fprintf(stderr, "failed to create LSM ring buffer: %s\n",
			strerror(-err));
		goto fail;
	}

	{
		struct bpf_map *deny_map =
			bpf_object__find_map_by_name(st->obj, "deny_tgids");
		struct bpf_map *drop_map =
			bpf_object__find_map_by_name(st->obj, "lsm_drops");

		if (deny_map)
			st->deny_fd = bpf_map__fd(deny_map);
		if (drop_map)
			st->drops_fd = bpf_map__fd(drop_map);
		{
			struct bpf_map *proc_map =
				bpf_object__find_map_by_name(st->obj, "proc_ident");
			struct bpf_map *m;

			if (proc_map)
				st->proc_fd = bpf_map__fd(proc_map);
			m = bpf_object__find_map_by_name(st->obj, "lsm_pol_cfg");
			if (m)
				st->pol_cfg_fd = bpf_map__fd(m);
			m = bpf_object__find_map_by_name(st->obj, "lsm_pol_rules");
			if (m)
				st->pol_rules_fd = bpf_map__fd(m);
			m = bpf_object__find_map_by_name(st->obj, "lsm_pol_inos");
			if (m)
				st->pol_inos_fd = bpf_map__fd(m);
			m = bpf_object__find_map_by_name(st->obj, "lsm_pol_cgroups");
			if (m)
				st->pol_cgroups_fd = bpf_map__fd(m);
			m = bpf_object__find_map_by_name(st->obj, "lsm_pol_ctr");
			if (m)
				st->pol_ctr_fd = bpf_map__fd(m);
		}
	}

	st->attached = 1;
	if (opts->deny && opts->deny_tgid) {
		err = lsm_deny_add(st, opts->deny_tgid, 0);
		if (err) {
			fprintf(stderr, "lsm deny map for tgid %u: %s\n",
				opts->deny_tgid, strerror(-err));
			goto fail;
		}
		fprintf(stderr,
			"entropy-guard LSM: attached file_permission, inode_unlink, inode_rename, file_open, mmap_file; -EPERM for tgid %u until cleared\n",
			opts->deny_tgid);
	} else if (opts->deny) {
		fprintf(stderr,
			"entropy-guard LSM: attached file_permission, inode_unlink, inode_rename, file_open, mmap_file; scoped -EPERM armed\n");
	} else {
		fprintf(stderr,
			"entropy-guard LSM: attached file_permission, inode_unlink, inode_rename, file_open, mmap_file (observe-only, no -EPERM)\n");
	}
	return 0;

fail:
	lsm_teardown(st);
	return err;
}

int lsm_deny_add(struct lsm_state *st, __u32 tgid, __u64 expiry_ns)
{
	struct lsm_cfg cfg = { 0 };
	__u32 key = 0;
	int err;

	if (!st || st->cfg_fd < 0 || st->deny_fd < 0 || !st->attached)
		return -ENODEV;
	if (tgid == 0)
		return -EINVAL;
	if (st->skip_tgid && tgid == st->skip_tgid)
		return -EPERM;

	err = bpf_map_lookup_elem(st->cfg_fd, &key, &cfg);
	if (err)
		return err;
	cfg.deny = 1;
	cfg.deny_tgid = 0;
	err = bpf_map_update_elem(st->cfg_fd, &key, &cfg, BPF_ANY);
	if (err)
		return err;
	err = bpf_map_update_elem(st->deny_fd, &tgid, &expiry_ns, BPF_ANY);
	if (err)
		return err;
	if (expiry_ns)
		fprintf(stderr,
			"entropy-guard LSM: scoped -EPERM for tgid %u until ktime %llu\n",
			tgid, (unsigned long long)expiry_ns);
	else
		fprintf(stderr,
			"entropy-guard LSM: scoped -EPERM for tgid %u until cleared\n",
			tgid);
	return 0;
}

int lsm_deny_del(struct lsm_state *st, __u32 tgid)
{
	int err;

	if (!st || st->deny_fd < 0 || tgid == 0)
		return -EINVAL;
	err = bpf_map_delete_elem(st->deny_fd, &tgid);
	if (err == -ENOENT)
		return 0;
	return err;
}

int lsm_drops_read(struct lsm_state *st, __u64 *out)
{
	__u32 key = 0;
	__u64 v = 0;
	int err;

	if (!out)
		return -EINVAL;
	*out = 0;
	if (!st || st->drops_fd < 0)
		return 0;
	err = bpf_map_lookup_elem(st->drops_fd, &key, &v);
	if (err)
		return err;
	*out = v;
	return 0;
}

int lsm_poll(struct lsm_state *st, int timeout_ms)
{
	int err;

	if (!st->rb)
		return 0;
	err = ring_buffer__poll(st->rb, timeout_ms);
	if (err == -EINTR)
		return -EINTR;
	if (err < 0)
		return err;
	return 0;
}

void lsm_teardown(struct lsm_state *st)
{
	if (!st)
		return;
	ring_buffer__free(st->rb);
	st->rb = NULL;
	destroy_links(st);
	if (st->obj) {
		bpf_object__close(st->obj);
		st->obj = NULL;
	}
	st->attached = 0;
	st->cfg_fd = -1;
	st->proc_fd = -1;
	st->pol_cfg_fd = -1;
	st->pol_rules_fd = -1;
	st->pol_inos_fd = -1;
	st->pol_cgroups_fd = -1;
	st->pol_ctr_fd = -1;
}

static int bind_cgroup_ids(int fd, __u32 rule, const char *sel, const char *dir,
			   int depth)
{
	DIR *d;
	struct dirent *de;
	int added = 0;

	if (fd < 0 || !sel || !dir || depth > 24)
		return 0;
	d = opendir(dir);
	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		char child[512];
		struct stat st;
		struct lsm_pol_cg_key key = {};
		__u8 one = 1;
		const char *rel;

		if (de->d_name[0] == '.')
			continue;
		if (snprintf(child, sizeof(child), "%s/%s", dir, de->d_name) >=
		    (int)sizeof(child))
			continue;
		if (stat(child, &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		rel = child;
		if (strncmp(rel, "/sys/fs/cgroup", 14) == 0)
			rel += 14;
		if (rel[0] == '\0')
			rel = "/";
		if (policy_cgroup_path_match(sel, rel) && st.st_ino) {
			key.rule = rule;
			key.cgroup_id = (__u64)st.st_ino;
			if (bpf_map_update_elem(fd, &key, &one, BPF_ANY) == 0)
				added++;
		}
		added += bind_cgroup_ids(fd, rule, sel, child, depth + 1);
	}
	closedir(d);
	return added;
}

int lsm_policy_install(struct lsm_state *st, const struct policy_set *p,
		       int armed)
{
	struct lsm_pol_cfg cfg = { 0 };
	__u32 zero = 0;
	unsigned i;

	if (!st || !st->attached || st->pol_cfg_fd < 0 || st->pol_rules_fd < 0)
		return -ENODEV;
	if (!p)
		return 0;
	for (i = 0; i < p->nrules && i < LSM_POL_RULES; i++) {
		const struct eg_policy_rule *src = &p->rules[i];
		struct lsm_pol_rule dst = { 0 };
		__u32 key = i;
		unsigned j;

		dst.hook = src->hook;
		dst.action = src->action;
		dst.has_path = src->has_path;
		dst.has_binary = src->has_binary;
		dst.has_cgroup = src->has_cgroup;
		dst.has_uid = src->has_uid;
		dst.has_container = src->has_container;
		dst.has_tgid = src->has_tgid;
		dst.binary_prefix = src->binary_prefix;
		dst.nino = src->nino;
		dst.uid = src->uid;
		dst.tgid = src->tgid;
		dst.cgroup_id = src->cgroup_id;
		if (src->has_cgroup)
			snprintf(dst.cgroup, sizeof(dst.cgroup), "%s", src->cgroup);
		if (src->has_container)
			snprintf(dst.container, sizeof(dst.container), "%s",
				 src->container);
		if (src->has_binary) {
			struct eg_walk w;

			if (eg_walk_from_path(src->binary, &w) == 0 && w.n) {
				dst.binary_n = w.n;
				dst.binary_hash = w.prefix_hash[w.n - 1];
				dst.binary_eval = 1;
			}
			cfg.check_binary = 1;
		}
		if (src->has_path)
			cfg.check_path = 1;
		if (src->has_cgroup)
			dst.cgroup_eval = 1;
		if (bpf_map_update_elem(st->pol_rules_fd, &key, &dst, BPF_ANY) != 0)
			return -errno;
		for (j = 0; j < src->nino && j < LSM_POL_INOS; j++) {
			struct lsm_pol_ino_key ik = {};
			__u8 one = 1;

			if (st->pol_inos_fd < 0)
				break;
			ik.rule = i;
			ik.dev = src->inos[j].dev;
			ik.ino = src->inos[j].ino;
			(void)bpf_map_update_elem(st->pol_inos_fd, &ik, &one,
						  BPF_ANY);
		}
		if (src->has_cgroup && st->pol_cgroups_fd >= 0) {
			(void)bind_cgroup_ids(st->pol_cgroups_fd, i, src->cgroup,
					      "/sys/fs/cgroup", 0);
			dst.cgroup_eval = 1;
			(void)bpf_map_update_elem(st->pol_rules_fd, &key, &dst,
						  BPF_ANY);
		}
	}
	cfg.nrules = p->nrules > LSM_POL_RULES ? LSM_POL_RULES : p->nrules;
	cfg.armed = armed ? 1 : 0;
	if (bpf_map_update_elem(st->pol_cfg_fd, &zero, &cfg, BPF_ANY) != 0)
		return -errno;
	if (armed && st->cfg_fd >= 0) {
		struct lsm_cfg lcfg = { 0 };

		if (bpf_map_lookup_elem(st->cfg_fd, &zero, &lcfg) == 0) {
			lcfg.deny = 1;
			(void)bpf_map_update_elem(st->cfg_fd, &zero, &lcfg, BPF_ANY);
		}
	}
	return 0;
}

int lsm_policy_note_cgroup(struct lsm_state *st, const struct policy_set *p,
			   __u64 cgroup_id, const char *cgroup_path,
			   const char *container_id)
{
	unsigned i;

	if (!st || !st->attached || !p || !cgroup_id)
		return 0;
	if (st->pol_ctr_fd >= 0) {
		char val[LSM_POL_CTR];

		memset(val, 0, sizeof(val));
		if (container_id && container_id[0])
			snprintf(val, sizeof(val), "%s", container_id);
		else
			snprintf(val, sizeof(val), "%s", LSM_POL_HOST_CTR);
		(void)bpf_map_update_elem(st->pol_ctr_fd, &cgroup_id, val, BPF_ANY);
	}
	if (!cgroup_path || !cgroup_path[0] || st->pol_cgroups_fd < 0)
		return 0;
	for (i = 0; i < p->nrules; i++) {
		struct lsm_pol_cg_key key = {};
		__u8 one = 1;

		if (!p->rules[i].has_cgroup)
			continue;
		if (!policy_cgroup_path_match(p->rules[i].cgroup, cgroup_path))
			continue;
		key.rule = i;
		key.cgroup_id = cgroup_id;
		(void)bpf_map_update_elem(st->pol_cgroups_fd, &key, &one, BPF_ANY);
	}
	return 0;
}
