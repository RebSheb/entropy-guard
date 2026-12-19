/* SPDX-License-Identifier: Dual BSD/GPL */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include "proc_cache.h"
#include "check.h"

static void test_put_get_exit(void)
{
	struct proc_cache c;
	struct eg_proc_ident a, b;
	const struct eg_proc_ident *hit;

	proc_cache_init(&c);
	memset(&a, 0, sizeof(a));
	a.tgid = 42;
	a.ppid = 7;
	a.from_exec = 1;
	memcpy(a.comm, "writer", 7);
	memcpy(a.exe, "/usr/bin/writer", 16);
	CHECK(proc_cache_put(&c, &a) != NULL, "put");
	hit = proc_cache_get(&c, 42);
	CHECK(hit != NULL, "get");
	CHECK_EQ_U(hit->ppid, 7);
	CHECK(strcmp(hit->exe, "/usr/bin/writer") == 0, "exe cached");
	CHECK_EQ_U(proc_cache_ppid(&c, 42), 7);
	CHECK_EQ_U(proc_cache_count(&c), 1);

	memset(&b, 0, sizeof(b));
	b.tgid = 99;
	b.ppid = 42;
	memcpy(b.exe, "/bin/child", 11);
	CHECK(proc_cache_put(&c, &b) != NULL, "put child");
	CHECK_EQ_U(proc_cache_ppid(&c, 99), 42);

	proc_cache_note_exit(&c, 42);
	hit = proc_cache_get(&c, 42);
	CHECK(hit && hit->exited, "tombstone kept after exit");
	CHECK(strcmp(hit->exe, "/usr/bin/writer") == 0, "exe survives exit");
}

static void test_proc_self(void)
{
	struct proc_cache c;
	struct eg_proc_ident self;
	__u32 tgid = (__u32)getpid();

	proc_cache_init(&c);
	CHECK_EQ_U(proc_cache_read_proc(tgid, &self), 0);
	CHECK_EQ_U(self.tgid, tgid);
	CHECK(self.ppid != 0, "self ppid");
	CHECK(self.exe[0] == '/', "self exe is absolute");
	CHECK(proc_cache_resolve(&c, tgid) != NULL, "resolve seeds from /proc");
	CHECK(proc_cache_get(&c, tgid)->exe[0] == '/', "resolved exe");
}

static void test_slot_cap(void)
{
	struct proc_cache c;
	unsigned i;

	proc_cache_init(&c);
	for (i = 1; i <= PROC_CACHE_SLOTS + 8; i++) {
		struct eg_proc_ident id;

		memset(&id, 0, sizeof(id));
		id.tgid = i;
		id.seen_ns = i;
		id.exited = (i % 2) ? 1 : 0;
		CHECK(proc_cache_put(&c, &id) != NULL, "put under pressure");
	}
	CHECK_EQ_U(proc_cache_count(&c), PROC_CACHE_SLOTS);
}

static void test_proc_fs_skip(void)
{
	struct proc_cache c;
	__u32 tgid = (__u32)getpid();

	proc_cache_init(&c);
	proc_cache_set_proc_fs(&c, 0);
	CHECK(proc_cache_resolve(&c, tgid) == NULL, "no /proc when ids differ");
	CHECK_EQ_U(proc_cache_seed_proc(&c), 0);
}

static void test_resolve_rereads_map(void)
{
	struct proc_cache c;
	struct eg_proc_ident old, now, got;
	const struct eg_proc_ident *hit;
	int fd;
	__u32 key = 42;

	fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(__u32),
			    sizeof(struct eg_proc_ident), 16, NULL);
	if (fd < 0) {
		printf("SKIP: bpf_map_create for proc cache refresh\n");
		return;
	}

	proc_cache_init(&c);
	proc_cache_bind_map(&c, fd);
	proc_cache_set_proc_fs(&c, 0);

	memset(&old, 0, sizeof(old));
	old.tgid = 42;
	old.start_ns = 100;
	old.from_exec = 1;
	memcpy(old.exe, "/usr/bin/old", 13);
	CHECK(proc_cache_put(&c, &old) != NULL, "seed old ident");

	memset(&now, 0, sizeof(now));
	now.tgid = 42;
	now.start_ns = 100;
	now.from_exec = 1;
	now.seen_ns = 2;
	memcpy(now.exe, "/usr/bin/new", 13);
	CHECK(bpf_map_update_elem(fd, &key, &now, BPF_ANY) == 0, "map exec");

	hit = proc_cache_resolve(&c, 42);
	CHECK(hit != NULL, "resolve after exec");
	CHECK(hit && strcmp(hit->exe, "/usr/bin/new") == 0, "exe refreshed");

	memset(&now, 0, sizeof(now));
	now.tgid = 42;
	now.start_ns = 200;
	now.from_exec = 1;
	memcpy(now.exe, "/usr/bin/reuse", 15);
	CHECK(bpf_map_update_elem(fd, &key, &now, BPF_ANY) == 0, "map reuse");
	hit = proc_cache_resolve(&c, 42);
	CHECK(hit && strcmp(hit->exe, "/usr/bin/reuse") == 0, "tgid reuse");
	CHECK(hit && hit->start_ns == 200, "reuse start_ns");

	memset(&got, 0, sizeof(got));
	close(fd);
}

static void test_split_map_prefers_live(void)
{
	struct proc_cache c;
	struct eg_proc_ident tomb, live;
	const struct eg_proc_ident *hit;
	int fd, fd2;
	__u32 key = 42;

	fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(__u32),
			    sizeof(struct eg_proc_ident), 16, NULL);
	fd2 = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(__u32),
			     sizeof(struct eg_proc_ident), 16, NULL);
	if (fd < 0 || fd2 < 0) {
		printf("SKIP: bpf_map_create for split proc maps\n");
		if (fd >= 0)
			close(fd);
		if (fd2 >= 0)
			close(fd2);
		return;
	}

	proc_cache_init(&c);
	proc_cache_bind_map(&c, fd);
	proc_cache_bind_map2(&c, fd2);
	proc_cache_set_proc_fs(&c, 0);

	memset(&tomb, 0, sizeof(tomb));
	tomb.tgid = 42;
	tomb.start_ns = 100;
	tomb.from_exec = 1;
	tomb.exited = 1;
	memcpy(tomb.exe, "/usr/bin/old", 13);
	CHECK(bpf_map_update_elem(fd, &key, &tomb, BPF_ANY) == 0, "entropy tomb");

	memset(&live, 0, sizeof(live));
	live.tgid = 42;
	live.start_ns = 200;
	live.from_exec = 0;
	memcpy(live.exe, "/usr/bin/new", 13);
	CHECK(bpf_map_update_elem(fd2, &key, &live, BPF_ANY) == 0, "lsm live");

	hit = proc_cache_resolve(&c, 42);
	CHECK(hit != NULL, "resolve split maps");
	CHECK(hit && strcmp(hit->exe, "/usr/bin/new") == 0, "live beats tombstone");
	CHECK(hit && !hit->exited, "reuse is live");
	CHECK(hit && hit->start_ns == 200, "reuse start_ns");

	close(fd);
	close(fd2);
}

int main(void)
{
	test_put_get_exit();
	test_proc_self();
	test_slot_cap();
	test_proc_fs_skip();
	test_resolve_rereads_map();
	test_split_map_prefers_live();
	return check_finish("test_proc");
}
