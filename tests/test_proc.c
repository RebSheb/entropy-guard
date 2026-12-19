/* SPDX-License-Identifier: Dual BSD/GPL */

#include <string.h>
#include <unistd.h>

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

int main(void)
{
	test_put_get_exit();
	test_proc_self();
	test_slot_cap();
	return check_finish("test_proc");
}
