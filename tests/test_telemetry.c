/* SPDX-License-Identifier: Dual BSD/GPL */

#include <string.h>

#include "telemetry.h"
#include "check.h"

static struct entropy_event window_of(__u32 tgid, __u64 kt, __u16 max_mbit,
				      __u32 flips)
{
	struct entropy_event e;

	memset(&e, 0, sizeof(e));
	e.tgid = tgid;
	e.ktime_ns = kt;
	e.bytes = 4096;
	e.writes = 2;
	e.entropy_max_mbit = max_mbit;
	e.entropy_mean_mbit = max_mbit > 100 ? max_mbit - 100 : 0;
	e.magic_flips = flips;
	e.magic_from = EG_MAGIC_PDF;
	e.magic_to = EG_MAGIC_UNKNOWN;
	e.magic_ino = 42;
	memcpy(e.comm, "dd", 3);
	return e;
}

static void test_series_and_counters(void)
{
	struct telemetry t;
	struct entropy_event a, b, again, cold;
	char status[4096];
	char metrics[8192];
	char *hot;
	char *cold_at;

	telemetry_init(&t);
	a = window_of(9, 1000, 7984, 1);
	b = window_of(9, 2000, 1100, 0);
	again = window_of(9, 2000, 1200, 0); /* same window re-emitted */
	cold = window_of(3, 1500, 100, 0);

	a.samples = 1;
	b.samples = 1;
	again.samples = 1;
	cold.samples = 1;
	a.cgroup_id = 42;
	a.uid = 1000;
	telemetry_on_window(&t, &a);
	telemetry_on_window(&t, &b);
	telemetry_on_window(&t, &again);
	telemetry_on_window(&t, &cold);
	telemetry_on_warn(&t, 9);
	telemetry_on_action(&t, 9);
	telemetry_on_canary(&t);
	telemetry_on_freeze(&t, 0);
	telemetry_on_freeze(&t, 1);
	telemetry_set_proc_cache(&t, 12, 9);
	telemetry_on_ledger(&t, 9, 42, 1, 1, "doc.pdf");
	telemetry_on_ledger(&t, 9, 43, 1, 5, "doc.pdf");
	telemetry_on_ledger(&t, 9, 43, 1, 6, "doc.pdf");
	telemetry_on_ledger(&t, 9, 44, 1, 7, "map.bin");
	telemetry_set_ledger_top(&t, 0, 9, 3, "dd");
	telemetry_set_ident(&t, 0, 9, 1, 1000, 42, "/usr/bin/dd", NULL, NULL,
			    NULL, NULL);

	CHECK_EQ_U(t.windows, 3); /* two for tgid 9, one for 3; re-emit merged */
	CHECK_EQ_U(t.high_entropy_windows, 1); /* only 7.984 >= 7.0; 1.200 is not */
	CHECK_EQ_U(t.magic_flips, 1);
	CHECK_EQ_U(t.warns, 1);
	CHECK_EQ_U(t.actions, 1);
	CHECK_EQ_U(t.canary_trips, 1);
	CHECK_EQ_U(t.freezes_dry_run, 1);
	CHECK_EQ_U(t.freezes_real, 1);
	t.ringbuf_drops = 4;
	t.ringbuf_lag_bytes = 128;

	telemetry_render_status(&t, status, sizeof(status));
	telemetry_render_metrics(&t, metrics, sizeof(metrics));

	CHECK(strstr(status, "series idx=0 tgid=9") != NULL, "older sample kept");
	CHECK(strstr(status, "series idx=1 tgid=9") != NULL, "newer sample kept");
	CHECK(strstr(status, "entropy_max=7.984") != NULL, "first entropy in series");
	CHECK(strstr(status, "entropy_max=1.200") != NULL, "updated second point");
	CHECK(strstr(status, "magic_example") != NULL, "last magic example");
	hot = strstr(status, "hot tgid=9");
	cold_at = strstr(status, "hot tgid=3");
	CHECK(hot && cold_at && hot < cold_at, "hot tgid listed before cold");
	CHECK(strstr(status, "uid=1000") != NULL, "hot uid");
	CHECK(strstr(status, "cgroup=42") != NULL, "hot cgroup");
	CHECK(strstr(status, "ringbuf_drops=4") != NULL, "status drops");
	CHECK(strstr(status, "ringbuf_lag_bytes=128") != NULL, "status lag");
	CHECK(strstr(status, "ident tgid=9 exe=/usr/bin/dd ppid=1") != NULL,
	      "ident binary and parent");

	CHECK(strstr(metrics, "entropy_guard_windows_total 3") != NULL, "windows counter");
	CHECK(strstr(metrics, "entropy_guard_magic_flips_total 1") != NULL, "flips");
	CHECK(strstr(metrics, "entropy_guard_freezes_dry_run_total 1") != NULL, "dry-run");
	CHECK(strstr(metrics, "entropy_guard_freezes_real_total 1") != NULL, "real freeze");
	CHECK(strstr(metrics, "entropy_guard_ringbuf_drops_total 4") != NULL, "drops");
	CHECK(strstr(metrics, "entropy_guard_ringbuf_lag_bytes 128") != NULL, "lag");
	CHECK(strstr(metrics, "# TYPE entropy_guard_ringbuf_lag_bytes gauge") != NULL,
	      "lag is a gauge");
	CHECK(strstr(metrics, "entropy_guard_high_entropy_windows_total 1") != NULL,
	      "high-entropy counter");
	CHECK(strstr(metrics, "entropy_guard_proc_cache_entries 12") != NULL,
	      "proc cache gauge");
	CHECK(strstr(metrics, "entropy_guard_ledger_events_total 4") != NULL,
	      "ledger counter");
	CHECK(strstr(metrics, "entropy_guard_ledger_opens_total 1") != NULL,
	      "ledger open counter");
	CHECK(strstr(metrics, "entropy_guard_ledger_read_overwrites_total 1") !=
		      NULL,
	      "ledger overwrite counter");
	CHECK(strstr(metrics, "entropy_guard_ledger_mmaps_total 1") != NULL,
	      "ledger mmap counter");
	CHECK(strstr(status, "ledger_example tgid=9 op=rewrite") != NULL,
	      "ledger example");
	CHECK(strstr(status, "path=\"doc.pdf\"") != NULL, "quoted ledger path");
	CHECK(strstr(status, "op=read_overwrite") != NULL, "overwrite example");
	CHECK(strstr(status, "op=mmap") != NULL, "mmap example");
	CHECK(strstr(status, "ledger_top tgid=9") != NULL, "ledger top");
	telemetry_set_tgid_score(&t, 0, 9, 90, "dd");
	telemetry_set_ctr_score(&t, 0, 80, "abc", "web", "nginx");
	telemetry_on_freeze_denied(&t, "protected");
	telemetry_render_metrics(&t, metrics, sizeof(metrics));
	CHECK(strstr(metrics, "entropy_guard_tgid_score{tgid=\"9\",comm=\"dd\"} 90") !=
		      NULL,
	      "tgid score gauge");
	CHECK(strstr(metrics,
		     "entropy_guard_container_score{id=\"abc\",name=\"web\",image=\"nginx\"} 80") !=
		      NULL,
	      "container score gauge");
	CHECK(strstr(metrics,
		     "entropy_guard_freezes_denied_total{reason=\"protected\"} 1") !=
		      NULL,
	      "freeze denied reason");
	CHECK(strstr(metrics, "entropy_guard_uptime_seconds") != NULL, "uptime");
	CHECK(strstr(status, "series idx=0 tgid=9") != NULL, "idx 0 is oldest");
	CHECK(strstr(metrics,
		     "entropy_guard_tgid_series_entropy_max_mbit{tgid=\"9\",comm=\"dd\",idx=\"0\"} 7984") !=
		      NULL,
	      "series gauge 0");
	CHECK(strstr(metrics,
		     "entropy_guard_tgid_series_entropy_max_mbit{tgid=\"9\",comm=\"dd\",idx=\"1\"} 1200") !=
		      NULL,
	      "series gauge 1");
}

static void test_json_path_escape(void)
{
	struct telemetry t;
	char json[8192];
	char status[4096];

	telemetry_init(&t);
	telemetry_on_ledger(&t, 9, 42, 1, 1, "my file tgid=1");
	telemetry_on_ledger(&t, 9, 43, 1, 1, "odd\ninject");
	telemetry_render_json(&t, json, sizeof(json));
	telemetry_render_status(&t, status, sizeof(status));

	CHECK(strstr(json, "\"path\":\"my file tgid=1\"") != NULL,
	      "json keeps spaced path");
	CHECK(strstr(json, "\"tgid\":9") != NULL, "json tgid stays numeric");
	CHECK(strstr(json, "\"path\":\"odd\\ninject\"") != NULL,
	      "json escapes newline in path");
	CHECK(strstr(json, "odd\ninject") == NULL, "json has no raw newline in path");

	CHECK(strstr(status, "path=\"my file tgid=1\"") != NULL,
	      "status quotes spaced path");
	CHECK(strstr(status, "odd_inject") != NULL,
	      "status replaces newline in path");
	CHECK(strstr(status, "\ninject") == NULL, "newline in path does not inject a row");
}

static void test_window_interest_and_rule(void)
{
	struct telemetry t;
	struct entropy_event a, again, next, early;
	struct telem_proc *p;
	char status[8192];
	char json[16384];
	char metrics[16384];

	telemetry_init(&t);
	/* Interest before the window record stays on that window. */
	telemetry_note_interest(&t, 9, 100, 4, 1);
	telemetry_set_rule(&t, 7, "policy", "scratch-tmp", "ignore", 0);
	a = window_of(9, 1000, 2000, 0);
	a.window_ns = 1000000000ULL;
	a.samples = 1;
	a.uid = 1000;
	a.cgroup_id = 42;
	telemetry_on_window(&t, &a);
	p = telem_find(&t, 9);
	CHECK(p != NULL, "window proc");
	CHECK_EQ_U(telem_series_at(p, 0)->opens, 4);
	CHECK_EQ_U(telem_series_at(p, 0)->reads, 1);

	telemetry_note_interest(&t, 9, 1000 + 10, 2, 0);
	CHECK_EQ_U(telem_series_at(telem_find(&t, 9), 0)->opens, 6);

	again = a;
	again.entropy_max_mbit = 2100;
	telemetry_on_window(&t, &again);
	CHECK_EQ_U(t.windows, 1);
	CHECK_EQ_U(telem_series_at(telem_find(&t, 9), 0)->opens, 6);
	CHECK_EQ_U(telem_series_at(telem_find(&t, 9), 0)->entropy_max_mbit, 2100);

	early = window_of(7, 50, 10, 0);
	early.window_ns = 1000000000ULL;
	early.samples = 1;
	telemetry_on_window(&t, &early);
	p = telem_find(&t, 7);
	CHECK(p != NULL, "stashed tgid");
	CHECK(strcmp(p->match_via, "policy") == 0, "stashed via");
	CHECK(strcmp(p->match_name, "scratch-tmp") == 0, "stashed rule");
	CHECK(strcmp(p->match_action, "ignore") == 0, "stashed action");

	telemetry_set_rule(&t, 9, "policy", "documents-home", "score", 0);
	telemetry_set_allow(&t, 9, "allow-comm", "firefox", "nofreeze");
	telemetry_on_ledger(&t, 9, 99, 1, 5, "/home/rob/notes.txt");
	telemetry_on_ledger(&t, 9, 100, 1, 6, "doc.pdf");
	telemetry_set_ident(&t, 0, 9, 1, 1000, 42, "/usr/bin/dd",
			    "/usr/lib/systemd/systemd", "abc", "web", "nginx");

	telemetry_note_interest(&t, 9, 1000 + 1000000000ULL, 3, 2);
	next = window_of(9, 1000 + 1000000000ULL, 100, 0);
	next.window_ns = 1000000000ULL;
	next.samples = 1;
	next.uid = 1000;
	next.cgroup_id = 42;
	telemetry_on_window(&t, &next);
	p = telem_find(&t, 9);
	CHECK(p != NULL && p->match_via[0] == '\0', "new window clears rule");
	telemetry_set_rule(&t, 9, "policy", "documents-home", "deny", 1);
	telemetry_set_allow(&t, 9, "allow-comm", "firefox", "nofreeze");
	CHECK_EQ_U(telem_series_at(p, 0)->opens, 6);
	CHECK_EQ_U(telem_series_at(p, 1)->opens, 3);
	CHECK_EQ_U(telem_series_at(p, 1)->reads, 2);

	telemetry_render_status(&t, status, sizeof(status));
	telemetry_render_json(&t, json, sizeof(json));
	telemetry_render_metrics(&t, metrics, sizeof(metrics));

	CHECK(strstr(status, "hot tgid=9 comm=dd exe=/usr/bin/dd ppid=1 pexe=/usr/lib/systemd/systemd") !=
		      NULL,
	      "hot binary and parent");
	CHECK(strstr(status, "cgroup=42") != NULL, "host cgroup");
	CHECK(strstr(status, "container=abc") != NULL, "container label");
	CHECK(strstr(status, "name=web") != NULL, "container name");
	CHECK(strstr(status, "image=nginx") != NULL, "container image");
	CHECK(strstr(status, "match=policy:documents-home") != NULL, "policy rule");
	CHECK(strstr(status, "action=deny") != NULL, "named action");
	CHECK(strstr(status, "inert=1") != NULL, "deny stays inert");
	CHECK(strstr(status, "allow=allow-comm:firefox") != NULL, "allowlist");
	CHECK(strstr(status, "ledger tgid=9 op=open inode=99 path=notes.txt") != NULL,
	      "basename of last open");
	CHECK(strstr(status, "ledger tgid=9 op=read_overwrite inode=100 path=doc.pdf") !=
		      NULL,
	      "basename of last read");
	CHECK(strstr(status, "opens=6") != NULL, "older window opens");
	CHECK(strstr(status, "opens=3") != NULL, "newer window opens");
	CHECK(strstr(status, "reads=2") != NULL, "newer window reads");
	CHECK(strstr(status, "match=policy:scratch-tmp") != NULL, "earlier rule");

	CHECK(strstr(json, "\"exe\":\"/usr/bin/dd\"") != NULL, "json binary");
	CHECK(strstr(json, "\"pexe\":\"/usr/lib/systemd/systemd\"") != NULL,
	      "json parent binary");
	CHECK(strstr(json, "\"match\":\"policy:documents-home\"") != NULL, "json rule");
	CHECK(strstr(json, "\"allow\":\"allow-comm:firefox\"") != NULL, "json allow");
	CHECK(strstr(json, "\"path\":\"notes.txt\"") != NULL, "json basename");
	CHECK(strstr(json, "\"inert\":1") != NULL, "json inert");
	CHECK(strstr(json, "/home/rob/notes.txt") != NULL, "example keeps the path");
	CHECK(strstr(metrics, "entropy_guard_tgid_series_opens{") != NULL, "opens gauge");
	CHECK(strstr(metrics, "entropy_guard_tgid_series_reads{") != NULL, "reads gauge");
	CHECK(strstr(metrics, "tgid=\"9\"") != NULL, "gauge stays on tgid");
	CHECK(strstr(metrics, "inode=") == NULL, "inode is not a metric label");
	CHECK(strstr(metrics, "notes.txt") == NULL, "path is not a metric label");

	telemetry_set_rule(&t, 9, "policy", "bad\nrule", "score", 0);
	telemetry_render_status(&t, status, sizeof(status));
	CHECK(strstr(status, "match=policy:bad_rule") != NULL, "rule newline escaped");
	CHECK(strstr(status, "\nrule") == NULL, "rule newline is not a new row");
}

static void test_series_cap(void)
{
	struct telemetry t;
	struct telem_proc *p;
	unsigned i;

	telemetry_init(&t);
	for (i = 0; i < TELEM_SERIES + 2; i++) {
		struct entropy_event e = window_of(1, 1000 + i, (__u16)(1000 + i), 0);

		telemetry_on_window(&t, &e);
	}
	p = telem_get(&t, 1);
	CHECK(p != NULL, "proc");
	CHECK_EQ_U(p->nseries, TELEM_SERIES);
	CHECK_EQ_U(telem_series_at(p, 0)->ktime_ns, 1002); /* oldest kept */
	CHECK_EQ_U(telem_series_at(p, TELEM_SERIES - 1)->ktime_ns,
		   1000 + TELEM_SERIES + 1);
}

int main(void)
{
	test_series_and_counters();
	test_json_path_escape();
	test_window_interest_and_rule();
	test_series_cap();
	return check_finish("test_telemetry");
}
