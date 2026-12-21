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
			    NULL);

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
	test_series_cap();
	return check_finish("test_telemetry");
}
