/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * Behaviour-score arithmetic. No probe attach.
 */

#include <string.h>

#include "agg.h"
#include "score.h"
#include "check.h"

static struct entropy_event fake_window(__u32 tgid, __u32 writes, __u32 inodes,
					__u32 samples, __u16 max_mbit,
					__u16 mean_mbit, __u8 escalated)
{
	struct entropy_event e;

	memset(&e, 0, sizeof(e));
	e.tgid = tgid;
	e.writes = writes;
	e.unique_inodes = inodes;
	e.samples = samples;
	e.entropy_max_mbit = max_mbit;
	e.entropy_mean_mbit = mean_mbit;
	e.escalated = escalated;
	memcpy(e.comm, "dd", 3);
	return e;
}

static struct lsm_event fake_lsm(__u16 op, const char *n1, const char *n2)
{
	struct lsm_event e;

	memset(&e, 0, sizeof(e));
	e.op = op;
	e.tgid = 42;
	if (n1)
		strncpy(e.name, n1, LSM_NAME_LEN - 1);
	if (n2)
		strncpy(e.name2, n2, LSM_NAME_LEN - 1);
	return e;
}

static void test_ext_changed(void)
{
	CHECK(score_ext_changed("notes.docx", "notes.docx.locked"),
	      "extra suffix should count as extension change");
	CHECK(score_ext_changed("photo.jpg", "photo.enc"),
	      "jpg -> enc");
	CHECK(!score_ext_changed("photo.jpg", "renamed.jpg"),
	      "same extension is not a change");
	CHECK(!score_ext_changed("photo.jpg", ""), "empty new name");
	CHECK_EQ_U(strcmp(score_ext("a.b.c"), "c"), 0);
}

static void test_zero_window(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct entropy_event e = fake_window(1, 2, 1, 2, 0, 0, 0);
	__u32 sigs = 0xffffffff;
	__u32 pts = score_from_window(&e, &cfg, &sigs);

	CHECK_EQ_U(pts, 0);
	CHECK_EQ_U(sigs, 0);
}

static void test_high_entropy_window(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct entropy_event e = fake_window(1, 16, 8, 8, 7984, 7200, 1);
	__u32 sigs = 0;
	__u32 pts = score_from_window(&e, &cfg, &sigs);

	CHECK(pts >= cfg.w_entropy + cfg.w_write_rate + cfg.w_inode_rate,
	      "hot urandom-like window should add entropy+rate weights");
	CHECK(sigs & SCORE_SIG_ENTROPY_MAX, "max");
	CHECK(sigs & SCORE_SIG_ENTROPY_MEAN, "mean");
	CHECK(sigs & SCORE_SIG_WRITE_RATE, "writes");
	CHECK(sigs & SCORE_SIG_INODE_RATE, "inodes");
	CHECK(sigs & SCORE_SIG_ESCALATED, "escalated");
}

static void test_max_only(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct entropy_event e = fake_window(1, 1, 1, 1, 7500, 1000, 0);
	__u32 sigs = 0;
	__u32 pts = score_from_window(&e, &cfg, &sigs);

	CHECK_EQ_U(pts, cfg.w_entropy_max_only);
	CHECK(sigs & SCORE_SIG_ENTROPY_MAX, "max only");
	CHECK(!(sigs & SCORE_SIG_ENTROPY_MEAN), "mean not hot");
}

static void test_lsm_signals(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct tgid_score prior;
	struct lsm_event rw, rn, rn_ext, un, unhot;
	__u32 sigs = 0;

	memset(&prior, 0, sizeof(prior));
	rw = fake_lsm(LSM_OP_FILE_PERMISSION, NULL, NULL);
	CHECK_EQ_U(score_from_lsm(&rw, &prior, &cfg, &sigs), 0);
	prior.entropy_seen = 1;
	CHECK_EQ_U(score_from_lsm(&rw, &prior, &cfg, &sigs), cfg.w_rewrite);
	CHECK_EQ_U(sigs, SCORE_SIG_REWRITE);

	rn = fake_lsm(LSM_OP_INODE_RENAME, "a.txt", "b.txt");
	CHECK_EQ_U(score_from_lsm(&rn, &prior, &cfg, &sigs), cfg.w_rename);
	CHECK_EQ_U(sigs, SCORE_SIG_RENAME);

	rn_ext = fake_lsm(LSM_OP_INODE_RENAME, "a.txt", "a.txt.enc");
	CHECK_EQ_U(score_from_lsm(&rn_ext, &prior, &cfg, &sigs),
		   cfg.w_rename_ext);
	CHECK_EQ_U(sigs, SCORE_SIG_RENAME_EXT);

	un = fake_lsm(LSM_OP_INODE_UNLINK, "a.txt", NULL);
	CHECK_EQ_U(score_from_lsm(&un, &prior, &cfg, &sigs), cfg.w_unlink);
	CHECK_EQ_U(sigs, SCORE_SIG_UNLINK);

	prior.hot_ttl = 2;
	unhot = fake_lsm(LSM_OP_INODE_UNLINK, "a.txt", NULL);
	CHECK_EQ_U(score_from_lsm(&unhot, &prior, &cfg, &sigs),
		   cfg.w_unlink_hot);
	CHECK_EQ_U(sigs, SCORE_SIG_UNLINK_HOT);

	prior.hot_ttl = 0;
	memcpy(rn_ext.comm, "postgres", 9);
	CHECK_EQ_U(score_from_lsm(&rn_ext, &prior, &cfg, &sigs),
		   cfg.w_rename_ext);
	CHECK_EQ_U(sigs, SCORE_SIG_RENAME_EXT);
	memcpy(un.comm, "postgres", 9);
	CHECK_EQ_U(score_from_lsm(&un, &prior, &cfg, &sigs), cfg.w_unlink);

	{
		struct lsm_event open, rwo, mm;
		struct tgid_score cold;

		memset(&cold, 0, sizeof(cold));
		open = fake_lsm(LSM_OP_FILE_OPEN, "a.txt", NULL);
		rwo = fake_lsm(LSM_OP_READ_OVERWRITE, "a.txt", NULL);
		mm = fake_lsm(LSM_OP_MMAP_FILE, "a.txt", NULL);
		CHECK_EQ_U(score_from_lsm(&open, &prior, &cfg, &sigs), 0);
		CHECK_EQ_U(score_from_lsm(&rwo, &cold, &cfg, &sigs), 0);
		CHECK_EQ_U(score_from_lsm(&mm, &cold, &cfg, &sigs), 0);
		CHECK_EQ_U(score_from_lsm(&rwo, &prior, &cfg, &sigs),
			   cfg.w_read_overwrite);
		CHECK_EQ_U(sigs, SCORE_SIG_READ_OVERWRITE);
		CHECK_EQ_U(score_from_lsm(&mm, &prior, &cfg, &sigs), cfg.w_mmap);
		CHECK_EQ_U(sigs, SCORE_SIG_MMAP);
	}
}

static void test_rolling_and_thresholds(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct score_table tab;
	struct tgid_score *s;
	struct entropy_event hot = fake_window(99, 20, 10, 10, 7900, 7000, 1);
	__u32 sigs = 0;
	__u32 pts;

	score_table_init(&tab);
	s = score_get(&tab, 99);
	CHECK(s != NULL, "slot");
	pts = score_from_window(&hot, &cfg, &sigs);
	score_add(s, &cfg, pts, sigs, 1000, 0, "dd");
	CHECK(s->score >= cfg.warn, "one hot window reaches warn");
	CHECK_EQ_U(score_level_for(s, &cfg), SCORE_LEVEL_WARN);

	score_add(s, &cfg, pts, sigs, 1000, 0, "dd");
	CHECK(s->score >= cfg.action, "two hot windows reach action");
	CHECK_EQ_U(score_level_for(s, &cfg), SCORE_LEVEL_ACTION);

	s->last_ns = 1;
	score_decay(s, &cfg, 1 + 4 * SCORE_NS_PER_DECAY);
	CHECK(s->score < 2 * pts, "decay reduces score");

	/* An older timestamp must not rewind the decay clock. */
	s->last_ns = 9000;
	score_add(s, &cfg, 1, 0, 1000, 0, "dd");
	CHECK_EQ_U(s->last_ns, 9000);
}

static void test_window_replace(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct score_table tab;
	struct tgid_score *s;
	struct entropy_event hot = fake_window(99, 20, 10, 10, 7900, 7000, 1);
	__u32 sigs = 0;
	__u32 pts, once;

	score_table_init(&tab);
	s = score_get(&tab, 99);
	pts = score_from_window(&hot, &cfg, &sigs);
	score_apply_window(s, &cfg, pts, sigs, 1000, 0, "dd");
	once = s->score;
	score_apply_window(s, &cfg, pts + 5, sigs, 1000, 0, "dd");
	CHECK_EQ_U(s->score, pts + 5);
	CHECK_EQ_U(s->score, once + 5);
	CHECK_EQ_U(s->window_ktime, 1000);
	score_apply_window(s, &cfg, pts, sigs, 2000, 0, "dd");
	CHECK(s->score > pts + 5, "a later window adds");
	score_forget(&tab, 99);
	CHECK(score_lookup(&tab, 99) == NULL, "forget clears the slot");
}

static void test_canary_always_action(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct score_table tab;
	struct tgid_score *s;

	score_table_init(&tab);
	s = score_get(&tab, 7);
	score_add(s, &cfg, cfg.w_canary, SCORE_SIG_CANARY, 50, 0, "evil");
	CHECK_EQ_U(score_level_for(s, &cfg), SCORE_LEVEL_ACTION);
}

static void test_metadata_needs_entropy(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct score_table tab;
	struct tgid_score *s;
	struct lsm_event un;
	int i;

	score_table_init(&tab);
	s = score_get(&tab, 3);
	un = fake_lsm(LSM_OP_INODE_UNLINK, "a.txt", NULL);
	for (i = 0; i < 12; i++)
		CHECK_EQ_U(score_from_lsm(&un, s, &cfg, NULL), 0);
	CHECK_EQ_U(s->score, 0);
	CHECK(score_level_for(s, &cfg) != SCORE_LEVEL_ACTION,
	      "unlink alone is not action");
	s->score = 96;
	CHECK_EQ_U(score_level_for(s, &cfg), SCORE_LEVEL_WARN);
	s->entropy_seen = 1;
	CHECK_EQ_U(score_level_for(s, &cfg), SCORE_LEVEL_ACTION);
}

static void test_magic_weight(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct entropy_event one = fake_window(1, 1, 1, 1, 1000, 1000, 0);
	struct entropy_event many = one;
	__u32 sigs = 0;

	one.magic_flips = 1;
	one.magic_from = 2;
	one.magic_to = 1;
	CHECK_EQ_U(score_from_window(&one, &cfg, &sigs), cfg.w_magic);
	CHECK(sigs & SCORE_SIG_MAGIC, "magic signal");
	CHECK(cfg.w_magic < cfg.warn, "one flip stays under warn");

	many.magic_flips = 5;
	CHECK_EQ_U(score_from_window(&many, &cfg, &sigs), cfg.w_magic * 3);
	CHECK(cfg.w_magic * 3 < cfg.action, "three flips stay under action alone");
}

static void test_write_rate_dampened(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct score_table tab;
	struct tgid_score *s;
	struct entropy_event cold = fake_window(1, 32, 8, 1, 100, 100, 0);
	__u32 sigs = 0;
	__u32 pts;
	int i;

	pts = score_from_window(&cold, &cfg, &sigs);
	CHECK(sigs & SCORE_SIG_WRITE_RATE, "write_rate still flagged");
	CHECK_EQ_U(pts, cfg.w_write_rate / 4 + cfg.w_inode_rate / 4);
	CHECK(pts < cfg.warn, "rate-only window stays under warn");

	score_table_init(&tab);
	s = score_get(&tab, 1);
	for (i = 0; i < 20; i++)
		score_apply_window(s, &cfg, pts, sigs, 1000 + (__u64)i, 0, "pool-2");
	CHECK(s->score >= cfg.warn, "sustained rate-only can warn");
	CHECK_EQ_U(score_level_for(s, &cfg), SCORE_LEVEL_WARN);
	CHECK(score_level_for(s, &cfg) != SCORE_LEVEL_ACTION,
	      "action still needs entropy or a canary");
}

static void test_agg_fork_per_file(void)
{
	struct score_cfg cfg = score_cfg_default();
	struct score_table tab;
	struct agg_table aggs;
	unsigned i;
	int tgid_warns = 0;
	struct agg_score *c, *p;
	char members[AGG_MEMBERS_FMT];

	score_table_init(&tab);
	agg_table_init(&aggs);
	for (i = 0; i < 8; i++) {
		struct tgid_score *s = score_get(&tab, 200 + i);
		struct entropy_event e = fake_window(200 + i, 2, 1, 1, 7200, 7000, 0);
		__u32 sigs = 0;
		__u32 pts = score_from_window(&e, &cfg, &sigs);

		score_apply_window(s, &cfg, pts, sigs, 5000, 0, "dd");
		s->cgroup_id = 99;
		s->ppid = 7;
		if (score_level_for(s, &cfg) >= SCORE_LEVEL_WARN)
			tgid_warns++;
		c = agg_get(&aggs, AGG_KIND_CONTAINER, 99);
		agg_add(c, &cfg, pts, sigs, 5000, s->tgid);
		p = agg_get(&aggs, AGG_KIND_PARENT, 7);
		agg_add(p, &cfg, pts, sigs, 5000, s->tgid);
	}
	CHECK_EQ_U(tgid_warns, 0);
	c = agg_lookup(&aggs, AGG_KIND_CONTAINER, 99);
	p = agg_lookup(&aggs, AGG_KIND_PARENT, 7);
	CHECK(c != NULL && p != NULL, "aggs exist");
	CHECK(c->score >= cfg.action, "container agg reaches action");
	CHECK(p->score >= cfg.action, "parent agg reaches action");
	CHECK_EQ_U(agg_level_for(c, &cfg), SCORE_LEVEL_ACTION);
	CHECK_EQ_U(c->n_members, 8);
	agg_members_format(c, members, sizeof(members));
	CHECK(strstr(members, "200") != NULL, "members name tgids");
	CHECK(strstr(members, "207") != NULL, "last member tgid");
}

static void test_sigs_format(void)
{
	char buf[64];

	score_sigs_format(SCORE_SIG_CANARY | SCORE_SIG_ENTROPY_MAX, buf,
			  sizeof(buf));
	CHECK(strstr(buf, "canary") != NULL, "canary in list");
	CHECK(strstr(buf, "entropy_max") != NULL, "entropy_max in list");
}

int main(void)
{
	test_ext_changed();
	test_zero_window();
	test_high_entropy_window();
	test_max_only();
	test_lsm_signals();
	test_rolling_and_thresholds();
	test_window_replace();
	test_canary_always_action();
	test_metadata_needs_entropy();
	test_magic_weight();
	test_write_rate_dampened();
	test_agg_fork_per_file();
	test_sigs_format();
	return check_finish("test_score");
}
