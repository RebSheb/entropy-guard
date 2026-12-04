/* SPDX-License-Identifier: Dual BSD/GPL
 *
 * cgroup path parsing, container metadata, and uid_map. No containers.
 */

#include <string.h>

#include "cgroup_path.h"
#include "container.h"
#include "uidns.h"
#include "check.h"

static const char hex64[] =
	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static void test_parse_and_freeze(void)
{
	struct eg_cg_info info;
	char rootless[512];
	char docker[256];

	snprintf(rootless, sizeof(rootless),
		 "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-%s.scope",
		 hex64);
	CHECK_EQ_U(eg_cgroup_parse(rootless, &info), 0);
	CHECK(strcmp(info.runtime, "podman") == 0, "rootless runtime");
	CHECK(strcmp(info.id, hex64) == 0, "rootless id");
	CHECK(!eg_cgroup_freeze_refused(info.path), "libpod scope may be frozen");
	{
		unsigned uid = 0;

		CHECK_EQ_U(eg_cgroup_host_uid(info.path, &uid), 0);
		CHECK_EQ_U(uid, 1000);
	}

	snprintf(docker, sizeof(docker), "/system.slice/docker-%s.scope", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "docker") == 0, "docker runtime");
	CHECK(!eg_cgroup_freeze_refused(docker), "docker scope may be frozen");

	snprintf(docker, sizeof(docker),
		 "/system.slice/cri-containerd-%s.scope", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "cri-containerd");

	snprintf(docker, sizeof(docker), "/system.slice/containerd-%s.scope", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "containerd");

	CHECK(eg_cgroup_freeze_refused("/"), "root refused");
	CHECK(eg_cgroup_freeze_refused("/user.slice/user-1000.slice/user@1000.service"),
	      "user service refused");
	CHECK(eg_cgroup_freeze_refused("/user.slice/user-1000.slice/session-1.scope"),
	      "session refused");
	CHECK(eg_cgroup_freeze_refused("/system.slice"), "system.slice refused");
	CHECK(eg_cgroup_freeze_refused("/init.scope"), "init.scope refused");
	CHECK(eg_cgroup_freeze_refused("/user.slice"), "user.slice refused");
	CHECK(eg_cgroup_freeze_refused("/user.slice/user-1000.slice"),
	      "user-UID.slice refused");

	snprintf(docker, sizeof(docker), "/docker/%s", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "docker") == 0, "cgroupfs docker");
	CHECK(strcmp(info.id, hex64) == 0, "cgroupfs docker id");
	CHECK(!eg_cgroup_freeze_refused(docker), "cgroupfs docker may be frozen");

	snprintf(docker, sizeof(docker), "/kubepods/burstable/poduid/%s", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "kubepods leaf");
	CHECK(strcmp(info.id, hex64) == 0, "kubepods id");

	/* Nested child under the container scope (podman default on cgroup v2). */
	snprintf(rootless, sizeof(rootless),
		 "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-%s.scope/container",
		 hex64);
	CHECK_EQ_U(eg_cgroup_parse(rootless, &info), 0);
	CHECK(strcmp(info.runtime, "podman") == 0, "nested libpod runtime");
	CHECK(strcmp(info.id, hex64) == 0, "nested libpod id");
	CHECK(strstr(info.path, "libpod-") != NULL, "nested path keeps libpod scope");
	CHECK(strstr(info.path, "/container") == NULL,
	      "freeze target is the scope, not the container child");
	CHECK(!eg_cgroup_freeze_refused(info.path), "nested libpod may be frozen");

	snprintf(docker, sizeof(docker),
		 "/system.slice/docker-%s.scope/container", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "docker") == 0, "nested docker runtime");
	CHECK(strcmp(info.id, hex64) == 0, "nested docker id");
	CHECK(strstr(info.path, "/container") == NULL, "nested docker scope");

	snprintf(docker, sizeof(docker),
		 "/system.slice/cri-containerd-%s.scope/container", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "nested cri-containerd");
	CHECK(strstr(info.path, "cri-containerd-") != NULL, "cri-containerd scope");

	snprintf(docker, sizeof(docker),
		 "/system.slice/containerd-%s.scope", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "containerd leaf still matches");

	snprintf(docker, sizeof(docker), "/system.slice/crio-%s.scope/container",
		 hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "crio") == 0, "nested crio");
	CHECK(strcmp(info.id, hex64) == 0, "nested crio id");

	/* k8s: pod slice, then container scope, then a payload child. */
	snprintf(docker, sizeof(docker),
		 "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod%s.slice/cri-containerd-%s.scope/container",
		 "0123456789abcdef0123456789abcdef", hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "k8s nested runtime");
	CHECK(strcmp(info.id, hex64) == 0, "k8s nested container id not pod id");
	CHECK(strstr(info.path, "cri-containerd-") != NULL, "k8s freeze target is scope");
	CHECK(strstr(info.path, "/container") == NULL, "k8s payload child stripped");

	snprintf(docker, sizeof(docker), "/kubepods/burstable/poduid/%s/inner",
		 hex64);
	CHECK_EQ_U(eg_cgroup_parse(docker, &info), 0);
	CHECK(strcmp(info.runtime, "containerd") == 0, "cgroupfs nested kubepods");
	CHECK(strcmp(info.id, hex64) == 0, "cgroupfs nested id");
}

static void test_meta_and_allow(void)
{
	struct eg_container c;
	struct eg_ctr_allow rules[4];
	int n = 0;

	memset(&c, 0, sizeof(c));
	eg_meta_from_json(&c, "{\"Name\":\"/pg\",\"Image\":\"docker.io/library/postgres:16\"}");
	CHECK(strcmp(c.name, "pg") == 0, "leading slash stripped");
	CHECK(strcmp(c.image, "docker.io/library/postgres:16") == 0, "image");
	CHECK(eg_image_has_name(c.image, "postgres"), "postgres image");
	CHECK(!eg_image_has_name(c.image, "notpostgres"), "not a prefix of another name");

	memset(&c, 0, sizeof(c));
	eg_meta_from_json(&c,
			  "{\"io.kubernetes.cri.container-name\":\"web\",\"io.kubernetes.cri.image-name\":\"nginx:alpine\"}");
	CHECK(strcmp(c.name, "web") == 0, "cri name");
	CHECK(strcmp(c.image, "nginx:alpine") == 0, "cri image");

	CHECK_EQ_U(eg_ctr_allow_add(rules, &n, 4, "image=postgres:16:nofreeze"), 0);
	CHECK(eg_ctr_allow_add(rules, &n, 4, "name=web:ignore") != 0,
	      "name ignore is rejected");
	CHECK(eg_ctr_allow_add(rules, &n, 4, "image=postgres:ignore") != 0,
	      "image ignore is rejected");
	CHECK_EQ_U(eg_ctr_allow_add(rules, &n, 4, "name=web:nofreeze"), 0);
	memset(&c, 0, sizeof(c));
	snprintf(c.image, sizeof(c.image), "docker.io/library/postgres:16");
	CHECK_EQ_U(eg_ctr_allow_kind(rules, n, &c), EG_PROC_NOFREEZE);
	snprintf(c.name, sizeof(c.name), "web");
	CHECK_EQ_U(eg_ctr_allow_kind(rules, n, &c), EG_PROC_NOFREEZE);

	CHECK_EQ_U(eg_ctr_allow_add(rules, &n, 4, "id=0123456789ab:ignore"), 0);
	memset(&c, 0, sizeof(c));
	snprintf(c.id, sizeof(c.id), "%s", hex64);
	CHECK_EQ_U(eg_ctr_allow_kind(rules, n, &c), EG_PROC_TRACK);
	snprintf(c.id, sizeof(c.id), "0123456789ab");
	CHECK_EQ_U(eg_ctr_allow_kind(rules, n, &c), EG_PROC_IGNORE);
}

static void test_uid_map(void)
{
	unsigned ns = 1;
	int in_ns = 1;

	CHECK_EQ_U(eg_uid_map_resolve("0 0 4294967295\n", 1000, &ns, &in_ns), 0);
	CHECK_EQ_U(ns, 1000);
	CHECK_EQ_U(in_ns, 0);

	CHECK_EQ_U(eg_uid_map_resolve("0 1000 1\n1 100000 65536\n", 1000, &ns, &in_ns),
		   0);
	CHECK_EQ_U(ns, 0);
	CHECK_EQ_U(in_ns, 1);
	/* ns uid 1 starts at host 100000, so host 100069 is namespace uid 70. */
	CHECK_EQ_U(eg_uid_map_resolve("0 1000 1\n1 100000 65536\n", 100069, &ns, &in_ns),
		   0);
	CHECK_EQ_U(ns, 70);
	CHECK_EQ_U(in_ns, 1);
}

int main(void)
{
	test_parse_and_freeze();
	test_meta_and_allow();
	test_uid_map();
	return check_finish("test_cgroup");
}
