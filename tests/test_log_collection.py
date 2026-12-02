"""日志采集规则审计的自测. 运行: PYTHONPATH=. python -m unittest tests/test_log_collection.py -v"""

import unittest

from app.log_collection import AuditInputError, audit_log_collection


def _pod(volumes, containers):
    return {"metadata": {"name": "t"}, "spec": {"volumes": volumes, "containers": containers}}


def _empty_dir(*names):
    return [{"name": n, "emptyDir": {}} for n in names]


def _mount(name, path, sub_path=None):
    mount = {"name": name, "mountPath": path}
    if sub_path is not None:
        mount["subPath"] = sub_path
    return mount


def _container(name, mounts):
    return {"name": name, "image": "img", "volumeMounts": mounts}


def _audit(pod, app_logs, rules, sidecar="log-sidecar"):
    return audit_log_collection(
        pod=pod, app_logs=app_logs, rules=rules, sidecar_container_name=sidecar
    )


class AliasAndRequiredTests(unittest.TestCase):
    def test_same_volume_alias_twice_counts_twice(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app", "logs")]),
                _container(
                    "log-sidecar",
                    [_mount("logs-vol", "/collect"), _mount("logs-vol", "/alias")],
                ),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/app.log"]}],
            [
                {"name": "collect", "path": "/collect/logs/app.log"},
                {"name": "alias", "path": "/alias/logs/app.log"},
            ],
        )
        self.assertTrue(result["feasible"])
        self.assertEqual(
            [r["name"] for r in result["disabled_rules"]], ["alias"]
        )
        file_result = result["files"][0]
        self.assertEqual(file_result["volume"], "logs-vol")
        self.assertEqual(file_result["path_in_volume"], "logs/app.log")
        self.assertEqual(
            sorted(file_result["sidecar_paths"]),
            ["/alias/logs/app.log", "/collect/logs/app.log"],
        )
        self.assertEqual(file_result["kept_rule"], "collect")
        self.assertEqual(file_result["kept_path"], "/collect/logs/app.log")

    def test_required_conflict_makes_it_infeasible(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container(
                    "log-sidecar",
                    [_mount("logs-vol", "/collect"), _mount("logs-vol", "/alias")],
                ),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/app.log"]}],
            [
                {"name": "collect", "path": "/collect/app.log", "required": True},
                {"name": "alias", "path": "/alias/app.log", "required": True},
            ],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("required_rule_conflict", result["issues"])
        self.assertEqual(result["kept_rules"], [])
        detail = result["files"][0]
        self.assertEqual(detail["required_hit_count"], 2)
        self.assertEqual(len(detail["hits"]), 2)
        self.assertEqual(detail["issue"], "required_rule_conflict")

    def test_star_does_not_cross_directory(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/deep/nested/app.log"]}],
            [{"name": "shallow", "path": "/collect/*/app.log", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("uncollected", result["issues"])
        self.assertEqual(result["files"][0]["path_in_volume"], "deep/nested/app.log")
        self.assertEqual(
            result["files"][0]["sidecar_paths"], ["/collect/deep/nested/app.log"]
        )
        self.assertEqual(result["files"][0]["hits"], [])

    def test_star_matches_within_one_segment(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/deep/app.log"]}],
            [{"name": "glob", "path": "/collect/*/app.log", "required": True}],
        )
        self.assertTrue(result["feasible"])
        self.assertEqual(result["files"][0]["kept_path"], "/collect/deep/app.log")

    def test_same_log_via_two_volumes_is_two_files(self):
        pod = _pod(
            _empty_dir("v1", "v2"),
            [
                _container(
                    "app",
                    [
                        _mount("v1", "/var/log/a"),
                        _mount("v2", "/var/log/b"),
                    ],
                ),
                _container(
                    "log-sidecar",
                    [_mount("v1", "/collect/a"), _mount("v2", "/collect/b")],
                ),
            ],
        )
        result = _audit(
            pod,
            [
                {
                    "container": "app",
                    "paths": ["/var/log/a/app.log", "/var/log/b/app.log"],
                }
            ],
            [{"name": "sweep", "path": "/collect/*/app.log", "required": True}],
        )
        self.assertTrue(result["feasible"])
        self.assertEqual(len(result["files"]), 2)
        self.assertNotEqual(result["files"][0]["file_id"], result["files"][1]["file_id"])

    def test_deepest_mount_wins_and_nonempty_dir_does_not_fall_back(self):
        pod = _pod(
            [
                {"name": "logs-vol", "emptyDir": {}},
                {"name": "cache-vol", "emptyDir": {}},
                {"name": "secret", "secret": {"secretName": "x"}},
            ],
            [
                _container(
                    "app",
                    [
                        _mount("logs-vol", "/var/log"),
                        _mount("cache-vol", "/var/log/nested"),
                    ],
                ),
                _container(
                    "log-sidecar",
                    [_mount("logs-vol", "/collect"), _mount("cache-vol", "/cache")],
                ),
            ],
        )
        result = _audit(
            pod,
            [
                {
                    "container": "app",
                    "paths": ["/var/log/app.log", "/var/log/nested/x.log"],
                }
            ],
            [
                {"name": "a", "path": "/collect/app.log", "required": True},
                {"name": "b", "path": "/cache/x.log", "required": True},
            ],
        )
        self.assertTrue(result["feasible"])
        ids = [f["file_id"] for f in result["files"]]
        self.assertEqual(ids, ["cache-vol:x.log", "logs-vol:app.log"])

    def test_deepest_mount_shadowing_sidecar_path(self):
        pod = _pod(
            _empty_dir("logs-vol", "cache-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container(
                    "log-sidecar",
                    [
                        _mount("logs-vol", "/collect"),
                        _mount("cache-vol", "/collect/shadow"),
                    ],
                ),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/shadow/app.log"]}],
            [
                {"name": "sweep", "path": "/collect/*/app.log", "required": True},
            ],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("not_visible_to_sidecar", result["issues"])
        self.assertIn("遮蔽", result["files"][0]["detail"])

    def test_subpath_mismatch_hides_file(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app", "logs/a")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect", "logs/b")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/x.log"]}],
            [{"name": "r", "path": "/collect/x.log", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("not_visible_to_sidecar", result["issues"])
        detail = result["files"][0]
        self.assertEqual(detail["path_in_volume"], "logs/a/x.log")

    def test_sidecar_subpath_translation(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app", "logs/a")]),
                _container(
                    "log-sidecar",
                    [_mount("logs-vol", "/collect", "logs")],
                ),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/x.log"]}],
            [{"name": "r", "path": "/collect/a/x.log", "required": True}],
        )
        self.assertTrue(result["feasible"])
        self.assertEqual(result["files"][0]["kept_path"], "/collect/a/x.log")

    def test_uncollected_when_no_rule_matches(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/app.log"]}],
            [{"name": "other", "path": "/collect/other.log", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("uncollected", result["issues"])
        self.assertEqual(result["files"][0]["hits"], [])

    def test_mount_root_without_subpath_is_error(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app"]}],
            [{"name": "r", "path": "/collect/*", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("mount_root", result["issues"])

    def test_duplicate_source_paths_deduplicated(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/x.log", "/var/log/app/x.log"]}],
            [{"name": "r", "path": "/collect/x.log", "required": True}],
        )
        self.assertEqual(len(result["files"]), 1)
        self.assertEqual(len(result["files"][0]["sources"]), 1)

    def test_nonempty_dir_volume_rejected(self):
        pod = _pod(
            [{"name": "cfg", "configMap": {"name": "cm"}}],
            [
                _container("app", [_mount("cfg", "/var/log/app")]),
                _container("log-sidecar", [_mount("cfg", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/x.log"]}],
            [{"name": "r", "path": "/collect/x.log", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("not_empty_dir_mount", result["issues"])

    def test_least_kept_set_chosen(self):
        pod = _pod(
            _empty_dir("v"),
            [
                _container("app", [_mount("v", "/logs")]),
                _container("log-sidecar", [_mount("v", "/c")]),
            ],
        )
        rules = [
            {"name": "a", "path": "/c/a.log", "required": True},
            {"name": "b", "path": "/c/b.log", "required": False},
            {"name": "all", "path": "/c/*.log", "required": False},
            {"name": "unused", "path": "/c/nope/*.log", "required": False},
        ]
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/logs/a.log"]}],
            rules,
        )
        self.assertTrue(result["feasible"])
        disabled = [r["name"] for r in result["disabled_rules"]]
        self.assertEqual(disabled, ["b", "all", "unused"])
        self.assertTrue(any("unused" in w for w in result["warnings"]))

    def test_one_required_rule_matching_two_sidecar_paths_conflicts(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("app", [_mount("logs-vol", "/var/log/app")]),
                _container(
                    "log-sidecar",
                    [_mount("logs-vol", "/collect"), _mount("logs-vol", "/alias")],
                ),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/app/sub/app.log"]}],
            [{"name": "sweep", "path": "/*/sub/app.log", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("required_rule_conflict", result["issues"])
        self.assertEqual(result["files"][0]["required_hit_count"], 2)

    def test_required_rule_without_matches_is_kept_with_warning(self):
        pod = _pod(
            _empty_dir("v"),
            [
                _container("app", [_mount("v", "/logs")]),
                _container("log-sidecar", [_mount("v", "/c")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/logs/a.log"]}],
            [
                {"name": "a", "path": "/c/a.log", "required": True},
                {"name": "orphan", "path": "/c/orphan/*.log", "required": True},
            ],
        )
        self.assertTrue(result["feasible"])
        self.assertEqual(
            [r["name"] for r in result["kept_rules"]], ["a", "orphan"]
        )
        self.assertTrue(any("orphan" in w and "未命中" in w for w in result["warnings"]))

    def test_no_exact_assignment_when_every_rule_matches_every_file(self):
        pod = _pod(
            _empty_dir("v"),
            [
                _container("app", [_mount("v", "/logs")]),
                _container("log-sidecar", [_mount("v", "/c")]),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/logs/a.log"]}],
            [
                {"name": "all1", "path": "/c/*.log", "required": True},
                {"name": "all2", "path": "/c/*.log", "required": True},
            ],
        )
        self.assertFalse(result["feasible"])
        self.assertEqual(result["issues"], ["required_rule_conflict"])
        self.assertEqual(result["files"][0]["required_hit_count"], 2)

        result = _audit(
            pod,
            [{"container": "app", "paths": ["/logs/a.log"]}],
            [
                {"name": "all1", "path": "/c/*.log", "required": True},
            ],
        )
        self.assertTrue(result["feasible"])

    def test_two_app_containers_same_volume_path_are_one_file(self):
        pod = _pod(
            _empty_dir("logs-vol"),
            [
                _container("api", [_mount("logs-vol", "/var/log/api", "shared")]),
                _container("worker", [_mount("logs-vol", "/var/log/w", "shared")]),
                _container("log-sidecar", [_mount("logs-vol", "/collect")]),
            ],
        )
        result = _audit(
            pod,
            [
                {"container": "api", "paths": ["/var/log/api/svc.log"]},
                {"container": "worker", "paths": ["/var/log/w/svc.log"]},
            ],
            [{"name": "r", "path": "/collect/shared/svc.log", "required": True}],
        )
        self.assertTrue(result["feasible"])
        self.assertEqual(len(result["files"]), 1)
        self.assertEqual(
            {s["container"] for s in result["files"][0]["sources"]}, {"api", "worker"}
        )

    def test_deepest_non_empty_dir_mount_blocks_shallower_empty_dir(self):
        pod = _pod(
            [
                {"name": "logs", "emptyDir": {}},
                {"name": "cfg", "configMap": {"name": "cm"}},
            ],
            [
                _container(
                    "app",
                    [_mount("logs", "/var/log"), _mount("cfg", "/var/log/cfg")],
                ),
                _container(
                    "log-sidecar",
                    [_mount("logs", "/collect"), _mount("cfg", "/cfg")],
                ),
            ],
        )
        result = _audit(
            pod,
            [{"container": "app", "paths": ["/var/log/cfg/app.log"]}],
            [{"name": "r", "path": "/cfg/app.log", "required": True}],
        )
        self.assertFalse(result["feasible"])
        self.assertIn("not_empty_dir_mount", result["issues"])

    def test_invalid_rule_inputs(self):
        pod = _pod(
            _empty_dir("v"),
            [
                _container("app", [_mount("v", "/logs")]),
                _container("log-sidecar", [_mount("v", "/c")]),
            ],
        )
        app_logs = [{"container": "app", "paths": ["/logs/a.log"]}]
        with self.assertRaises(AuditInputError):
            _audit(pod, app_logs, [{"name": "r", "path": "c/a.log"}])
        with self.assertRaises(AuditInputError):
            _audit(
                pod, app_logs,
                [{"name": "r", "path": "/c/a.log"}, {"name": "r", "path": "/c/a.log"}],
            )
        with self.assertRaises(AuditInputError):
            _audit(pod, [{"container": "missing", "paths": ["/logs/a.log"]}],
                   [{"name": "r", "path": "/c/a.log"}])
        with self.assertRaises(AuditInputError):
            _audit(pod, app_logs, [{"name": "r", "path": "/c/../c/a.log"}])

    def test_rule_limit(self):
        pod = _pod(
            _empty_dir("v"),
            [
                _container("app", [_mount("v", "/logs")]),
                _container("log-sidecar", [_mount("v", "/c")]),
            ],
        )
        with self.assertRaises(AuditInputError):
            _audit(
                pod,
                [{"container": "app", "paths": ["/logs/a.log"]}],
                [{"name": f"r{i}", "path": f"/c/r{i}.log"} for i in range(17)],
            )

    def test_sidecar_missing_is_input_error(self):
        pod = _pod(
            _empty_dir("v"),
            [_container("app", [_mount("v", "/logs")])],
        )
        with self.assertRaises(AuditInputError):
            _audit(
                pod, [{"container": "app", "paths": ["/logs/a.log"]}],
                [{"name": "r", "path": "/c/a.log"}],
            )


if __name__ == "__main__":
    unittest.main()
