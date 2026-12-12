import unittest

from bridge_installation_provider_evidence import github_commit_snapshot, render_live_snapshot
from bridge_installation_preflight import compare_preflight
from bridge_installation_schedule_plan import ready_batch

REPO = "owner/repo"
SHA = "a"*40
TREE = "b"*40
PREFIX = "https://api.github.com/repos/owner/repo/git/"


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.git = {"sha": SHA, "url": PREFIX+"commits/"+SHA,
                    "tree": {"sha": TREE, "url": PREFIX+"trees/"+TREE}}
        self.service = {"id": "srv-test", "repo": "https://github.com/"+REPO,
                        "branch": "main", "autoDeploy": "no",
                        "serviceDetails": {"plan": "free"}}
        self.deploy = {"id": "dep-test", "status": "live", "commit": {"id": SHA}}

    def test_git_matches_preflight(self):
        g = github_commit_snapshot(REPO, SHA, self.git)
        self.assertEqual(compare_preflight("github", g, g)["status"], "EVIDENCE_MATCH")

    def test_git_mismatched_commit(self):
        with self.assertRaises(ValueError):
            github_commit_snapshot(REPO, "c"*40, self.git)

    def test_git_mismatched_repository(self):
        with self.assertRaises(ValueError):
            github_commit_snapshot("other/repo", SHA, self.git)

    def test_git_mismatched_tree_identity(self):
        self.git["tree"]["url"] = PREFIX+"trees/"+"c"*40
        with self.assertRaises(ValueError):
            github_commit_snapshot(REPO, SHA, self.git)

    def test_render_live_matches_git_revision_but_not_config(self):
        r = render_live_snapshot("srv-test", REPO, self.service, [self.deploy])
        g = github_commit_snapshot(REPO, SHA, self.git)
        self.assertEqual(r["commit"], g["commit"])
        self.assertFalse(r["configuration_verified"])
        self.assertFalse(r["health_verified"])
        self.assertFalse(r["write_authorized"])

    def test_render_wrong_service(self):
        with self.assertRaises(ValueError):
            render_live_snapshot("srv-other", REPO, self.service, [self.deploy])

    def test_render_wrong_repo(self):
        with self.assertRaises(ValueError):
            render_live_snapshot("srv-test", "other/repo", self.service, [self.deploy])

    def test_render_zero_or_multiple_live_deploys(self):
        for d in ([], [self.deploy, self.deploy],
                  [dict(self.deploy, status="deactivated")]):
            with self.subTest(deploys=d), self.assertRaises(ValueError):
                render_live_snapshot("srv-test", REPO, self.service, d)


def node(i, deps=(), resources=None):
    return {"id": i, "depends_on": list(deps), "resources": resources or [i]}


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.nodes = [node("fetch", resources=["github:repo"]),
                      node("render-read", resources=["render:service"]),
                      node("clasp-read", resources=["clasp:project"]),
                      node("clasp-review", ["clasp-read"], ["clasp:project"]),
                      node("verify", ["fetch", "render-read", "clasp-review"])]

    def test_independent_bounded_batch(self):
        self.assertEqual(ready_batch(self.nodes), ["fetch", "render-read"])

    def test_verified_dependency_order(self):
        self.assertEqual(ready_batch(self.nodes, verified=["fetch", "render-read",
                                                          "clasp-read"]),
                         ["clasp-review"])

    def test_same_resource_not_parallel(self):
        n = [node("a", resources=["same"]), node("b", resources=["same"]),
             node("c", resources=["other"])]
        self.assertEqual(ready_batch(n), ["a", "c"])

    def test_running_resource_blocks_conflict(self):
        n = [node("a", resources=["same"]), node("b", resources=["same"])]
        self.assertEqual(ready_batch(n, running=["a"]), [])

    def test_uncertain_external_resource_hold(self):
        self.assertEqual(ready_batch(self.nodes, held_resources=["github:repo"]),
                         ["render-read", "clasp-read"])

    def test_unverified_predecessor_cannot_be_running_or_done(self):
        for kw in ({"running": ["verify"]}, {"verified": ["verify"]}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                ready_batch(self.nodes, **kw)

    def test_cycles_and_unknown_dependencies_rejected(self):
        for n in ([node("a", ["b"]), node("b", ["a"])], [node("a", ["missing"])]):
            with self.assertRaises(ValueError):
                ready_batch(n)

    def test_final_step_requires_all_verified_predecessors(self):
        self.assertEqual(ready_batch(self.nodes, verified=["fetch", "render-read",
                                 "clasp-read", "clasp-review"]), ["verify"])


if __name__ == "__main__":
    unittest.main()
