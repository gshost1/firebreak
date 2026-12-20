"""Tests for ``python3 -m firebreak.patch --second-pass``.

Verification, edits.propose and the Claude reviewer (firebreak.patch_review) are fakes
(tests.test_patch.Env plus a mocked reviewer module). Nothing selected is executed and
no external calls are made.
"""

import json
import sys
import types
import unittest
from unittest import mock

from firebreak import patch
try:                                    # discover -s tests puts tests/ on sys.path
    from test_patch import FIXED, SRC, TEST, Env
except ImportError:  # pragma: no cover - run as tests.test_second_pass
    from tests.test_patch import FIXED, SRC, TEST, Env

HALF = "def add(a, b):\n    return a * b\n"
V2 = "def add(a, b):\n    return b - a\n"
V3 = "def add(a, b):\n    return abs(a - b)\n"
V4 = "def add(a, b):\n    return a + b + 0\n"
REPAIR = {"verdict": "repair", "feedback": "still wrong"}
APPROVE = {"verdict": "approve", "feedback": "ok"}
EDGE = "from app import add\n\ndef test_zero():\n    assert add(0, 0) == 0\n"


class SPEnv(Env):
    def __init__(self, case):
        super().__init__(case)
        (self.root / "tests" / "test_edge.py").write_text(EDGE)
        self.reviews = []          # calls received
        self.verdicts = [{"verdict": "approve", "feedback": "looks right"}]
        rev = types.ModuleType("firebreak.patch_review")

        def review_candidate(finding, sources, changes, failures):
            self.reviews.append((dict(finding), dict(sources), dict(changes), list(failures)))
            v = self.verdicts[len(self.reviews) - 1]
            if isinstance(v, BaseException):
                raise v
            return v

        rev.review_candidate = review_candidate
        p = mock.patch.dict(sys.modules, {"firebreak.patch_review": rev})
        p.start()
        case.addCleanup(p.stop)
        self.proposals = [{"app.py": FIXED}]   # successive propose() results

    def install(self):
        queue = list(self.proposals)
        mod = sys.modules["firebreak.edits"]
        orig = mod.propose

        def propose(finding, sources, *, meta=None):
            self.proposal = queue.pop(0)
            return orig(finding, sources, meta=meta)
        mod.propose = propose

    def run(self, *extra, **kw):
        self.install()
        return self.main(self.argv("--second-pass", *extra, **kw))


def ids(*statuses):
    return {f"t::test_{i}": s for i, s in enumerate(statuses)}


class SecondPassTests(unittest.TestCase):
    def test_first_candidate_passes_and_is_approved(self):
        env = SPEnv(self)
        code, out, err = env.run()
        self.assertEqual(code, 0, err)
        self.assertIn("Claude", err)
        self.assertIn("Test file contents are never sent", err)
        self.assertEqual(len(env.calls["propose"]), 1)
        self.assertEqual(len(env.reviews), 1)
        finding, sources, changes, failures = env.reviews[0]
        self.assertEqual((sources, changes, failures), ({"app.py": SRC}, {"app.py": FIXED}, []))
        proof = env.proof()
        self.assertEqual((proof["status"], proof["mode"]), ("verified", "second-pass"))
        self.assertEqual(len(proof["second_pass"]["attempts"]), 1)
        self.assertEqual(proof["second_pass"]["attempts"][0]["review"]["verdict"], "approve")
        self.assertIs(proof["billed"], True)
        self.assertEqual(len(env.outputs()[0]), 1)
        sp = proof["second_pass"]
        self.assertIn("Fireworks calls only", sp["billing_scope"])
        self.assertEqual((sp["fireworks_calls"], sp["review_calls"]), (1, 1))
        rev = sp["attempts"][0]["review"]
        self.assertEqual((rev["provider"], rev["review_attempt"]), ("claude-cli", 1))

    def test_disclosure_is_accurate(self):
        env = SPEnv(self)
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        text = " ".join(err.split())
        self.assertIn("title, description and severity (when supplied)", text)
        self.assertIn("original text of the files the candidate changes", text)
        self.assertIn("unified diff", text)
        self.assertIn("Fireworks receives the supplied finding fields", text)
        self.assertIn("app.py", text)
        self.assertIn("Test file contents are never sent to either", text)
        self.assertNotIn("LIVE: one billable", text)

    def test_verified_false_despite_pass_and_approve_fails_closed(self):
        env = SPEnv(self)
        env.install()
        with mock.patch.object(sys.modules["firebreak.verification"], "verified",
                               return_value=False):
            code, _, _ = env.main(env.argv("--second-pass"))
        self.assertEqual(code, 1)
        self.assertEqual(env.proof()["status"], "not_verified")
        self.assertEqual((len(env.calls["propose"]), len(env.reviews)), (1, 1))
        self.assertEqual(len(env.proof()["second_pass"]["attempts"]), 1)
        self.assertEqual(env.outputs()[0], [])

    def test_review_attempts_are_distinguished(self):
        env = SPEnv(self)
        env.results = [ids("fail"), ids("pass"), ids("pass")]
        env.proposals = [{"app.py": HALF}, {"app.py": FIXED}]
        env.verdicts = [{"verdict": "repair", "feedback": "x"},
                        {"verdict": "approve", "feedback": "y"}]
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        sp = env.proof()["second_pass"]
        self.assertEqual((sp["fireworks_calls"], sp["review_calls"]), (2, 2))
        self.assertEqual([a["review"]["review_attempt"] for a in sp["attempts"]], [1, 2])
        self.assertEqual(env.proof()["usage"]["total_tokens"], 30)   # Fireworks only

    def test_seed_and_edge_test_failing_then_repaired(self):
        env = SPEnv(self)
        seed = env.write_json("seed.json", [{"path": "app.py", "old": "a - b", "new": "a * b"}])
        env.results = [ids("fail", "pass"), ids("fail", "pass"), ids("pass", "pass")]
        env.proposals = [{"app.py": FIXED}]
        env.verdicts = [{"verdict": "repair", "feedback": "multiplies instead of adding"},
                        {"verdict": "approve", "feedback": "ok"}]
        code, _, err = env.run("--seed-edits", seed, "--edge-test", "tests/test_edge.py")
        self.assertEqual(code, 0, err)
        # Edge test locked into every run, before baseline.
        for _, t in env.calls["run_suite"]:
            self.assertEqual(t, {"tests/test_app.py": TEST, "tests/test_edge.py": EDGE})
        self.assertEqual([s for s, _ in env.calls["run_suite"]],
                         [{"app.py": SRC}, {"app.py": HALF}, {"app.py": FIXED}])
        # Exactly one repair call: candidate as working sources, feedback + names in report.
        self.assertEqual(len(env.calls["propose"]), 1)
        finding, working = env.calls["propose"][0]
        self.assertEqual(working, {"app.py": HALF})
        self.assertIn("multiplies instead of adding", finding["report"])
        self.assertIn("t::test_0", finding["report"])
        for text in (json.dumps(env.calls["propose"]), json.dumps(env.reviews)):
            self.assertNotIn("assert add", text)                 # never test contents
        # Reviews: initial with failures; final vs ORIGINAL with no failures.
        self.assertEqual(env.reviews[0][2:], ({"app.py": HALF}, ["t::test_0"]))
        self.assertEqual(env.reviews[1][1:], ({"app.py": SRC}, {"app.py": FIXED}, []))
        self.assertNotIn("report", env.reviews[1][0])
        proof = env.proof()
        self.assertEqual((proof["status"], proof["mode"]), ("verified", "second-pass-seed"))
        a1, a2 = proof["second_pass"]["attempts"]
        self.assertEqual((a1["kind"], a1["proposal"]["billed"]), ("seed", False))
        self.assertEqual((a2["kind"], a2["reason"]), ("repair", ["failures", "review"]))
        self.assertEqual(a2["sources_sha256"], {"app.py": patch.sha256(FIXED)})
        self.assertEqual(proof["second_pass"]["edge_tests"], ["tests/test_edge.py"])
        self.assertEqual(proof["sources"]["app.py"]["after_sha256"], patch.sha256(FIXED))
        patch_text = env.outputs()[0][0].read_text()
        self.assertIn("-    return a - b", patch_text)               # vs ORIGINAL
        self.assertEqual((env.root / "app.py").read_text(), SRC)

    def test_repair_on_review_verdict_with_passing_tests(self):
        env = SPEnv(self)
        env.results = [ids("fail"), ids("pass"), ids("pass")]
        env.proposals = [{"app.py": HALF}, {"app.py": FIXED}]
        env.verdicts = [{"verdict": "repair", "feedback": "x"},
                        {"verdict": "approve", "feedback": "y"}]
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(env.calls["propose"]), 2)
        self.assertEqual(env.proof()["usage"]["total_tokens"], 30)

    def test_fail_closed(self):
        cases = {
            "repeated failure": ([ids("fail"), ids("fail"), ids("fail")],
                                 [{"verdict": "repair", "feedback": ""}] * 2,
                                 "repair_limit_reached"),
            "final rejected": ([ids("fail"), ids("fail"), ids("pass")],
                               [{"verdict": "repair", "feedback": ""}] * 2,
                               "repair_limit_reached"),
            "reviewer down": ([ids("fail"), ids("pass")], [RuntimeError("no key")],
                              "review_failed"),
            "malformed": ([ids("fail"), ids("pass")], [{"verdict": "ok"}], "review_failed"),
            "skip": ([ids("fail"), ids("skip")], [], "not_verified"),
            "error": ([ids("fail"), ids("error")], [], "not_verified"),
            "changed ids": ([ids("fail"), {"other": "pass"}], [], "verification_error"),
            "exec error": ([ids("fail"), RuntimeError("docker")], [], "verification_error"),
            "repair skip": ([ids("fail"), ids("fail"), ids("skip")],
                            [{"verdict": "repair", "feedback": ""}], "not_verified"),
        }
        for name, (results, verdicts, status) in cases.items():
            with self.subTest(name):
                env = SPEnv(self)
                env.results, env.verdicts = results, verdicts
                env.proposals = [{"app.py": HALF}, {"app.py": FIXED}]
                code, _, _ = env.run("--max-repairs", "1")
                self.assertEqual(code, 1)
                self.assertEqual(env.proof()["status"], status)
                self.assertEqual(env.outputs()[0], [])
                self.assertLessEqual(len(env.calls["propose"]), 2)
                self.assertLessEqual(len(env.reviews), 2)

    def test_repair_must_not_touch_tests_or_exceed_limits(self):
        for bad, status in (({"tests/test_app.py": "x = 1\n"}, "invalid_proposal"),
                            ({"app.py": FIXED + "".join(f"x{i} = {i}\n" for i in range(250))},
                             "invalid_proposal"),
                            ({"app.py": SRC}, "invalid_proposal"),
                            ({"app.py": HALF}, "repeated_candidate")):
            with self.subTest(bad=str(bad)[:40]):
                env = SPEnv(self)
                env.results = [ids("fail"), ids("fail")]
                env.verdicts = [{"verdict": "repair", "feedback": ""}]
                env.proposals = [{"app.py": HALF}, bad]
                code, _, _ = env.run()
                self.assertEqual((code, env.proof()["status"]), (1, status))
                self.assertEqual(len(env.calls["run_suite"]), 2)
                self.assertEqual(env.outputs()[0], [])

    def test_feedback_is_bounded_and_sanitized(self):
        env = SPEnv(self)
        env.results = [ids("fail"), ids("fail"), ids("pass")]
        secret = "sk-ant-" + "A" * 30
        env.verdicts = [{"verdict": "repair", "feedback": secret + " " + "z" * 5000},
                        {"verdict": "approve", "feedback": ""}]
        env.proposals = [{"app.py": HALF}, {"app.py": FIXED}]
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        report = env.calls["propose"][1][0]["report"]
        self.assertNotIn(secret, report)
        self.assertLess(len(report), patch.MAX_FEEDBACK + 300)
        fb = env.proof()["second_pass"]["attempts"][0]["review"]["feedback"]
        self.assertLessEqual(len(fb), patch.MAX_FEEDBACK)
        self.assertNotIn(secret, json.dumps(env.proof()))




def candidate_files(env):
    if not env.runs.exists():
        return []
    return sorted(f for f in env.runs.iterdir() if f.name.endswith("-candidate-edits.json"))


class RepairLoopTests(unittest.TestCase):
    def test_repairs_current_candidate_over_several_failing_rounds(self):
        env = SPEnv(self)
        env.results = [ids("fail", "pass"), ids("fail", "fail"), ids("fail", "pass"),
                       ids("pass", "fail"), ids("pass", "pass")]
        env.proposals = [{"app.py": HALF}, {"app.py": V2}, {"app.py": V3}, {"app.py": FIXED}]
        env.verdicts = [{"verdict": "repair", "feedback": f"fb{i}"} for i in range(3)] \
            + [APPROVE]
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        # Each repair works on the CURRENT candidate with the LATEST feedback and IDs.
        self.assertEqual([w for _, w in env.calls["propose"]],
                         [{"app.py": SRC}, {"app.py": HALF}, {"app.py": V2}, {"app.py": V3}])
        reports = [f.get("report", "") for f, _ in env.calls["propose"]]
        self.assertIn("fb0", reports[1])
        self.assertIn("t::test_0", reports[1])
        self.assertIn("fb2", reports[3])
        self.assertNotIn("fb0", reports[3])
        self.assertIn("t::test_1", reports[3])
        self.assertNotIn("t::test_0", reports[3])
        # Reviews always vs ORIGINAL with the cumulative candidate, failures included.
        self.assertEqual([r[1] for r in env.reviews], [{"app.py": SRC}] * 4)
        self.assertEqual([r[2]["app.py"] for r in env.reviews], [HALF, V2, V3, FIXED])
        self.assertEqual([r[3] for r in env.reviews],
                         [["t::test_0", "t::test_1"], ["t::test_0"], ["t::test_1"], []])
        for text in (json.dumps(env.calls["propose"]), json.dumps(env.reviews)):
            self.assertNotIn("assert add", text)
        proof = env.proof()
        sp = proof["second_pass"]
        self.assertEqual(proof["status"], "verified")
        self.assertEqual([a["kind"] for a in sp["attempts"]],
                         ["fireworks", "repair", "repair", "repair"])
        self.assertEqual((sp["fireworks_calls"], sp["review_calls"], sp["repairs"],
                          sp["final_attempt"], sp["max_repairs"]), (4, 4, 3, 4, None))
        self.assertEqual(proof["usage"]["total_tokens"], 60)
        for a, text in zip(sp["attempts"], (HALF, V2, V3, FIXED)):
            self.assertEqual(a["sources_sha256"], {"app.py": patch.sha256(text)})
            self.assertEqual(a["candidate_sha256"], patch.candidate_sha256({"app.py": text}))
            self.assertEqual(a["diff_sha256"],
                             patch.sha256(patch.unified_patch({"app.py": SRC},
                                                              {"app.py": text})))
        self.assertEqual(len({a["candidate_sha256"] for a in sp["attempts"]}), 4)
        self.assertEqual(sp["attempts"][1]["reason"], ["failures", "review"])
        patches = env.outputs()[0]
        self.assertEqual(len(patches), 1)
        text = patches[0].read_text()
        self.assertEqual(text, patch.unified_patch({"app.py": SRC}, {"app.py": FIXED}))
        self.assertEqual(proof["patch"]["sha256"], patch.sha256(text))
        self.assertEqual(candidate_files(env), [])
        self.assertIn("no fixed attempt limit", " ".join(err.split()))
        self.assertIn("round 4", err)
        self.assertIn("press Ctrl-C", err)

    def test_repeated_rejection_despite_green_tests_keeps_going(self):
        env = SPEnv(self)
        env.results = [ids("fail")] + [ids("pass")] * 4
        env.proposals = [{"app.py": HALF}, {"app.py": V2}, {"app.py": V3}, {"app.py": FIXED}]
        env.verdicts = [REPAIR, REPAIR, REPAIR, APPROVE]
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        sp = env.proof()["second_pass"]
        self.assertEqual([a["reason"] for a in sp["attempts"][1:]], [["review"]] * 3)
        self.assertEqual(len(env.outputs()[0]), 1)

    def test_cap_stops_and_keeps_latest_candidate_as_seed(self):
        env = SPEnv(self)
        env.results = [ids("fail")] + [ids("pass")] * 2
        env.proposals = [{"app.py": HALF}, {"app.py": V2}, {"app.py": FIXED}]
        env.verdicts = [REPAIR, REPAIR, APPROVE]
        code, _, err = env.run("--max-repairs", "1")
        self.assertEqual(code, 1)
        proof = env.proof()
        self.assertEqual(proof["status"], "repair_limit_reached")
        self.assertEqual((len(env.calls["propose"]), len(env.reviews)), (2, 2))
        self.assertIn("at most 1 repair", " ".join(err.split()))
        self.assertEqual(env.outputs()[0], [])                   # never a .patch
        (seed,) = candidate_files(env)
        mode = seed.stat().st_mode
        self.assertEqual(stat_mode(mode), 0o600)
        rec = proof["second_pass"]["latest_candidate"]
        self.assertEqual((rec["attempt"], rec["file"]), (2, seed.name))
        self.assertEqual(rec["candidate_sha256"], patch.candidate_sha256({"app.py": V2}))
        self.assertEqual(rec["sha256"], patch.sha256(seed.read_text()))
        edits = json.loads(seed.read_text())
        self.assertEqual(edits, [{"path": "app.py", "old": "    return a - b\n",
                                  "new": "    return b - a\n"}])
        # The kept candidate seeds a new run without a proposal call.
        env2 = SPEnv(self)
        env2.results = [ids("fail"), ids("pass")]
        env2.verdicts = [APPROVE]
        code, _, err = env2.run("--seed-edits", str(seed))
        self.assertEqual(code, 0, err)
        self.assertEqual(env2.calls["propose"], [])
        self.assertEqual(env2.reviews[0][2], {"app.py": V2})

    def test_max_repairs_zero_and_flag_rules(self):
        env = SPEnv(self)
        env.results = [ids("fail"), ids("fail")]
        env.verdicts = [REPAIR]
        env.proposals = [{"app.py": HALF}]
        code, _, _ = env.run("--max-repairs", "0")
        self.assertEqual((code, env.proof()["status"]), (1, "repair_limit_reached"))
        self.assertEqual(len(env.calls["propose"]), 1)
        env2 = SPEnv(self)
        for argv in (env2.argv("--max-repairs", "2"),
                     env2.argv("--second-pass", "--max-repairs", "-1"),
                     env2.argv("--second-pass", "--max-repairs", "x"),
                     env2.argv("--second-pass", "--max-repairs", "1.5")):
            with self.subTest(argv=argv[-2:]):
                self.assertEqual(env2.main(argv)[0], 2)
        self.assertEqual(env2.calls["run_suite"], [])

    def test_cycle_detected_before_testing(self):
        env = SPEnv(self)
        env.results = [ids("fail"), ids("fail"), ids("fail")]
        env.proposals = [{"app.py": HALF}, {"app.py": V2}, {"app.py": HALF}]
        env.verdicts = [REPAIR, REPAIR]
        code, _, _ = env.run()
        self.assertEqual(code, 1)
        proof = env.proof()
        self.assertEqual(proof["status"], "repeated_candidate")
        self.assertEqual(len(env.calls["run_suite"]), 3)          # repeat never re-run
        self.assertEqual(len(env.reviews), 2)
        a3 = proof["second_pass"]["attempts"][2]
        self.assertEqual((a3["repeats_attempt"], a3["candidate_sha256"]),
                         (1, proof["second_pass"]["attempts"][0]["candidate_sha256"]))
        self.assertEqual(env.outputs()[0], [])
        self.assertEqual(proof["second_pass"]["latest_candidate"]["attempt"], 2)

    def test_cumulative_change_checked_against_original_limits(self):
        env = SPEnv(self)
        block = lambda tag: "".join(f"{tag}{i} = {i}\n" for i in range(80))  # noqa: E731
        step1 = FIXED + block("a")
        step2 = step1 + block("b")
        step3 = step2 + block("c")             # each repair adds 80 lines; total > 200
        env.results = [ids("fail")] * 3
        env.proposals = [{"app.py": step1}, {"app.py": step2}, {"app.py": step3}]
        env.verdicts = [REPAIR, REPAIR]
        code, _, _ = env.run()
        self.assertEqual((code, env.proof()["status"]), (1, "invalid_proposal"))
        self.assertEqual(len(env.calls["run_suite"]), 3)
        self.assertEqual(env.proof()["second_pass"]["latest_candidate"]["attempt"], 2)

    def test_failure_in_later_round_fails_closed(self):
        cases = {
            "test file": ([ids("fail")] * 3, [{"app.py": HALF}, {"app.py": V2},
                                              {"tests/test_app.py": "x\n"}], [REPAIR] * 2,
                          "invalid_proposal"),
            "skip": ([ids("fail"), ids("fail"), ids("pass"), ids("skip")],
                     [{"app.py": HALF}, {"app.py": V2}, {"app.py": V3}], [REPAIR] * 2,
                     "not_verified"),
            "runner": ([ids("fail"), ids("fail"), ids("fail"), RuntimeError("docker")],
                       [{"app.py": HALF}, {"app.py": V2}, {"app.py": V3}], [REPAIR] * 2,
                       "verification_error"),
            "reviewer": ([ids("fail"), ids("fail"), ids("pass"), ids("pass")],
                         [{"app.py": HALF}, {"app.py": V2}, {"app.py": V3}],
                         [REPAIR, REPAIR, RuntimeError("cli")], "review_failed"),
            "proposal": ([ids("fail")] * 3, [{"app.py": HALF}, {"app.py": V2}],
                         [REPAIR] * 2, "proposal_failed"),
        }
        for name, (results, proposals, verdicts, status) in cases.items():
            with self.subTest(name):
                env = SPEnv(self)
                env.results, env.proposals, env.verdicts = results, proposals, verdicts
                code, _, _ = env.run()
                self.assertEqual((code, env.proof()["status"]), (1, status))
                self.assertEqual(env.outputs()[0], [])
                self.assertEqual(len(candidate_files(env)), 1)

    def test_ctrl_c_records_proof(self):
        for where in ("review", "propose"):
            with self.subTest(where):
                env = SPEnv(self)
                env.results = [ids("fail"), ids("fail"), ids("fail")]
                env.proposals = [{"app.py": HALF}, {"app.py": V2}]
                env.verdicts = [REPAIR, KeyboardInterrupt()]
                if where == "propose":
                    env.proposals = [{"app.py": HALF}]
                    env.install()
                    mod = sys.modules["firebreak.edits"]
                    first = mod.propose

                    def propose(finding, sources, *, meta=None, _n=[0]):
                        _n[0] += 1
                        if _n[0] == 2:
                            raise KeyboardInterrupt
                        return first(finding, sources, meta=meta)
                    mod.propose = propose
                    code, _, err = env.main(env.argv("--second-pass"))
                else:
                    code, _, err = env.run()
                self.assertEqual(code, 130, err)
                proof = env.proof()
                self.assertEqual(proof["status"], "interrupted")
                self.assertEqual(env.outputs()[0], [])
                attempts = proof["second_pass"]["attempts"]
                self.assertEqual(len(attempts), 2)
                if where == "review":
                    self.assertEqual(attempts[1]["review"]["error"], "interrupted")
                    self.assertEqual(proof["second_pass"]["latest_candidate"]["attempt"], 2)
                else:
                    self.assertEqual(attempts[1]["proposal"]["billed"], "unknown")
                    self.assertEqual(proof["billed"], True)
                    self.assertEqual(proof["second_pass"]["latest_candidate"]["attempt"], 1)
                self.assertEqual(len(candidate_files(env)), 1)

    def test_review_usage_is_summed(self):
        env = SPEnv(self)
        env.results = [ids("fail"), ids("fail"), ids("pass")]
        env.proposals = [{"app.py": HALF}, {"app.py": FIXED}]
        env.verdicts = [{**REPAIR, "usage": {"input_tokens": 7}},
                        {**APPROVE, "usage": {"input_tokens": 5}}]
        code, _, err = env.run()
        self.assertEqual(code, 0, err)
        self.assertEqual(env.proof()["second_pass"]["review_usage"], {"input_tokens": 12})


class SeedEditsTests(unittest.TestCase):
    def test_minimal_unique_hunks_round_trip(self):
        lines = [f"x{i} = {i}\n" for i in range(60)]
        src = "def f():\n    return 0\n" + "".join(lines) + "def g():\n    return 0\n"
        new = src.replace("def f():\n    return 0\n", "def f():\n    return 1\n") \
            .replace("x30 = 30\n", "x30 = 31\nx30b = 1\n")
        new = new[:-len("    return 0\n")] + "    return 2\n"
        edits = patch.seed_edits_for({"m.py": src}, {"m.py": new}, patch_apply)
        self.assertEqual(patch_apply({"m.py": src}, edits), {"m.py": new})
        self.assertEqual(len(edits), 3)
        for e in edits:
            self.assertLessEqual(e["old"].count("\n"), 3)       # never whole-file
            self.assertEqual(src.count(e["old"]), 1)

    def test_too_large_is_reported_not_written(self):
        src = "".join(f"x{i} = {i}\n" for i in range(150))
        new = "".join(f"y{i} = {i}\n" for i in range(150))
        with self.assertRaises(ValueError):
            patch.seed_edits_for({"m.py": src}, {"m.py": new}, patch_apply)


def patch_apply(sources, edits):
    from firebreak import edits as real
    return real.apply_edits(sources, edits)


def stat_mode(mode):
    import stat as _stat
    return _stat.S_IMODE(mode)


class RepairReportTests(unittest.TestCase):
    def test_ids_and_feedback_survive_long_notes(self):
        failures = [f"tests/test_app.py::TestApp::test_case_{i:03d}" for i in range(25)]
        notes = "N" * patch.FIELD_LIMITS["report"]
        report = patch._repair_report(notes, "clamp the index", failures)
        self.assertLessEqual(len(report), patch.FIELD_LIMITS["report"])
        for name in failures[:patch.MAX_FAILING_NAMES]:
            self.assertIn(name, report)
        self.assertIn("+5 more failing tests not listed", report)
        self.assertIn("clamp the index", report)
        self.assertIn("[earlier notes truncated]", report)
        self.assertTrue(report.startswith("Independent review"))

    def test_short_notes_kept_whole(self):
        report = patch._repair_report("prior notes", "", ["t::test_0"])
        self.assertIn("prior notes", report)
        self.assertIn("no feedback", report)
        self.assertNotIn("truncated", report)
        self.assertEqual(patch._repair_report(None, "fb", []).count("none"), 1)


class FlagTests(unittest.TestCase):
    def test_invalid_combinations_are_input_errors(self):
        env = SPEnv(self)
        edits = env.write_json("e.json", [{"path": "app.py", "old": "a - b", "new": "a + b"}])
        for argv in (env.argv("--second-pass", "--edits", edits),
                     env.argv("--seed-edits", edits),
                     env.argv("--edge-test", "tests/test_edge.py"),
                     env.argv("--second-pass", "--edge-test", "tests/test_app.py"),
                     env.argv("--second-pass", "--edge-test", "tests/test_edge.py",
                              "--edge-test", "tests/test_edge.py"),
                     env.argv("--second-pass", "--edge-test", "app.py"),
                     env.argv("--second-pass", "--edge-test", "tests/testedge.py"),
                     env.argv("--second-pass", "--edge-test", "other/test_edge.py"),
                     env.argv("--second-pass", "--seed-edits",
                              env.write_json("b.json", [{"path": "app.py", "old": "zz",
                                                         "new": "y"}]))):
            with self.subTest(argv=argv[-2:]):
                code, _, err = env.main(argv)
                self.assertEqual(code, 2, err)
        self.assertEqual(env.calls["run_suite"], [])
        self.assertEqual(env.outputs(), ([], []))

    def test_test_and_edge_test_share_one_path_rule(self):
        for flag in ("--test", "--edge-test"):
            for rel in ("tests/testedge.py", "other/test_edge.py", "tests/edge_test.py"):
                with self.subTest(flag=flag, rel=rel):
                    with self.assertRaises(patch.PatchError) as ctx:
                        patch.check_test_rel(rel, flag)
                    self.assertIn("tests/test_*.py", str(ctx.exception))
            patch.check_test_rel("tests/test_edge.py", flag)

    def test_missing_reviewer_fails_before_running(self):
        env = SPEnv(self)
        with mock.patch.dict(sys.modules, {"firebreak.patch_review": None}):
            code, _, err = env.main(env.argv("--second-pass"))
        self.assertEqual(code, 2)
        self.assertIn("patch_review", err)
        self.assertEqual(env.calls["run_suite"], [])

    def test_default_and_offline_edits_unchanged(self):
        env = SPEnv(self)
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        self.assertNotIn("Claude", err)
        self.assertEqual(env.reviews, [])
        self.assertNotIn("second_pass", env.proof())
        env2 = SPEnv(self)
        edits = env2.write_json("e.json", [{"path": "app.py", "old": "a - b", "new": "a + b"}])
        code, _, err = env2.main(env2.argv("--edits", edits))
        self.assertEqual(code, 0, err)
        self.assertEqual((env2.calls["propose"], env2.reviews), ([], []))
        self.assertEqual(env2.proof()["mode"], "local-edits")

    def test_help_documents_disclosure(self):
        text = " ".join(patch.build_parser().format_help().split())
        self.assertIn("Claude receives the finding", text)
        self.assertIn("never test contents", text)


def _two_call_meta(second_ok=True):
    """meta as edits.propose fills it after a truncation retry."""
    def call(n, budget, total, finish, truncated, error=None):
        return {"attempt": n, "max_tokens": budget, "http_attempted": True,
                "truncated": truncated, "error": error, "finish_reason": finish,
                "response_model": f"accounts/x/models/m{n}",
                "usage": {"prompt_tokens": total - 5, "completion_tokens": 5,
                          "total_tokens": total}}
    calls = [call(1, 16384, 16400, "length", True, "model output was truncated"),
             call(2, 32768, 900, "stop" if second_ok else "length", not second_ok,
                  None if second_ok else "model output was truncated")]
    return {"configured_model": "auto", "http_attempted": True, "http_calls": calls,
            "truncation_events": 1 if second_ok else 2,
            "response_model": "accounts/x/models/m2",
            "usage": {"prompt_tokens": 17290, "completion_tokens": 10,
                      "total_tokens": 17300}}


class TruncationAccountingTests(unittest.TestCase):
    def test_normal_mode_records_both_http_calls(self):
        env = SPEnv(self)
        env.meta = _two_call_meta()
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        text = " ".join(err.split())
        self.assertIn("discarded and the same prompt is sent once more at 32768 tokens directly to "
                      "accounts/fireworks/models/glm-5p3", text)
        proof = env.proof()
        fw = proof["fireworks"]
        self.assertEqual((fw["proposals"], fw["http_call_count"], fw["truncation_events"],
                          fw["total_tokens"]), (1, 2, 1, 17300))
        self.assertEqual(fw["budgets"], {"initial_max_tokens": 16384,
                                         "retry_max_tokens": 32768})
        self.assertEqual([(c["max_tokens"], c["truncated"], c["billed"], c["total_tokens"],
                           c["model"]["actual"]) for c in fw["http_calls"]],
                         [(16384, True, True, 16400, "accounts/x/models/m1"),
                          (32768, False, True, 900, "accounts/x/models/m2")])
        self.assertEqual((proof["billed"], proof["usage"]["total_tokens"]), (True, 17300))

    def test_normal_mode_repeated_truncation_still_billed(self):
        env = SPEnv(self)
        env.meta = _two_call_meta(second_ok=False)
        env.proposal = patch.EditError("model output was truncated twice")
        code, _, _ = env.main(env.argv())
        self.assertEqual(code, 1)
        proof = env.proof()
        self.assertEqual(proof["status"], "proposal_failed")
        self.assertEqual((proof["http_attempted"], proof["billed"]), (True, True))
        self.assertEqual((proof["fireworks"]["http_call_count"],
                          proof["fireworks"]["truncation_events"],
                          proof["fireworks"]["total_tokens"]), (2, 2, 17300))
        self.assertEqual(env.outputs()[0], [])

    def test_second_pass_counts_http_calls_not_repairs(self):
        env = SPEnv(self)
        env.meta = _two_call_meta()
        env.results = [ids("fail"), ids("fail"), ids("pass")]
        env.proposals = [{"app.py": HALF}, {"app.py": FIXED}]
        env.verdicts = [REPAIR, APPROVE]
        code, _, err = env.run("--max-repairs", "1")
        self.assertEqual(code, 0, err)
        self.assertIn("retried once at 32768 tokens", " ".join(err.split()))
        self.assertIn("4 Fireworks HTTP call(s), 2 truncation retry(ies)", err)
        proof = env.proof()
        sp = proof["second_pass"]
        self.assertEqual((sp["fireworks_proposals"], sp["fireworks_calls"],
                          sp["truncation_events"], sp["repairs"]), (2, 4, 2, 1))
        self.assertEqual(sp["attempts"][0]["proposal"]["http_call_count"], 2)
        self.assertEqual(proof["fireworks"]["total_tokens"], 34600)
        self.assertEqual(proof["usage"]["total_tokens"], 34600)
        self.assertEqual([c["proposal"] for c in proof["fireworks"]["http_calls"]],
                         [1, 1, 2, 2])

    def test_help_mentions_retry(self):
        text = " ".join(patch.build_parser().format_help().split())
        self.assertIn("retried once with a larger", text)
        self.assertIn("accounts/fireworks/models/glm-5p3", text)
        self.assertIn("accounts/fireworks/models/deepseek-v4p1-flash when the cut-off", text)
        self.assertIn("a truncation retry is not a repair", text)



class _Resp:
    def __init__(self, payload):
        self.status, self._b = 200, json.dumps(payload).encode()

    def read(self, n=-1):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Seq:
    def __init__(self, results):
        self.results, self.requests = list(results), []

    def open(self, req, timeout=None):
        self.requests.append(req)
        r = self.results.pop(0)
        if isinstance(r, BaseException):
            raise r
        return r


def _fw(content, finish, total, model):
    body = {"choices": [{"message": {"role": "assistant", "content": content},
                         "finish_reason": finish}],
            "usage": {"prompt_tokens": total - 5, "completion_tokens": 5,
                      "total_tokens": total}}
    if model is not None:
        body["model"] = model
    return _Resp(body)


GOOD_EDITS = json.dumps({"edits": [{"path": "app.py", "old": "a - b", "new": "a + b"}]})


class RealProposeFallbackTests(unittest.TestCase):
    """The real edits.propose behind a mocked HTTP opener, through both CLI modes."""

    def setUp(self):
        import urllib.error
        from firebreak import edits as real_edits, remediation as rem
        self.urllib_error, self.real_edits, self.rem = urllib.error, real_edits, rem
        self.globals_before = (rem.LIVE_MODEL, rem.MAX_TOKENS, real_edits.RETRY_MAX_TOKENS)
        k = mock.patch.object(rem, "_load_key", return_value="fw_TESTKEY_abcdef1234567890")
        k.start()
        self.addCleanup(k.stop)

    def tearDown(self):
        rem, e = self.rem, self.real_edits
        self.assertEqual((rem.LIVE_MODEL, rem.MAX_TOKENS, e.RETRY_MAX_TOKENS),
                         self.globals_before)

    def _env(self, results, second_pass):
        env = SPEnv(self)
        sys.modules["firebreak.edits"].propose = self.real_edits.propose
        if second_pass:
            env.install = lambda: None
        seq = _Seq(list(results) + [AssertionError("third HTTP request")])
        o = mock.patch.object(self.rem, "_build_opener", return_value=seq)
        o.start()
        self.addCleanup(o.stop)
        return env, seq

    def _bodies(self, seq):
        return [json.loads(r.data) for r in seq.requests]

    def _check_success(self, proof, calls, first_actual, family, selected, second_actual):
        self.assertEqual(proof["status"], "verified")
        self.assertEqual([(c["max_tokens"], c["model"]["configured"], c["model"]["requested"],
                           c["model"]["actual"], c["truncated"], c["billed"])
                          for c in calls],
                         [(16384, "auto", "auto", first_actual, True, True),
                          (32768, "auto", selected, second_actual, False, True)])
        self.assertIsNone(calls[0]["fallback"])
        self.assertEqual(calls[1]["fallback"], {
            "reason": "finish_reason_length", "first_actual_model": first_actual,
            "first_family": family, "selected_model": selected})
        fw = proof["fireworks"]
        self.assertEqual((fw["http_call_count"], fw["truncation_events"],
                          fw["fallback_events"], fw["total_tokens"]), (2, 1, 1, 16400 + 900))
        self.assertEqual(fw["models"], {"initial": "auto",
                                        "fallback_default": self.real_edits.FALLBACK_GLM,
                                        "fallback_after_glm":
                                            self.real_edits.FALLBACK_DEEPSEEK})
        self.assertEqual((proof["billed"], proof["usage"]["total_tokens"]), (True, 17300))
        self.assertEqual(proof["model"]["actual"], second_actual)

    def test_normal_mode_deepseek_first_falls_back_to_glm(self):
        env, seq = self._env([_fw("partial", "length", 16400,
                                  "deepseek-v4p1-flash-1214-ultrafast"),
                              _fw(GOOD_EDITS, "stop", 900, "glm-5p3")], False)
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        b = self._bodies(seq)
        self.assertEqual([(x["model"], x["max_tokens"]) for x in b],
                         [("auto", 16384), ("accounts/fireworks/models/glm-5p3", 32768)])
        self.assertEqual(b[0]["messages"], b[1]["messages"])
        proof = env.proof()
        self._check_success(proof, proof["fireworks"]["http_calls"],
                            "deepseek-v4p1-flash-1214-ultrafast", "deepseek",
                            "accounts/fireworks/models/glm-5p3", "glm-5p3")
        self.assertEqual(proof["fireworks"]["http_calls"][0]["proposal"], 1)

    def test_second_pass_glm_first_falls_back_to_deepseek(self):
        env, seq = self._env([_fw("partial", "length", 16400, "accounts/fireworks/models/glm-5p3"),
                              _fw(GOOD_EDITS, "stop", 900, "deepseek-v4p1-flash")], True)
        env.results = [ids("fail"), ids("pass")]
        code, _, err = env.run("--max-repairs", "2")
        self.assertEqual(code, 0, err)
        self.assertEqual([(x["model"], x["max_tokens"]) for x in self._bodies(seq)],
                         [("auto", 16384),
                          ("accounts/fireworks/models/deepseek-v4p1-flash", 32768)])
        proof = env.proof()
        prop = proof["second_pass"]["attempts"][0]["proposal"]
        self.assertEqual(prop["fallback"]["selected_model"],
                         "accounts/fireworks/models/deepseek-v4p1-flash")
        self.assertEqual((prop["fallback"]["selected"], prop["fallback"]["used"]), (True, True))
        self._check_success(proof, prop["http_calls"], "accounts/fireworks/models/glm-5p3",
                            "glm", "accounts/fireworks/models/deepseek-v4p1-flash",
                            "deepseek-v4p1-flash")
        self.assertEqual(proof["second_pass"]["fireworks_calls"], 2)

    def _check_failure(self, proof, calls, first_actual, family, selected):
        self.assertEqual(proof["status"], "proposal_failed")
        self.assertIn("HTTP 503", proof["error"])
        self.assertEqual([(c["model"]["requested"], c["model"]["actual"], c["http_attempted"],
                           c["billed"], c["total_tokens"]) for c in calls],
                         [("auto", first_actual, True, True, 16400),
                          (selected, None, True, "unknown", None)])
        self.assertIn("HTTP 503", calls[1]["error"])
        self.assertEqual(calls[1]["fallback"]["first_family"], family)
        self.assertEqual((proof["http_attempted"], proof["billed"],
                          proof["usage"]["total_tokens"]), (True, True, 16400))
        self.assertEqual(proof["fireworks"]["fallback_events"], 1)

    def test_normal_mode_unknown_model_fallback_error_not_retried(self):
        env, seq = self._env([_fw("partial", "length", 16400, None),
                              self.urllib_error.HTTPError("u", 503, "x", {}, None)], False)
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 1, err)
        self.assertEqual(len(seq.requests), 2)
        self.assertEqual(self._bodies(seq)[1]["model"], self.real_edits.FALLBACK_GLM)
        proof = env.proof()
        self._check_failure(proof, proof["fireworks"]["http_calls"], None, "unknown",
                            self.real_edits.FALLBACK_GLM)
        self.assertEqual(env.outputs()[0], [])

    def test_second_pass_fallback_error_not_retried(self):
        env, seq = self._env([_fw("partial", "length", 16400, "glm-5p3"),
                              self.urllib_error.HTTPError("u", 503, "x", {}, None)], True)
        code, _, err = env.run("--max-repairs", "2")
        self.assertEqual(code, 1, err)
        self.assertEqual(len(seq.requests), 2)
        proof = env.proof()
        prop = proof["second_pass"]["attempts"][0]["proposal"]
        self._check_failure(proof, prop["http_calls"], "glm-5p3", "glm",
                            self.real_edits.FALLBACK_DEEPSEEK)
        self.assertEqual(proof["second_pass"]["fireworks_calls"], 2)
        self.assertEqual(proof["second_pass"]["repairs"], 0)

    def test_first_success_has_no_fallback(self):
        for second_pass in (False, True):
            with self.subTest(second_pass=second_pass):
                env, seq = self._env([_fw(GOOD_EDITS, "stop", 500, "deepseek-v4p1-flash")],
                                     second_pass)
                env.results = [ids("fail"), ids("pass")]
                code, _, err = (env.run() if second_pass else env.main(env.argv()))
                self.assertEqual(code, 0, err)
                self.assertEqual(len(seq.requests), 1)
                proof = env.proof()
                fw = proof["fireworks"]
                self.assertEqual((fw["http_call_count"], fw["fallback_events"]), (1, 0))
                self.assertIsNone(fw["http_calls"][0]["fallback"])
                self.assertEqual(fw["http_calls"][0]["model"]["requested"], "auto")

    def test_unrelated_first_error_not_retried(self):
        for second_pass in (False, True):
            with self.subTest(second_pass=second_pass):
                env, seq = self._env(
                    [self.urllib_error.HTTPError("u", 500, "x", {}, None)], second_pass)
                code, _, _ = (env.run() if second_pass else env.main(env.argv()))
                self.assertEqual(code, 1)
                self.assertEqual(len(seq.requests), 1)
                fw = env.proof()["fireworks"]
                self.assertEqual((fw["http_call_count"], fw["fallback_events"]), (1, 0))


if __name__ == "__main__":
    unittest.main()


def _fwr(content, finish, completion, reasoning, model, prompt=100):
    """A Fireworks response whose usage may report completion reasoning tokens."""
    usage = {"prompt_tokens": prompt, "completion_tokens": completion,
             "total_tokens": prompt + completion}
    if reasoning is not None:
        usage["completion_tokens_details"] = {"reasoning_tokens": reasoning}
    return _Resp({"choices": [{"message": {"role": "assistant", "content": content,
                                           "reasoning_content": "HIDDEN-REASONING"},
                               "finish_reason": finish}],
                  "model": model, "usage": usage})


class ReasoningMetricsTests(unittest.TestCase):
    """Reasoning-token accounting and --reasoning-effort through both CLI modes."""

    # Same real-propose-behind-a-mocked-opener harness, without rerunning its tests.
    setUp = RealProposeFallbackTests.setUp
    tearDown = RealProposeFallbackTests.tearDown
    _env = RealProposeFallbackTests._env
    _bodies = RealProposeFallbackTests._bodies

    def test_normal_mode_default_omits_effort_and_records_counts(self):
        env, seq = self._env([_fwr(GOOD_EDITS, "stop", 300, 200, "deepseek-x")], False)
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        self.assertNotIn("reasoning_effort", self._bodies(seq)[0])
        proof = env.proof()
        fw = proof["fireworks"]
        self.assertEqual(fw["request_settings"], {"reasoning_effort": None, "temperature": 0})
        self.assertIsNone(proof["reasoning_effort"])
        self.assertEqual(fw["http_calls"][0]["reasoning"],
                         {"status": "reported", "reasoning_tokens": 200,
                          "non_reasoning_completion_tokens": 100})
        self.assertEqual((fw["reasoning"]["reasoning_tokens"],
                          fw["reasoning"]["non_reasoning_completion_tokens"]), (200, 100))
        self.assertNotIn("HIDDEN-REASONING", json.dumps(proof))

    def test_normal_mode_low_effort_truncation_fallback_totals(self):
        env, seq = self._env([_fwr("partial", "length", 16384, 16000, "deepseek-v4p1-flash"),
                              _fwr(GOOD_EDITS, "stop", 900, 500, "glm-5p3")], False)
        code, _, err = env.main(env.argv("--reasoning-effort", "low"))
        self.assertEqual(code, 0, err)
        bodies = self._bodies(seq)
        self.assertEqual([b.get("reasoning_effort") for b in bodies], ["low", "low"])
        self.assertEqual([b["model"] for b in bodies],
                         ["auto", "accounts/fireworks/models/glm-5p3"])
        proof = env.proof()
        fw = proof["fireworks"]
        self.assertEqual(fw["request_settings"]["reasoning_effort"], "low")
        self.assertEqual([c["reasoning_effort"] for c in fw["http_calls"]], ["low", "low"])
        self.assertEqual([c["reasoning"]["reasoning_tokens"] for c in fw["http_calls"]],
                         [16000, 500])
        r = fw["reasoning"]
        self.assertEqual((r["calls"], r["reported_calls"], r["reasoning_tokens"],
                          r["non_reasoning_completion_tokens"]), (2, 2, 16500, 784))
        self.assertEqual(fw["usage"]["completion_tokens"], 16384 + 900)
        self.assertEqual(fw["fallback_events"], 1)

    def test_normal_mode_missing_and_malformed_are_unknown(self):
        bad = _fwr(GOOD_EDITS, "stop", 10, None, "m")
        body = json.loads(bad._b)
        body["usage"]["completion_tokens_details"] = {"reasoning_tokens": 11}  # > completion
        bad._b = json.dumps(body).encode()
        for resp, status in ((_fwr(GOOD_EDITS, "stop", 10, None, "m"), "missing"),
                             (bad, "invalid")):
            with self.subTest(status=status):
                env, _ = self._env([resp], False)
                code, _, err = env.main(env.argv())
                self.assertEqual(code, 0, err)
                fw = env.proof()["fireworks"]
                self.assertEqual(fw["http_calls"][0]["reasoning"]["status"], status)
                self.assertIsNone(fw["reasoning"]["reasoning_tokens"])
                self.assertIsNone(fw["reasoning"]["non_reasoning_completion_tokens"])
                self.assertEqual(fw["reasoning"]["unknown_calls"], 1)
                import shutil
                shutil.rmtree(env.runs, True)

    def test_second_pass_totals_across_proposals_without_double_counting(self):
        env, seq = self._env([
            _fwr("partial", "length", 16384, 16000, "deepseek-v4p1-flash"),
            _fwr(json.dumps({"edits": [{"path": "app.py", "old": "a - b",
                                        "new": "a * b"}]}), "stop", 400, 300, "glm-5p3"),
            _fwr(json.dumps({"edits": [{"path": "app.py", "old": "a * b",
                                        "new": "a + b"}]}), "stop", 200, 50, "glm-5p3"),
        ], True)
        env.results = [ids("fail"), ids("fail"), ids("pass")]
        env.verdicts = [REPAIR, APPROVE]
        code, _, err = env.main(env.argv("--second-pass", "--max-repairs", "1",
                                         "--reasoning-effort", "low"))
        self.assertEqual(code, 0, err)
        self.assertEqual([b.get("reasoning_effort") for b in self._bodies(seq)],
                         ["low"] * 3)
        proof = env.proof()
        fw = proof["fireworks"]
        self.assertEqual([c["proposal"] for c in fw["http_calls"]], [1, 1, 2])
        self.assertEqual((fw["reasoning"]["calls"], fw["reasoning"]["reasoning_tokens"],
                          fw["reasoning"]["non_reasoning_completion_tokens"]),
                         (3, 16350, 384 + 100 + 150))
        props = [a["proposal"] for a in proof["second_pass"]["attempts"]]
        self.assertEqual([p["reasoning"]["reasoning_tokens"] for p in props], [16300, 50])
        self.assertEqual(sum(p["reasoning"]["reasoning_tokens"] for p in props),
                         fw["reasoning"]["reasoning_tokens"])
        self.assertEqual(fw["usage"]["completion_tokens"], 16384 + 400 + 200)

    def test_second_pass_default_omits_effort(self):
        env, seq = self._env([_fwr(GOOD_EDITS, "stop", 30, 20, "m")], True)
        code, _, err = env.main(env.argv("--second-pass"))
        self.assertEqual(code, 0, err)
        self.assertNotIn("reasoning_effort", self._bodies(seq)[0])
        self.assertIsNone(env.proof()["fireworks"]["request_settings"]["reasoning_effort"])


class ReasoningEffortFlagTests(unittest.TestCase):
    def test_rejected_with_local_edits_and_bad_values(self):
        env = Env(self)
        edits_file = env.write_json("e.json", [{"path": "app.py", "old": "a - b",
                                                "new": "a + b"}])
        code, _, err = env.main(env.argv("--edits", edits_file, "--reasoning-effort", "low"))
        self.assertEqual(code, 2)
        self.assertIn("live proposals only", err)
        code, _, err = env.main(env.argv("--reasoning-effort", "extreme"))
        self.assertEqual(code, 2)
        self.assertEqual(env.calls["propose"], [])

    def test_fake_propose_without_kwarg_still_works_by_default(self):
        env = Env(self)   # fake propose(finding, sources, *, meta=None): no reasoning_effort
        code, _, err = env.main(env.argv())
        self.assertEqual(code, 0, err)
        self.assertIsNone(env.proof()["fireworks"]["reasoning"]["reasoning_tokens"])
