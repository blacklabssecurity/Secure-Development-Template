"""Run with python3 -m unittest discover -s tests -v. Uses a local gh fixture."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "octocat/example"
API_REPO = f"repos/{REPO}"
ACTIONS = f"{API_REPO}/actions/permissions"
EXPECTED_WRITES = [
    f"PUT {ACTIONS}/workflow",
    f"PUT {ACTIONS}",
    f"PUT {ACTIONS}/selected-actions",
    f"PUT {ACTIONS}/artifact-and-log-retention",
    f"PUT {ACTIONS}/fork-pr-contributor-approval",
    f"PUT {API_REPO}/private-vulnerability-reporting",
    f"PATCH {API_REPO}",
    f"PATCH {API_REPO}",
    f"POST {API_REPO}/rulesets",
    f"POST {API_REPO}/rulesets",
]


class RepositoryHardeningTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        bin_path = self.state / "bin"
        bin_path.mkdir()
        mock = bin_path / "gh"
        shutil.copyfile(ROOT / "tests/fixtures/gh", mock)
        mock.chmod(0o700)
        self.env = {
            **os.environ,
            "MOCK_GH_STATE": str(self.state),
            "PATH": f"{bin_path}{os.pathsep}{os.environ['PATH']}",
            "GH_DEBUG": "api",
        }
        for name in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"):
            self.env.pop(name, None)

    def call_script(self, script, *flags, succeeds=True):
        run = subprocess.run(
            ["bash", str(ROOT / f"scripts/{script}-repository.sh"), "--repo", REPO, *flags],
            cwd=self.state,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        output = run.stdout + run.stderr
        if succeeds:
            self.assertEqual(run.returncode, 0, output)
        else:
            self.assertNotEqual(run.returncode, 0, output)
        return output

    def writes(self):
        log = self.state / "requests"
        if not log.exists():
            return []
        return [line for line in log.read_text().splitlines() if not line.startswith("GET ")]

    def test_dry_run_defaults_to_read_only(self):
        output = self.call_script("initialize")
        self.assertIn("Dry run complete", output)
        self.assertIn("Create active Owner-Only-Merge ruleset", output)
        self.assertEqual(self.writes(), [])

    def test_apply_is_idempotent_and_verifier_is_read_only(self):
        output = self.call_script("initialize", "--apply")
        self.assertEqual(output.count("Confirmed read-back for"), len(EXPECTED_WRITES))
        self.assertEqual(self.writes(), EXPECTED_WRITES)
        self.assertEqual(json.loads((self.state / "actions-selected.json").read_text()), {
            "github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": [],
        })
        self.call_script("verify")
        self.call_script("verify", "--apply", succeeds=False)
        self.call_script("initialize", "--apply")
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_wrong_identity_fails_before_writes(self):
        (self.state / "wrong-identity").touch()
        output = self.call_script("initialize", "--apply", succeeds=False)
        self.assertIn("authorized individual owner", output)
        self.assertEqual(self.writes(), [])

    def test_wrong_repository_response_fails_before_writes(self):
        (self.state / "wrong-repo").touch()
        self.call_script("initialize", "--apply", succeeds=False)
        self.assertEqual((self.state / "requests").read_text().splitlines(), [f"GET {API_REPO}"])
        self.assertEqual(self.writes(), [])

    def test_read_failure_blocks_apply_and_hides_api_diagnostics(self):
        (self.state / "read-failure").touch()
        output = self.call_script("initialize", "--apply", succeeds=False)
        self.assertIn(f"GET {API_REPO}/private-vulnerability-reporting failed", output)
        self.assertNotIn("synthetic-secret", output)
        self.assertEqual(self.writes(), [])

    def test_write_failure_stops_apply(self):
        (self.state / "write-failure").touch()
        output = self.call_script("initialize", "--apply", succeeds=False)
        self.assertIn(f"{EXPECTED_WRITES[0]} failed", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:1])

    def test_unconfirmed_write_stops_apply(self):
        (self.state / "discard-write").touch()
        output = self.call_script("initialize", "--apply", succeeds=False)
        self.assertIn("Read-back did not confirm", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:1])

    def test_unsupported_optional_settings_are_reported_and_skipped(self):
        (self.state / "unsupported").touch()
        output = self.call_script("initialize", "--apply")
        for feature in ("secret_scanning", "secret_scanning_push_protection", "Dependabot vulnerability alerts"):
            self.assertIn(f"Unverified or unsupported: {feature}.", output)
        self.assertEqual(self.writes(), [write for write in EXPECTED_WRITES if not write.startswith("PATCH ")])

    def set_actions(self, setting, value):
        (self.state / f"actions-{setting}.json").write_text(json.dumps(value))

    def test_local_only_and_shorter_retention_are_preserved(self):
        self.set_actions("policy", {"enabled": True, "allowed_actions": "local_only", "sha_pinning_required": False})
        self.set_actions("retention", {"days": 30})
        self.call_script("initialize", "--apply")
        self.assertEqual(json.loads((self.state / "actions-policy.json").read_text()), {
            "enabled": True, "allowed_actions": "local_only", "sha_pinning_required": True,
        })
        for path in ("selected-actions", "artifact-and-log-retention"):
            self.assertNotIn(f"PUT {ACTIONS}/{path}", self.writes())
        self.call_script("verify")

    def test_selected_policy_preserves_github_owned_block_and_deny_patterns(self):
        self.set_actions("policy", {"enabled": True, "allowed_actions": "selected", "sha_pinning_required": False})
        self.set_actions("selected", {
            "github_owned_allowed": False, "verified_allowed": True,
            "patterns_allowed": ["external/*", "!actions/example@*"],
        })
        self.call_script("initialize", "--apply")
        self.assertEqual(json.loads((self.state / "actions-selected.json").read_text()), {
            "github_owned_allowed": False, "verified_allowed": False,
            "patterns_allowed": ["!actions/example@*"],
        })
        self.call_script("verify")

    def test_nonpublic_repository_skips_unsupported_patterns(self):
        (self.state / "private").touch()
        output = self.call_script("initialize", "--apply")
        self.assertIn("allowlist patterns are unsupported for nonpublic repositories", output)
        self.assertNotIn("patterns_allowed", json.loads((self.state / "actions-selected.json").read_text()))

    def test_unreadable_actions_setting_blocks_all_writes(self):
        (self.state / "retention-unreadable").touch()
        output = self.call_script("initialize", "--apply", succeeds=False)
        self.assertIn(f"GET {ACTIONS}/artifact-and-log-retention failed", output)
        self.assertEqual(self.writes(), [])

    def test_unconfirmed_selected_settings_stop_apply(self):
        (self.state / "discard-selected").touch()
        output = self.call_script("initialize", "--apply", succeeds=False)
        self.assertIn("Selected Actions read-back did not preserve", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:3])

    def test_verifier_rejects_actions_drift(self):
        self.call_script("initialize", "--apply")
        self.set_actions("approval", {"approval_policy": "first_time_contributors"})
        output = self.call_script("verify", succeeds=False)
        self.assertIn("Require maintainer approval for all external contributors", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_verification_fails_on_ruleset_mismatch_and_apply_preserves_it(self):
        self.call_script("initialize", "--apply")
        primary = self.state / "1.json"
        ruleset = json.loads(primary.read_text())
        ruleset["rules"].append({"type": "required_signatures"})
        primary.write_text(json.dumps(ruleset))
        for script, flags in (("verify", ()), ("initialize", ("--apply",))):
            output = self.call_script(script, *flags, succeeds=False)
            self.assertIn("Protect-Main-Branch differs from the approved policy", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)
        self.assertEqual(json.loads(primary.read_text()), ruleset)

    def test_unreadable_bypass_list_fails_verification(self):
        self.call_script("initialize", "--apply")
        (self.state / "hidden-bypass").touch()
        output = self.call_script("verify", succeeds=False)
        self.assertIn("bypass list is unreadable", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)


if __name__ == "__main__":
    unittest.main()
