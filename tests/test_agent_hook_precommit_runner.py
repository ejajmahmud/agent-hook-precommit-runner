import contextlib
import io
import json
import os
import tempfile
import unittest
from agent_hook_precommit_runner import AgentHookRunner, HookAction
from agent_hook_precommit_runner.cli import main


class TestAgentHookPrecommitRunner(unittest.TestCase):
    def test_strict_precedence_deny_beats_allow_and_ask(self):
        rules = [
            {"rule_id": "allow-bash", "action": "allow", "phases": ["pre_tool"], "tool_patterns": ["bash"]},
            {"rule_id": "ask-git", "action": "ask", "phases": ["pre_tool"], "command_regex": r"git\s+"},
            {"rule_id": "deny-reset", "action": "deny", "phases": ["pre_tool"], "command_regex": r"git\s+reset\s+--hard"},
        ]
        runner = AgentHookRunner(rules=rules, mode="strict_precedence")
        dec = runner.evaluate({"phase": "pre_tool", "tool_name": "bash", "command": "git reset --hard"})
        self.assertEqual(dec.action, HookAction.DENY)
        self.assertEqual(dec.exit_code, 2)
        self.assertEqual(dec.matched_rule_id, "deny-reset")

    def test_first_match_mode_respects_rule_order(self):
        rules = [
            {"rule_id": "allow-tests", "action": "allow", "path_globs": ["tests/**"]},
            {"rule_id": "deny-all", "action": "deny", "path_globs": ["**/*"]},
        ]
        runner = AgentHookRunner(rules=rules, mode="first_match")
        dec = runner.evaluate({"phase": "pre_tool", "tool_name": "edit_file", "file_path": "tests/test_a.py"})
        self.assertEqual(dec.action, HookAction.ALLOW)
        self.assertEqual(dec.exit_code, 0)

    def test_builtin_path_traversal_denied(self):
        runner = AgentHookRunner(rules=[{"rule_id": "allow-all", "action": "allow"}])
        dec = runner.evaluate({"phase": "pre_tool", "tool_name": "write_file", "file_path": "../../etc/shadow"})
        self.assertEqual(dec.action, HookAction.DENY)
        self.assertEqual(dec.matched_rule_id, "__builtin_path_traversal__")

    def test_post_tool_output_audit_and_followup_checks(self):
        rules = [
            {
                "rule_id": "post-secret-leak",
                "action": "deny",
                "phases": ["post_tool"],
                "output_regex": r"PRIVATE KEY",
                "reason": "Sensitive key printed in tool output",
            },
            {
                "rule_id": "post-py-checks",
                "action": "allow",
                "phases": ["post_tool"],
                "path_globs": ["src/**/*.py"],
                "follow_up_checks": ["pytest -q"],
            },
        ]
        runner = AgentHookRunner(rules=rules)
        d1 = runner.evaluate({"phase": "post_tool", "tool_name": "bash", "output": "-----BEGIN PRIVATE KEY-----"})
        self.assertEqual(d1.action, HookAction.DENY)
        d2 = runner.evaluate({"phase": "post_tool", "tool_name": "edit", "file_path": "src/pkg/mod.py", "output": "ok"})
        self.assertEqual(d2.follow_up_checks, ["pytest -q"])

    def test_batch_exit_code_reflects_ask_and_deny(self):
        rules = [{"rule_id": "ask-env", "action": "ask", "path_globs": ["**/.env"]}]
        report = AgentHookRunner(rules=rules).evaluate_batch([
            {"phase": "pre_tool", "tool_name": "read", "file_path": "README.md"},
            {"phase": "pre_tool", "tool_name": "edit", "file_path": ".env"},
        ])
        self.assertEqual(report.allow_count, 1)
        self.assertEqual(report.ask_count, 1)
        self.assertEqual(report.overall_exit_code, 3)

    def test_cli_with_files_and_demo(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_path = os.path.join(tmp, "policy.json")
            e_path = os.path.join(tmp, "events.jsonl")
            with open(p_path, "w", encoding="utf-8") as fh:
                json.dump([{"rule_id": "deny-rm", "action": "deny", "command_regex": r"\brm\b"}], fh)
            with open(e_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"phase": "pre_tool", "tool_name": "bash", "command": "rm foo.txt"}) + "\n")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["--policy", p_path, "--events", e_path])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf.getvalue())["deny_count"], 1)

            demo_buf = io.StringIO()
            with contextlib.redirect_stdout(demo_buf):
                self.assertEqual(main([]), 0)
            self.assertEqual(json.loads(demo_buf.getvalue())["allow_count"], 2)


if __name__ == "__main__":
    unittest.main()
