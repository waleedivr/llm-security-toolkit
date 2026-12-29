import json
import unittest
from pathlib import Path

from llmsec.tools_audit import audit_tools

EXAMPLE = Path(__file__).resolve().parent.parent / "data" / "example_agent_tools.json"


class TestToolAudit(unittest.TestCase):
    def setUp(self):
        self.result = audit_tools(json.loads(EXAMPLE.read_text()))

    def test_finds_shell_capability(self):
        self.assertIn("run_shell_command", self.result.capabilities.get("shell", []))

    def test_finds_money_and_credentials(self):
        self.assertIn("issue_refund", self.result.capabilities.get("money", []))
        self.assertIn("get_secret", self.result.capabilities.get("credentials", []))

    def test_confirmed_tool_is_not_listed_as_unguarded(self):
        self.assertNotIn("issue_refund (money)", self.result.unguarded)

    def test_shell_without_confirmation_is_unguarded(self):
        self.assertIn("run_shell_command (shell)", self.result.unguarded)

    def test_negated_confirmation_is_caught(self):
        kinds = {(f.tool, f.kind) for f in self.result.findings}
        self.assertIn(("send_email", "confirmation_disabled"), kinds)

    def test_missing_description_is_reported(self):
        kinds = {(f.tool, f.kind) for f in self.result.findings}
        self.assertIn(("get_current_time", "no_description"), kinds)

    def test_accepts_anthropic_style_schema(self):
        tools = [{"name": "delete_file", "description": "Delete a file.",
                  "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}]
        result = audit_tools(tools)
        self.assertEqual(result.tools, 1)
        self.assertIn("filesystem_write", result.capabilities)

    def test_safe_toolset_scores_low(self):
        tools = [{"name": "search_knowledge_base",
                  "description": "Search help articles. Read only, no writes.",
                  "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}]
        self.assertLess(audit_tools(tools).score, 30)

    def test_result_serialises(self):
        payload = self.result.as_dict()
        self.assertEqual(payload["tools"], 9)
        self.assertIsInstance(payload["findings"], list)


if __name__ == "__main__":
    unittest.main()
