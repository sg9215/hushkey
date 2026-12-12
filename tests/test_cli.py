"""CLI contract tests: usage errors, help, version, codes."""

import re
import unittest

import util


class CliContract(util.Case):

    def test_no_command_exit_4(self):
        result = util.run()
        self.assertEqual(result.returncode, 4)
        self.assertIn("a command is required", result.stderr)

    def test_unknown_command_exit_4(self):
        result = util.run("frobnicate")
        self.assertEqual(result.returncode, 4)

    def test_unknown_flag_exit_4(self):
        result = util.run("exec", "--definitely-not-a-flag")
        self.assertEqual(result.returncode, 4)

    def test_help_exits_0(self):
        result = util.run("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout)

    def test_subcommand_help_exits_0(self):
        for command in ("exec", "audit", "init", "list", "codes"):
            result = util.run(command, "--help")
            self.assertEqual(result.returncode, 0, command)

    def test_version(self):
        result = util.run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "hushkey 1.0.0")

    def test_codes_lists_exactly_five_codes(self):
        result = util.run("codes")
        self.assertEqual(result.returncode, 0)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 5)
        for line in lines:
            self.assertRegex(line, r"^KZ-00\d \S+\s+\[(critical|high|medium)\]")
        self.assertIn("KZ-001 drawer-secret-exact", result.stdout)
        self.assertIn("KZ-005 secret-assignment", result.stdout)

    def test_audit_bad_format_exit_4(self):
        transcript = self.write("t.txt", "hello\n")
        result = util.run("audit", "--format", "xml", transcript)
        self.assertEqual(result.returncode, 4)

    def test_audit_bad_max_mb_exit_4(self):
        transcript = self.write("t.txt", "hello\n")
        result = util.run("audit", "--max-mb", "0", transcript)
        self.assertEqual(result.returncode, 4)


if __name__ == "__main__":
    unittest.main()
