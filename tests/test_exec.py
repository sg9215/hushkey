"""exec command tests: injection, scrubbing, exit codes, env isolation."""

import base64
import json
import os
import sys
import unittest

import util

ECHO_TOKEN = (
    "import os,sys;"
    "t=os.environ['GITHUB_TOKEN'];"
    "print('token:',t);"
    "print('token:',t,file=sys.stderr)")


class ExecHappyPath(util.Case):

    def test_env_source_injects_and_scrubs(self):
        result = self.exec_run(
            "demo-github", util.child("import os;print(os.environ['GITHUB_TOKEN'])"),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(util.FAKE_SECRET, result.stdout)
        self.assertNotIn(util.FAKE_SECRET, result.stderr)
        self.assertIn("[hushkey:redacted]", result.stdout)

    def test_file_source_strips_trailing_newline(self):
        # secret file stores FAKE_SECRET_2 with trailing newline; the
        # injection must carry the stripped value (still scrubbed on return)
        result = self.exec_run(
            "demo-from-file",
            util.child("import os;print(repr(os.environ['FILE_SECRET']))"),
            env={"HK_TEST_GITHUB_TOKEN": "x"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(util.FAKE_SECRET_2, result.stdout)
        self.assertNotIn("\\n", result.stdout.replace("hushkey:redacted", ""))

    def test_scrubs_stdout_and_stderr(self):
        result = self.exec_run("demo-github", util.child(ECHO_TOKEN),
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(util.FAKE_SECRET, result.stdout + result.stderr)
        self.assertIn("[hushkey:redacted]", result.stdout)
        self.assertIn("[hushkey:redacted]", result.stderr)

    def test_scrubs_base64_urlsafe_hex(self):
        secret = util.FAKE_SECRET.encode()
        code = (
            "import os,base64;"
            "t=os.environ['GITHUB_TOKEN'].encode();"
            "print('b64:',base64.b64encode(t).decode());"
            "print('ub64:',base64.urlsafe_b64encode(t).decode());"
            "print('hex:',t.hex());"
            "print('HEX:',t.hex().upper())")
        result = self.exec_run("demo-github", util.child(code),
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0, result.stderr)
        combined = result.stdout
        self.assertNotIn(base64.b64encode(secret).decode(), combined)
        self.assertNotIn(base64.urlsafe_b64encode(secret).decode(), combined)
        self.assertNotIn(secret.hex(), combined)
        self.assertNotIn(secret.hex().upper(), combined)
        self.assertEqual(combined.count("[hushkey:redacted]"), 4,
                         combined)

    def test_multiple_profiles_all_scrubbed(self):
        code = (
            "import os;"
            "print(os.environ['GITHUB_TOKEN'],os.environ['OPENAI_API_KEY'])")
        result = self.exec_run(
            ["demo-github", "demo-openai"], util.child(code),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET,
                 "HK_TEST_OPENAI_KEY": util.FAKE_SECRET_2})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(util.FAKE_SECRET, result.stdout)
        self.assertNotIn(util.FAKE_SECRET_2, result.stdout)
        self.assertEqual(result.stdout.count("[hushkey:redacted]"), 2,
                         result.stdout)

    def test_dashdash_is_stripped(self):
        result = self.exec_run("demo-github", util.child("print('hi')"),
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0)
        self.assertIn("hi", result.stdout)

    def test_stdin_passthrough(self):
        result = self.exec_run(
            "demo-github",
            util.child("import sys;sys.stdout.write(sys.stdin.read())"),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET}, stdin="hello")
        self.assertEqual(result.stdout, "hello")
        self.assertNotIn(util.FAKE_SECRET, result.stdout)

    def test_unicode_secret_scrubbed(self):
        secret = "hk_demo_TESTTEST_\U0001f511k\u00e9y_\u00e9"  # foundry:ignore
        result = self.exec_run("demo-github", util.child(ECHO_TOKEN),
                               env={"HK_TEST_GITHUB_TOKEN": secret})
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(secret, result.stdout)
        self.assertNotIn(secret.encode().hex(), result.stdout)


class ExecExitCodes(util.Case):

    def test_child_exit_code_passthrough(self):
        result = self.exec_run(
            "demo-github", util.child("import sys;sys.exit(7)"),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 7)

    def test_child_zero(self):
        result = self.exec_run("demo-github", util.child("print('ok')"),
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0)

    def test_signal_exit_becomes_137(self):
        result = self.exec_run(
            "demo-github",
            util.child("import os,signal;os.kill(os.getpid(),signal.SIGKILL)"),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 137)

    def test_command_not_found_127(self):
        result = self.exec_run("demo-github", ["definitely-not-a-command-xyz"],
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 127)
        self.assertIn("command not found", result.stderr)

    def test_not_executable_126(self):
        script = self.write("plain.sh", "echo hi\n")
        result = self.exec_run("demo-github", [script],
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 126)
        self.assertIn("not executable", result.stderr)

    def test_timeout_kills_and_returns_124(self):
        result = self.exec_run(
            "demo-github",
            util.child("import time;print('start',flush=True);time.sleep(30)"),
            "--timeout", "2",
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 124)
        self.assertIn("timed out", result.stderr)
        self.assertIn("start", result.stdout)
        self.assertNotIn(util.FAKE_SECRET, result.stdout + result.stderr)

    def test_no_command_usage_4(self):
        result = util.run("exec", "--drawer", self.drawer_path,
                          "--profile", "demo-github")
        self.assertEqual(result.returncode, 4)

    def test_unknown_profile_125(self):
        result = self.exec_run("nope", util.child("print('x')"),
                               env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 125)
        self.assertIn("unknown profile", result.stderr)

    def test_missing_env_secret_125_without_value(self):
        # deliberately do NOT set HK_TEST_GITHUB_TOKEN
        result = util.run("exec", "--drawer", self.drawer_path,
                          "--profile", "demo-github", "--",
                          "python3", "-c", "print(1)")
        self.assertEqual(result.returncode, 125)
        self.assertIn("HK_TEST_GITHUB_TOKEN is not set", result.stderr)
        self.assertNotIn(util.FAKE_SECRET, result.stderr)

    def test_flag_validation_4(self):
        base = ["exec", "--drawer", self.drawer_path, "--profile",
                "demo-github", "--"]
        for bad in (["--timeout", "0"], ["--timeout", "999999"],
                    ["--max-output-kb", "0"], ["--max-output-kb", "99999"]):
            result = util.run(*(base[:-1] + bad + base[-1:]))
            self.assertEqual(result.returncode, 4, bad)


class ExecEnvPolicy(util.Case):

    def test_isolated_env_default(self):
        code = "import os;ks=sorted(os.environ);print('\\n'.join(ks))"
        result = self.exec_run(
            "demo-github", util.child(code),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET,
                 "AMBIENT_LEAK": "ambient-value-TESTTEST"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("AMBIENT_LEAK", result.stdout)

    def test_inherit_env_opt_in(self):
        code = "import os;print(os.environ.get('AMBIENT_LEAK',''))"
        result = self.exec_run(
            "demo-github", util.child(code), "--inherit-env",
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET,
                 "AMBIENT_LEAK": "ambient-value-TESTTEST"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ambient-value-TESTTEST", result.stdout)

    def test_pass_env_selective(self):
        code = "import os;print(os.environ.get('EXTRA_VAR','missing'))"
        result = self.exec_run(
            "demo-github", util.child(code), "--pass-env", "EXTRA_VAR",
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET,
                 "EXTRA_VAR": "extra-value-TESTTEST"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("extra-value-TESTTEST", result.stdout)

    def test_pass_env_unset_125(self):
        result = self.exec_run(
            "demo-github", util.child("print(1)"),
            "--pass-env", "NOT_SET_ANYWHERE",
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 125)
        self.assertIn("NOT_SET_ANYWHERE", result.stderr)

    def test_printenv_cannot_dump_ambient_secrets(self):
        code = ("import os,sys;"
                "[print(f'{k}={v}') for k,v in sorted(os.environ.items())]")
        result = self.exec_run(
            "demo-github", util.child(code),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET,
                 "AWS_SECRET_ACCESS_KEY": "ambient-aws-TESTTEST-secret"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("ambient-aws-TESTTEST-secret", result.stdout)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", result.stdout)


class ExecBounds(util.Case):

    def test_output_cap_truncates_scrubs_and_returns_125(self):
        payload = util.FAKE_SECRET + "-padding-" + "x" * 40000
        code = ("import os;print(os.environ['GITHUB_TOKEN'] + "
                "'-padding-' + 'x'*40000)")
        result = self.exec_run(
            "demo-github", util.child(code), "--max-output-kb", "1",
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertNotIn(util.FAKE_SECRET, result.stdout)
        self.assertIn("[hushkey:redacted]", result.stdout)
        self.assertIn("truncated at 1024 bytes", result.stdout)
        self.assertIn("output cap", result.stderr)

    def test_large_output_fully_scrubbed(self):
        code = ("import os;"
                "print('\\n'.join(os.environ['GITHUB_TOKEN'] "
                "for _ in range(2000)))")
        result = self.exec_run(
            "demo-github", util.child(code), "--max-output-kb", "512",
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(util.FAKE_SECRET, result.stdout)
        self.assertEqual(result.stdout.count("[hushkey:redacted]"), 2000,
                         result.stdout[:200])

    def test_double_exec_consistent(self):
        code = "import os;print(os.environ['GITHUB_TOKEN'])"
        env = {"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET}
        first = self.exec_run("demo-github", util.child(code), env=env)
        second = self.exec_run("demo-github", util.child(code), env=env)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.returncode, second.returncode)


if __name__ == "__main__":
    unittest.main()
