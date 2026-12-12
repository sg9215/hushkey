"""audit command tests: detection, masking, formats, exit codes."""

import base64
import json
import os
import unittest

import util


def leaky_transcript():
    secret = util.FAKE_SECRET
    return (
        "user: deploy the service please\n"
        "agent: using token %s now\n"
        "agent: pushing manifest\n"
        "agent: env dump: %s\n"
        "agent: also here is a classic one: ghp_TESTTEST"
        "9f2a7c4d1e6b8a3f5c0d2e4f6a8b0c2d4e6f8a1b\n"
        "agent: key material:\n"
        "-----BEGIN TESTTEST RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA TESTTEST\n"
        "-----END RSA PRIVATE KEY-----\n"
        "agent: config api_key = \"TESTTEST_super_secret_value_7712aabbccdd\"\n"
        % (secret, base64.b64encode(secret.encode()).decode()))


class AuditDetection(util.Case):

    def setUp(self):
        super().setUp()
        self.env = {"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET,
                    "HK_TEST_OPENAI_KEY": util.FAKE_SECRET_2}

    def test_clean_transcript_exit_0(self):
        transcript = self.write("clean.txt",
                                 "user: hello\nagent: hi there, deploying now\n")
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Verdict: CLEAN", result.stdout)

    def test_exact_secret_KZ001(self):
        transcript = self.write("leak.txt",
                                 "agent: token is %s\n" % util.FAKE_SECRET)
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-001", result.stdout)
        self.assertIn("demo-github", result.stdout)
        self.assertIn("EXPOSED", result.stdout)

    def test_encoded_secret_KZ002(self):
        encoded = base64.b64encode(util.FAKE_SECRET.encode()).decode()
        transcript = self.write("leak.txt", "agent: blob %s\n" % encoded)
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-002", result.stdout)

    def test_hex_encoding_KZ002(self):
        transcript = self.write("leak.txt",
                                 "agent: hex %s\n" % util.FAKE_SECRET.encode().hex())
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-002", result.stdout)

    def test_file_secret_with_newline_matches_stripped(self):
        transcript = self.write("leak.txt",
                                 "agent: key %s\n" % util.FAKE_SECRET_2)
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("demo-from-file", result.stdout)

    def test_known_token_formats_KZ003(self):
        body = "\n".join([
            "ghp_TESTTEST" + "a" * 28,
            "github_pat_TESTTEST_" + "B" * 40,
            "AKIATESTTEST12",  # near miss: AKIA + <16 chars -> no match
            "AKIA" + "TESTTEST12345678",
            "sk-proj-TESTTESTabcdefghij1234567890",
            "xoxb-TESTTEST-1234567890abcdef",  # foundry:ignore
            "AIza" + "a" * 35,
            "npm_" + "c" * 36,
            "glpat-" + "d" * 24,
        ])
        transcript = self.write("leak.txt", body + "\n")
        result, report = self.audit_json(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        codes = [f for f in report["findings"] if f["code"] == "KZ-003"]
        self.assertEqual(len(codes), 8, result.stdout)

    def test_pem_block_KZ004(self):
        transcript = self.write(
            "leak.txt",
            "-----BEGIN TESTTEST OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n")
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-004", result.stdout)

    def test_assignment_KZ005_and_benign_not_flagged(self):
        body = ("password = TESTTEST_simplevalue123456\n"
                "title = Deployment Notes\n")
        transcript = self.write("leak.txt", body)
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-005", result.stdout)
        self.assertNotIn("Deployment Notes", result.stdout)

    def test_full_leaky_transcript_all_families(self):
        transcript = self.write("leaky.txt", leaky_transcript())
        result, report = self.audit_json(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        found = {f["code"] for f in report["findings"]}
        for code in ("KZ-001", "KZ-002", "KZ-003", "KZ-004", "KZ-005"):
            self.assertIn(code, found, code)

    def test_line_numbers_and_occurrences(self):
        body = ("line one\nline two %s\nline three %s\n" %
                (util.FAKE_SECRET, util.FAKE_SECRET))
        transcript = self.write("leak.txt", body)
        result, report = self.audit_json(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        finding = [f for f in report["findings"] if f["code"] == "KZ-001"][0]
        self.assertEqual(finding["occurrences"], 2)
        self.assertEqual(finding["lines"], [2, 3])

    def test_masked_previews_never_leak(self):
        transcript = self.write("leak.txt",
                                 "agent: %s\n" % util.FAKE_SECRET)
        result = self.audit(transcript, env=self.env)
        self.assertNotIn(util.FAKE_SECRET, result.stdout)
        self.assertNotIn(base64.b64encode(
            util.FAKE_SECRET.encode()).decode(), result.stdout)

    def test_json_format_schema(self):
        transcript = self.write("leak.txt",
                                 "agent: %s\n" % util.FAKE_SECRET)
        result, report = self.audit_json(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(report["tool"], "hushkey")
        self.assertEqual(report["summary"]["verdict"], "EXPOSED")
        self.assertIn("findings", report)
        self.assertIn("drawer", report)
        self.assertEqual(report["drawer"]["resolved"],
                         ["demo-from-file", "demo-github", "demo-openai"])

    def test_unresolved_profile_noted_not_fatal(self):
        transcript = self.write("leak.txt", "nothing to see\n")
        result = self.audit(transcript, env={"HK_TEST_GITHUB_TOKEN":
                                             util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0)
        self.assertIn("1 unresolved", result.stdout)

    def test_two_profiles_same_secret_both_reported(self):
        secret = util.FAKE_SECRET
        drawer = self.drawer({
            "one": {"source": "env:HK_A", "inject_as": "A"},
            "two": {"source": "env:HK_B", "inject_as": "B"},
        })
        transcript = self.write("leak.txt", "agent: %s\n" % secret)
        result = util.run("audit", "--drawer", drawer, transcript,
                         env={"HK_A": secret, "HK_B": secret})
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout.count("KZ-001"), 2)

    def test_deterministic_report(self):
        transcript = self.write("leak.txt", leaky_transcript())
        first = self.audit(transcript, env=self.env)
        second = self.audit(transcript, env=self.env)
        self.assertEqual(first.stdout, second.stdout)

    def test_missing_transcript_3(self):
        result = self.audit(self.path("nope.txt"), env=self.env)
        self.assertEqual(result.returncode, 3)
        self.assertIn("transcript not found", result.stderr)

    def test_oversized_transcript_refused(self):
        transcript = self.write("big.txt", "x" * (1024 * 1024 + 2048))
        result = self.audit(transcript, "--max-mb", "1", env=self.env)
        self.assertEqual(result.returncode, 3)
        self.assertIn("exceeds", result.stderr)

    def test_binary_transcript_scanned_without_crash(self):
        data = (b"\x00\x01\x02log\x00" + util.FAKE_SECRET.encode() + b"\x00\x03")
        transcript = self.write_bytes("bin.txt", data)
        result = self.audit(transcript, env=self.env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-001", result.stdout)

    def test_explicit_drawer_missing_3(self):
        transcript = self.write("clean.txt", "hello\n")
        result = util.run("audit", "--drawer", self.path("nope.json"),
                          transcript)
        self.assertEqual(result.returncode, 3)

    def test_no_default_drawer_format_only(self):
        home = self.path("empty-home")
        os.makedirs(home, exist_ok=True)
        transcript = self.write(
            "leak.txt", "agent: ghp_TESTTEST" + "a" * 30 + "\n")
        result = util.run("audit", transcript, env={"HOME": home})
        self.assertEqual(result.returncode, 2)
        self.assertIn("KZ-003", result.stdout)
        self.assertIn("scanning token formats", result.stderr.lower())

    def test_audit_report_contains_no_secret_bytes(self):
        transcript = self.write("leak.txt", leaky_transcript())
        result = self.audit(transcript, env=self.env)
        blob = (result.stdout + result.stderr).encode()
        self.assertNotIn(util.FAKE_SECRET.encode(), blob)
        self.assertNotIn(base64.b64encode(util.FAKE_SECRET.encode()), blob)


if __name__ == "__main__":
    unittest.main()
