"""Drawer loading, validation and lifecycle tests."""

import json
import os
import stat
import unittest

import util


class DrawerValidation(util.Case):

    def test_init_creates_0600_and_refuses_overwrite(self):
        drawer = self.path("fresh/drawer.json")
        result = util.run("init", "--drawer", drawer)
        self.assertEqual(result.returncode, 0, result.stderr)
        mode = stat.S_IMODE(os.stat(drawer).st_mode)
        self.assertEqual(mode, 0o600)
        data = json.load(open(drawer, encoding="utf-8"))
        self.assertEqual(data["version"], 1)
        second = util.run("init", "--drawer", drawer)
        self.assertEqual(second.returncode, 3)
        self.assertIn("refusing to overwrite", second.stderr)

    def test_init_atomic_no_tmp_leftover(self):
        drawer = self.path("fresh2/drawer.json")
        util.run("init", "--drawer", drawer)
        self.assertFalse(os.path.exists(drawer + ".tmp"))

    def test_load_valid_drawer(self):
        result = util.run("list", "--drawer", self.drawer_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("demo-github", result.stdout)
        self.assertIn("env:HK_TEST_GITHUB_TOKEN", result.stdout)

    def test_refuses_literal_secret_value(self):
        drawer = self.drawer({
            "bad": {"source": util.FAKE_SECRET, "inject_as": "X"}})
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("literal secrets", result.stderr)
        self.assertNotIn(util.FAKE_SECRET, result.stderr)

    def test_refuses_wrong_version(self):
        path = self.write("drawer.json", json.dumps({"version": 2}))
        result = util.run("list", "--drawer", path)
        self.assertEqual(result.returncode, 3)
        self.assertIn("version", result.stderr)

    def test_refuses_malformed_json(self):
        path = self.write("drawer.json", "{not json")
        result = util.run("list", "--drawer", path)
        self.assertEqual(result.returncode, 3)
        self.assertIn("JSON", result.stderr)

    def test_refuses_extra_fields(self):
        drawer = self.drawer({
            "x": {"source": "env:A", "inject_as": "B", "note": "hi"}})
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("exactly", result.stderr)

    def test_refuses_bad_profile_name(self):
        drawer = self.drawer({"Bad_Name": {"source": "env:A", "inject_as": "B"}})
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("profile name", result.stderr)

    def test_refuses_bad_inject_as(self):
        drawer = self.drawer({"x": {"source": "env:A", "inject_as": "1bad"}})
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("inject_as", result.stderr)

    def test_refuses_bad_env_name_in_source(self):
        drawer = self.drawer({"x": {"source": "env:1bad", "inject_as": "B"}})
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("env variable name", result.stderr)

    def test_refuses_empty_profiles(self):
        path = self.write("drawer.json",
                          json.dumps({"version": 1, "profiles": {}}))
        result = util.run("list", "--drawer", path)
        self.assertEqual(result.returncode, 3)
        self.assertIn("non-empty", result.stderr)

    def test_refuses_oversized_drawer(self):
        drawer = self.drawer({
            "x": {"source": "env:A", "inject_as": "B"}})
        with open(drawer, "a", encoding="utf-8") as handle:
            handle.write(" " * (70 * 1024))
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 3)
        self.assertIn("exceeds", result.stderr)

    def test_warns_on_loose_permissions_but_loads(self):
        drawer = self.drawer({"x": {"source": "env:A", "inject_as": "B"}})
        os.chmod(drawer, 0o644)
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 0)
        self.assertIn("0600", result.stderr)

    def test_missing_drawer_errors(self):
        result = util.run("list", "--drawer", self.path("nope.json"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("drawer not found", result.stderr)

    def test_list_never_shows_values(self):
        result = util.run("list", "--drawer", self.drawer_path,
                          env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(util.FAKE_SECRET, result.stdout)
        self.assertNotIn(util.FAKE_SECRET, result.stderr)

    def test_file_source_with_home_tilde(self):
        secret = self.write("key.pem", "TESTTEST-secret-material\n")
        home = self.dir
        drawer = self.write("drawer.json", json.dumps({
            "version": 1,
            "profiles": {"pem": {"source": "file:~/key.pem",
                                 "inject_as": "PEM"}},
        }))
        result = util.run("exec", "--drawer", drawer, "--profile", "pem",
                          "--", *util.child(
                              "import os;print(os.environ['PEM'])"),
                          env={"HOME": home})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("TESTTEST-secret-material", result.stdout)
        self.assertIn("[hushkey:redacted]", result.stdout)


if __name__ == "__main__":
    unittest.main()
