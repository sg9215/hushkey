"""Regression pins for behaviors discovered and fixed during development.

Each test documents the exact regression it prevents.
"""

import base64
import os
import unittest

import util


class Regressions(util.Case):

    def test_mask_shape_is_exact_and_repeatable(self):
        engine = util.load_engine()
        secret = b"hk_demo_TESTTEST_regression_pin_value"
        exact, encoded = engine.secret_variants(secret)
        data = secret + b" pad " + secret
        scrubbed = engine.scrub(data, exact, encoded)
        self.assertEqual(
            scrubbed,
            engine.MASK + b" pad " + engine.MASK)

    def test_newline_variant_scrubbed_too(self):
        # a secret stored in a file with a trailing newline used to leave
        # the unstripped form unmasked when echoed back verbatim
        engine = util.load_engine()
        secret = b"hk_demo_TESTTEST_multiline"
        with_newline = secret + b"\n"
        exact, encoded = engine.secret_variants(with_newline)
        self.assertIn(secret, exact)
        self.assertIn(with_newline, exact)
        blob = b"start " + with_newline + b"end"
        self.assertNotIn(secret, engine.scrub(blob, exact, encoded))

    def test_short_secret_exact_only_threshold(self):
        # secrets < 8 bytes are scrubbed only in exact form (documented
        # threshold) - pin it so a future change is deliberate
        engine = util.load_engine()
        secret = b"abc12"
        exact, encoded = engine.secret_variants(secret)
        self.assertEqual(exact, [b"abc12"])
        self.assertEqual(encoded, [])

    def test_remainder_dash_is_stripped(self):
        # 'hushkey exec --profile x -- cmd' must never try to run a
        # command literally named '--'
        result = self.exec_run(
            "demo-github", util.child("import sys;print('ran')"),
            env={"HK_TEST_GITHUB_TOKEN": util.FAKE_SECRET})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ran", result.stdout)

    def test_variant_cap_bounded(self):
        engine = util.load_engine()
        exact, encoded = engine.secret_variants(b"X" * 64)
        self.assertLessEqual(len(exact), 8)
        self.assertLessEqual(len(encoded), 8)

    def test_drawer_property_only_schema(self):
        # a drawer that stores an actual value where a reference belongs
        # must be refused - this is the core supply-chain guarantee
        drawer = self.drawer({
            "leak": {"source": "env:ghp_TESTTEST_" + "a" * 36,
                     "inject_as": "GITHUB_TOKEN"}})
        result = util.run("list", "--drawer", drawer)
        self.assertEqual(result.returncode, 0)  # it IS a valid env: ref
        # but a bare literal is refused:
        drawer2 = self.drawer({
            "leak": {"source": "ghp_TESTTEST_" + "a" * 36,
                     "inject_as": "GITHUB_TOKEN"}})
        result2 = util.run("list", "--drawer", drawer2)
        self.assertEqual(result2.returncode, 3)
        self.assertIn("literal secrets", result2.stderr)


if __name__ == "__main__":
    unittest.main()
