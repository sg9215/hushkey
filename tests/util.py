"""Shared helpers for the hushkey test suite (black-box CLI + in-process)."""

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(REPO, "hushkey.py")
PY = sys.executable

FAKE_SECRET = "hk_demo_TESTTEST_token_4f7a9c2e8b1d6a3f"
FAKE_SECRET_2 = "hk_demo_TESTTEST_key2_7712bb4e9d0c53aa"


def run(*args, timeout=60, stdin=None, env=None):
    cmd = [PY, ENGINE] + [str(a) for a in args]
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout, input=stdin, env=merged)


def load_engine():
    spec = importlib.util.spec_from_file_location("hushkey", ENGINE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def drawer_env(tmp, profiles):
    """Write a drawer.json in tmp; returns (path, {name: (source, inject)})."""
    path = os.path.join(tmp, "drawer.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "profiles": profiles}, handle, indent=2)
    os.chmod(path, 0o600)
    return path


def child(code):
    """A python child snippet runner argument."""
    return [PY, "-c", code]


class Case(unittest.TestCase):
    """A temp directory plus one-command helpers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="hushkey-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, text):
        path = self.path(name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def write_bytes(self, name, data):
        path = self.path(name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def drawer(self, profiles):
        return drawer_env(self.dir, profiles)

    def exec_run(self, profile, argv, *extra, env=None, stdin=None):
        profiles = profile if isinstance(profile, list) else [profile]
        args = ["exec", "--drawer", self.drawer_path, "--timeout", "20"]
        for name in profiles:
            args += ["--profile", name]
        args += list(extra) + ["--"] + argv
        return run(*args, env=env, stdin=stdin)

    def audit(self, transcript, *extra, env=None):
        return run("audit", "--drawer", self.drawer_path, transcript,
                   *extra, env=env)

    def audit_json(self, transcript, *extra, env=None):
        result = self.audit(transcript, "--format", "json", *extra, env=env)
        return result, (json.loads(result.stdout) if result.stdout else None)

    # a standard drawer available to every test
    @property
    def drawer_path(self):
        if not hasattr(self, "_drawer_path"):
            self._drawer_path = self.drawer({
                "demo-github": {
                    "source": "env:HK_TEST_GITHUB_TOKEN",
                    "inject_as": "GITHUB_TOKEN",
                },
                "demo-openai": {
                    "source": "env:HK_TEST_OPENAI_KEY",
                    "inject_as": "OPENAI_API_KEY",
                },
                "demo-from-file": {
                    "source": "file:%s" % self.secret_file,
                    "inject_as": "FILE_SECRET",
                },
            })
        return self._drawer_path

    @property
    def secret_file(self):
        if not hasattr(self, "_secret_file"):
            self._secret_file = self.write("secret.txt",
                                            FAKE_SECRET_2 + "\n")
        return self._secret_file
