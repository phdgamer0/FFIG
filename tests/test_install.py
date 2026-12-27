#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
"""Tests for install.sh, ffig --update and ffig --uninstall.

    scripts/package.sh arch && python3 tests/test_install.py dist/ffig-arch-x86_64.tar.gz

Everything happens in temporary directories, with releases made up on the spot
and signed with a key of their own. Needs curl and the openssl command. With
--app the desktop app is started as well, which needs a display (or xvfb-run).
"""

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ARCHIVE = ""
TEST_APP = False
APP_ID = "com.phdgamer0.ffig"


def files_in(root):
    return sorted(os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs)


class InstallTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.prefix = os.path.join(self.dir, "a prefix & more")
        self.home = os.path.join(self.dir, "home")
        self.release = os.path.join(self.dir, "release")
        os.mkdir(self.home)
        os.mkdir(self.release)
        with tarfile.open(ARCHIVE) as t:
            t.extractall(self.dir, filter="fully_trusted") if sys.version_info >= (3, 12) else t.extractall(self.dir)
        self.key = os.path.join(self.dir, "key.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.key], check=True)
        public = subprocess.run(["openssl", "pkey", "-in", self.key, "-pubout", "-outform", "DER"],
                                check=True, capture_output=True).stdout[-32:]
        self.env = {**os.environ, "PREFIX": self.prefix, "HOME": self.home,
                    "FFIG_UPDATE_URL": "file://" + self.release, "FFIG_UPDATE_KEY": public.hex()}
        for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "FFIG_AUTORUN", "FFIG_CORE"):
            self.env.pop(name, None)

    def install(self):
        run = subprocess.run([os.path.join(self.dir, "ffig", "install.sh")], env=self.env,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    def ffig(self, *args):
        return subprocess.run([os.path.join(self.prefix, "bin", "ffig"), *args], env=self.env,
                              capture_output=True, text=True, timeout=60)

    def version(self):
        return self.ffig("--version").stdout.split()[1]

    def publish(self, version, sign_with=None):
        """A release in which ffig is a script that only knows its version."""
        with open(os.path.join(self.prefix, "share/ffig/target")) as f:
            name = f"ffig-{f.read().strip()}-x86_64.tar.gz"
        new = os.path.join(self.dir, "new")
        shutil.rmtree(new, ignore_errors=True)
        shutil.copytree(os.path.join(self.dir, "ffig"), os.path.join(new, "ffig"))
        files = os.path.join(new, "ffig", "files")
        with open(os.path.join(files, "bin", "ffig"), "w") as f:
            f.write(f"#!/bin/sh\necho ffig {version}\n")
        os.remove(os.path.join(files, "share/doc/ffig/SECURITY.md"))
        with open(os.path.join(files, "share/doc/ffig/NEWS"), "w") as f:
            f.write("new\n")
        archive = os.path.join(self.release, name)
        with tarfile.open(archive, "w:gz") as t:
            t.add(os.path.join(new, "ffig"), "ffig")
        with open(archive, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        latest = os.path.join(self.release, "latest.txt")
        with open(latest, "w") as f:
            f.write(f"ffig {version}\n{'0' * 64}  ffig-other-x86_64.tar.gz\n{digest}  {name}\n")
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", sign_with or self.key,
                        "-in", latest, "-out", latest + ".sig"], check=True)
        return archive


class Install(InstallTest):
    def test_install_and_uninstall_leave_nothing_behind(self):
        os.makedirs(os.path.join(self.prefix, "bin"))
        with open(os.path.join(self.prefix, "bin", "other"), "w") as f:
            f.write("not ours")
        out = self.install()
        self.assertIn("is not in your PATH", out)
        self.assertEqual(self.version(), re.search(r"ffig ([\d.]+)", out)[1])
        with open(os.path.join(self.prefix, "share/ffig/manifest")) as f:
            self.assertEqual(files_in(self.prefix), sorted(f.read().splitlines() + ["bin/other"]))
        with open(os.path.join(self.prefix, "share/applications/ffigui.desktop")) as f:
            self.assertIn(f'Exec="{self.prefix}/bin/ffigui"\n', f.read())
        run = self.ffig("--uninstall")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(files_in(self.prefix), ["bin/other"])
        self.assertFalse(os.path.exists(os.path.join(self.prefix, "share/ffig")))

    def test_settings_are_kept_unless_purged(self):
        settings = os.path.join(self.home, ".local/share", APP_ID)
        for flag, kept in (("--uninstall", True), ("--purge", False)):
            with self.subTest(flag):
                os.makedirs(settings, exist_ok=True)
                self.install()
                self.assertEqual(self.ffig(flag).returncode, 0)
                self.assertEqual(os.path.exists(settings), kept)

    def test_damaged_list_cannot_reach_other_files(self):
        self.install()
        victim = os.path.join(self.dir, "victim")
        for line in ("../victim", victim):
            with self.subTest(line):
                open(victim, "w").close()
                with open(os.path.join(self.prefix, "share/ffig/manifest"), "a") as f:
                    f.write(line + "\n")
                self.assertEqual(self.ffig("--uninstall").returncode, 1)
                self.assertTrue(os.path.exists(victim))
                self.install()  # must not follow the old list either
                self.assertTrue(os.path.exists(victim))

    def test_copy_that_was_not_installed(self):
        for flag in ("--update", "--uninstall"):
            run = subprocess.run([os.path.join(self.dir, "ffig/files/bin/ffig"), flag], env=self.env,
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 3)

    @unittest.skipIf(os.geteuid() == 0, "root can write everywhere")
    def test_no_permission(self):
        self.install()
        self.publish("99.0.0")
        before = files_in(self.prefix)
        os.chmod(os.path.join(self.prefix, "bin"), 0o555)
        self.addCleanup(os.chmod, os.path.join(self.prefix, "bin"), 0o755)
        for flag in ("--update", "--uninstall"):
            run = self.ffig(flag)
            self.assertEqual(run.returncode, 1)
            self.assertIn("sudo", run.stderr)
        self.assertEqual(files_in(self.prefix), before)


class Update(InstallTest):
    def setUp(self):
        super().setUp()
        self.install()
        self.current = self.version()

    def refused(self, why):
        run = self.ffig("--update")
        self.assertEqual(run.returncode, 1, run.stdout)
        self.assertIn(why, run.stderr)
        self.assertEqual(self.version(), self.current)

    def test_new_version_replaces_the_old_one(self):
        self.publish("99.0.0")
        run = self.ffig("--update")
        self.assertEqual(run.stdout, f"Updated ffig from {self.current} to 99.0.0\n", run.stderr)
        self.assertEqual(self.version(), "99.0.0")
        names = files_in(self.prefix)
        self.assertIn("share/doc/ffig/NEWS", names)
        self.assertNotIn("share/doc/ffig/SECURITY.md", names)
        with open(os.path.join(self.prefix, "share/ffig/manifest")) as f:
            self.assertEqual(sorted(f.read().split()), names)

    def test_same_or_older_version_changes_nothing(self):
        for version in (self.current, "0.9.9"):
            with self.subTest(version):
                self.publish(version)
                run = self.ffig("--update")
                self.assertEqual((run.returncode, run.stdout), (0, f"ffig {self.current} is up to date\n"))

    def test_foreign_signature(self):
        other = os.path.join(self.dir, "other.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", other], check=True)
        self.publish("99.0.0", sign_with=other)
        self.refused("not signed")

    def test_default_key_does_not_accept_test_releases(self):
        self.publish("99.0.0")
        del self.env["FFIG_UPDATE_KEY"]
        self.refused("not signed")

    def test_changed_release_information(self):
        self.publish("99.0.0")
        with open(os.path.join(self.release, "latest.txt"), "a") as f:
            f.write("\n")
        self.refused("not signed")

    def test_changed_archive(self):
        archive = self.publish("99.0.0")
        with open(archive, "ab") as f:
            f.write(b"x")
        self.refused("damaged")

    def test_missing_archive_and_missing_release(self):
        archive = self.publish("99.0.0")
        os.remove(archive)
        self.refused("curl failed")
        os.remove(os.path.join(self.release, "latest.txt"))
        self.refused("curl failed")

    def test_release_without_this_distribution(self):
        self.publish("99.0.0")
        with open(os.path.join(self.prefix, "share/ffig/target"), "w") as f:
            f.write("templeos\n")
        self.refused("not for templeos")


class App(InstallTest):
    def setUp(self):
        if not TEST_APP:
            self.skipTest("run with --app")
        super().setUp()
        self.install()

    def start(self, **env):
        with open(os.path.join(self.dir, "app.log"), "w") as log:
            app = subprocess.Popen([os.path.join(self.prefix, "bin", "ffigui")], env={**self.env, **env},
                                   stdout=log, stderr=log, start_new_session=True)

        def stop():
            try:
                os.killpg(app.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            app.wait()
        self.addCleanup(stop)
        return app

    def app_log(self):
        with open(os.path.join(self.dir, "app.log"), errors="replace") as f:
            return f.read()

    def wait_for(self, what, check):
        for _ in range(300):
            if check():
                return
            time.sleep(0.2)
        self.fail(f"timed out waiting for {what}\n{self.app_log()}")

    def test_scan_in_the_window(self):
        words = os.path.join(self.dir, "words")
        with open(words, "w") as f:
            f.write("index.html\nmissing\n")
        with open(os.path.join(self.dir, "index.html"), "w") as f:
            f.write("hello")
        server = subprocess.Popen([sys.executable, "-u", "-m", "http.server", "0", "--bind", "127.0.0.1",
                                   "-d", self.dir], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(server.stdout.close)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        port = re.search(r"port (\d+)", server.stdout.readline())[1]
        report = os.path.join(self.dir, "report.html")
        self.start(FFIG_AUTORUN=json.dumps({
            "url": f"http://127.0.0.1:{port}/FUZZ", "wordlist": words, "codes": "200",
            "settings": {"report": report}}))
        self.wait_for("the results", lambda: "ui-done" in self.app_log())
        with open(report) as f:
            self.assertIn("<code>/index.html</code>", f.read())

    def test_uninstalls_itself(self):
        first = self.start()
        settings = os.path.join(self.home, ".local/share", APP_ID)
        self.wait_for("the settings", lambda: os.path.exists(os.path.join(settings, "localstorage")))
        os.killpg(first.pid, signal.SIGKILL)
        first.wait()
        app = self.start(FFIG_AUTORUN='{"uninstall": true}')
        self.wait_for("the end", lambda: app.poll() is not None)
        self.assertEqual(files_in(self.prefix), [])
        time.sleep(1)  # the webview's own processes end a little later
        self.assertFalse(os.path.exists(settings), files_in(self.home))

    def test_updates_itself_when_it_starts(self):
        self.publish("99.0.0")
        self.start()
        self.wait_for("the update", lambda: self.version() == "99.0.0")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--app"]
    TEST_APP = "--app" in sys.argv
    if not args or not args[0].endswith(".tar.gz"):
        sys.exit(__doc__)
    ARCHIVE = os.path.abspath(args[0])
    unittest.main(argv=[sys.argv[0], *args[1:]])
