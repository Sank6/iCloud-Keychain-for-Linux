"""The public frontend API (icp/api.py). Offline: a temp config dir and the keyring-less key file.

Run: .venv/bin/python -m unittest tests.test_api
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from icp import api, paths, ratelimit
from icp.hme.client import HmeAlias
from icp.vault.host import CredentialStore


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = {"XDG_CONFIG_HOME": self.tmp.name}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        # no Secret Service in CI: use the fallback key file
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)

    def test_empty_before_first_sync(self):
        self.assertIsNone(api.keyring_in_use())  # no key yet
        self.assertEqual(api.credentials(), [])
        self.assertEqual(api.aliases(), [])
        self.assertIsNone(api.account())
        st = api.sync_status(now=5)
        self.assertFalse(st.signed_in)
        self.assertIsNone(st.vault_mtime)
        self.assertIsNone(st.next_allowed)
        self.assertEqual(st.now, 5)

    def test_reads_vault_and_aliases(self):
        from icp.hme.store import save_aliases
        from icp.vault.store import save_vault

        uri = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6&period=30"
        save_vault(CredentialStore([
            api.Credential("github.com", "me", "pw", title="GitHub", totp=uri),
            api.Credential("AirPort", "Home-WiFi", "wifipw", title="Home-WiFi"),
        ]))
        save_aliases([HmeAlias("id", "a@icloud.com", "Shop", "", "me@x", True, "shop.com", 0.0)])

        creds = {c.domain: c for c in api.credentials()}
        self.assertEqual(creds["github.com"].password, "pw")
        self.assertTrue(api.is_wifi_password(creds["AirPort"].domain))
        self.assertEqual(api.aliases()[0].address, "a@icloud.com")

        code = api.totp(creds["github.com"], at=59)
        self.assertEqual((len(code["code"]), code["expires"], code["period"]), (6, 60, 30))
        self.assertIsNone(api.totp(creds["AirPort"]))
        self.assertIsNotNone(api.sync_status().vault_mtime)

    def test_undecryptable_vault_raises_and_is_kept(self):
        from icp.vault.store import save_vault

        save_vault(CredentialStore([api.Credential("a.com", "u", "p")]))
        paths.fallback_key_file().write_bytes(os.urandom(32))
        self.assertFalse(api.keyring_in_use())
        with self.assertRaises(api.Unavailable):
            api.credentials()
        self.assertTrue(paths.vault_file().exists())

    def test_account(self):
        from icp.auth import session

        session.save({"username": "me@icloud.com", "logged_in_at": 100,
                      "octagon": {"peer_id": "p", "joined": True},
                      "app_tokens": {"com.apple.gs.icloud.auth": {"expiry": 5_000}}})
        self.assertEqual(api.account(), api.Account("me@icloud.com", 100.0, True, 5.0))
        self.assertTrue(api.keyring_in_use() is False)  # CI has no Secret Service: key file
        self.assertTrue(api.sync_status().signed_in)

    def test_sync_status_matches_cli_json(self):
        st = {}
        ratelimit.record_failure(st, "boom", now=1000)
        ratelimit.record_attempt(st, now=1000)
        s = api.sync_status()
        self.assertEqual((s.failures, s.last_error, s.last_attempt), (1, "boom", 1000))
        self.assertEqual(s.next_allowed, 1000 + ratelimit.BACKOFF_BASE)

        out = subprocess.run([sys.executable, "-m", "icp", "status", "--json"],
                             capture_output=True, text=True, check=True).stdout
        data = json.loads(out)
        self.assertEqual(set(data), {"signed_in", "last_success", "last_attempt", "next_allowed",
                                     "failures", "needs_login", "last_error", "vault_mtime",
                                     "now"})
        self.assertEqual(data["last_error"], "boom")

    def test_sync_command(self):
        self.assertEqual(api.sync_command(), [sys.executable, "-m", "icp", "sync", "--background"])
        self.assertEqual(api.sync_command(force=True, background=False, anisette="http://a"),
                         [sys.executable, "-m", "icp", "--anisette", "http://a", "sync",
                          "--force"])

    def test_sync_not_signed_in(self):
        r = api.sync()
        self.assertFalse(r.ok)
        self.assertEqual((r.code, r.message), (1, "not signed in - run: icp login"))

    def test_sync_reports_skip(self):
        ratelimit.record_attempt({})  # just tried: the next one is too early
        r = api.sync()
        self.assertTrue(r.skipped)
        self.assertFalse(r.ok)
        self.assertTrue(r.message.startswith("skipped: too early"), r.message)

    def test_background_sync_never_signs_in(self):
        ratelimit.record_failure({}, "iCloud login needed", auth=True)
        r = api.sync(force=True)
        self.assertTrue(r.skipped)
        self.assertIn("login needed", r.message)


if __name__ == "__main__":
    unittest.main()
