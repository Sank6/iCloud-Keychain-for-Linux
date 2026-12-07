"""Public API for frontends (desktop apps, tray icons, launchers, scripts).

Everything here is offline and read-only, like `icp show`, except `sync()`, which runs `icp sync`
in a child process so locking, pacing and backoff stay exactly as they are for the CLI. Sign-in is
deliberately not exposed: `icp login` belongs in a terminal.

The names in `__all__` are the supported surface; anything else under `icp.` is internal and may
change without notice.

    from icp import api

    for c in api.credentials():
        print(c.title or c.domain, c.username)
    print(api.sync_status().last_success)
"""

from __future__ import annotations

import dataclasses
import subprocess
import sys
import time

from . import paths, ratelimit
from . import totp as _totp
from .hme.client import HmeAlias as Alias
from .vault.host import Credential, is_wifi_password

__all__ = [
    "Account", "Alias", "Credential", "EXIT_SKIPPED", "SyncResult", "SyncStatus", "Unavailable",
    "account", "aliases", "credentials", "data_dir", "is_wifi_password", "keyring_in_use", "sync",
    "sync_command", "sync_status", "totp",
]

# `icp sync` exit code for a sync that was skipped (busy, too early, backing off, login needed).
EXIT_SKIPPED = 75

_ICLOUD_AUTH_TOKEN = "com.apple.gs.icloud.auth"


class Unavailable(Exception):
    """Local data exists but can't be opened: the keyring is locked or unavailable, or the
    master key no longer matches. The message is suitable to show to the user."""


@dataclasses.dataclass(frozen=True)
class Account:
    """The signed-in account. No secrets."""
    username: str
    signed_in_at: float              # unix seconds
    joined: bool                     # this device has joined the iCloud Keychain
    token_expires: float | None      # unix seconds; when the iCloud sign-in needs a refresh


@dataclasses.dataclass(frozen=True)
class SyncStatus:
    """Sync pacing state, the same fields as `icp status --json`. No secrets, no keyring."""
    signed_in: bool
    last_success: float | None
    last_attempt: float | None
    next_allowed: float | None
    failures: int
    needs_login: bool
    last_error: str
    vault_mtime: float | None        # changes whenever any sync rewrites the vault
    now: float


@dataclasses.dataclass(frozen=True)
class SyncResult:
    code: int                        # exit code of `icp sync`; EXIT_SKIPPED if skipped
    message: str                     # the last line it printed: a summary, or why it stopped

    @property
    def ok(self) -> bool:
        return self.code == 0

    @property
    def skipped(self) -> bool:
        return self.code == EXIT_SKIPPED


def data_dir():
    """The folder holding the encrypted vault, session and settings (a `pathlib.Path`)."""
    return paths.config_dir()


def keyring_in_use() -> bool:
    """False when the vault key had to be kept in a file because no Secret Service (KWallet,
    GNOME Keyring) was available. Doesn't touch the keyring."""
    return not paths.fallback_key_file().exists()


def credentials() -> list[Credential]:
    """Every credential in the local vault (logins, shared-group items, Wi-Fi networks).
    Empty when nothing has been synced yet. Raises `Unavailable` if the vault can't be decrypted;
    unlike internal readers, it never discards a vault it can't open."""
    from .vault.store import load_vault

    try:
        return load_vault(strict=True).all()
    except Exception as e:  # noqa: BLE001 - keyring locked/missing, key mismatch
        raise Unavailable(f"could not open the vault: {e}") from e


def aliases() -> list[Alias]:
    """Hide My Email aliases from the local cache (refreshed by `icp show` and `icp sync`).
    Raises `Unavailable` if the cache can't be decrypted."""
    from .hme.store import load_aliases

    try:
        return load_aliases(strict=True)
    except Exception as e:  # noqa: BLE001
        raise Unavailable(f"could not open the Hide My Email cache: {e}") from e


def totp(credential: Credential, at: float | None = None) -> dict | None:
    """The credential's current verification code as {"code", "expires", "period"}, or None if
    it has none. `expires` is the unix second the code rolls over."""
    return _totp.generate(credential.totp, at) or None


def account() -> Account | None:
    """The signed-in account, or None if not signed in. Reads the session, so it needs the
    keyring; raises `Unavailable` if it can't be opened."""
    from .auth import session
    from .octagon import client as octagon

    try:
        s = session.load()
    except Exception as e:  # noqa: BLE001
        raise Unavailable(f"could not open the saved sign-in: {e}") from e
    if not s:
        return None
    token = (s.get("app_tokens") or {}).get(_ICLOUD_AUTH_TOKEN) or {}
    return Account(
        username=str(s.get("username") or ""),
        signed_in_at=float(s.get("logged_in_at") or 0),
        joined=octagon.is_joined(s) or bool((s.get("octagon") or {}).get("peer_id")),
        token_expires=token["expiry"] / 1000 if token.get("expiry") else None,
    )


def sync_status(now: float | None = None) -> SyncStatus:
    """Sync pacing state. Cheap and safe to poll: it reads no secrets and never touches the
    keyring. Compare `vault_mtime` between polls to notice syncs made by another process."""
    st = ratelimit.load()
    vault = paths.vault_file()
    last_attempt = st.get("last_attempt")
    return SyncStatus(
        signed_in=paths.session_file().exists(),
        last_success=st.get("last_success"),
        last_attempt=last_attempt,
        next_allowed=(max(st.get("next_allowed", 0), last_attempt + ratelimit.MIN_INTERVAL)
                      if last_attempt else None),
        failures=int(st.get("failures", 0)),
        needs_login=bool(st.get("needs_login")),
        last_error=str(st.get("last_error", "")),
        vault_mtime=vault.stat().st_mtime if vault.exists() else None,
        now=time.time() if now is None else now,
    )


def sync_command(*, force: bool = False, background: bool = False,
                 anisette: str | None = None) -> list[str]:
    """The argv for `icp sync` with this interpreter, for frontends that run it asynchronously
    (e.g. with their own event loop). Exit code 0 is success, EXIT_SKIPPED a skip; the last line
    of stdout (success) or stderr (otherwise) says what happened."""
    argv = [sys.executable, "-m", "icp"]
    if anisette:
        argv += ["--anisette", anisette]
    argv.append("sync")
    if force:
        argv.append("--force")
    if background:
        argv.append("--background")
    return argv


def sync(*, force: bool = False, background: bool = True, anisette: str | None = None,
         timeout: float | None = 600) -> SyncResult:
    """Run `icp sync` and wait for it. Defaults to a background sync, which never signs in with
    the saved password or prompts for 2FA - a frontend has no terminal to prompt in."""
    try:
        p = subprocess.run(sync_command(force=force, background=background, anisette=anisette),
                           stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return SyncResult(1, "sync timed out")
    except OSError as e:
        return SyncResult(1, f"could not run icp sync: {e}")
    text = p.stdout if p.returncode == 0 else p.stderr
    last = (text.strip().splitlines() or [""])[-1].removeprefix("error: ")
    return SyncResult(p.returncode, last)
