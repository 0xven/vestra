"""Password login, sessions, and SSO account linking.

Replaces the client-asserted X-NullExpert-Actor header (KLR-021). A session is a
high-entropy token; only its SHA-256 digest is stored, so a copy of the
database alone cannot be replayed as a cookie. Password hashing uses stdlib
`hashlib.scrypt` - no third-party crypto dependency exists anywhere in this
project and none is needed here.

SSO trust model: the authorization code is exchanged for tokens directly
between this server and the identity provider's token endpoint over HTTPS
(the browser never sees the tokens), and the access token is proven live by
calling the provider's own userinfo endpoint with it. That sidesteps needing
to verify an ID token's JWT signature locally, which would require adding a
crypto dependency this project has avoided everywhere else. Any
standards-compliant OIDC provider (Entra ID, Okta, and others) plugs in
through the same five endpoints in configuration - see
`config/config.example.yaml` - so adding one is a config change, not code.

Role mapping: a provider's optional `role_mapping` block turns the groups
claim in that userinfo response into a NullExpert role at every SSO sign-in. Group
names are read from the userinfo response and nowhere else. A rule naming a
role that does not exist in the user's org grants nothing: it is skipped and
audited. The last active admin is never demoted by a mapping.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore import mail
from src.appstore.errors import AuthenticationError, ConflictError, NotFoundError, ValidationError
from src.appstore.roles import role_name, role_permissions
from src.appstore.store import Actor, AppStore, utc_now
from src.brand import PRODUCT_NAME
from src.config import is_production

SESSION_LIFETIME = timedelta(hours=12)
SESSION_MAX_AGE = timedelta(days=7)
SSO_STATE_LIFETIME = timedelta(minutes=10)
MAX_FAILED_LOGINS = 8
LOCKOUT = timedelta(minutes=15)
RESET_TOKEN_LIFETIME = timedelta(minutes=30)
_RESET_DEBOUNCE = timedelta(seconds=60)
MIN_PASSWORD_LENGTH = 8
# One message for every sign-in refusal, so the reply never says whether the
# address has an account, whether it is locked, or how it signs in.
INVALID_LOGIN_MESSAGE = "Invalid email or password"
_MAX_REDIRECT_LENGTH = 2000
_dummy_hash: Optional[str] = None
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1
ROLE_MAPPING_MAX_RULES = 100
_MAX_GROUP_LENGTH = 256
_MAX_ROLE_KEY_LENGTH = 60
_RESET_MAIL_MAX_WORKERS = 8
_RESET_MAIL_SEMAPHORE = threading.BoundedSemaphore(_RESET_MAIL_MAX_WORKERS)
_RESET_MAIL_THREADS_LOCK = threading.Lock()
_RESET_MAIL_THREADS: List[threading.Thread] = []


def _future(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) + delta).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(at: str) -> datetime:
    return datetime.strptime(at[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _in_future(at: Optional[str]) -> bool:
    if not at:
        return False
    try:
        return _parse(at) > datetime.now(timezone.utc)
    except ValueError:
        return False


def _org_str(org_id: Optional[Any]) -> Optional[str]:
    """str(None) is the literal string "None", which reaches set_config and
    fails as an invalid UUID with a confusing error. A NULL org_id on a user
    row should not normally happen (org_id is NOT NULL on `users`), but if it
    ever does, pass None through so the failure mode is a clear "no org
    context" rather than a cryptic UUID parse error.
    """
    return None if org_id is None else str(org_id)


def _older_than(at: Optional[str], age: timedelta) -> bool:
    """True when `at` is more than `age` ago. An unreadable time counts as old."""
    if not at:
        return True
    try:
        return _parse(at) + age < datetime.now(timezone.utc)
    except ValueError:
        return True


def _expired(at: Optional[str]) -> bool:
    if not at:
        return False
    try:
        return _parse(at) < datetime.now(timezone.utc)
    except ValueError:
        return False


def safe_redirect_path(value: Any) -> str:
    """A same-site path to send a browser to after sign-in, or "/".

    Only a relative path that starts with a single slash is accepted. A start
    of two slashes, or of a slash and a backslash, would be read as another
    host. Any control character is refused too: a browser drops a tab or
    newline inside a URL (slash, tab, slash becomes two slashes), and a
    carriage return or line feed could split the Location header. Everything
    else, including absolute URLs, falls back to "/".
    """
    if not isinstance(value, str) or not value.startswith("/") or len(value) > _MAX_REDIRECT_LENGTH:
        return "/"
    if value.startswith("//") or value.startswith("/\\"):
        return "/"
    if any(ord(char) < 0x20 or ord(char) == 0x7F or 0x80 <= ord(char) < 0xA0 for char in value):
        return "/"
    return value


# --------------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return "scrypt$%d$%d$%d$%s$%s" % (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, salt.hex(), digest.hex())


def _burn_password_check(password: str) -> None:
    """Spends the time of one password check, so refusing an address that has no
    usable password takes as long as refusing a wrong one."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_urlsafe(16))
    verify_password(password, _dummy_hash)


def verify_password(password: str, stored: Optional[str]) -> bool:
    if not stored:
        return False
    try:
        algo, n, r, p, salt_hex, hash_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p)
        )
        return hmac.compare_digest(digest, bytes.fromhex(hash_hex))
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------- sessions

def _token_id(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _start_session(store: AppStore, actor: Actor, action: str, user_agent: str) -> str:
    token = secrets.token_urlsafe(32)
    now = utc_now()
    with store.write(actor, action, "session", _token_id(token), org_id=actor.org_id, summary="Signed in") as connection:
        connection.execute(
            "INSERT INTO sessions (id, org_id, user_id, created_at, expires_at, last_seen_at, user_agent) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (_token_id(token), actor.org_id, actor.user_id, now, _future(SESSION_LIFETIME), now, user_agent[:200]),
        )
    return token


def resolve_session(store: AppStore, token: Optional[str]) -> Optional[Tuple[Actor, str]]:
    if not token:
        return None
    token_id = _token_id(token)
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT s.expires_at, s.created_at, u.id, u.org_id, u.name, u.role, u.active FROM sessions s "
                "JOIN users u ON u.id = s.user_id WHERE s.id = %s",
                (token_id,),
            )
            row = cur.fetchone()
        if row is None or not row["active"] or _expired(row["expires_at"]):
            return None
        # Activity slides the 12 hour idle expiry, but never past an absolute
        # cap from sign-in, so a token in steady use still has to sign in again.
        if _older_than(row["created_at"], SESSION_MAX_AGE):
            return None
        # Slide the expiry forward on activity. Best-effort bookkeeping, not a
        # domain mutation, so it does not go through the audited write() path.
        connection.execute(
            "UPDATE sessions SET last_seen_at = %s, expires_at = %s WHERE id = %s",
            (utc_now(), _future(SESSION_LIFETIME), token_id),
        )
        connection.commit()
    user_id, org_id, name, role = row["id"], row["org_id"], row["name"], row["role"]
    return store.build_actor(user_id, name, role, _org_str(org_id)), _org_str(org_id)


def revoke_session(store: AppStore, token: Optional[str]) -> None:
    if not token:
        return
    with store.read(org_id=None) as connection:
        connection.execute("DELETE FROM sessions WHERE id = %s", (_token_id(token),))
        connection.commit()


# ------------------------------------------------------------------ password login

def login_with_password(
    store: AppStore, email: str, password: str, user_agent: str
) -> Tuple[Actor, str, str]:
    email = email.strip().lower()
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, org_id, name, role, active, password_hash, locked_until FROM users WHERE email = %s",
                (email,),
            )
            row = cur.fetchone()

    if row is None:
        _burn_password_check(password)
        raise AuthenticationError(INVALID_LOGIN_MESSAGE)
    user_id, org_id, name, role, active, password_hash, locked_until = (
        row["id"], row["org_id"], row["name"], row["role"], row["active"], row["password_hash"], row["locked_until"],
    )
    # An inactive, locked, or password-less account gets the same reply a wrong
    # password does. The lockout itself is unchanged: a locked account refuses
    # even the right password until `locked_until` passes.
    if not active or _in_future(locked_until) or not password_hash:
        _burn_password_check(password)
        raise AuthenticationError(INVALID_LOGIN_MESSAGE)

    actor = store.build_actor(user_id, name, role, _org_str(org_id))
    if not verify_password(password, password_hash):
        _record_failed_login(store, actor)
        raise AuthenticationError(INVALID_LOGIN_MESSAGE)

    token = secrets.token_urlsafe(32)
    now = utc_now()
    with store.write(
        actor, "auth.login", "session", _token_id(token), org_id=actor.org_id, summary="Signed in"
    ) as connection:
        connection.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = %s", (actor.user_id,)
        )
        connection.execute(
            "INSERT INTO sessions (id, org_id, user_id, created_at, expires_at, last_seen_at, user_agent) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (_token_id(token), actor.org_id, actor.user_id, now, _future(SESSION_LIFETIME), now, user_agent[:200]),
        )
    return actor, token, _org_str(org_id)


def wait_for_password_reset_emails(timeout: float = 5.0) -> None:
    """Wait for any in-flight background password reset emails to finish."""
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        with _RESET_MAIL_THREADS_LOCK:
            alive = [thread for thread in _RESET_MAIL_THREADS if thread.is_alive()]
            _RESET_MAIL_THREADS[:] = alive
        if not alive:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        alive[0].join(timeout=min(remaining, 0.2))


def _dispatch_password_reset_email(
    store: AppStore,
    config: Dict[str, Any],
    org_id: str,
    to_email: str,
    name: str,
    reset_url: str,
    *,
    async_dispatch: bool = True,
) -> None:
    """Dispatch reset email off the request thread when SMTP is configured.

    Running SMTP off-thread keeps `/api/v1/auth/forgot-password` latency
    comparable whether or not an account matched, closing the SMTP timing side
    channel without changing synchronous dev/test behavior when SMTP is unset.
    """
    if not async_dispatch or not mail.is_configured(config):
        _send_password_reset_email(store, config, org_id, to_email, name, reset_url)
        return

    if not _RESET_MAIL_SEMAPHORE.acquire(blocking=False):
        print("[auth] password reset email worker pool saturated; skipping background send")
        return

    def _worker() -> None:
        try:
            _send_password_reset_email(store, config, org_id, to_email, name, reset_url)
        finally:
            _RESET_MAIL_SEMAPHORE.release()

    thread = threading.Thread(target=_worker, name="vestra-reset-mail", daemon=True)
    with _RESET_MAIL_THREADS_LOCK:
        _RESET_MAIL_THREADS[:] = [t for t in _RESET_MAIL_THREADS if t.is_alive()]
        _RESET_MAIL_THREADS.append(thread)
    try:
        thread.start()
    except BaseException:
        _RESET_MAIL_SEMAPHORE.release()
        raise


def request_password_reset(store: AppStore, config: Dict[str, Any], email: str, reset_url_base: str) -> None:
    """Emails a one-time reset link, but only if the address matches an
    active, password-based account. Always returns normally either way - the
    HTTP layer gives an identical response regardless of the outcome here,
    so this can never become an oracle for which emails have an account.
    """
    email = email.strip().lower()
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, org_id, name, active, password_hash FROM users WHERE email = %s", (email,)
            )
            row = cur.fetchone()
    if row is None:
        _token_id(secrets.token_urlsafe(32))
        return
    user_id, org_id, name, active, password_hash = (
        row["id"], row["org_id"], row["name"], row["active"], row["password_hash"],
    )
    if not active or not password_hash:
        _token_id(secrets.token_urlsafe(32))
        return

    with store.read(org_id=_org_str(org_id)) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM password_reset_tokens WHERE user_id = %s AND used_at IS NULL AND created_at > %s",
                (user_id, _future(-_RESET_DEBOUNCE)),
            )
            recent = cur.fetchone()
    if recent is not None:
        _token_id(secrets.token_urlsafe(32))
        return  # A link went out moments ago; do not send a second one yet.

    token = secrets.token_urlsafe(32)
    with store.write(
        Actor.system(), "auth.password_reset_requested", "user", user_id, org_id=_org_str(org_id),
        summary="Password reset link requested",
    ) as connection:
        connection.execute(
            "INSERT INTO password_reset_tokens (id, org_id, user_id, created_at, expires_at) VALUES (%s, %s, %s, %s, %s)",
            (_token_id(token), org_id, user_id, utc_now(), _future(RESET_TOKEN_LIFETIME)),
        )
    _dispatch_password_reset_email(
        store, config, _org_str(org_id), email, str(name), "%s?token=%s" % (reset_url_base, token)
    )


def _send_password_reset_email(
    store: AppStore, config: Dict[str, Any], org_id: str, to_email: str, name: str, reset_url: str
) -> None:
    if not mail.is_configured(config):
        # No SMTP configured is a server setup gap, not something to reveal to
        # whoever asked for the reset. In development the link is printed:
        # grab it from `scripts/nullexpert.sh logs` instead of an inbox. In
        # production a log is not a mailbox, so neither the link nor the
        # address is written.
        if is_production(config):
            print("[auth] password reset requested; SMTP not configured")
        else:
            print("[auth] SMTP is not configured; reset link for %s: %s" % (to_email, reset_url))
        return

    body = (
        "Hi %s,\n\nUse the link below to reset your %s password. It expires in 30 minutes and works once.\n\n"
        "%s\n\nIf you did not request this, ignore this email and your password will stay unchanged."
        % (name or to_email, PRODUCT_NAME, reset_url)
    )
    try:
        mail.send_mail(config, to_email, "Reset your %s password" % PRODUCT_NAME, body)
    except (smtplib.SMTPException, OSError) as exc:
        print("[auth] Could not send the password reset email to %s: %s" % (to_email, exc))
        with store.write(
            Actor.system(), "security.password_reset_email_failed", "security", to_email, org_id=org_id,
            summary="The password reset email could not be sent; check the smtp: config block",
        ):
            pass


def redeem_password_reset(store: AppStore, token: str, new_password: str) -> None:
    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise ValidationError("Password must be at least %d characters" % MIN_PASSWORD_LENGTH, detail={"field": "password"})
    token_id = _token_id(token)
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT prt.user_id, prt.org_id, prt.expires_at, prt.used_at, u.name, u.role, u.active "
                "FROM password_reset_tokens prt JOIN users u ON u.id = prt.user_id WHERE prt.id = %s",
                (token_id,),
            )
            row = cur.fetchone()
    if row is None:
        raise AuthenticationError("This reset link is invalid or has expired. Request a new one.")
    user_id, org_id, expires_at, used_at, name, role, active = (
        row["user_id"], row["org_id"], row["expires_at"], row["used_at"], row["name"], row["role"], row["active"],
    )
    if used_at is not None or not active or _expired(expires_at):
        raise AuthenticationError("This reset link is invalid or has expired. Request a new one.")

    actor = store.build_actor(user_id, name, role, _org_str(org_id))
    with store.write(
        actor, "auth.password_reset_completed", "user", user_id, org_id=_org_str(org_id),
        summary="Password reset via emailed link",
    ) as connection:
        connection.execute(
            "UPDATE users SET password_hash = %s, failed_login_count = 0, locked_until = NULL WHERE id = %s",
            (hash_password(new_password), user_id),
        )
        connection.execute("UPDATE password_reset_tokens SET used_at = %s WHERE id = %s", (utc_now(), token_id))
        # A reset invalidates every session that trusted the old password.
        connection.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))


def _record_failed_login(store: AppStore, actor: Actor) -> None:
    with store.write(
        actor, "auth.login_failed", "user", actor.user_id, org_id=actor.org_id, summary="Failed sign-in"
    ) as connection:
        # One atomic increment. Reading the count and writing count + 1 let
        # parallel wrong guesses overwrite each other, so the account never
        # reached the lockout threshold.
        with connection.cursor() as cur:
            cur.execute(
                "UPDATE users SET failed_login_count = failed_login_count + 1 WHERE id = %s "
                "RETURNING failed_login_count",
                (actor.user_id,),
            )
            row = cur.fetchone()
        count = row["failed_login_count"] if row else MAX_FAILED_LOGINS
        locked_until = _future(LOCKOUT) if count >= MAX_FAILED_LOGINS else None
        if locked_until is not None:
            connection.execute("UPDATE users SET locked_until = %s WHERE id = %s", (locked_until, actor.user_id))
    if locked_until is not None:
        # The caller still sees only "Invalid email or password"; the lockout
        # is visible to admins in the audit log, once per lock.
        with store.write(
            Actor.system(), "security.account_locked", "user", actor.user_id, org_id=actor.org_id,
            summary="Locked after %d failed sign-ins" % count,
            detail={"failed_count": count, "locked_until": locked_until},
        ):
            pass


# ------------------------------------------------------------------------- SSO

def sso_providers(config: Dict[str, Any]) -> List[Dict[str, str]]:
    return [
        {"id": provider_id, "label": str(provider.get("label", provider_id))}
        for provider_id, provider in config.get("sso", {}).items()
    ]


def _provider_config(config: Dict[str, Any], provider_id: str) -> Dict[str, Any]:
    provider = config.get("sso", {}).get(provider_id)
    if not provider:
        raise NotFoundError("Unknown SSO provider '%s'" % provider_id)
    return provider


def _pkce_pair() -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge.decode("ascii").rstrip("=")


def start_sso_login(store: AppStore, config: Dict[str, Any], provider_id: str, redirect_after: str) -> str:
    provider = _provider_config(config, provider_id)
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(24)
    now = utc_now()
    with store.read(org_id=None) as connection:
        connection.execute(
            "INSERT INTO sso_login_states (state, provider, code_verifier, redirect_after, created_at, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (state, provider_id, verifier, safe_redirect_path(redirect_after), now, _future(SSO_STATE_LIFETIME)),
        )
        connection.commit()
    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": provider["client_id"],
        "redirect_uri": provider["redirect_uri"],
        "scope": "openid email profile",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return "%s?%s" % (provider["authorize_endpoint"], query)


def _email_explicitly_unverified(profile: Dict[str, Any]) -> bool:
    """True when userinfo says `email_verified` is false (a boolean, or the
    string some providers send)."""
    value = profile.get("email_verified")
    if value is False:
        return True
    return isinstance(value, str) and value.strip().lower() == "false"


def _require_verified_email(provider: Dict[str, Any]) -> bool:
    raw = provider.get("require_verified_email", True)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        return raw.strip().lower() not in ("false", "0", "no", "off")
    return bool(raw)


def _email_verification_error(provider: Dict[str, Any], profile: Dict[str, Any]) -> Optional[str]:
    """Enforce email verification on OIDC userinfo.

    Defaults to strict verification (`require_verified_email=True`): an
    explicit false is always refused, and an absent or non-true `email_verified`
    claim is refused unless the provider explicitly opts out with
    `require_verified_email: false` (e.g. Microsoft Entra ID userinfo, which
    omits `email_verified`).
    """
    if _email_explicitly_unverified(profile):
        return "The identity provider has not verified this email address"
    if not _require_verified_email(provider):
        return None
    value = profile.get("email_verified")
    if value is True or (isinstance(value, str) and value.strip().lower() == "true"):
        return None
    return "The identity provider has not verified this email address"


def _allowed_domains(provider: Dict[str, Any]) -> Tuple[str, ...]:
    raw = provider.get("allowed_domains")
    if not raw:
        return ()
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, (list, tuple, set)):
        items = list(raw)
    else:
        return ()
    cleaned = []
    for item in items:
        domain = str(item).strip().lower().lstrip("@")
        if domain:
            cleaned.append(domain)
    return tuple(cleaned)


def _email_domain_allowed(provider: Dict[str, Any], email: str) -> bool:
    domains = _allowed_domains(provider)
    if not domains:
        return True
    if "@" not in email:
        return False
    domain = email.rsplit("@", 1)[1].strip().lower()
    return domain in domains


def complete_sso_login(
    store: AppStore, config: Dict[str, Any], provider_id: str, code: str, state: str, user_agent: str
) -> Tuple[Actor, str, str]:
    provider = _provider_config(config, provider_id)
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT provider, code_verifier, redirect_after, expires_at FROM sso_login_states WHERE state = %s",
                (state,),
            )
            row = cur.fetchone()
        if row is not None:
            connection.execute("DELETE FROM sso_login_states WHERE state = %s", (state,))
            connection.commit()
    if row is None:
        raise AuthenticationError("The sign-in request expired or was already used. Try again.")
    state_provider, code_verifier, redirect_after, expires_at = (
        row["provider"], row["code_verifier"], row["redirect_after"], row["expires_at"],
    )
    if state_provider != provider_id or _expired(expires_at):
        raise AuthenticationError("The sign-in request expired or was already used. Try again.")

    secret = os.environ.get(provider.get("client_secret_env_var", ""), "").strip()
    if not secret:
        raise AuthenticationError("%s sign-in is not configured" % provider.get("label", provider_id))

    token_response = _post_form(provider["token_endpoint"], {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": provider["redirect_uri"],
        "client_id": provider["client_id"],
        "client_secret": secret,
        "code_verifier": code_verifier,
    })
    access_token = token_response.get("access_token")
    if not access_token:
        raise AuthenticationError("The identity provider did not return an access token")

    profile = _get_bearer(provider["userinfo_endpoint"], str(access_token))
    subject = str(profile.get("sub", "")).strip()
    email = str(profile.get("email", "")).strip().lower()
    name = str(profile.get("name") or email or subject).strip()
    if not subject:
        raise AuthenticationError("The identity provider did not return a subject")
    verification_error = _email_verification_error(provider, profile)
    if verification_error:
        # An unverified address proves nothing about who owns it, and a first
        # sign-in links to an existing account by that address.
        print("[auth] %s sign-in refused: email address is not verified" % provider_id)
        raise AuthenticationError(verification_error)
    if _allowed_domains(provider) and not _email_domain_allowed(provider, email):
        print("[auth] %s sign-in refused: email domain not in allowed_domains" % provider_id)
        raise AuthenticationError(
            "This email domain is not allowed for %s sign-in" % provider.get("label", provider_id)
        )

    actor = _resolve_or_provision(store, provider_id, provider, subject, email, name)
    # Every sign-in, not just the first, so the IdP stays the source of truth.
    actor = _apply_role_mapping(store, provider_id, provider, actor, profile)
    token = _start_session(store, actor, "auth.sso_login", user_agent)
    return actor, token, safe_redirect_path(redirect_after)


# ------------------------------------------------------------ SSO role mapping


def _role_ref(connection, org_id: str, value: Any, what: str) -> Dict[str, Any]:
    """A role named by the mapping, checked against the org's real roles. An
    unknown key is flagged, never resolved to anything."""
    if not isinstance(value, str) or not value.strip():
        return {"role": "", "role_name": "", "valid": False, "problem": "%s names no role" % what}
    key = value.strip()
    if len(key) > _MAX_ROLE_KEY_LENGTH or role_permissions(connection, org_id, key) is None:
        return {
            "role": key[:_MAX_ROLE_KEY_LENGTH], "role_name": key[:_MAX_ROLE_KEY_LENGTH], "valid": False,
            "problem": "%s names '%s', which is not a role in this workspace" % (what, key[:_MAX_ROLE_KEY_LENGTH]),
        }
    return {"role": key, "role_name": role_name(connection, org_id, key), "valid": True, "problem": ""}


def role_mapping_plan(connection, org_id: str, provider: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A provider's `role_mapping` checked against one org's roles, or None
    when the provider has no mapping.

    Sign-in and the admin page both read this, so the page shows exactly what
    a sign-in will do. `problems` are block-level: any one of them means the
    mapping is not applied at all. A rule or default with its own `problem`
    is skipped on its own and never grants anything.
    """
    raw = provider.get("role_mapping")
    if not raw:
        return None
    plan: Dict[str, Any] = {"groups_claim": "groups", "rules": [], "default_role": None, "problems": []}
    if not isinstance(raw, dict):
        plan["problems"].append("role_mapping must be a block with groups_claim, rules, and default_role")
        return plan

    claim = raw.get("groups_claim", "groups")
    if isinstance(claim, str) and claim.strip():
        plan["groups_claim"] = claim.strip()[:80]
    else:
        plan["problems"].append("groups_claim must name a claim, such as groups")

    rules = raw.get("rules", [])
    if rules in (None, {}):
        rules = []
    if not isinstance(rules, list):
        plan["problems"].append("rules must be a list of group and role pairs")
        rules = []
    if len(rules) > ROLE_MAPPING_MAX_RULES:
        plan["problems"].append("rules has %d entries; at most %d are allowed" % (len(rules), ROLE_MAPPING_MAX_RULES))
        rules = rules[:ROLE_MAPPING_MAX_RULES]
    for number, rule in enumerate(rules, start=1):
        what = "Rule %d" % number
        if not isinstance(rule, dict):
            plan["rules"].append({"group": "", "role": "", "role_name": "", "valid": False,
                                  "problem": "%s is not a group and role pair" % what})
            continue
        group = rule.get("group")
        entry = _role_ref(connection, org_id, rule.get("role"), what)
        if not isinstance(group, str) or not group:
            # Unquoted numbers parse as numbers, and would never equal the IdP's text.
            entry = dict(entry, valid=False, problem="%s needs a group written as quoted text" % what)
            group = ""
        elif len(group) > _MAX_GROUP_LENGTH:
            entry = dict(entry, valid=False, problem="%s has a group longer than %d characters" % (what, _MAX_GROUP_LENGTH))
            group = group[:_MAX_GROUP_LENGTH]
        plan["rules"].append(dict(entry, group=group))

    default = raw.get("default_role")
    if default is not None and default != {}:
        plan["default_role"] = _role_ref(connection, org_id, default, "default_role")
    return plan


def role_mapping_issues(plan: Dict[str, Any]) -> List[str]:
    """Everything in a plan that will be skipped, for the audit event."""
    issues = list(plan["problems"])
    issues += [rule["problem"] for rule in plan["rules"] if not rule["valid"]]
    default = plan["default_role"]
    if default is not None and not default["valid"]:
        issues.append(default["problem"])
    return issues


def mapped_role(plan: Dict[str, Any], claim: Any) -> Optional[Tuple[str, Optional[str]]]:
    """(role, matched group) for a groups claim, or None to leave the role
    unchanged. First valid matching rule wins; then a valid default_role. A
    missing or non-list claim matches no rule. Only text entries count, and
    matching is exact, so "nullexpert-admins" does not match "NullExpert-Admins"."""
    if plan["problems"]:
        return None
    groups = {item for item in claim if isinstance(item, str)} if isinstance(claim, list) else set()
    for rule in plan["rules"]:
        if rule["valid"] and rule["group"] in groups:
            return rule["role"], rule["group"]
    default = plan["default_role"]
    if default is not None and default["valid"]:
        return default["role"], None
    return None


class _RoleMappingRefused(Exception):
    """Raised inside the write so the role change rolls back."""


class _RoleMappingStale(Exception):
    """The user's role or the target role changed between the check and the write."""


def _apply_role_mapping(
    store: AppStore, provider_id: str, provider: Dict[str, Any], actor: Actor, profile: Dict[str, Any]
) -> Actor:
    if not provider.get("role_mapping") or actor.user_id is None or actor.org_id is None:
        return actor
    # Lazy: admin imports this module for password hashing.
    from src.appstore.admin import active_admin_count

    org_id = actor.org_id
    label = str(provider.get("label", provider_id))
    with store.read(org_id=org_id) as connection:
        plan = role_mapping_plan(connection, org_id, provider)
        current_name = role_name(connection, org_id, actor.role)
    if plan is None:
        return actor

    issues = role_mapping_issues(plan)
    if issues:
        print("[auth] %s role mapping skipped %d %s: %s" % (
            provider_id, len(issues), "entry" if len(issues) == 1 else "entries", "; ".join(issues[:5])))
        with store.write(
            Actor.system(), "security.sso_role_mapping_invalid", "sso_provider", provider_id, org_id=org_id,
            summary="Skipped %d %s in the %s role mapping that grant nothing"
            % (len(issues), "entry" if len(issues) == 1 else "entries", label),
            detail={"provider": provider_id, "user_id": actor.user_id, "problems": issues[:20]},
        ):
            pass

    mapped = mapped_role(plan, profile.get(plan["groups_claim"]))
    if mapped is None or mapped[0] == actor.role:
        return actor
    target, group = mapped
    with store.read(org_id=org_id) as connection:
        target_name = role_name(connection, org_id, target)
    source = "group %s" % group if group is not None else "default role"
    detail = {"provider": provider_id, "from": actor.role, "to": target, "group": group}

    try:
        with store.write(
            Actor.system(), "auth.sso_role_mapped", "user", actor.user_id, org_id=org_id,
            summary="Role changed from %s to %s by the %s %s" % (current_name, target_name, label, source),
            detail=detail,
        ) as connection:
            if role_permissions(connection, org_id, target) is None:
                raise _RoleMappingStale()
            if actor.role == "admin" and active_admin_count(connection, org_id, exclude_user_id=actor.user_id) == 0:
                raise _RoleMappingRefused()
            changed = connection.execute(
                "UPDATE users SET role = %s WHERE id = %s AND org_id = %s AND role = %s AND active = 1",
                (target, actor.user_id, org_id, actor.role),
            )
            if changed.rowcount != 1:
                raise _RoleMappingStale()
    except _RoleMappingRefused:
        print("[auth] %s role mapping kept %s as admin: last active admin" % (provider_id, actor.user_id))
        with store.write(
            Actor.system(), "security.sso_role_mapping_refused", "user", actor.user_id, org_id=org_id,
            summary="Kept %s as Admin: the %s %s would remove the last active admin" % (actor.name, label, source),
            detail=detail,
        ):
            pass
        return actor
    except _RoleMappingStale:
        # Something changed under us; the next sign-in applies the mapping again.
        return actor
    return store.build_actor(actor.user_id, actor.name, target, org_id)


def _resolve_or_provision(
    store: AppStore, provider_id: str, provider: Dict[str, Any], subject: str, email: str, name: str
) -> Actor:
    provider_org_id = _org_str(provider.get("org_id"))
    if provider_org_id is not None:
        provider_org_id = provider_org_id.strip() or None

    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, org_id, name, role, active FROM users WHERE sso_provider = %s AND sso_subject = %s",
                (provider_id, subject),
            )
            row = cur.fetchone()
    if row is not None:
        user_id, org_id, existing_name, role, active = (
            row["id"], row["org_id"], row["name"], row["role"], row["active"],
        )
        if provider_org_id and _org_str(org_id) != provider_org_id:
            raise AuthenticationError("This sign-in provider is not enabled for your workspace")
        if not active:
            raise AuthenticationError("This account is not active")
        return store.build_actor(user_id, existing_name, role, _org_str(org_id))

    if not email:
        raise AuthenticationError("The identity provider did not return an email address")

    # When `org_id` is configured on the provider, linking and provisioning are
    # strictly scoped to that single workspace so an IdP cannot cross-link into
    # another org. Without `org_id`, linking matches an existing account by
    # email and brand-new signup (`allow_signup`) is refused rather than guessed.
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, org_id, name, role, active, sso_provider, sso_subject "
                "FROM users WHERE lower(email) = %s",
                (email,),
            )
            existing = cur.fetchone()

    if existing is None:
        if not provider.get("allow_signup"):
            raise AuthenticationError(
                "No %s account exists for %s. Ask an admin to add you before signing in with %s."
                % (PRODUCT_NAME, email, provider.get("label", provider_id))
            )
        if not provider_org_id:
            raise AuthenticationError(
                "Provisioning a brand-new account via SSO signup needs an org_id on the SSO provider "
                "configuration. Ask an admin to create the account first."
            )
        from src.appstore.admin import insert_user_with_unique_id, user_id_base

        display_name = name or email.split("@", 1)[0]
        base = user_id_base(display_name)
        now = utc_now()
        with store.write(
            Actor.system(),
            "auth.sso_signup",
            "user",
            base,
            org_id=provider_org_id,
            summary="Provisioned %s via %s" % (email, provider_id),
        ) as connection:
            if not connection.execute("SELECT 1 FROM org WHERE id = %s", (provider_org_id,)).fetchone():
                raise AuthenticationError("The workspace configured for this sign-in provider does not exist")
            user_id = insert_user_with_unique_id(
                connection,
                provider_org_id,
                display_name,
                lambda candidate_id: connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, "
                    "employment_status, sso_provider, sso_subject) "
                    "VALUES (%s, %s, %s, %s, 'employee', 1, 'user', %s, 'active', %s, %s)",
                    (candidate_id, provider_org_id, display_name, email, now, provider_id, subject),
                ),
            )
        return store.build_actor(user_id, display_name, "employee", provider_org_id)

    existing_id = existing["id"]
    existing_org_id = existing["org_id"]
    existing_name = existing["name"]
    existing_role = existing["role"]
    existing_active = existing["active"]
    existing_provider = existing["sso_provider"]
    if provider_org_id and _org_str(existing_org_id) != provider_org_id:
        raise AuthenticationError("This sign-in provider is not enabled for your workspace")
    if existing_provider and existing_provider != provider_id:
        raise ConflictError("This email is already linked to a different sign-in provider")
    # This path runs only when no account matched the IdP subject. An account
    # already linked to another identity at this provider is never re-pointed
    # by an email claim: whoever can set an IdP user's email would otherwise
    # take the account over. An admin clears the link to move it on purpose.
    if existing["sso_subject"] and existing["sso_subject"] != subject:
        raise ConflictError("This account is already linked to a different identity at this provider")
    if not existing_active:
        raise AuthenticationError("This account is not active")

    system = Actor.system()
    with store.write(
        system, "auth.sso_link", "user", existing_id, org_id=_org_str(existing_org_id),
        summary="Linked %s to %s" % (email, provider_id),
    ) as connection:
        connection.execute(
            "UPDATE users SET sso_provider = %s, sso_subject = %s WHERE id = %s",
            (provider_id, subject, existing_id),
        )
    return store.build_actor(existing_id, existing_name, existing_role, _org_str(existing_org_id))


def _post_form(url: str, fields: Dict[str, str]) -> Dict[str, Any]:
    if not url.lower().startswith("https://"):
        raise AuthenticationError("Refusing a non-HTTPS token endpoint")
    body = urllib.parse.urlencode(fields).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("Accept", "application/json")
    return _request_json(request, "Token exchange")


def _get_bearer(url: str, access_token: str) -> Dict[str, Any]:
    if not url.lower().startswith("https://"):
        raise AuthenticationError("Refusing a non-HTTPS userinfo endpoint")
    request = urllib.request.Request(url, method="GET")
    request.add_header("Authorization", "Bearer %s" % access_token)
    request.add_header("Accept", "application/json")
    return _request_json(request, "Userinfo lookup")


def _request_json(request: urllib.request.Request, operation: str) -> Dict[str, Any]:
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            # Token and userinfo answers are a few KB; refuse anything huge.
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise AuthenticationError("The identity provider's response was too large")
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise AuthenticationError("%s failed: the identity provider rejected the request" % operation) from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AuthenticationError("%s failed: could not reach the identity provider" % operation) from exc
