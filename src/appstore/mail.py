"""Outgoing email through the optional `smtp:` config block (KLR-058).

One sender for every plain-text email NullExpert writes: the password reset link
and the notification digest. The SMTP password is read from the environment
variable the block names, never from the file itself. Callers check
`is_configured` first and decide their own fallback (both print to the log or
stdout when no host is set), and they catch the stdlib's `smtplib.SMTPException`
and `OSError` so a send failure is reported the way that caller needs.
"""

import os
import smtplib
from email.message import EmailMessage
from typing import Any, Dict

from src.brand import PRODUCT_NAME, PRODUCT_SLUG

DEFAULT_FROM = "no-reply@%s.local" % PRODUCT_SLUG
# The variable the SMTP password is read from unless `smtp.password_env_var`
# names another one. The password is never a config value.
DEFAULT_PASSWORD_ENV_VAR = "NULLEXPERT_SMTP_PASSWORD"


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    return config.get("smtp") or {}


def security_mode(smtp: Dict[str, Any]) -> str:
    """`starttls`, `ssl`, or `none`. An explicit `security` wins; without one
    the older `use_ssl` / `use_tls` flags decide (STARTTLS by default)."""
    configured = str(smtp.get("security") or "").strip().lower()
    if configured in ("starttls", "ssl", "none"):
        return configured
    if smtp.get("use_ssl"):
        return "ssl"
    return "starttls" if smtp.get("use_tls", True) else "none"


def is_configured(config: Dict[str, Any]) -> bool:
    """True when the `smtp:` block names a host to send through."""
    return bool(str(_settings(config).get("host", "")).strip())


def send_mail(config: Dict[str, Any], to_email: str, subject: str, body: str) -> None:
    """Sends one plain-text message. Raises `smtplib.SMTPException` or `OSError`
    on failure, and `ValueError` when no host is configured."""
    smtp = _settings(config)
    host = str(smtp.get("host", "")).strip()
    if not host:
        raise ValueError("SMTP is not configured")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = str(smtp.get("from_address") or smtp.get("username") or DEFAULT_FROM)
    message["To"] = to_email
    message.set_content(body)

    security = security_mode(smtp)
    port = int(smtp.get("port") or (465 if security == "ssl" else 587))
    server = smtplib.SMTP_SSL(host, port) if security == "ssl" else smtplib.SMTP(host, port)
    with server:
        if security == "starttls":
            server.starttls()
        username = str(smtp.get("username", "")).strip()
        if username:
            password_var = str(smtp.get("password_env_var") or DEFAULT_PASSWORD_ENV_VAR)
            server.login(username, os.environ.get(password_var, "").strip())
        server.send_message(message)
