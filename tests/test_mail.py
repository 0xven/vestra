"""Outgoing mail honors `smtp.security`, and never logs a reset link in production."""

import os
import unittest
from io import StringIO
from unittest.mock import MagicMock, patch

from src.appstore import auth as auth_api
from src.appstore import mail
from src.config import load_config


class FakeSmtp:
    """Records how it was used. Behaves like both smtplib.SMTP and SMTP_SSL."""

    instances = []

    def __init__(self, host, port):
        self.host, self.port = host, port
        self.calls = []
        FakeSmtp.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self):
        self.calls.append("starttls")

    def login(self, username, password):
        self.calls.append(("login", username, password))

    def send_message(self, message):
        self.calls.append(("send", message["To"], message["From"]))


class FakeSmtpSsl(FakeSmtp):
    pass


def send(config, env=None):
    FakeSmtp.instances = []
    with patch("smtplib.SMTP", FakeSmtp), patch("smtplib.SMTP_SSL", FakeSmtpSsl), \
            patch.dict(os.environ, env or {}, clear=False):
        mail.send_mail(config, "to@example.test", "Subject", "Body")
    return FakeSmtp.instances[-1]


class SecurityModeTests(unittest.TestCase):
    def test_starttls_upgrades_a_plain_connection(self):
        server = send({"smtp": {"host": "smtp.example.com", "security": "starttls"}})
        self.assertNotIsInstance(server, FakeSmtpSsl)
        self.assertEqual((server.host, server.port), ("smtp.example.com", 587))
        self.assertIn("starttls", server.calls)

    def test_ssl_connects_encrypted_from_the_start_on_465(self):
        server = send({"smtp": {"host": "smtp.example.com", "security": "ssl"}})
        self.assertIsInstance(server, FakeSmtpSsl)
        self.assertEqual(server.port, 465)
        self.assertNotIn("starttls", server.calls)

    def test_none_sends_without_encryption(self):
        server = send({"smtp": {"host": "smtp.example.com", "security": "none", "port": 25}})
        self.assertNotIsInstance(server, FakeSmtpSsl)
        self.assertEqual(server.port, 25)
        self.assertNotIn("starttls", server.calls)

    def test_an_explicit_port_wins(self):
        self.assertEqual(send({"smtp": {"host": "h", "security": "ssl", "port": 2465}}).port, 2465)

    def test_the_older_flags_still_work_when_security_is_not_set(self):
        self.assertIn("starttls", send({"smtp": {"host": "h"}}).calls)
        self.assertIn("starttls", send({"smtp": {"host": "h", "use_tls": True}}).calls)
        self.assertNotIn("starttls", send({"smtp": {"host": "h", "use_tls": False}}).calls)
        self.assertIsInstance(send({"smtp": {"host": "h", "use_ssl": True}}), FakeSmtpSsl)

    def test_security_wins_over_the_older_flags(self):
        server = send({"smtp": {"host": "h", "security": "none", "use_tls": True, "use_ssl": True}})
        self.assertNotIsInstance(server, FakeSmtpSsl)
        self.assertNotIn("starttls", server.calls)

    def test_the_environment_variables_reach_the_sender(self):
        config = load_config("/nonexistent/config.yaml", env={
            "NULLEXPERT_SMTP_HOST": "smtp.example.com", "NULLEXPERT_SMTP_PORT": "2525",
            "NULLEXPERT_SMTP_USERNAME": "mailer", "NULLEXPERT_SMTP_FROM": "no-reply@example.com",
            "NULLEXPERT_SMTP_SECURITY": "none",
        })
        self.assertTrue(mail.is_configured(config))
        server = send(config, {"NULLEXPERT_SMTP_PASSWORD": "smtp-secret"})
        self.assertEqual((server.host, server.port), ("smtp.example.com", 2525))
        self.assertIn(("login", "mailer", "smtp-secret"), server.calls)
        self.assertIn(("send", "to@example.test", "no-reply@example.com"), server.calls)

    def test_the_password_comes_from_the_default_variable_unless_another_is_named(self):
        server = send({"smtp": {"host": "h", "username": "u"}}, {"NULLEXPERT_SMTP_PASSWORD": "from-default"})
        self.assertIn(("login", "u", "from-default"), server.calls)
        server = send(
            {"smtp": {"host": "h", "username": "u", "password_env_var": "MY_SMTP_PW"}},
            {"MY_SMTP_PW": "from-named", "NULLEXPERT_SMTP_PASSWORD": "from-default"},
        )
        self.assertIn(("login", "u", "from-named"), server.calls)

    def test_no_username_means_no_login(self):
        server = send({"smtp": {"host": "h"}})
        self.assertFalse([call for call in server.calls if isinstance(call, tuple) and call[0] == "login"])

    def test_no_host_is_not_configured(self):
        self.assertFalse(mail.is_configured({}))
        self.assertFalse(mail.is_configured({"smtp": {"host": "  "}}))
        with self.assertRaises(ValueError):
            mail.send_mail({}, "to@example.test", "s", "b")


class ResetEmailLoggingTests(unittest.TestCase):
    URL = "https://compliance.example.com/reset-password?token=SECRETTOKEN"

    def log_for(self, config):
        out = StringIO()
        with patch("sys.stdout", out):
            auth_api._send_password_reset_email(MagicMock(), config, "org", "person@example.test", "Person", self.URL)
        return out.getvalue()

    def test_production_without_smtp_logs_only_that_a_reset_was_requested(self):
        output = self.log_for({"environment": "production"})
        self.assertEqual(output.strip(), "[auth] password reset requested; SMTP not configured")
        for leaked in ("SECRETTOKEN", "reset-password", "person@example.test", "https://"):
            self.assertNotIn(leaked, output)

    def test_development_without_smtp_still_prints_the_link_for_local_use(self):
        for config in ({}, {"environment": "development"}):
            output = self.log_for(config)
            self.assertIn(self.URL, output)

    def test_with_smtp_configured_the_link_is_mailed_and_never_printed(self):
        config = {"environment": "production", "smtp": {"host": "smtp.example.com"}}
        out = StringIO()
        with patch("sys.stdout", out), patch("src.appstore.mail.send_mail") as send_mail:
            auth_api._send_password_reset_email(MagicMock(), config, "org", "person@example.test", "Person", self.URL)
        send_mail.assert_called_once()
        self.assertIn(self.URL, send_mail.call_args[0][3])
        self.assertNotIn("SECRETTOKEN", out.getvalue())


if __name__ == "__main__":
    unittest.main()
