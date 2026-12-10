"""Email: the independent second channel for the ladder. Off until a mail server is configured.

Secret file channels/email:
    host=<smtp server>  port=<587 by default>  from=<sender>  to=<recipient>  user=<login>  password=<password>

The connection always upgrades with STARTTLS before any login, verifies the certificate and the host
name, and refuses anything older than TLS 1.2.
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from aegis_scrub import scrub

from .base import Channel, Message

TIMEOUT_SECONDS = 15


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2  # no TLS 1.0 or 1.1 downgrade
    return context


class Email(Channel):
    name = "email"

    def __init__(self, secret_dir, smtp_factory=smtplib.SMTP):
        super().__init__(secret_dir)
        self.smtp_factory = smtp_factory

    def configured(self) -> bool:
        s = self.secrets()
        return bool(s.get("host") and s.get("to") and s.get("from"))

    def send(self, msg: Message, settings: dict) -> tuple[bool, str]:
        s = self.secrets()
        secrets = list(s.values())
        mail = EmailMessage()
        subject = scrub(msg.title, secrets).replace("\r", " ").replace("\n", " ")[:200]
        mail["Subject"] = ("[TEST] " if msg.quiet else "") + subject
        mail["From"] = s["from"]
        mail["To"] = s["to"]
        mail["X-AegisForge-Alert"] = msg.kind
        mail.set_content(scrub(msg.body, secrets) or subject)
        with self.smtp_factory(s["host"], int(s.get("port") or 587), timeout=TIMEOUT_SECONDS) as smtp:
            smtp.starttls(context=tls_context())  # before the login: the password never crosses in the clear
            if s.get("user") and s.get("password"):
                smtp.login(s["user"], s["password"])
            smtp.send_message(mail)
        return True, "email: sent"
