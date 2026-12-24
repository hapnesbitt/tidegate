"""Helpers for the ./tidegate command: check a mail server, send the sample messages, send one test message.

Run inside the image: python3 -I -m tidegate.starter <command>. None of these needs a finished tidegate.toml.
"""
from __future__ import annotations

import secrets
import smtplib
import socket
import sys
from email.message import EmailMessage
from email.utils import formatdate

GTUBE = "XJS*C4JDBQADN1.NSBN3*2IDNEN*" + "GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SAMPLE_TO = "office@myschool.example"


def message(sender: str, to: str, subject: str, body: str) -> EmailMessage:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"] = sender, to, subject, formatdate()
    m["Message-ID"] = f"<{secrets.token_hex(12)}@tidegate.invalid>"
    m.set_content(body)
    return m


def samples() -> list[EmailMessage]:
    """Five made-up messages, one for each thing Tidegate does. The spam and virus are the standard harmless test strings."""
    virus = message("Accounts <billing@supplier.example>", SAMPLE_TO, "Invoice attached (virus test file)", "See attached.\n")
    virus.add_attachment(EICAR.encode(), maintype="application", subtype="octet-stream", filename="invoice.com")
    return [
        message("Pat Lee <pat@parent.example>", SAMPLE_TO, "Field trip form", "Hello, here is the form you asked for. Pat\n"),
        message("Prize Desk <win@prizes.example>", SAMPLE_TO, "You have won (spam test)", GTUBE + "\n"),
        virus,
        message("Jane Smith <jane.smith@personal-mail.example>", SAMPLE_TO, "Quick favor",
                "Are you free? I need gift cards for the staff today. Jane\n"),
        message("Office <office@mysch00l.example>", SAMPLE_TO, "New bank details", "Please use our new account from today.\n"),
    ]


def send(messages: list[EmailMessage], sender: str | None = None, host: str = "127.0.0.1", port: int = 25) -> None:
    with smtplib.SMTP(host, port, timeout=30) as smtp:
        for m in messages:
            envelope = m["From"].addresses[0].addr_spec if sender is None else sender
            smtp.sendmail(envelope, [m["To"].addresses[0].addr_spec], m.as_bytes())


def check_server(host: str, port: int) -> str:
    """One word for the shell: ok, noname (no such host), closed (refused or no answer) or odd (answers, not as mail)."""
    try:
        socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return "noname"
    try:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            return "ok" if smtp.ehlo("tidegate.invalid")[0] == 250 or smtp.helo("tidegate.invalid")[0] == 250 else "odd"
    except smtplib.SMTPException:
        return "odd"
    except OSError:
        return "closed"


def main(argv: list[str]) -> int:
    if argv[:1] == ["check-server"] and len(argv) == 3:
        print(check_server(argv[1], int(argv[2])))
    elif argv == ["samples"]:
        send(samples())
    elif argv[:1] == ["send-test"] and len(argv) == 2:
        m = message("Tidegate test <test@tidegate.invalid>", argv[1], "Tidegate test message",
                    "This test message passed through Tidegate. If you can read it in your inbox, delivery works.\n")
        try:
            send([m], sender="")      # an empty return address: a failed test never sends a bounce to anyone
        except smtplib.SMTPRecipientsRefused:
            print("refused")
            return 1
        print(m["Message-ID"].strip("<>"))
    else:
        print("usage: starter check-server HOST PORT | samples | send-test ADDRESS", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
