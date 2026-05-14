from __future__ import annotations

import json
from email.message import EmailMessage


def _make_mail(*, to_addr: str, code: str = "123456") -> bytes:
    msg = EmailMessage()
    msg["From"] = "OpenAI <noreply@tm.openai.com>"
    msg["To"] = to_addr
    msg["Subject"] = "Your OpenAI code"
    msg["Date"] = "Fri, 01 May 2026 12:00:00 +0000"
    msg.set_content(f"Use {code} to verify your email.")
    return msg.as_bytes()


def _make_forwarded_mail(*, display_to: str, original_to: str, code: str = "123456") -> bytes:
    msg = EmailMessage()
    msg["From"] = "OpenAI <noreply@tm.openai.com>"
    msg["To"] = display_to
    msg["Subject"] = "Your OpenAI code"
    msg["Date"] = "Fri, 01 May 2026 12:00:00 +0000"
    msg.set_content(f"Forwarded for {original_to}. Use {code} to verify your OpenAI login.")
    return msg.as_bytes()


class FakeIMAP:
    logged_in: tuple[str, str] | None = None
    fetched = False

    def __init__(self, host: str, port: int, timeout: int = 0, ssl_context=None):
        self.host = host
        self.port = port
        self.timeout = timeout

    def login(self, email: str, secret: str):
        FakeIMAP.logged_in = (email, secret)
        return "OK", []

    def list(self):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"']

    def select(self, mailbox: str):
        return "OK", [b"1"]

    def search(self, charset, criterion):
        return "OK", [b"1"]

    def fetch(self, uid: bytes, query: str):
        FakeIMAP.fetched = True
        raw = _make_mail(to_addr="hide@icloud.com", code="654321")
        meta = b'1 (INTERNALDATE "01-May-2026 12:00:01 +0000" RFC822 {%d}' % len(raw)
        return "OK", [(meta, raw), b")"]

    def close(self):
        return "OK", []

    def logout(self):
        return "OK", []


class ManyMessagesIMAP(FakeIMAP):
    fetched_uids: list[int] = []

    def search(self, charset, *criteria):
        return "OK", [b" ".join(str(i).encode() for i in range(1, 101))]

    def fetch(self, uid: bytes, query: str):
        uid_int = int(uid)
        ManyMessagesIMAP.fetched_uids.append(uid_int)
        to_addr = "hide@icloud.com" if uid_int == 10 else "noise@example.com"
        raw = _make_mail(to_addr=to_addr, code="777888" if uid_int == 10 else "111111")
        meta = b'1 (INTERNALDATE "01-May-2026 12:00:01 +0000" RFC822 {%d}' % len(raw)
        return "OK", [(meta, raw), b")"]


class ForwardedHeaderIMAP(FakeIMAP):
    def fetch(self, uid: bytes, query: str):
        raw = _make_forwarded_mail(
            display_to="2877328244@qq.com",
            original_to="hide@icloud.com",
            code="345678",
        )
        meta = b'1 (INTERNALDATE "01-May-2026 12:00:01 +0000" RFC822 {%d}' % len(raw)
        return "OK", [(meta, raw), b")"]


def test_latest_otp_auto_reads_icloud_forward_mailbox(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "webui"))
    x7_root = tmp_path / "X7"
    x7_root.mkdir()
    (x7_root / "config.json").write_text(
        json.dumps(
            {
                "mail_forward": {
                    "enabled": True,
                    "login_email": "2877328244@qq.com",
                    "login_secret": "qq-imap-secret",
                    "host": "imap.qq.com",
                    "port": 993,
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    from webui.backend import email_otp

    FakeIMAP.logged_in = None
    FakeIMAP.fetched = False
    monkeypatch.setattr(email_otp.imaplib, "IMAP4_SSL", FakeIMAP)

    item = email_otp.latest_otp(email="hide@icloud.com", since=0)

    assert item and item["otp"] == "654321"
    assert item["source"] == "x7_icloud_forward"
    assert FakeIMAP.logged_in == ("2877328244@qq.com", "qq-imap-secret")
    assert FakeIMAP.fetched is True


def test_latest_otp_does_not_auto_read_non_icloud_mailbox(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "webui"))
    x7_root = tmp_path / "X7"
    x7_root.mkdir()
    (x7_root / "config.json").write_text(
        json.dumps(
            {
                "mail_forward": {
                    "enabled": True,
                    "login_email": "2877328244@qq.com",
                    "login_secret": "qq-imap-secret",
                    "host": "imap.qq.com",
                    "port": 993,
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    from webui.backend import email_otp

    FakeIMAP.fetched = False
    monkeypatch.setattr(email_otp.imaplib, "IMAP4_SSL", FakeIMAP)

    assert email_otp.latest_otp(email="person@example.com", since=0) is None
    assert FakeIMAP.fetched is False


def test_latest_otp_accepts_same_second_mail_timestamp(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "webui"))

    from webui.backend import email_otp
    monkeypatch.setattr(email_otp, "_poll_x7_icloud_forward_otp", lambda *_, **__: None)

    email_otp.submit_manual_otp("hide@icloud.com", "112233")
    state = email_otp._read_state()
    item = state["latest_by_email"]["hide@icloud.com"]
    item["ts"] = 1000.0
    state["latest"] = item
    email_otp._write_state(state)

    assert email_otp.latest_otp(email="hide@icloud.com", since=1000.8)["otp"] == "112233"


def test_latest_otp_ignores_cached_rejected_code_and_polls_again(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "webui"))

    from webui.backend import email_otp

    calls = {"polls": 0}

    def fake_poll(email, since=0):
        calls["polls"] += 1
        return {"email": email, "otp": "445566", "ts": 1005.0, "source": "test_poll"}

    email_otp.submit_manual_otp("hide@icloud.com", "112233")
    state = email_otp._read_state()
    item = state["latest_by_email"]["hide@icloud.com"]
    item["ts"] = 1000.0
    state["latest"] = item
    email_otp._write_state(state)
    monkeypatch.setattr(email_otp, "_poll_x7_icloud_forward_otp", fake_poll)
    monkeypatch.setattr(email_otp.time, "time", lambda: 2000.0)

    item = email_otp.latest_otp(email="hide@icloud.com", since=999.0, ignored_codes={"112233"})

    assert item and item["otp"] == "445566"
    assert calls["polls"] == 1


def test_latest_otp_scans_beyond_last_80_messages(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "webui"))
    x7_root = tmp_path / "X7"
    x7_root.mkdir()
    (x7_root / "config.json").write_text(
        json.dumps(
            {
                "mail_forward": {
                    "enabled": True,
                    "login_email": "2877328244@qq.com",
                    "login_secret": "qq-imap-secret",
                    "host": "imap.qq.com",
                    "port": 993,
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    from webui.backend import email_otp

    ManyMessagesIMAP.fetched_uids = []
    monkeypatch.setattr(email_otp.imaplib, "IMAP4_SSL", ManyMessagesIMAP)

    item = email_otp.latest_otp(email="hide@icloud.com", since=0)

    assert item and item["otp"] == "777888"
    assert 10 in ManyMessagesIMAP.fetched_uids


def test_latest_otp_accepts_forwarded_mail_when_body_mentions_alias(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBUI_DATA_DIR", str(tmp_path / "webui"))
    x7_root = tmp_path / "X7"
    x7_root.mkdir()
    (x7_root / "config.json").write_text(
        json.dumps(
            {
                "mail_forward": {
                    "enabled": True,
                    "login_email": "2877328244@qq.com",
                    "login_secret": "qq-imap-secret",
                    "host": "imap.qq.com",
                    "port": 993,
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    from webui.backend import email_otp

    monkeypatch.setattr(email_otp.imaplib, "IMAP4_SSL", ForwardedHeaderIMAP)

    item = email_otp.latest_otp(email="hide@icloud.com", since=0)

    assert item and item["otp"] == "345678"
    assert item["source"] == "x7_icloud_forward"
