from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_mail_provider():
    repo_root = Path(__file__).resolve().parents[2]
    reg_dir = repo_root / "CTF-reg"
    if str(reg_dir) not in sys.path:
        sys.path.insert(0, str(reg_dir))
    spec = importlib.util.spec_from_file_location("mail_provider_icloud_pool_test", reg_dir / "mail_provider.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _seed_x7_pool(root: Path, lines: list[str] | None = None) -> Path:
    pool_dir = root / "成功获取凭证"
    pool_dir.mkdir(parents=True)
    fresh = pool_dir / "accounts全新邮箱.txt"
    values = ["fresh@icloud.com"] if lines is None else lines
    fresh.write_text("\n".join(values) + ("\n" if values else ""), encoding="utf-8")
    return fresh


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_mail_provider_checks_out_icloud_email_from_fresh_accounts_file(tmp_path, monkeypatch):
    mail_provider = _load_mail_provider()
    x7_root = tmp_path / "X7"
    fresh = _seed_x7_pool(x7_root, ["fresh@icloud.com", "next@icloud.com"])
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    provider = mail_provider.MailProvider("")

    assert provider.create_mailbox() == "fresh@icloud.com"
    assert provider.current_email == "fresh@icloud.com"
    assert _read_lines(fresh) == ["next@icloud.com"]

    provider.mark_registration_result("fresh@icloud.com", success=True)
    assert _read_lines(x7_root / "成功获取凭证" / "accounts已使用邮箱.txt") == ["fresh@icloud.com"]


def test_mail_provider_releases_icloud_email_to_fresh_pool_on_failure(tmp_path, monkeypatch):
    mail_provider = _load_mail_provider()
    x7_root = tmp_path / "X7"
    fresh = _seed_x7_pool(x7_root, ["fresh@icloud.com", "next@icloud.com"])
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    provider = mail_provider.MailProvider("")
    provider.create_mailbox()
    provider.mark_registration_result("fresh@icloud.com", success=False, error="registration failed")

    assert _read_lines(fresh) == ["fresh@icloud.com", "next@icloud.com"]


def test_mail_provider_marks_icloud_email_registered_when_user_already_exists(tmp_path, monkeypatch):
    mail_provider = _load_mail_provider()
    x7_root = tmp_path / "X7"
    fresh = _seed_x7_pool(x7_root, ["fresh@icloud.com", "next@icloud.com"])
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    provider = mail_provider.MailProvider("")
    provider.create_mailbox()
    provider.mark_registration_result(
        "fresh@icloud.com",
        success=False,
        error='创建账户失败: 400 - {"error":{"code":"user_already_exists"}}',
    )

    assert _read_lines(fresh) == ["next@icloud.com"]
    assert _read_lines(x7_root / "成功获取凭证" / "accounts已注册邮箱.txt") == ["fresh@icloud.com"]


def test_mark_icloud_email_registered_moves_it_to_registered_file(tmp_path, monkeypatch):
    mail_provider = _load_mail_provider()
    x7_root = tmp_path / "X7"
    fresh = _seed_x7_pool(x7_root, ["taken@icloud.com", "next@icloud.com"])
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    assert mail_provider.mark_icloud_email_registered("taken@icloud.com") is True

    assert _read_lines(fresh) == ["next@icloud.com"]
    assert _read_lines(x7_root / "成功获取凭证" / "accounts已注册邮箱.txt") == ["taken@icloud.com"]


def test_mark_icloud_email_registered_moves_used_email_to_registered_file(tmp_path, monkeypatch):
    mail_provider = _load_mail_provider()
    x7_root = tmp_path / "X7"
    _seed_x7_pool(x7_root, ["next@icloud.com"])
    pool_dir = x7_root / "成功获取凭证"
    used = pool_dir / "accounts已使用邮箱.txt"
    used.write_text("taken@icloud.com\n", encoding="utf-8")
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    assert mail_provider.mark_icloud_email_registered("taken@icloud.com") is True

    assert _read_lines(used) == []
    assert _read_lines(pool_dir / "accounts已注册邮箱.txt") == ["taken@icloud.com"]


def test_checkout_icloud_email_stops_when_fresh_pool_is_empty(tmp_path, monkeypatch):
    mail_provider = _load_mail_provider()
    x7_root = tmp_path / "X7"
    _seed_x7_pool(x7_root, [])
    monkeypatch.setenv("WEBUI_EMAIL_OTP_SOURCE", "icloud")
    monkeypatch.setenv("X7_ICLOUD_PROJECT_ROOT", str(x7_root))

    provider = mail_provider.MailProvider("")

    try:
        provider.create_mailbox()
    except RuntimeError as exc:
        assert "accounts全新邮箱.txt" in str(exc)
    else:
        raise AssertionError("empty iCloud fresh pool should stop registration")
