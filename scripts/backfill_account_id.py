#!/usr/bin/env python3
"""为 registered_accounts 前 N 个账号补 chatgpt_account_id（workspace_id）。

策略（优先级递减）：
  1. 从现有 access_token JWT payload 直接解码 chatgpt_account_id（纯本地）
  2. 用 cookie/session_token 调 /backend-api/me 获取 accounts 信息（联网）
  3. 用 access_token Bearer 调 /backend-api/me（联网，AT 可能已过期）

用法：
  .venv/bin/python3 scripts/backfill_account_id.py [--limit 50] [--dry-run]
"""
from __future__ import annotations

import argparse
import base64
import json
import sqlite3
import sys
import time
from pathlib import Path

import httpx

# ── 配置 ──
DB_PATH = Path(__file__).resolve().parents[1] / "output" / "webui.db"
ME_URL = "https://chatgpt.com/backend-api/me"
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)
TIMEOUT_S = 15
DELAY_BETWEEN = 0.5  # 联网请求之间的间隔（秒）


def decode_jwt_payload(token: str) -> dict:
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    p = parts[1]
    p += "=" * (-len(p) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(p).decode())
    except Exception:
        return {}


def extract_account_id_from_jwt(access_token: str) -> str:
    """尝试从 JWT payload 提取 chatgpt_account_id。"""
    payload = decode_jwt_payload(access_token)
    auth = payload.get("https://api.openai.com/auth")
    if isinstance(auth, dict):
        aid = auth.get("chatgpt_account_id", "")
        if aid:
            return str(aid)
    return ""


def extract_account_id_from_me(data: dict) -> str:
    """从 /backend-api/me 的返回 JSON 中提取 account_id。

    /me 返回格式大致：
    {
      "id": "user-xxx",
      "accounts": {
        "default": { "account": { "account_id": "xxx-yyy-zzz", ... } },
        "acct-xxx": { "account": { "account_id": "xxx-yyy-zzz", ... } }
      }
    }
    优先取 accounts.default，否则取第一个。
    """
    accounts = data.get("accounts")
    if not isinstance(accounts, dict):
        return ""

    # 优先取 default
    default = accounts.get("default")
    if isinstance(default, dict):
        acc = default.get("account")
        if isinstance(acc, dict):
            aid = acc.get("account_id", "")
            if aid:
                return str(aid)

    # 否则取第一个
    for key, val in accounts.items():
        if not isinstance(val, dict):
            continue
        acc = val.get("account")
        if isinstance(acc, dict):
            aid = acc.get("account_id", "")
            if aid:
                return str(aid)

    return ""


def fetch_me_with_cookie(cookie_header: str, session_token: str) -> dict:
    """用 cookie 或 session_token 调 /backend-api/me。"""
    cookie = cookie_header.strip()
    if not cookie and session_token.strip():
        cookie = f"__Secure-next-auth.session-token={session_token.strip()}"
    if not cookie:
        return {}

    headers = {
        "Cookie": cookie,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
        "Referer": "https://chatgpt.com/",
    }
    with httpx.Client(timeout=TIMEOUT_S, follow_redirects=False) as client:
        r = client.get(ME_URL, headers=headers)
    if r.status_code != 200:
        raise RuntimeError(f"http {r.status_code}")
    return r.json() if isinstance(r.json(), dict) else {}


def fetch_me_with_bearer(access_token: str) -> dict:
    """用 Bearer AT 调 /backend-api/me。"""
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    with httpx.Client(timeout=TIMEOUT_S, follow_redirects=False) as client:
        r = client.get(ME_URL, headers=headers)
    if r.status_code != 200:
        raise RuntimeError(f"http {r.status_code}")
    return r.json() if isinstance(r.json(), dict) else {}


def process_account(account: dict, dry_run: bool = False) -> dict:
    account_id = int(account["id"])
    email = account["email"]
    at = (account.get("access_token") or "").strip()
    cookie = (account.get("cookie_header") or "").strip()
    session_token = (account.get("session_token") or "").strip()
    existing_ws = (account.get("workspace_id") or "").strip()

    result = {
        "id": account_id,
        "email": email,
        "status": "skipped",
        "chatgpt_account_id": existing_ws,
        "message": "",
        "method": "",
    }

    if existing_ws:
        result["status"] = "already_has"
        result["message"] = f"已有 workspace_id={existing_ws}"
        return result

    # ── 策略 1: 从现有 AT JWT 直接解码 ──
    if at:
        aid = extract_account_id_from_jwt(at)
        if aid:
            result["chatgpt_account_id"] = aid
            result["status"] = "ok"
            result["method"] = "jwt_decode"
            result["message"] = f"从 AT JWT 解码 → {aid}"
            if not dry_run:
                _update_workspace_id(account_id, aid)
            return result

    # ── 策略 2: 用 cookie/session_token 调 /me ──
    if cookie or session_token:
        try:
            me_data = fetch_me_with_cookie(cookie, session_token)
            aid = extract_account_id_from_me(me_data)
            if aid:
                result["chatgpt_account_id"] = aid
                result["status"] = "ok"
                result["method"] = "cookie_me"
                result["message"] = f"从 cookie → /me 获取 → {aid}"
                if not dry_run:
                    _update_workspace_id(account_id, aid)
                return result
            result["message"] = "cookie /me 200 但无 account_id"
        except Exception as e:
            result["message"] = f"cookie /me 失败: {type(e).__name__}: {str(e)[:60]}"

    # ── 策略 3: 用 Bearer AT 调 /me ──
    if at:
        try:
            me_data = fetch_me_with_bearer(at)
            aid = extract_account_id_from_me(me_data)
            if aid:
                result["chatgpt_account_id"] = aid
                result["status"] = "ok"
                result["method"] = "bearer_me"
                result["message"] = f"从 Bearer AT → /me 获取 → {aid}"
                if not dry_run:
                    _update_workspace_id(account_id, aid)
                return result
            result["message"] += " | bearer /me 200 但无 account_id"
        except Exception as e:
            result["message"] += f" | bearer /me 失败: {type(e).__name__}: {str(e)[:60]}"

    if not at and not cookie and not session_token:
        result["status"] = "no_token"
        result["message"] = "无任何 token"
    else:
        result["status"] = "fail"

    return result


def _update_workspace_id(account_id: int, workspace_id: str):
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    try:
        conn.execute(
            "UPDATE registered_accounts SET workspace_id = ? WHERE id = ?",
            (workspace_id, account_id),
        )
        conn.commit()
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="为前 N 个账号补 chatgpt_account_id")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not DB_PATH.exists():
        print(f"❌ 数据库不存在: {DB_PATH}")
        sys.exit(1)

    if not args.dry_run:
        import shutil
        bak = DB_PATH.parent / f"webui.db.bak-backfill-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(str(DB_PATH), str(bak))
        print(f"📦 备份 → {bak.name}")

    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, email, access_token, session_token, cookie_header, workspace_id "
        "FROM registered_accounts ORDER BY id DESC LIMIT ?",
        (args.limit,),
    ).fetchall()
    conn.close()
    accounts = [dict(r) for r in rows]

    print(f"\n📋 共 {len(accounts)} 个账号（limit={args.limit}）")
    if args.dry_run:
        print("⚠️  DRY-RUN 模式\n")

    stats = {"ok": 0, "already_has": 0, "fail": 0, "no_token": 0}
    need_network = False

    for i, acc in enumerate(accounts, 1):
        prefix = f"[{i:3d}/{len(accounts)}] id={acc['id']:<4d} {acc['email'][:40]:<40s}"

        r = process_account(acc, dry_run=args.dry_run)
        status = r["status"]
        stats[status] = stats.get(status, 0) + 1

        icon = {"ok": "✅", "already_has": "⬜", "no_token": "⏭️", "fail": "❌"}.get(status, "?")
        method = f" [{r['method']}]" if r.get("method") else ""
        print(f"{prefix} {icon}{method} {r['message']}")

        # 联网请求之间加间隔
        if r.get("method") in ("cookie_me", "bearer_me"):
            need_network = True
            time.sleep(DELAY_BETWEEN)

    print("\n" + "=" * 72)
    print("📊 汇总:")
    print(f"   ✅ 成功写入:        {stats.get('ok', 0)}")
    print(f"   ⬜ 已有 workspace:   {stats.get('already_has', 0)}")
    print(f"   ❌ 失败:            {stats.get('fail', 0)}")
    print(f"   ⏭️  无 token:        {stats.get('no_token', 0)}")
    print(f"   合计:               {stats.get('ok', 0)} / {len(accounts)}")
    print("=" * 72)


if __name__ == "__main__":
    main()
