#!/usr/bin/env python3
"""Phase 2: 用 curl_cffi (Chrome TLS 指纹) + RT 换 AT + /me 补 chatgpt_account_id。

处理那些 JWT 中没有 chatgpt_account_id 的账号（通常是新注册还没建 workspace 的）。
流程：
  1. 用 RT → auth.openai.com/oauth/token 换取新鲜 AT
  2. 用 curl_cffi (impersonate="chrome136") + Bearer AT → /backend-api/me
  3. 从 /me 响应中提取 account_id / user_id → 写入 workspace_id

用法：
  .venv/bin/python3 scripts/backfill_account_id_phase2.py [--limit 50] [--dry-run]
"""
from __future__ import annotations

import argparse
import base64
import json
import sqlite3
import sys
import time
from pathlib import Path

# ── 配置 ──
DB_PATH = Path(__file__).resolve().parents[1] / "output" / "webui.db"
OAUTH_TOKEN_URL = "https://auth.openai.com/oauth/token"
CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
ME_URL = "https://chatgpt.com/backend-api/me"
TIMEOUT_S = 20
DELAY_BETWEEN = 1.0  # 请求间隔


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


def has_account_id_in_jwt(access_token: str) -> str:
    """返回 JWT 中已有的 chatgpt_account_id（如有），否则空串。"""
    payload = decode_jwt_payload(access_token)
    auth = payload.get("https://api.openai.com/auth")
    if isinstance(auth, dict):
        aid = auth.get("chatgpt_account_id", "")
        if aid:
            return str(aid)
    return ""


def exchange_rt(rt: str) -> dict:
    """用 RT 换 AT，使用 curl_cffi 自带 Chrome 指纹绕 CF。"""
    import curl_cffi.requests as cr

    sess = cr.Session(impersonate="chrome136")
    sess.trust_env = True
    r = sess.post(
        OAUTH_TOKEN_URL,
        data={
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": CODEX_CLIENT_ID,
            "scope": "openid email profile offline_access",
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        timeout=TIMEOUT_S,
    )
    if r.status_code != 200:
        raise RuntimeError(f"rt exchange http={r.status_code} body={r.text[:150]}")
    body = r.json()
    return body if isinstance(body, dict) else {}


def fetch_me_bearer(access_token: str) -> dict:
    """用 Bearer AT + curl_cffi 调 /backend-api/me。"""
    import curl_cffi.requests as cr

    sess = cr.Session(impersonate="chrome136")
    sess.trust_env = True
    r = sess.get(
        ME_URL,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "Referer": "https://chatgpt.com/",
        },
        timeout=TIMEOUT_S,
    )
    if r.status_code != 200:
        raise RuntimeError(f"me http={r.status_code}")
    return r.json() if isinstance(r.json(), dict) else {}


def extract_account_id_from_me(data: dict) -> str:
    """从 /me 返回中提取 account_id。

    OpenAI /me 有两种响应格式：
      旧版: { accounts: { default: { account: { account_id: "uuid" } } } }
      新版: { orgs: { data: [{ id: "org-xxx", title: "Personal" }] } }

    尝试路径：
      1. accounts.default.account.account_id  (旧版)
      2. accounts.*.account.account_id         (旧版，任意 key)
      3. orgs.data[0].id                       (新版)
    """
    # 旧版 accounts 结构
    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        for key in ("default", *accounts.keys()):
            val = accounts.get(key)
            if isinstance(val, dict):
                acc = val.get("account")
                if isinstance(acc, dict):
                    aid = acc.get("account_id", "")
                    if aid:
                        return str(aid)

    # 新版 orgs 结构
    orgs = data.get("orgs")
    if isinstance(orgs, dict):
        org_list = orgs.get("data")
        if isinstance(org_list, list):
            for org in org_list:
                if isinstance(org, dict):
                    oid = str(org.get("id") or "").strip()
                    if oid:
                        return oid

    return ""


def _update_db(account_id: int, workspace_id: str, new_at: str = "",
               new_rt: str = "", new_id_token: str = ""):
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    try:
        updates = ["workspace_id = ?"]
        values: list = [workspace_id]
        if new_at:
            updates.append("access_token = ?")
            values.append(new_at)
        if new_rt:
            updates.append("refresh_token = ?")
            values.append(new_rt)
        if new_id_token:
            updates.append("id_token = ?")
            values.append(new_id_token)
        values.append(account_id)
        conn.execute(
            f"UPDATE registered_accounts SET {', '.join(updates)} WHERE id = ?",
            values,
        )
        conn.commit()
    finally:
        conn.close()


def process_account(acc: dict, dry_run: bool = False) -> dict:
    account_id = int(acc["id"])
    email = acc["email"]
    at = (acc.get("access_token") or "").strip()
    rt = (acc.get("refresh_token") or "").strip()
    existing_ws = (acc.get("workspace_id") or "").strip()

    result = {
        "id": account_id,
        "email": email,
        "status": "skipped",
        "chatgpt_account_id": existing_ws,
        "message": "",
    }

    if existing_ws:
        result["status"] = "already_has"
        result["message"] = f"已有 workspace_id={existing_ws}"
        return result

    # 从 JWT 直接解码（快速路径）
    if at:
        aid = has_account_id_in_jwt(at)
        if aid:
            result["status"] = "ok_jwt"
            result["chatgpt_account_id"] = aid
            result["message"] = f"JWT 解码 → {aid}"
            if not dry_run:
                _update_db(account_id, aid)
            return result

    # 需要 RT
    if not rt:
        result["status"] = "no_rt"
        result["message"] = "无 RT，无法换取新 AT"
        return result

    # Phase 2 核心：RT → AT → /me
    try:
        tokens = exchange_rt(rt)
        new_at = (tokens.get("access_token") or "").strip()
        new_rt = (tokens.get("refresh_token") or "").strip()
        new_id_token = (tokens.get("id_token") or "").strip()
        if not new_at:
            result["status"] = "fail"
            result["message"] = "RT 交换成功但无 AT"
            return result

        # 先检查新 AT JWT 是否有 account_id
        aid = has_account_id_in_jwt(new_at)
        if aid:
            result["status"] = "ok_new_jwt"
            result["chatgpt_account_id"] = aid
            result["message"] = f"新 AT JWT → {aid}"
            if not dry_run:
                _update_db(account_id, aid, new_at, new_rt, new_id_token)
            return result

        # 新 AT JWT 也没有 → 用 curl_cffi 调 /me
        try:
            me_data = fetch_me_bearer(new_at)
            aid = extract_account_id_from_me(me_data)
            if aid:
                result["status"] = "ok_me"
                result["chatgpt_account_id"] = aid
                result["message"] = f"/me → {aid}"
                if not dry_run:
                    _update_db(account_id, aid, new_at, new_rt, new_id_token)
                return result
            result["status"] = "fail"
            result["message"] = f"/me 200 但无 account_id (keys={list(me_data.keys())[:8]})"
            # 仍然更新 token
            if not dry_run and (new_at or new_rt):
                _update_db(account_id, "", new_at, new_rt, new_id_token)
            return result
        except Exception as e:
            result["status"] = "fail"
            result["message"] = f"RT OK, /me 失败: {type(e).__name__}: {str(e)[:80]}"
            if not dry_run and (new_at or new_rt):
                _update_db(account_id, "", new_at, new_rt, new_id_token)
            return result

    except Exception as e:
        result["status"] = "fail"
        result["message"] = f"RT 交换失败: {type(e).__name__}: {str(e)[:100]}"
        return result


def main():
    parser = argparse.ArgumentParser(description="Phase 2: RT + curl_cffi /me 补 account_id")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not DB_PATH.exists():
        print(f"❌ 数据库不存在: {DB_PATH}")
        sys.exit(1)

    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, email, access_token, refresh_token, workspace_id "
        "FROM registered_accounts "
        "WHERE workspace_id = '' OR workspace_id IS NULL "
        "ORDER BY id DESC LIMIT ?",
        (args.limit,),
    ).fetchall()
    conn.close()
    accounts = [dict(r) for r in rows]

    print(f"\n📋 共 {len(accounts)} 个缺 workspace_id 的账号（limit={args.limit}）")
    if args.dry_run:
        print("⚠️  DRY-RUN 模式\n")

    stats = {"ok_jwt": 0, "ok_new_jwt": 0, "ok_me": 0, "already_has": 0,
             "fail": 0, "no_rt": 0, "skipped": 0}

    for i, acc in enumerate(accounts, 1):
        prefix = f"[{i:3d}/{len(accounts)}] id={acc['id']:<4d} {acc['email'][:40]:<40s}"
        r = process_account(acc, dry_run=args.dry_run)
        status = r["status"]
        stats[status] = stats.get(status, 0) + 1

        icon = {"ok_jwt": "✅", "ok_new_jwt": "✅", "ok_me": "✅",
                "already_has": "⬜", "no_rt": "⏭️", "fail": "❌"}.get(status, "?")
        print(f"{prefix} {icon} {r['message']}")

        # 联网请求间隔
        if status in ("ok_new_jwt", "ok_me", "fail") and "RT" in r.get("message", ""):
            time.sleep(DELAY_BETWEEN)

    total_ok = stats.get("ok_jwt", 0) + stats.get("ok_new_jwt", 0) + stats.get("ok_me", 0)
    print("\n" + "=" * 72)
    print("📊 汇总:")
    print(f"   ✅ JWT 解码:        {stats.get('ok_jwt', 0)}")
    print(f"   ✅ 新 AT JWT:       {stats.get('ok_new_jwt', 0)}")
    print(f"   ✅ /me 获取:        {stats.get('ok_me', 0)}")
    print(f"   ⬜ 已有:            {stats.get('already_has', 0)}")
    print(f"   ❌ 失败:            {stats.get('fail', 0)}")
    print(f"   ⏭️  无 RT:           {stats.get('no_rt', 0)}")
    print(f"   合计成功:           {total_ok} / {len(accounts)}")
    print("=" * 72)


if __name__ == "__main__":
    main()
