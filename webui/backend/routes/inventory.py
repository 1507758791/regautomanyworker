"""Local account inventory: list, validate, delete, push to CPA."""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field

from ..auth import CurrentUser
from ..account_inventory import build_accounts_inventory
from ..account_validator import validate_accounts
from ..db import get_db
from .. import settings as s


router = APIRouter(prefix="/api/inventory", tags=["inventory"])
_OAUTH_TOKEN_URL = "https://auth.openai.com/oauth/token"
_CHATGPT_ME_URL = "https://chatgpt.com/backend-api/me"
_CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"


class IdsRequest(BaseModel):
    ids: list[int] = Field(default_factory=list)


class CheckRequest(IdsRequest):
    timeout_s: float = 10.0
    max_workers: int = 3


class MarkPlusRequest(BaseModel):
    id: int


def _norm_email(value: object) -> str:
    return str(value or "").strip().lower()


def _utc_iso_z(ts: datetime | None = None) -> str:
    """Format timestamps the way CPA auth files normally store token times."""
    return (ts or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _jwt_payload(token: str) -> dict:
    """Decode JWT payload without verification; exports only need metadata fields."""
    token = str(token or "").strip()
    parts = token.split(".")
    if len(parts) < 2 or not parts[1]:
        return {}
    try:
        padded = parts[1] + ("=" * (-len(parts[1]) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _account_id_from_tokens(*tokens: str) -> str:
    """Prefer the OpenAI nested account id used by CPA/sub2api import files."""
    for token in tokens:
        payload = _jwt_payload(token)
        auth = payload.get("https://api.openai.com/auth") if isinstance(payload, dict) else {}
        if isinstance(auth, dict):
            account_id = str(auth.get("chatgpt_account_id") or "").strip()
            if account_id:
                return account_id
        account_id = str(payload.get("account_id") or "").strip()
        if account_id:
            return account_id
    return ""


def _expiry_from_tokens(*tokens: str) -> str:
    """Use the first JWT exp claim available so exported files carry expiry metadata."""
    for token in tokens:
        payload = _jwt_payload(token)
        try:
            exp = int(payload.get("exp") or 0)
        except Exception:
            exp = 0
        if exp > 0:
            return _utc_iso_z(datetime.fromtimestamp(exp, tz=timezone.utc))
    return ""


def _token_has_future_expiry(token: str, now: datetime) -> bool:
    """Return true when a JWT is unexpired; opaque tokens are treated as usable."""
    payload = _jwt_payload(token)
    if not payload:
        return bool(str(token or "").strip())
    try:
        exp = int(payload.get("exp") or 0)
    except Exception:
        exp = 0
    if exp <= 0:
        return bool(str(token or "").strip())
    return exp > int(now.timestamp()) + 30


def _account_id_from_me_payload(data: dict) -> str:
    """Extract the default ChatGPT account id from both old and current /me shapes."""
    if not isinstance(data, dict):
        return ""
    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        keys = ["default", *[key for key in accounts.keys() if key != "default"]]
        for key in keys:
            value = accounts.get(key)
            if not isinstance(value, dict):
                continue
            account = value.get("account")
            if isinstance(account, dict):
                account_id = str(account.get("account_id") or "").strip()
                if account_id:
                    return account_id
    orgs = data.get("orgs")
    if isinstance(orgs, dict):
        for org in orgs.get("data") or []:
            if not isinstance(org, dict):
                continue
            org_id = str(org.get("id") or "").strip()
            if org_id:
                return org_id
    return ""


def _fetch_account_id_with_bearer(access_token: str) -> str:
    """Call ChatGPT /me with the current access token to recover missing account ids."""
    token = str(access_token or "").strip()
    if not token:
        return ""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Referer": "https://chatgpt.com/",
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
        ),
    }
    try:
        import curl_cffi.requests as curl_requests
        session = curl_requests.Session(impersonate="chrome136")
        session.trust_env = True
        resp = session.get(_CHATGPT_ME_URL, headers=headers, timeout=20)
    except Exception:
        import httpx
        with httpx.Client(timeout=20.0, follow_redirects=False, trust_env=True) as client:
            resp = client.get(_CHATGPT_ME_URL, headers=headers)
    status_code = int(getattr(resp, "status_code", 0) or 0)
    if status_code != 200:
        text = str(getattr(resp, "text", "") or "")
        raise RuntimeError(f"/backend-api/me 失败 http={status_code}: {text[:160]}")
    data = resp.json()
    return _account_id_from_me_payload(data if isinstance(data, dict) else {})


def _fetch_account_id_with_cookie(account: dict) -> str:
    """Call ChatGPT /me with the stored web session when Bearer metadata is incomplete."""
    cookie = str((account or {}).get("cookie_header") or "").strip()
    session_token = str((account or {}).get("session_token") or "").strip()
    if not cookie and session_token:
        cookie = f"__Secure-next-auth.session-token={session_token}"
    if not cookie:
        return ""
    headers = {
        "Cookie": cookie,
        "Accept": "application/json",
        "Referer": "https://chatgpt.com/",
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
        ),
    }
    try:
        import curl_cffi.requests as curl_requests
        session = curl_requests.Session(impersonate="chrome136")
        session.trust_env = True
        resp = session.get(_CHATGPT_ME_URL, headers=headers, timeout=20)
    except Exception:
        import httpx
        with httpx.Client(timeout=20.0, follow_redirects=False, trust_env=True) as client:
            resp = client.get(_CHATGPT_ME_URL, headers=headers)
    status_code = int(getattr(resp, "status_code", 0) or 0)
    if status_code != 200:
        text = str(getattr(resp, "text", "") or "")
        raise RuntimeError(f"/backend-api/me cookie 失败 http={status_code}: {text[:160]}")
    data = resp.json()
    return _account_id_from_me_payload(data if isinstance(data, dict) else {})


def _account_id_for_credentials_export(account: dict, access_token: str, id_token: str) -> str:
    """Resolve and persist chatgpt_account_id so credentials exports are immediately usable."""
    account_id = _account_id_from_tokens(access_token, id_token) or str(account.get("workspace_id") or "").strip()
    if account_id:
        return account_id
    errors: list[str] = []
    try:
        account_id = _fetch_account_id_with_bearer(access_token)
    except Exception as e:
        errors.append(f"bearer: {e}")
        account_id = ""
    if not account_id:
        try:
            account_id = _fetch_account_id_with_cookie(account)
        except Exception as e:
            errors.append(f"cookie: {e}")
            account_id = ""
    if account_id:
        try:
            get_db().update_registered_account_workspace_id(int(account.get("id") or 0), account_id)
        except Exception:
            pass
    elif errors:
        raise RuntimeError("; ".join(errors))
    return account_id


def _export_email(account: dict) -> str:
    """Phone-created rows can have a synthetic email; prefer bound email when present."""
    return _norm_email(account.get("bound_email") or account.get("email"))


def _phone_metadata(account: dict) -> dict:
    """Carry phone identity fields only when they exist so downstream imports can trace them."""
    identifier_type = str(account.get("account_identifier_type") or "").strip().lower()
    signup_method = str(account.get("signup_method") or "").strip().lower()
    if identifier_type != "phone" and signup_method != "phone":
        return {}
    return {
        "account_identifier_type": "phone",
        "account_identifier": str(account.get("account_identifier") or account.get("phone_number") or "").strip(),
        "phone_number": str(account.get("phone_number") or "").strip(),
        "phone_activation_id": str(account.get("phone_activation_id") or "").strip(),
        "phone_country_id": str(account.get("phone_country_id") or "").strip(),
        "phone_country_label": str(account.get("phone_country_label") or "").strip(),
        "bound_email": _export_email(account),
    }


def _has_export_token(row: dict) -> bool:
    return bool(str(row.get("refresh_token") or "").strip() or str(row.get("access_token") or "").strip())


def _latest_rows_for_export(ids: list[int]) -> list[dict]:
    """Resolve inventory rows that can export either refreshToken or accessToken.

    Inventory groups by email and may show `has_refresh_token=True` because an
    older retry row has RT. Export therefore follows the displayed account's
    email back to the newest RT-bearing row first, falling back to the selected
    access-token row when no RT exists.
    """
    db = get_db()
    rows = db.iter_registered_accounts()
    latest_rt_by_email: dict[str, dict] = {}
    latest_exportable_by_email: dict[str, dict] = {}
    for row in rows:
        email = _norm_email(row.get("email"))
        if not email:
            continue
        if _has_export_token(row):
            latest_exportable_by_email[email] = row
        if str(row.get("refresh_token") or "").strip():
            latest_rt_by_email[email] = row

    if not ids:
        selected = [
            latest_rt_by_email.get(email) or row
            for email, row in latest_exportable_by_email.items()
        ]
        return sorted(selected, key=lambda r: int(r.get("id") or 0), reverse=True)

    out: list[dict] = []
    seen: set[str] = set()
    for raw_id in ids:
        try:
            account = db.get_registered_account(int(raw_id))
        except Exception:
            account = {}
        email = _norm_email(account.get("email"))
        if not email or email in seen:
            continue
        if str(account.get("refresh_token") or "").strip():
            row = account
        else:
            row = latest_rt_by_email.get(email, {})
            if not row and str(account.get("access_token") or "").strip():
                row = account
            if not row:
                row = latest_exportable_by_email.get(email, {})
        if _has_export_token(row):
            out.append(row)
            seen.add(email)
    return out


def _cpa_export_object(account: dict, now_iso: str) -> dict:
    access_token = str(account.get("access_token") or "").strip()
    id_token = str(account.get("id_token") or "").strip()
    body = {
        "id_token": id_token,
        "access_token": access_token,
        "refresh_token": str(account.get("refresh_token") or "").strip(),
        "account_id": _account_id_from_tokens(access_token, id_token),
        "last_refresh": now_iso,
        "email": _export_email(account),
        "type": "codex",
        "expired": _expiry_from_tokens(access_token, id_token),
        "oai_password": str(account.get("password") or ""),
        "outlook_email": _export_email(account),
        "status": "success",
    }
    body.update(_phone_metadata(account))
    return body


def _sub2api_export_object(account: dict, now_iso: str) -> dict:
    """Export a tolerant sub2api row with both snake_case and camelCase token keys."""
    cpa = _cpa_export_object(account, now_iso)
    body = {
        "email": cpa["email"],
        "password": cpa["oai_password"],
        "refresh_token": cpa["refresh_token"],
        "refreshToken": cpa["refresh_token"],
        "access_token": cpa["access_token"],
        "accessToken": cpa["access_token"],
        "id_token": cpa["id_token"],
        "idToken": cpa["id_token"],
        "account_id": cpa["account_id"],
        "accountId": cpa["account_id"],
        "type": "codex",
        "status": "success",
        "last_refresh": cpa["last_refresh"],
        "expired": cpa["expired"],
        "oai_password": cpa["oai_password"],
        "outlook_email": cpa["outlook_email"],
    }
    body.update(_phone_metadata(account))
    return body


def _export_oauth_client_id() -> str:
    """Resolve the Codex OAuth client id used to refresh stored RT credentials."""
    try:
        cfg = json.loads(s.PAY_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        cfg = {}
    cpa = cfg.get("cpa") if isinstance(cfg.get("cpa"), dict) else {}
    for value in (
        (cpa or {}).get("oauth_client_id"),
        cfg.get("oauth_client_id"),
        cfg.get("codex_oauth_client_id"),
        _CODEX_CLIENT_ID,
    ):
        client_id = str(value or "").strip()
        if client_id and not client_id.startswith("YOUR_") and not client_id.endswith("_CLIENT_ID"):
            return client_id
    return _CODEX_CLIENT_ID


def _exchange_refresh_token_for_export(refresh_token: str) -> dict:
    """Exchange one stored RT for current access/id tokens before credential export."""
    import httpx

    rt = str(refresh_token or "").strip()
    if not rt:
        raise RuntimeError("refresh_token 为空")
    with httpx.Client(timeout=30.0, trust_env=True) as client:
        resp = client.post(
            _OAUTH_TOKEN_URL,
            data={
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "client_id": _export_oauth_client_id(),
                "scope": "openid email profile offline_access",
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
    if resp.status_code != 200:
        raise RuntimeError(f"refresh_token 交换失败 http={resp.status_code}: {resp.text[:180]}")
    body = resp.json()
    return body if isinstance(body, dict) else {}


def _expires_at_from_token_response(tokens: dict, now: datetime) -> str:
    """Prefer JWT exp; fallback to OAuth expires_in when the token is opaque."""
    access_token = str(tokens.get("access_token") or "").strip()
    id_token = str(tokens.get("id_token") or "").strip()
    token_expiry = _expiry_from_tokens(access_token, id_token)
    if token_expiry:
        return token_expiry
    try:
        expires_in = int(float(str(tokens.get("expires_in") or 0)))
    except Exception:
        expires_in = 0
    if expires_in > 0:
        return _utc_iso_z(now + timedelta(seconds=expires_in))
    return ""


def _credentials_export_object(account: dict, now: datetime) -> dict:
    """Return the compact JSONL credential row requested for manual auth-file building."""
    stored_rt = str(account.get("refresh_token") or "").strip()
    stored_access_token = str(account.get("access_token") or "").strip()
    stored_id_token = str(account.get("id_token") or "").strip()
    if stored_rt:
        try:
            tokens = _exchange_refresh_token_for_export(stored_rt)
            access_token = str(tokens.get("access_token") or "").strip()
            if not access_token:
                raise RuntimeError("refresh_token 交换成功但没有 access_token")
            id_token = str(tokens.get("id_token") or "").strip()
            latest_rt = str(tokens.get("refresh_token") or "").strip() or stored_rt
            expires_at = _expires_at_from_token_response(tokens, now)
            if latest_rt and latest_rt != stored_rt:
                try:
                    get_db().update_latest_registered_account_refresh_token(_export_email(account), latest_rt, "email")
                except Exception:
                    pass
        except Exception:
            if not stored_access_token or not _token_has_future_expiry(stored_access_token, now):
                raise
            access_token = stored_access_token
            id_token = stored_id_token
            latest_rt = stored_rt
            expires_at = _expiry_from_tokens(access_token, id_token)
    else:
        access_token = stored_access_token
        if not access_token:
            raise RuntimeError("缺少 access_token")
        id_token = stored_id_token
        latest_rt = ""
        expires_at = _expiry_from_tokens(access_token, id_token)
    account_id = _account_id_for_credentials_export(account, access_token, id_token)
    if not account_id:
        raise RuntimeError("缺少 chatgpt_account_id")
    body = {
        "email": _export_email(account),
        "refresh_token": latest_rt,
        "access_token": access_token,
        "expires_at": expires_at,
        "chatgpt_account_id": account_id,
    }
    if id_token:
        body["id_token"] = id_token
    return body


def _export_response(rows: list[dict], kind: str) -> Response:
    if not rows:
        raise HTTPException(status_code=400, detail="没有可导出的 refreshToken/accessToken 账号")
    now = datetime.now(timezone.utc)
    now_iso = _utc_iso_z(now)
    maker = _cpa_export_object if kind == "cpa" else _sub2api_export_object
    # NDJSON: 下游要求 txt 中一行一个完整 JSON 对象，不能包成数组。
    text = "\n".join(
        json.dumps(maker(row, now_iso), ensure_ascii=False, separators=(",", ":"))
        for row in rows
    ) + "\n"
    filename = f"{kind}-accounts-{now.strftime('%Y%m%d-%H%M%S')}.txt"
    return Response(
        content=text,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Count": str(len(rows)),
        },
    )


def _credentials_export_response(rows: list[dict]) -> Response:
    if not rows:
        raise HTTPException(status_code=400, detail="没有可导出的 refreshToken/accessToken 账号")
    now = datetime.now(timezone.utc)
    lines: list[str] = []
    skipped = 0
    errors: list[str] = []
    for row in rows:
        try:
            item = _credentials_export_object(row, now)
        except Exception as e:
            skipped += 1
            email = _export_email(row) or str(row.get("id") or "")
            errors.append(f"{email}: {str(e)[:240]}")
            continue
        lines.append(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
    if not lines:
        detail = "没有成功换取当前 access_token 的账号"
        if errors:
            detail += f"；最后失败: {errors[-1]}"
        raise HTTPException(status_code=400, detail=detail)
    filename = f"credentials-accounts-{now.strftime('%Y%m%d-%H%M%S')}.txt"
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Count": str(len(lines)),
            "X-Export-Skipped": str(skipped),
        },
    )


def _load_cpa_cfg() -> dict:
    try:
        cfg = json.loads(s.PAY_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"读 PAY_CONFIG_PATH 失败: {e}")
    cpa = (cfg.get("cpa") or {})
    if not cpa.get("enabled"):
        raise HTTPException(status_code=400,
                            detail="CPA 未启用：请先在 wizard Step11 填 base_url + admin_key 并启用")
    if not (cpa.get("base_url") and cpa.get("admin_key")):
        raise HTTPException(status_code=400, detail="CPA 配置缺 base_url 或 admin_key")
    return cpa


def _do_cpa_push(account: dict, cpa_cfg: dict) -> dict:
    """Run the CPA push for one account using pipeline._cpa_import_after_team.
    Records outcome to pipeline_results so inventory reflects new state."""
    import sys
    from pathlib import Path
    repo_root = Path(__file__).resolve().parents[3]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    import pipeline  # type: ignore

    email = account.get("email", "")
    rt = (account.get("refresh_token") or "").strip()
    is_free = False  # caller will set via plan_tag if needed; default False == use plan_tag
    try:
        status = pipeline._cpa_import_after_team(
            email, "", cpa_cfg, refresh_token=rt, is_free=is_free, account=account,
        )
    except Exception as e:
        status = f"error: {type(e).__name__}: {str(e)[:120]}"

    # 记一条 pipeline_results 让 inventory 的 cpa_status 能反映本次推送
    try:
        get_db().add_pipeline_result({
            "ts": datetime.now(timezone.utc).isoformat(),
            "mode": "cpa_push_manual",
            "status": "ok" if status == "ok" else "fail",
            "registration": {"status": "reused", "email": email},
            "payment": {"status": "skipped", "email": email},
            "cpa_import": status,
        })
    except Exception:
        pass
    return {"id": account.get("id"), "email": email, "status": status}


@router.get("/accounts")
def get_accounts(user: str = CurrentUser):
    return build_accounts_inventory()


@router.post("/accounts/mark-plus")
def mark_account_plus(req: MarkPlusRequest, user: str = CurrentUser):
    """Persist a manual Plus mark by recording a synthetic successful payment event."""
    if int(req.id or 0) <= 0:
        raise HTTPException(status_code=400, detail="id 不能为空")
    db = get_db()
    account = db.get_registered_account(int(req.id))
    if not account:
        raise HTTPException(status_code=404, detail="账号不存在")
    email = _export_email(account)
    if not email:
        raise HTTPException(status_code=400, detail="账号缺少邮箱")
    db.add_pipeline_result({
        "ts": datetime.now(timezone.utc).isoformat(),
        "mode": "manual_mark_plus",
        "status": "ok",
        "registration": {"status": "reused", "email": email},
        "payment": {"status": "succeeded", "email": email},
    })
    return {"id": int(req.id), "email": email, "plan_tag": "plus"}


@router.post("/accounts/check")
def check_accounts(req: CheckRequest, user: str = CurrentUser):
    """Probe each account's session via OpenAI's /api/auth/session.
    Body: {ids: [account_id, ...], timeout_s?, max_workers?}.
    Returns per-account {id, email, status, message} (status: valid|invalid|unknown)."""
    if not req.ids:
        raise HTTPException(status_code=400, detail="ids 不能为空")
    if len(req.ids) > 500:
        raise HTTPException(status_code=400, detail="单次最多 500 个")
    workers = max(1, min(int(req.max_workers), 8))
    timeout = max(2.0, min(float(req.timeout_s), 30.0))
    results = validate_accounts(req.ids, max_workers=workers, timeout_s=timeout)
    summary = {
        "total": len(results),
        "valid": sum(1 for r in results if r.get("status") == "valid"),
        "invalid": sum(1 for r in results if r.get("status") == "invalid"),
        "unknown": sum(1 for r in results if r.get("status") == "unknown"),
    }
    return {"results": results, "summary": summary}


@router.post("/accounts/delete")
def delete_accounts(req: IdsRequest, user: str = CurrentUser):
    """Hard-delete accounts by id. Associated pipeline_results / card_results /
    oauth_status rows are kept (audit trail; lookup by email still works)."""
    if not req.ids:
        raise HTTPException(status_code=400, detail="ids 不能为空")
    n = get_db().delete_registered_accounts(req.ids)
    return {"deleted": n, "requested": len(req.ids)}


@router.post("/accounts/export-cpa")
def export_cpa_accounts(req: IdsRequest, user: str = CurrentUser):
    """Download CPA-compatible txt: one JSON object per line."""
    if len(req.ids) > 1000:
        raise HTTPException(status_code=400, detail="单次最多 1000 个")
    return _export_response(_latest_rows_for_export(req.ids), "cpa")


@router.post("/accounts/export-sub2api")
def export_sub2api_accounts(req: IdsRequest, user: str = CurrentUser):
    """Download sub2api-compatible txt: one JSON object per line."""
    if len(req.ids) > 1000:
        raise HTTPException(status_code=400, detail="单次最多 1000 个")
    return _export_response(_latest_rows_for_export(req.ids), "sub2api")


@router.post("/accounts/export-credentials")
def export_credentials_accounts(req: IdsRequest, user: str = CurrentUser):
    """Download JSONL credentials with freshly exchanged access/id tokens."""
    if len(req.ids) > 1000:
        raise HTTPException(status_code=400, detail="单次最多 1000 个")
    return _credentials_export_response(_latest_rows_for_export(req.ids))


@router.post("/accounts/cpa-push")
def cpa_push(req: IdsRequest, user: str = CurrentUser):
    """Push selected accounts to CPA (CLIProxyAPI). Reuses
    pipeline._cpa_import_after_team. Each row's stored refresh_token (or
    fallback access_token) is used; records outcome to pipeline_results."""
    if not req.ids:
        raise HTTPException(status_code=400, detail="ids 不能为空")
    if len(req.ids) > 100:
        raise HTTPException(status_code=400, detail="单次最多 100 个")
    cpa_cfg = _load_cpa_cfg()
    db = get_db()
    results: list[dict] = []
    for aid in req.ids:
        acc = db.get_registered_account(int(aid))
        if not acc:
            results.append({"id": aid, "email": "", "status": "missing"})
            continue
        results.append(_do_cpa_push(acc, cpa_cfg))
    summary = {
        "total": len(results),
        "ok": sum(1 for r in results if r.get("status") == "ok"),
        "no_rt": sum(1 for r in results if r.get("status") == "no_rt"),
        "fail": sum(1 for r in results if r.get("status") not in ("ok", "no_rt", "skipped", "missing")),
    }
    return {"results": results, "summary": summary}
