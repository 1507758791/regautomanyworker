#!/usr/bin/env python3
"""
Pipeline 调度器：注册 ChatGPT 账号 → Stripe/PayPal 支付

⚠️ 仅限授权范围内使用（你拥有的系统 / 合法 CTF / 授权 bug bounty in-scope 资产 /
   安全研究）。运行本程序即视为同意 NOTICE 文件全部条款。AS IS 提供，无任何担
   保，一切后果使用者自负。详见仓库根目录 NOTICE 与 README.md 免责声明段。

用法:
  # 全链路 (注册 + 支付)
  python pipeline.py --config CTF-pay/config.paypal.json --paypal

  # 仅注册
  python pipeline.py --register-only --cardw-config CTF-reg/config.paypal-proxy.json

  # 仅支付 (优先复用 SQLite 数据库里最近未支付账号)
  python pipeline.py --pay-only --config CTF-pay/config.paypal.json --paypal

  # 批量
  python pipeline.py --config CTF-pay/config.paypal.json --paypal --batch 5 --delay 30
"""

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from contextlib import contextmanager, nullcontext
from pathlib import Path

from webui.backend.db import get_db

ROOT = Path(__file__).resolve().parent
CARDW_DIR = ROOT / "CTF-reg"
CARD_DIR = ROOT / "CTF-pay"
CARD_PY = CARD_DIR / "card.py"
GOPAY_PY = CARD_DIR / "gopay.py"
OUTPUT_DIR = Path(os.environ.get("WEBUI_OUTPUT_DIR") or os.environ.get("WEBUI_DATA_DIR") or ROOT / "output").expanduser()
(OUTPUT_DIR / "logs").mkdir(parents=True, exist_ok=True)
PIPELINE_TMP_DIR = OUTPUT_DIR / "tmp"
PIPELINE_TMP_DIR.mkdir(parents=True, exist_ok=True)
DOMAIN_STATE_KEY = "email_domain_state"
DAEMON_STATE_KEY = "daemon_state"
SECRETS_KEY = "secrets"
RUNTIME_DB_FILE = OUTPUT_DIR / "webui.db"
ICLOUD_OTP_DOMAINS = {"icloud.com", "me.com", "mac.com"}
ICLOUD_FORWARD_EMAIL = "2877328244@qq.com"


# ──────────────────────────────────────────────
# 0. 邮箱域池 + gpt-team 系统客户端 + Cloudflare 子域按需开通
# ──────────────────────────────────────────────

class CloudflareDomainProvisioner:
    """通过 Cloudflare API 按需开通新子域：加 3 MX + 1 TXT/SPF，挂 zone 的 catch-all routing。
    zone 的 Email Routing 必须已开启（有 `{type:"all"}` forward 规则即可；子域自动继承）。"""

    _CF = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token: str, zone_name: str, forward_to: str = "",
                 min_seg_len: int = 2, max_seg_len: int = 5,
                 min_segs: int = 1, max_segs: int = 4,
                 dns_propagation_s: int = 20):
        import urllib.request, random, string
        self._urllib = urllib.request
        self._random = random
        self._string = string
        self.token = api_token
        self.zone_name = zone_name.lower().strip()
        self.forward_to = forward_to
        self.min_seg_len = min_seg_len
        self.max_seg_len = max_seg_len
        self.min_segs = min_segs
        self.max_segs = max_segs
        self.dns_propagation_s = dns_propagation_s
        self._zone_id_cached = None
        # 不经环境代理（和 TeamSystemClient 一样，避免被 http_proxy 劫持到本地代理）
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _http(self, method: str, path: str, body=None):
        data = None
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = self._urllib.Request(self._CF + path, data=data, headers=headers, method=method)
        with self._opener.open(req, timeout=30) as r:
            return json.loads(r.read().decode())

    def zone_id(self) -> str:
        if self._zone_id_cached:
            return self._zone_id_cached
        d = self._http("GET", f"/zones?name={self.zone_name}")
        if not d.get("success") or not d.get("result"):
            raise RuntimeError(f"CF zone 查询失败: {d}")
        self._zone_id_cached = d["result"][0]["id"]
        return self._zone_id_cached

    def list_subdomains(self) -> list:
        """列出当前 zone 下所有已有 MX 记录的子域（不含根域自身）。"""
        zid = self.zone_id()
        seen = set()
        page = 1
        while True:
            d = self._http("GET", f"/zones/{zid}/dns_records?type=MX&per_page=100&page={page}")
            if not d.get("success"):
                break
            for r in d.get("result", []):
                n = r.get("name", "").lower()
                if n and n != self.zone_name:
                    seen.add(n)
            info = d.get("result_info") or {}
            if info.get("page", 1) >= info.get("total_pages", 1):
                break
            page += 1
        return sorted(seen)

    def _random_subdomain_name(self) -> str:
        n_segs = self._random.randint(self.min_segs, self.max_segs)
        parts = []
        for _ in range(n_segs):
            seg_len = self._random.randint(self.min_seg_len, self.max_seg_len)
            parts.append("".join(self._random.choices(self._string.ascii_lowercase, k=seg_len)))
        return ".".join(parts)

    def provision(self, name: str = None, max_retries: int = 5) -> str:
        """开通一个新子域（加 3 MX + 1 TXT），返回完整域名（小写）。
        name 不传则随机生成并避开已存在的。"""
        zid = self.zone_id()
        existing = set(self.list_subdomains())
        attempt = 0
        chosen_full = None
        while attempt < max_retries:
            attempt += 1
            label = name if name else self._random_subdomain_name()
            full = f"{label}.{self.zone_name}".lower()
            if full in existing:
                if name:  # 指定了还冲突 -> 直接报错
                    raise RuntimeError(f"CF 子域 {full} 已存在")
                continue
            chosen_full = full
            break
        if not chosen_full:
            raise RuntimeError(f"CF 随机生成子域名失败（{max_retries} 次都冲突）")

        # 3 条 MX + 1 条 TXT
        for route_idx in (1, 2, 3):
            pri = self._random.randint(5, 95)
            r = self._http("POST", f"/zones/{zid}/dns_records", {
                "type": "MX", "name": chosen_full,
                "content": f"route{route_idx}.mx.cloudflare.net",
                "priority": pri, "ttl": 1,
            })
            if not r.get("success"):
                raise RuntimeError(f"CF 加 MX{route_idx} 失败: {r.get('errors')}")
        r = self._http("POST", f"/zones/{zid}/dns_records", {
            "type": "TXT", "name": chosen_full,
            "content": '"v=spf1 include:_spf.mx.cloudflare.net ~all"',
            "ttl": 1,
        })
        if not r.get("success"):
            raise RuntimeError(f"CF 加 TXT 失败: {r.get('errors')}")

        print(f"[CF] 开通子域 {chosen_full}  等 {self.dns_propagation_s}s DNS 生效 ...")
        time.sleep(self.dns_propagation_s)
        return chosen_full

    def delete_subdomain(self, full_name: str) -> int:
        """删除子域下所有 DNS 记录。返回删除数。"""
        zid = self.zone_id()
        d = self._http("GET", f"/zones/{zid}/dns_records?name={full_name}&per_page=100")
        if not d.get("success"):
            return 0
        n = 0
        for r in d.get("result", []):
            rr = self._http("DELETE", f"/zones/{zid}/dns_records/{r['id']}")
            if rr.get("success"):
                n += 1
        return n


class MultiZoneDomainProvisioner:
    """多 zone 包装器：开通时优先用 active_zone，按域名后缀路由删除。"""

    def __init__(self, sub_provisioners):
        self.subs = [p for p in (sub_provisioners or []) if p is not None]
        if not self.subs:
            raise ValueError("MultiZoneDomainProvisioner 需要至少一个子 provisioner")
        self.active_zone = None  # None = 全部 zones 随机

    @property
    def zone_name(self) -> str:
        return ",".join(p.zone_name for p in self.subs)

    @property
    def zone_names(self) -> list:
        return [p.zone_name for p in self.subs]

    def set_active_zone(self, zone: str) -> None:
        z = (zone or "").strip().lower() or None
        self.active_zone = z

    def list_subdomains(self) -> list:
        out = []
        for p in self.subs:
            try:
                out.extend(p.list_subdomains())
            except Exception as e:
                print(f"[CF] list {p.zone_name} 失败: {e}")
        return sorted(set(out))

    def provision(self, name: str = None, max_retries: int = 5) -> str:
        """active_zone 优先；quota exceeded / HTTP 400 时自动 fallback 到其他 zone。"""
        active, others = [], []
        for p in self.subs:
            if self.active_zone and p.zone_name.lower() == self.active_zone:
                active.append(p)
            else:
                others.append(p)
        order = (active or []) + others if active else list(self.subs)
        last_exc = None
        for p in order:
            try:
                return p.provision(name=name, max_retries=max_retries)
            except Exception as e:
                last_exc = e
                msg = str(e).lower()
                # quota 类错误 / 400 Bad Request → fallback 到下一个 zone
                if "quota" in msg or "400" in msg or "exceeded" in msg:
                    print(f"[CF] {p.zone_name} 开通失败({str(e)[:60]})，fallback 下一 zone")
                    continue
                # 其他错误直接抛
                raise
        raise last_exc or RuntimeError("所有 zone 都开通失败")

    def delete_subdomain(self, full_name: str) -> int:
        full_name = full_name.lower()
        for p in self.subs:
            zn = p.zone_name.lower()
            if full_name == zn or full_name.endswith("." + zn):
                return p.delete_subdomain(full_name)
        return 0


class DomainPool:
    """持久化邮箱域状态：ok / burned (带 cooldown)。支付后拿 invite 探测结果反馈更新。
    可选 provisioner：当可用域 < min_available 时，通过 Cloudflare API 按需开通新子域。"""

    def __init__(self, domains, state_key=DOMAIN_STATE_KEY, cooldown_hours=24,
                 provisioner: "CloudflareDomainProvisioner" = None, min_available: int = 2):
        self.domains = [d.strip() for d in (domains or []) if d and d.strip()]
        self.state_key = str(state_key or DOMAIN_STATE_KEY)
        self.cooldown_s = max(0, int(cooldown_hours)) * 3600
        self.state = self._load()
        self.provisioner = provisioner
        self.min_available = max(1, int(min_available))

    def _load(self):
        try:
            data = get_db().get_runtime_json(self.state_key, {"domains": {}})
            if not isinstance(data, dict) or "domains" not in data:
                return {"domains": {}}
            return data
        except Exception as e:
            print(f"[DomainPool] 读数据库状态失败: {e}，重建")
            return {"domains": {}}

    def _save(self):
        try:
            get_db().set_runtime_json(self.state_key, self.state)
        except Exception as e:
            print(f"[DomainPool] 存数据库状态失败: {e}")

    def _is_available(self, domain, now_ts):
        meta = self.state["domains"].get(domain, {})
        st = meta.get("status")
        if st == "permanent_burned":
            return False
        if st == "burned":
            cd = meta.get("cooldown_until_ts", 0)
            return now_ts >= cd
        return True

    def pick(self):
        """挑一个可用域，策略：available 里 'last_used_ts' 最小（最久没用）。
        如启用 provisioner，且 available < min_available，先补给新子域。"""
        now_ts = time.time()
        available = [d for d in self.domains if self._is_available(d, now_ts)]

        # 可用不足 → 按需开通新子域（Cloudflare API）
        if self.provisioner and len(available) < self.min_available:
            need = self.min_available - len(available)
            print(f"[DomainPool] 可用域 {len(available)} < {self.min_available}，通过 Cloudflare 开通 {need} 个 ...")
            for _ in range(need):
                try:
                    new_dom = self.provisioner.provision()
                    if new_dom and new_dom not in self.domains:
                        self.domains.append(new_dom)
                        available.append(new_dom)
                        print(f"[DomainPool] ✅ 新子域加入池: {new_dom}")
                except Exception as e:
                    print(f"[DomainPool] ❌ 开通失败: {e}")
                    break

        if not self.domains:
            return ""
        if not available:
            # 全烧了：挑冷却时间最短的那个先用（尽量减少等待）
            def _cd(d):
                return self.state["domains"].get(d, {}).get("cooldown_until_ts", 0)
            available = sorted(self.domains, key=_cd)[:1]
            print(f"[DomainPool] ⚠️ 所有域都在冷却，强制选 {available[0]}")

        def _last_used(d):
            return self.state["domains"].get(d, {}).get("last_used_ts", 0)
        available.sort(key=_last_used)
        return available[0]

    def mark_used(self, domain):
        meta = self.state["domains"].setdefault(domain, {})
        meta["last_used_ts"] = time.time()
        meta["last_used_iso"] = datetime.now(timezone.utc).isoformat()
        self._save()

    def mark_result(self, domain, invite_status):
        """invite_status: 'ok' / 'no_permission' / 'unknown'
        连续 2 次 no_permission 升级为 permanent_burned 并触发 Cloudflare 子域清理。
        ok 结果重置 no_permission 计数。"""
        meta = self.state["domains"].setdefault(domain, {})
        meta["last_result"] = invite_status
        meta["last_result_ts"] = time.time()
        if invite_status == "no_permission":
            cnt = int(meta.get("no_permission_count", 0)) + 1
            meta["no_permission_count"] = cnt
            if cnt >= 2:
                meta["status"] = "permanent_burned"
                meta["permanent_burned_iso"] = datetime.now(timezone.utc).isoformat()
                self._save()
                self._cleanup_permanent_burned(domain)
                return
            meta["status"] = "burned"
            meta["burned_at_iso"] = datetime.now(timezone.utc).isoformat()
            meta["cooldown_until_ts"] = time.time() + self.cooldown_s
            meta["cooldown_until_iso"] = datetime.fromtimestamp(
                meta["cooldown_until_ts"], tz=timezone.utc).isoformat()
        elif invite_status == "ok":
            meta["status"] = "ok"
            meta["last_success_iso"] = datetime.now(timezone.utc).isoformat()
            meta["no_permission_count"] = 0  # ok 重置计数
        self._save()

    def _cleanup_permanent_burned(self, domain):
        """永久 burn 后：Cloudflare 删除子域 DNS 记录，pool.domains 移除。
        根域（zone_name 本身）不删，只清子域。"""
        if not self.provisioner:
            print(f"[DomainPool] ⛔ {domain} 永久标记（无 provisioner，不清理 CF 记录）")
            return
        zone = self.provisioner.zone_name
        if domain == zone or not domain.endswith("." + zone):
            print(f"[DomainPool] ⛔ {domain} 永久标记（非 {zone} 子域，跳过 CF 清理）")
            return
        try:
            n = self.provisioner.delete_subdomain(domain)
            print(f"[DomainPool] 🔥 永久 burn + CF 清理: {domain} (删 {n} 条 DNS 记录)")
        except Exception as e:
            print(f"[DomainPool] CF 清理 {domain} 失败: {e}")
        # 从 pool.domains 里移除（保留 state 用于审计）
        if domain in self.domains:
            self.domains.remove(domain)

    def summary(self):
        now_ts = time.time()
        rows = []
        for d in self.domains:
            m = self.state["domains"].get(d, {})
            st = m.get("status", "fresh")
            if st == "burned" and m.get("cooldown_until_ts", 0) <= now_ts:
                st = "cooled"
            rows.append((d, st, m.get("last_result", "-")))
        # 也列出已永久 burn 的（从 pool 移除但 state 里仍有）
        for d, m in self.state.get("domains", {}).items():
            if d in self.domains:
                continue
            if m.get("status") == "permanent_burned":
                rows.append((d, "PERM_BURN", m.get("last_result", "-")))
        return rows


class TeamSystemClient:
    """gpt-team 系统客户端：login → batch-import 单条 RT，SSE 解析 probe 结果。
    使用独立的 no-proxy opener，避免被环境变量里的 http_proxy 劫持到本地代理/监控。"""

    def __init__(self, base_url, username, password, timeout_s=60):
        import urllib.request
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout_s = timeout_s
        self.jwt = None
        self.jwt_exp_ts = 0
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),  # 显式清空代理
        )

    def _login(self):
        import urllib.request
        req = urllib.request.Request(
            f"{self.base_url}/api/auth/login",
            data=json.dumps({"username": self.username, "password": self.password}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(req, timeout=self.timeout_s) as r:
            body = json.loads(r.read().decode())
        self.jwt = body["token"]
        # JWT exp 24h，提前 1h 续签
        self.jwt_exp_ts = time.time() + 23 * 3600
        print(f"[Team] 登录成功 user={body.get('user',{}).get('username')}")

    def _ensure_jwt(self):
        if not self.jwt or time.time() >= self.jwt_exp_ts:
            self._login()

    def import_probe(self, refresh_token):
        """导入单条 RT + 等 SSE item 事件。返回 {status, account_id, error, raw}"""
        import urllib.request, base64 as _b64
        self._ensure_jwt()
        payload = {"tokens": [refresh_token]}
        data_b64 = _b64.b64encode(json.dumps(payload).encode()).decode()
        url = f"{self.base_url}/api/gpt-accounts/batch-import/stream?token={self.jwt}&data={data_b64}"
        req = urllib.request.Request(url, headers={"Accept": "text/event-stream"})

        item_event = None
        done_event = None
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                event_name = None
                data_buf = []
                for raw in resp:
                    line = raw.decode("utf-8", errors="ignore").rstrip("\n").rstrip("\r")
                    if line.startswith("event:"):
                        event_name = line.split(":", 1)[1].strip()
                    elif line.startswith("data:"):
                        data_buf.append(line.split(":", 1)[1].strip())
                    elif line == "":
                        if event_name and data_buf:
                            try:
                                payload = json.loads("\n".join(data_buf))
                            except Exception:
                                payload = {"raw": "\n".join(data_buf)}
                            if event_name == "item":
                                item_event = payload
                            elif event_name == "done":
                                done_event = payload
                                break
                        event_name = None
                        data_buf = []
        except Exception as e:
            return {"status": "error", "error": f"SSE 异常: {e}", "raw": None}

        if not item_event:
            return {"status": "error", "error": "未收到 item 事件", "raw": {"done": done_event}}

        # status: 'success' / 'no_invite_permission' / 'failed'
        raw_status = item_event.get("status", "")
        mapped = {
            "success": "ok",
            "no_invite_permission": "no_permission",
            "failed": "failed",
        }.get(raw_status, raw_status or "unknown")
        return {
            "status": mapped,
            "account_id": item_event.get("accountId"),
            "email": item_event.get("email", ""),
            "error": item_event.get("error", ""),
            "warning": item_event.get("warning", ""),
            "raw": item_event,
        }

    def count_usable_accounts(self, seat_limit: int = 5, usage: str = "recovery") -> dict:
        """查 gpt-team 里 '可用' 账号数。
        usage='recovery' → 补号池（默认，daemon 维护目标）
        usage='sales'    → 对外开放池
        可用 = account_usage 匹配 & !isBanned & !isDisabled & !noInvitePermission
             & !expired & userCount + inviteCount < seat_limit"""
        import urllib.request
        from datetime import datetime
        self._ensure_jwt()
        stats = {"total_active": 0, "usable": 0, "full": 0,
                 "no_invite_permission": 0, "banned_or_disabled": 0,
                 "expired": 0, "usage": usage}
        now_sec = time.time()
        page = 1
        while True:
            url = (f"{self.base_url}/api/gpt-accounts?page={page}&pageSize=100"
                   f"&usageStatus={usage}&banStatus=normal")
            req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.jwt}",
                                                        "Accept": "application/json"})
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                data = json.loads(resp.read().decode())
            accs = data.get("accounts", [])
            if not accs:
                break
            for a in accs:
                stats["total_active"] += 1
                if a.get("isBanned") or a.get("isDisabled"):
                    stats["banned_or_disabled"] += 1
                    continue
                if a.get("noInvitePermission"):
                    stats["no_invite_permission"] += 1
                    continue
                exp = a.get("expireAt")
                if exp:
                    try:
                        exp_str = str(exp).strip()
                        exp_dt = None
                        for fmt in ("%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M",
                                    "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                            try:
                                exp_dt = datetime.strptime(exp_str[:19], fmt)
                                break
                            except ValueError:
                                continue
                        if exp_dt and exp_dt.timestamp() < now_sec:
                            stats["expired"] += 1
                            continue
                    except Exception:
                        pass
                used = int(a.get("userCount", 0) or 0) + int(a.get("inviteCount", 0) or 0)
                if used >= seat_limit:
                    stats["full"] += 1
                    continue
                stats["usable"] += 1
            info = data.get("pagination", {})
            total = info.get("total", 0)
            if page * info.get("pageSize", 100) >= total:
                break
            page += 1
        return stats

    def update_global_proxy(self, proxy_url: str) -> dict:
        """PUT /api/admin/proxy-config 更新全局代理。返回 {proxyUrl, ...}"""
        import urllib.request
        self._ensure_jwt()
        req = urllib.request.Request(
            f"{self.base_url}/api/admin/proxy-config",
            data=json.dumps({"proxyUrl": proxy_url}).encode(),
            headers={"Authorization": f"Bearer {self.jwt}",
                     "Content-Type": "application/json"},
            method="PUT",
        )
        with self._opener.open(req, timeout=self.timeout_s) as r:
            return json.loads(r.read().decode())


# ──────────────────────────────────────────────
# 1. 注册模块
# ──────────────────────────────────────────────

class RegistrationError(RuntimeError):
    pass


class FatalTaskStop(RuntimeError):
    """Stop the current pipeline immediately instead of retrying another account."""
    pass


def _is_account_unusable_error(error: str) -> bool:
    """Detect OpenAI states where signup should pivot to existing-account login."""
    text = str(error or "").lower()
    return (
        "user_already_exists" in text
        or "account already exists for this email" in text
        or "please login instead" in text
    )


def _is_usms8_prefix_exhausted_text(value: str) -> bool:
    """Detect fatal usms8 prefix exhaustion across child-process logs and exceptions."""
    text = str(value or "")
    low = text.lower()
    return "usms8_prefix_exhausted" in low or "prefix 配置项已无可用前缀" in text


def _is_manual_phone_otp_exhausted_text(value: str) -> bool:
    """Detect fatal manual phone pool exhaustion across protocol child logs."""
    text = str(value or "")
    low = text.lower()
    return "manual_phone_otp_exhausted" in low or "手动接码池已无可用" in text


def _is_fatal_phone_capacity_reason(reason: str) -> bool:
    """Phone-capacity failures mean the remaining batch cannot make progress."""
    return str(reason or "") in {"usms8_prefix_exhausted", "manual_phone_otp_exhausted"}


def _recent_outlook_in_use_email(checked_out_after: float | None) -> str:
    """Find the single Outlook account checked out by the just-failed child run."""
    if checked_out_after is None:
        return ""
    try:
        from webui.backend import outlook_otp_config

        state = outlook_otp_config.load_state()
        candidates: list[str] = []
        for account in state.get("accounts", []):
            if str(account.get("status") or "").strip().lower() != "in_use":
                continue
            try:
                checked_out_at = float(account.get("checked_out_at") or 0)
            except Exception:
                checked_out_at = 0.0
            if checked_out_at >= float(checked_out_after):
                email = str(account.get("email") or "").strip()
                if email:
                    candidates.append(email)
        if len(candidates) == 1:
            return candidates[0]
        if len(candidates) > 1:
            print(f"[register] Outlook 账号清理跳过：匹配到多个 in_use 账号 {candidates}")
    except Exception as e:
        print(f"[register] Outlook 账号兜底查找失败: {e}")
    return ""


def _mark_outlook_registration_result(
    email: str,
    *,
    success: bool,
    error: str = "",
    checked_out_after: float | None = None,
) -> None:
    """Best-effort parent-side Outlook pool cleanup for child process exits."""
    try:
        from webui.backend import outlook_otp_config

        target = (email or "").strip()
        if not target and not success:
            target = _recent_outlook_in_use_email(checked_out_after)
        if outlook_otp_config.is_enabled() and target:
            outlook_otp_config.release_account(target, success=success, error=error)
    except Exception as e:
        print(f"[register] Outlook 账号状态更新失败: {e}")


def _existing_registered_identity(account_info: dict) -> dict:
    """Return an existing DB row when the rejected target is already registered locally."""
    if not isinstance(account_info, dict):
        return {}
    email = _norm_email(account_info.get("email") or account_info.get("bound_email") or "")
    if email:
        found = get_db().find_latest_registered_account_by_identifier(email, "email")
        if found:
            return found
    identifier_type = str(account_info.get("account_identifier_type") or "").strip().lower()
    phone_number = str(
        account_info.get("phone_number")
        or (account_info.get("account_identifier") if identifier_type == "phone" else "")
        or ""
    ).strip()
    if phone_number:
        return get_db().find_latest_registered_account_by_identifier(phone_number, "phone")
    return {}


def _recover_existing_outlook_account(
    email: str,
    *,
    cardw_config_path: str,
    python: str,
    timeout: int,
    keep_config_proxy: bool,
) -> dict:
    """Log into an OpenAI account that signup reported as already existing."""
    target = _norm_email(email)
    if not target:
        return {}
    if _existing_registered_identity({"email": target}):
        print(f"[register] 本地库已存在账号 {target}，跳过恢复登录并换下一个")
        return {}

    script = r"""
import json, logging, os, sys
auth_bundle_dir = sys.argv[1]
config_path = sys.argv[2]
card_dir = sys.argv[3] if len(sys.argv) > 3 else ""
login_email = sys.argv[4] if len(sys.argv) > 4 else ""
sys.path.insert(0, auth_bundle_dir)
if card_dir and card_dir not in sys.path:
    sys.path.insert(0, card_dir)
from config import Config
from auth_flow import AuthFlow
from mail_provider import MailProvider
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%H:%M:%S")
cfg = Config.from_file(config_path)
keep_config_proxy = os.getenv("PAYMENTPAY_PROTOCOL_KEEP_CONFIG_PROXY", "0").strip().lower() in {"1", "true", "yes"}
if not keep_config_proxy:
    cfg.proxy = ""
mail = MailProvider(cfg.mail.catch_all_domain, proxy=cfg.proxy if keep_config_proxy else "")
flow = AuthFlow(cfg)
try:
    from card import _install_protocol_usms8_add_phone_handler
    # Existing accounts may still hit add-phone before about-you; reuse the
    # shared handler so recovery follows the same phone verification path.
    _install_protocol_usms8_add_phone_handler(flow)
except Exception as e:
    logging.getLogger(__name__).warning("usms8 add-phone handler install failed: %s", e)
result = flow.run_protocol_login(mail, email=login_email, password="")
print("LOCALAUTH_RESULT_JSON=" + json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
"""
    env = dict(os.environ)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    # Existing accounts that still need add-phone cannot complete the Codex
    # refresh-token OAuth chain; recovery only needs ChatGPT session/access.
    env["OAUTH_REFRESH_ONLY"] = "0"
    env["OAUTH_CODEX_RT_BEFORE_CALLBACK"] = "0"
    env["OAUTH_CODEX_RT_EXCHANGE"] = "0"
    env["OAUTH_SECONDARY_AUTHORIZE_EXCHANGE"] = "0"
    if keep_config_proxy:
        env["PAYMENTPAY_PROTOCOL_KEEP_CONFIG_PROXY"] = "1"
    cmd = [python, "-c", script, str(CARDW_DIR), str(cardw_config_path), str(CARD_DIR), target]
    print(f"[register] 账号已存在，尝试直接登录并补全资料: {target}")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        cwd=str(CARDW_DIR),
    )
    result_json = None
    lines: list[str] = []
    try:
        deadline = time.time() + timeout
        for line in proc.stdout:
            line = line.rstrip("\n")
            if line.startswith("LOCALAUTH_RESULT_JSON="):
                # Recovery output contains live auth tokens; log only lengths.
                result_json = json.loads(line.split("=", 1)[1])
                lines.append("LOCALAUTH_RESULT_JSON=<redacted>")
                print(
                    "  [reg-login] LOCALAUTH_RESULT_JSON="
                    f"email={result_json.get('email', '')} "
                    f"session_token_len={len(str(result_json.get('session_token') or ''))} "
                    f"access_token_len={len(str(result_json.get('access_token') or ''))}"
                )
            else:
                lines.append(line)
                print(f"  [reg-login] {line}")
            if time.time() > deadline:
                proc.kill()
                raise RegistrationError("已有账号登录恢复超时")
    finally:
        proc.wait()

    if proc.returncode != 0 or not isinstance(result_json, dict):
        tail = "\n".join(lines[-5:])
        raise RegistrationError(f"已有账号登录恢复失败 (exit={proc.returncode}): {tail}")
    if not (str(result_json.get("session_token") or "").strip() or str(result_json.get("access_token") or "").strip()):
        raise RegistrationError("已有账号登录恢复完成但未获取到凭证")

    # The recovered OpenAI identity may include a phone primary identifier; if
    # it is already in the local DB, keep the old row and burn this pool item.
    if _existing_registered_identity(result_json):
        identity = result_json.get("account_identifier") or result_json.get("phone_number") or result_json.get("email") or target
        print(f"[register] 恢复结果已存在本地库: {identity}，跳过重复入库")
        return {}
    result_json.setdefault("email", target)
    if not result_json.get("account_identifier_type"):
        result_json["account_identifier_type"] = "email"
    if not result_json.get("account_identifier"):
        result_json["account_identifier"] = result_json.get("email") or target
    if not result_json.get("signup_method"):
        result_json["signup_method"] = "email"
    result_json["ts"] = datetime.now(timezone.utc).isoformat()
    get_db().add_registered_account(result_json)
    _mark_outlook_registration_result(target, success=True)
    print(f"[register] 已有账号登录恢复成功并入库: {target}")
    return result_json


def _mark_icloud_registration_result(email: str, *, success: bool, error: str = "") -> None:
    """Best-effort parent-side X7 iCloud alias cleanup if the child is killed."""
    target = (email or "").strip()
    if not target:
        return
    inserted = False
    if str(CARDW_DIR) not in sys.path:
        sys.path.insert(0, str(CARDW_DIR))
        inserted = True
    try:
        from mail_provider import release_icloud_alias

        release_icloud_alias(target, success=success, error=error)
    except Exception as e:
        print(f"[register] iCloud 邮箱池状态更新失败: {e}")
    finally:
        if inserted:
            try:
                sys.path.remove(str(CARDW_DIR))
            except ValueError:
                pass


def register(cardw_config_path, proxy=None, python=None, timeout=600,
             browser: bool | None = None,
             signup_method: str = "",
             skip_add_phone: bool = False,
             keep_config_proxy: bool = False,
             _unusable_retry_count: int = 0):
    """注册一个新 ChatGPT 账号。

    `browser` 优先级：显式参数 > `WEBUI_REG_MODE` 环境变量 > 默认 True。
    `WEBUI_REG_MODE=protocol` 走 `auth_flow.AuthFlow.run_register`（HTTP
    直连，sentinel + OTP 协议链路），`=browser` 走 Camoufox/Playwright。
    WebUI 在 Run 页加了切换按钮，每次启动 pipeline 时把选择透传成环境变量。

    返回 dict: {email, session_token, access_token, device_id, ...}
    """
    if browser is None:
        mode = (os.environ.get("WEBUI_REG_MODE") or "").strip().lower()
        if mode in ("protocol", "http", "api", "auth_flow"):
            browser = False
        elif mode in ("browser", "camoufox", "playwright"):
            browser = True
        else:
            browser = True
    cardw_config_path = str(Path(cardw_config_path).resolve())
    auth_bundle_dir = str(CARDW_DIR)
    python = python or sys.executable

    if browser:
        script = r"""
import json, logging, os, sys
auth_bundle_dir = sys.argv[1]
config_path = sys.argv[2]
sys.path.insert(0, auth_bundle_dir)
from config import Config
from mail_provider import MailProvider
from browser_register import browser_register
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%H:%M:%S")
cfg = Config.from_file(config_path)
mail = MailProvider(cfg.mail.catch_all_domain, proxy=cfg.proxy)
def _is_account_unusable_error(error):
    text = str(error or "").lower()
    return (
        "user_already_exists" in text
        or "account already exists for this email" in text
        or "please login instead" in text
    )
try:
    result = browser_register(cfg, mail)
    mail.mark_registration_result(result.get("email", ""), success=True)
    print("LOCALAUTH_RESULT_JSON=" + json.dumps(result, ensure_ascii=False), flush=True)
except Exception as e:
    err = str(e)
    email = getattr(mail, "current_email", "")
    mail.mark_registration_result(email, success=False, error=err)
    if _is_account_unusable_error(err):
        print("LOCALAUTH_ACCOUNT_UNUSABLE_JSON=" + json.dumps({"email": email, "error": err}, ensure_ascii=False), flush=True)
        sys.exit(0)
    raise
"""
    else:
        script = r"""
import json, logging, os, sys
auth_bundle_dir = sys.argv[1]
config_path = sys.argv[2]
card_dir = sys.argv[3] if len(sys.argv) > 3 else ""
sys.path.insert(0, auth_bundle_dir)
if card_dir and card_dir not in sys.path:
    sys.path.insert(0, card_dir)
from config import Config
from auth_flow import AuthFlow
from mail_provider import MailProvider
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%H:%M:%S")
cfg = Config.from_file(config_path)
keep_config_proxy = os.getenv("PAYMENTPAY_PROTOCOL_KEEP_CONFIG_PROXY", "0").strip().lower() in {"1", "true", "yes"}
# Normal protocol registration stays direct; dual-backup phase one sets the
# explicit keep flag so auth and checkout-link generation share the JP exit IP.
if not keep_config_proxy:
    cfg.proxy = ""
mail = MailProvider(cfg.mail.catch_all_domain, proxy=cfg.proxy if keep_config_proxy else "")
flow = AuthFlow(cfg)
def _is_account_unusable_error(error):
    text = str(error or "").lower()
    return (
        "user_already_exists" in text
        or "account already exists for this email" in text
        or "please login instead" in text
    )
try:
    from card import _install_protocol_usms8_add_phone_handler
    # Protocol registration can hit Codex add-phone before card.py owns the flow.
    # Install the shared usms8 handler so add-phone goes to SMS instead of stopping.
    _install_protocol_usms8_add_phone_handler(flow)
except Exception as e:
    logging.getLogger(__name__).warning("usms8 add-phone handler install failed: %s", e)
try:
    result = flow.run_register(mail)
    mail.mark_registration_result(result.email, success=True)
    print("LOCALAUTH_RESULT_JSON=" + json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
except Exception as e:
    err = str(e)
    email = getattr(mail, "current_email", "")
    mail.mark_registration_result(email, success=False, error=err)
    if _is_account_unusable_error(err):
        identity = {
            "email": getattr(flow.result, "email", "") or email,
            "bound_email": getattr(flow.result, "bound_email", ""),
            "account_identifier_type": getattr(flow.result, "account_identifier_type", ""),
            "account_identifier": getattr(flow.result, "account_identifier", ""),
            "phone_number": getattr(flow.result, "phone_number", ""),
            "error": err,
        }
        print("LOCALAUTH_ACCOUNT_UNUSABLE_JSON=" + json.dumps(identity, ensure_ascii=False), flush=True)
        sys.exit(0)
    raise
"""

    env = dict(os.environ)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    if (env.get("WEBUI_EMAIL_OTP_SOURCE") or "").strip().lower() != "icloud":
        env.pop("WEBUI_EMAIL_OTP_URL", None)
    env.pop("WEBUI_MANUAL_LOGIN_EMAIL", None)
    env.pop("WEBUI_MANUAL_LOGIN_PASSWORD", None)
    method = str(signup_method or "").strip().lower()
    if method:
        env["WEBUI_SIGNUP_METHOD"] = "phone" if method == "phone" else "email"
    if skip_add_phone:
        env["USMS8_RT_ADD_PHONE_ENABLED"] = "0"
        env["WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE"] = "1"
    if keep_config_proxy:
        # Dual-backup phase one writes a deliberate Webshare relay into the
        # CTF-reg config; this flag tells the protocol child not to clear it.
        env["PAYMENTPAY_PROTOCOL_KEEP_CONFIG_PROXY"] = "1"
    if proxy:
        # 代理通过配置文件传递，不通过环境变量

        pass

    cmd = [python, "-c", script, auth_bundle_dir, cardw_config_path, str(CARD_DIR)]
    print(f"[register] 注册新账号 (config={os.path.basename(cardw_config_path)}) ...")

    register_started_at = time.time()
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=env, cwd=str(CARDW_DIR),
    )

    result_json = None
    account_unusable_json = None
    outlook_email = ""
    icloud_email = ""
    lines = []
    try:
        deadline = time.time() + timeout
        for line in proc.stdout:
            line = line.rstrip("\n")
            lines.append(line)
            print(f"  [reg] {line}")
            if line.startswith("OUTLOOK_OTP_ACCOUNT_EMAIL="):
                outlook_email = line.split("=", 1)[1].strip()
            if line.startswith("ICLOUD_OTP_ACCOUNT_EMAIL="):
                icloud_email = line.split("=", 1)[1].strip()
            if line.startswith("LOCALAUTH_RESULT_JSON="):
                payload = line.split("=", 1)[1]
                result_json = json.loads(payload)
            if line.startswith("LOCALAUTH_ACCOUNT_UNUSABLE_JSON="):
                payload = line.split("=", 1)[1]
                account_unusable_json = json.loads(payload)
            if time.time() > deadline:
                proc.kill()
                _mark_outlook_registration_result(
                    outlook_email,
                    success=False,
                    error="注册超时",
                    checked_out_after=register_started_at,
                )
                _mark_icloud_registration_result(icloud_email, success=False, error="注册超时")
                raise RegistrationError("注册超时")
    finally:
        proc.wait()

    if account_unusable_json and result_json is None:
        error = str(account_unusable_json.get("error") or "账号已存在/不可用，跳过")
        unusable_email = str(account_unusable_json.get("email") or outlook_email or icloud_email or "").strip()
        if _is_account_unusable_error(error) and unusable_email:
            try:
                if _existing_registered_identity(account_unusable_json):
                    print(f"[register] 本地库已存在 {unusable_email}，按重复账号处理并换下一个")
                else:
                    recovered = _recover_existing_outlook_account(
                        unusable_email,
                        cardw_config_path=cardw_config_path,
                        python=python,
                        timeout=timeout,
                        keep_config_proxy=keep_config_proxy,
                    )
                    if recovered:
                        return recovered
            except Exception as e:
                print(f"[register] 已有账号登录恢复失败，继续按不可用账号处理: {type(e).__name__}: {str(e)[:200]}")
        _mark_outlook_registration_result(
            unusable_email,
            success=False,
            error=error,
            checked_out_after=register_started_at,
        )
        _mark_icloud_registration_result(unusable_email or icloud_email, success=False, error=error)
        try:
            max_retries = max(0, int(os.environ.get("REGISTER_ACCOUNT_UNUSABLE_MAX_RETRIES", "20") or 20))
        except Exception:
            max_retries = 20
        print(f"[register] 账号已存在/不可用，已移出可用池并继续下一个: {unusable_email or '?'}")
        if _unusable_retry_count >= max_retries:
            raise RegistrationError(f"连续跳过不可用账号已达到上限 {max_retries}: {error}")
        return register(
            cardw_config_path,
            proxy=proxy,
            python=python,
            timeout=timeout,
            browser=browser,
            signup_method=signup_method,
            skip_add_phone=skip_add_phone,
            keep_config_proxy=keep_config_proxy,
            _unusable_retry_count=_unusable_retry_count + 1,
        )

    if proc.returncode != 0 and result_json is None:
        last_lines = "\n".join(lines[-5:])
        error = f"注册失败 (exit={proc.returncode}): {last_lines}"
        _mark_outlook_registration_result(
            outlook_email,
            success=False,
            error=error,
            checked_out_after=register_started_at,
        )
        _mark_icloud_registration_result(icloud_email, success=False, error=error)
        raise RegistrationError(error)

    if result_json is None:
        _mark_outlook_registration_result(
            outlook_email,
            success=False,
            error="注册完成但未获取到凭证",
            checked_out_after=register_started_at,
        )
        _mark_icloud_registration_result(icloud_email, success=False, error="注册完成但未获取到凭证")
        raise RegistrationError("注册完成但未获取到凭证")

    email = result_json.get("email", "?")
    _mark_outlook_registration_result(email, success=True)
    _mark_icloud_registration_result(email, success=True)
    print(f"[register] 注册成功: {email}")
    try:
        entry = dict(result_json)
        entry["ts"] = datetime.now(timezone.utc).isoformat()
        get_db().add_registered_account(entry)
    except Exception as e:
        print(f"[register] 保存凭证失败: {e}")
    return result_json


# ──────────────────────────────────────────────
# 2. 支付模块
# ──────────────────────────────────────────────

class PaymentError(RuntimeError):
    pass


PAY_BROWSER_TIMEOUT_STATUS = "超时pay失败,请重试"


class DatadomeSliderError(PaymentError):
    """PayPal 页面被 DataDome 可见滑块拦截，需要换 IP 重试。"""
    pass


def _codex_oauth_client_id_from_card_cfg(cfg: dict) -> str:
    """Resolve Codex OAuth client_id for child card.py processes.

    `card.py` needs a real client_id to finish the post-payment Codex OAuth
    flow and obtain refresh_token.  Prefer the WebUI/CPA field because that is
    where this project already stores the downstream Codex client id.  Literal
    placeholders are ignored.
    """
    if not isinstance(cfg, dict):
        cfg = {}
    cpa_cfg = cfg.get("cpa") or {}
    fresh_cfg = cfg.get("fresh_checkout") or {}
    auth_cfg = fresh_cfg.get("auth") or {}
    for value in (
        (cpa_cfg or {}).get("oauth_client_id", ""),
        cfg.get("oauth_client_id", ""),
        cfg.get("codex_oauth_client_id", ""),
        auth_cfg.get("oauth_client_id", ""),
    ):
        client_id = str(value or "").strip()
        if not client_id:
            continue
        if client_id.startswith("YOUR_") or client_id.endswith("_CLIENT_ID"):
            continue
        return client_id
    return ""


def _codex_oauth_client_id_for_refresh_exchange(cfg: dict) -> str:
    """Resolve a usable Codex client_id for parent refresh_token grant calls."""
    for value in (
        _codex_oauth_client_id_from_card_cfg(cfg),
        os.environ.get("OAUTH_CODEX_CLIENT_ID", ""),
        "app_EMoamEEZ73f0CkXaXp7hrann",
    ):
        client_id = str(value or "").strip()
        if not client_id:
            continue
        if client_id.startswith("YOUR_") or client_id.endswith("_CLIENT_ID"):
            continue
        return client_id
    return "app_EMoamEEZ73f0CkXaXp7hrann"


def _cpa_cfg_for_card_payment(card_cfg: dict) -> dict:
    """Return CPA config adjusted to the configured paid product.

    Older WebUI exports used `cpa.plan_tag=team` globally.  GoPay is used here
    for ChatGPT Plus, so importing a Plus account with a `team` suffix is
    misleading downstream.  Unless `auto_plan_tag` is explicitly disabled,
    derive a safer tag from fresh_checkout.plan.
    """
    if not isinstance(card_cfg, dict):
        return {}
    cpa_cfg = dict(card_cfg.get("cpa") or {})
    if not cpa_cfg:
        return cpa_cfg
    if cpa_cfg.get("auto_plan_tag", True) is False:
        return cpa_cfg
    plan_cfg = (card_cfg.get("fresh_checkout") or {}).get("plan") or {}
    plan_name = str(plan_cfg.get("plan_name") or "").lower()
    plan_type = str(plan_cfg.get("plan_type") or "").lower()
    if "plus" in plan_name or plan_type == "plus":
        cpa_cfg["plan_tag"] = (cpa_cfg.get("plus_plan_tag") or "plus").strip() or "plus"
    elif "team" in plan_name or plan_type == "team":
        cpa_cfg["plan_tag"] = (
            cpa_cfg.get("team_plan_tag")
            or cpa_cfg.get("plan_tag")
            or "team"
        ).strip() or "team"
    return cpa_cfg


def _payment_timeout_keepalive_line(line: str) -> bool:
    """Identify child-process logs that mean an intentional timeout retry is still active."""
    text = str(line or "").lower()
    return (
        "无限重试" in line
        or "继续无限重试" in line
        or "auth 页面 time out" in line
        or "auth page time out" in text
        or ("state=processing" in text and "payment_status=processing" in text)
    )


def pay(card_config_path, session_token=None, access_token=None,
        device_id=None, use_paypal=False, use_gopay=False,
        gopay_otp_file=None, python=None, timeout=600,
        manual_login_email: str = "", manual_login_password: str = "",
        fresh_only: bool = False,
        allow_access_token_only_for_checkout: bool = False):
    """执行 Stripe 支付流程。

    use_paypal / use_gopay 互斥：默认 card 路径，paypal 走 PayPal browser，
    gopay 走 GoPay tokenization (CTF-pay/gopay.py)。
    如果提供了 session_token/access_token，会临时覆盖配置文件中的凭证。
    gopay_otp_file: webui 模式 OTP 文件路径（gopay.py file-watch 读取）。
    返回 dict: {status, session_id, chatgpt_email, ...}
    """
    if use_paypal and use_gopay:
        raise PaymentError("use_paypal 与 use_gopay 互斥")

    card_config_path = str(Path(card_config_path).resolve())
    python = python or sys.executable
    cfg_for_env = {}

    # 如果有外部凭证、手动指定现有账号，或只生成链接，需要创建临时配置。
    config_to_use = card_config_path
    tmp_config = None
    manual_login_email = (manual_login_email or os.getenv("WEBUI_MANUAL_LOGIN_EMAIL", "")).strip()
    if manual_login_email and manual_login_password == "":
        manual_login_password = os.getenv("WEBUI_MANUAL_LOGIN_PASSWORD", "")
    if session_token or access_token or manual_login_email or fresh_only:
        with open(card_config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        cfg_for_env = cfg
        if fresh_only:
            fresh_cfg = cfg.setdefault("fresh_checkout", {})
            fresh_cfg["enabled"] = True
            plan_cfg = fresh_cfg.setdefault("plan", {})
            # 双备份第一阶段暴露真实 hosted/provider 长链接，而不是 canonical 短链接。
            plan_cfg["checkout_ui_mode"] = "hosted"
            plan_cfg["output_url_mode"] = "provider"
        auth = cfg.setdefault("fresh_checkout", {}).setdefault("auth", {})
        if session_token or access_token:
            auth["mode"] = "access_token"
            if session_token:
                auth["session_token"] = session_token
            if access_token:
                auth["access_token"] = access_token
            if device_id:
                auth["device_id"] = device_id
            auth["prefer_session_refresh"] = True
            # 禁用 auto_register（凭证已有）
            auto = auth.get("auto_register", {})
            auto["enabled"] = False
            auth["auto_register"] = auto
        else:
            auto = auth.get("auto_register", {})
            auth["mode"] = "auto_register"
            auth["session_token"] = ""
            auth["access_token"] = ""
            auth["cookie_header"] = ""
            auto["enabled"] = True
            auto["login_email"] = manual_login_email
            auto["login_password"] = manual_login_password or ""
            auto["prefer_existing_account_login"] = True
            auto["prefer_existing_bundle_auth"] = False
            auto["reuse_existing_auth"] = False
            if allow_access_token_only_for_checkout:
                # Selected pay-only hosted-link mode only needs a fresh
                # access_token to call ChatGPT checkout; keep legacy paths strict.
                auto["allow_access_token_only"] = True
            else:
                auto.pop("allow_access_token_only", None)
            auth["auto_register"] = auto

        tmp_config = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", prefix="pipeline_pay_",
            dir=str(PIPELINE_TMP_DIR), delete=False,
        )
        json.dump(cfg, tmp_config, ensure_ascii=False, indent=2)
        tmp_config.close()
        config_to_use = tmp_config.name
    else:
        try:
            with open(card_config_path, "r", encoding="utf-8") as f:
                cfg_for_env = json.load(f)
        except Exception:
            cfg_for_env = {}

    cmd = [python, str(CARD_PY), "auto",
           "--config", config_to_use, "--json-result"]
    if fresh_only:
        cmd.append("--fresh-only")
    elif use_paypal:
        cmd.append("--paypal")
    elif use_gopay:
        cmd.append("--gopay")
        if gopay_otp_file:
            cmd += ["--gopay-otp-file", str(gopay_otp_file)]
    result_marker = "CARD_RESULT_JSON="
    mode_label = "fresh-link" if fresh_only else ("gopay" if use_gopay else ("paypal" if use_paypal else "card"))

    env = dict(os.environ)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    if not env.get("OAUTH_CODEX_CLIENT_ID"):
        client_id = _codex_oauth_client_id_from_card_cfg(cfg_for_env)
        if client_id:
            env["OAUTH_CODEX_CLIENT_ID"] = client_id

    print(f"[pay] 启动支付 (mode={mode_label}) ...")

    result_json = None
    datadome_slider = False
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=env,
        )
        deadline = time.time() + timeout
        for line in proc.stdout:
            line = line.rstrip("\n")
            print(f"  [pay] {line}")
            if line.startswith(result_marker):
                payload = line.split("=", 1)[1]
                result_json = json.loads(payload)
            if "CARD_DATADOME_SLIDER=1" in line:
                datadome_slider = True
            if _payment_timeout_keepalive_line(line):
                # Child process is actively retrying a timeout state, so keep
                # the wrapper from killing it while progress logs continue.
                deadline = time.time() + timeout
            if time.time() > deadline:
                proc.kill()
                raise PaymentError("支付超时")
        proc.wait()
    finally:
        if tmp_config and os.path.exists(tmp_config.name):
            os.unlink(tmp_config.name)

    if datadome_slider and (not result_json or result_json.get("state") != "succeeded"):
        raise DatadomeSliderError("PayPal 页面被 DataDome 可见滑块拦截")

    if result_json:
        status = "fresh_checkout_generated" if fresh_only else result_json.get("state", "unknown")
        print(f"[pay] 结果: state={status}")
        return {"status": status, "raw": result_json}

    if proc.returncode != 0:
        raise PaymentError(f"支付失败 (exit={proc.returncode})")

    return {"status": "unknown", "raw": None}


def open_paypal_checkout_browser(card_config_path, checkout_url: str,
                                 python=None, timeout=600):
    """Open an already-generated hosted checkout URL in the configured browser."""
    checkout_url = str(checkout_url or "").strip()
    if not checkout_url:
        raise PaymentError("缺少 checkout 长链接，无法打开浏览器")
    card_config_path = str(Path(card_config_path).resolve())
    python = python or sys.executable
    cmd = [
        python,
        str(CARD_PY),
        checkout_url,
        "--config",
        card_config_path,
        "--open-checkout-only",
        "--json-result",
    ]
    result_marker = "CARD_RESULT_JSON="
    env = dict(os.environ)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)

    print("[pay] 启动浏览器打开 checkout 长链接 ...")
    result_json = None
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=env,
    )
    deadline = time.time() + timeout
    for line in proc.stdout:
        line = line.rstrip("\n")
        print(f"  [pay] {line}")
        if line.startswith(result_marker):
            payload = line.split("=", 1)[1]
            result_json = json.loads(payload)
        if time.time() > deadline:
            proc.kill()
            raise PaymentError("浏览器打开 checkout 长链接超时")
    proc.wait()

    if result_json:
        status = result_json.get("state", "checkout_opened")
        print(f"[pay] 浏览器打开结果: state={status}")
        return {"status": status, "raw": result_json}

    if proc.returncode != 0:
        raise PaymentError(f"浏览器打开 checkout 长链接失败 (exit={proc.returncode})")
    return {"status": "unknown", "raw": None}


def _proxy_latency_ms(proxy_info: dict) -> float | None:
    """Extract a latency value from provider-specific proxy metadata."""
    if not isinstance(proxy_info, dict):
        return None
    for key in ("latency_ms", "latency", "proxy_latency_ms", "response_time_ms", "speed_ms"):
        value = proxy_info.get(key)
        if value in (None, ""):
            continue
        try:
            latency = float(value)
        except (TypeError, ValueError):
            continue
        # Some providers report seconds as a fractional number; normalize that
        # shape while keeping integer values as milliseconds.
        return latency * 1000 if 0 < latency < 10 else latency
    return None


def _webshare_phase_country(ws_cfg: dict, phase: str, fallback: str = "") -> str:
    """Read a phase-specific Webshare country while keeping old configs compatible."""
    if not isinstance(ws_cfg, dict):
        return fallback
    aliases = {
        "phase1": ("phase1_country", "first_phase_country", "link_only_country"),
        "phase2": ("phase2_country", "second_phase_country", "browser_country"),
    }
    for key in aliases.get(phase, ()):
        country = str(ws_cfg.get(key) or "").strip().upper()
        if country:
            return country
    return str(fallback or "").strip().upper()


def _phase_webshare_local_proxy_url(card_cfg: dict | None) -> str:
    """Return the local Webshare relay URL used by phase-specific temp configs."""
    return _webshare_local_proxy_url(card_cfg or {})


def _prepare_paypal_link_only_proxy(card_cfg: dict, team_client=None) -> dict:
    """Ensure PayPal phase one uses an existing JP Webshare relay when possible."""
    ws_cfg = (card_cfg or {}).get("webshare") if isinstance(card_cfg, dict) else {}
    if not isinstance(ws_cfg, dict) or not ws_cfg.get("enabled"):
        print("[Webshare] 双备份第一阶段未启用 webshare，走系统网络")
        return {}
    if not str(ws_cfg.get("api_key") or "").strip():
        print("[Webshare] 双备份第一阶段缺少 webshare.api_key，走系统网络")
        return {}

    country = _webshare_phase_country(ws_cfg, "phase1", "JP")
    ws_cfg["lock_country"] = country
    ws_cfg["gost_upstream_scheme"] = str(ws_cfg.get("gost_upstream_scheme") or "socks5h")
    client = WebshareClient(str(ws_cfg.get("api_key") or ""))
    listen_port = int(ws_cfg.get("gost_listen_port", 18898))
    probe_timeout = _gost_probe_timeout_s(ws_cfg)
    print(f"[Webshare] 双备份第一阶段扫描池内 {country} 节点并启用本地 gost 中继")

    current_proxy = {}
    try:
        current_proxy = client.get_current_proxy()
    except Exception as e:
        print(f"[Webshare] 双备份第一阶段查询当前代理失败，将扫描池内 {country}: {e}")
    current_country = str(current_proxy.get("country_code") or current_proxy.get("country") or "").strip().upper()
    if current_proxy.get("valid") and current_country == country:
        if _ensure_gost_alive(card_cfg, team_client=team_client, current_proxy=current_proxy):
            print(f"[Webshare] 双备份第一阶段当前代理已是 {country}，gost 中继已可用")
            return current_proxy
        print(f"[Webshare] 双备份第一阶段当前 {country} 代理的 gost 中继不可用，将扫描池内 {country} 代理")

    matched_count = 0
    relay_failures: list[str] = []
    scan_error = ""
    try:
        page_size = int(ws_cfg.get("scan_page_size", 100) or 100)
        max_pages = int(ws_cfg.get("scan_max_pages", 10) or 10)
        for candidate in client.iter_proxies(page_size=page_size, max_pages=max_pages):
            candidate_country = str(candidate.get("country_code") or candidate.get("country") or "").strip().upper()
            if not candidate.get("valid") or candidate_country != country:
                continue
            matched_count += 1
            candidate_addr = f"{candidate.get('proxy_address')}:{candidate.get('port')}"
            print(f"[Webshare] 双备份第一阶段复用池内 {country} 代理: {candidate_addr}")
            try:
                relay_ready = _restart_gost_from_webshare_proxy(
                    candidate,
                    card_cfg,
                    listen_port,
                    probe_timeout,
                    team_client=team_client,
                    label=f"池内 {country} Webshare 代理",
                )
            except Exception as e:
                # One bad relay/probe must not stop the whole pool scan; keep
                # trying later JP nodes and preserve the real failure for logs.
                relay_failures.append(f"{candidate_addr}: {e}")
                print(f"[Webshare] 双备份第一阶段 {candidate_addr} gost 中继异常，继续扫描: {e}")
                continue
            if relay_ready:
                return candidate
            relay_failures.append(f"{candidate_addr}: gost 中继/探活失败")
            print(f"[Webshare] 双备份第一阶段 {candidate_addr} gost 中继/探活失败，继续扫描")
    except Exception as e:
        scan_error = str(e)
        print(f"[Webshare] 双备份第一阶段扫描池内 {country} 代理中断: {e}")

    if ws_cfg.get("phase1_refresh_if_missing", False):
        print(f"[Webshare] 池内无可用 {country} 代理，按配置 refresh 切换目标节点")
        proxy_info = _rotate_webshare_ip(card_cfg, team_client=team_client, force=True, start_gost=True)
        country_returned = str(proxy_info.get("country_code") or proxy_info.get("country") or "").strip().upper()
        if country_returned and country_returned != country:
            raise RuntimeError(f"PayPal 第一阶段需要 {country} 节点，当前 Webshare 返回 {country_returned or 'unknown'}")
        return proxy_info

    if matched_count:
        detail = relay_failures[-1] if relay_failures else "未知 gost 中继失败"
        raise RuntimeError(
            f"PayPal 第一阶段找到 {matched_count} 个池内 {country} 节点，但 gost 中继/探活全部失败；"
            f"最后失败: {detail}"
        )
    if scan_error:
        raise RuntimeError(f"PayPal 第一阶段扫描 Webshare 代理池失败，无法确认 {country} 节点: {scan_error}")
    raise RuntimeError(f"PayPal 第一阶段需要池内已有 {country} 节点，但 Webshare 代理池没有找到该国家节点")


def _write_temp_json_config(data: dict, prefix: str) -> str:
    """Write a temporary JSON config for phase-specific proxy overrides."""
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return path


def _resolve_relative_config_path(path: str, base_config_path: str = "") -> str:
    """Resolve config paths the same way operators expect relative JSON paths to work."""
    raw = str(path or "").strip()
    if not raw:
        return ""
    p = Path(os.path.expanduser(raw))
    if p.is_absolute():
        return str(p)
    base = Path(base_config_path).resolve().parent if base_config_path else ROOT
    return str((base / p).resolve())


def _first_phase_register_config(cardw_config_path: str, card_cfg: dict | None = None) -> str:
    """Create a registration config that follows the phase-one Webshare relay."""
    resolved = _resolve_relative_config_path(cardw_config_path)
    if not resolved or not os.path.exists(resolved):
        return cardw_config_path
    try:
        with open(resolved, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return cardw_config_path
    if not isinstance(data, dict):
        return cardw_config_path
    proxy_url = _phase_webshare_local_proxy_url(card_cfg)
    if not proxy_url:
        if data.get("proxy", "") == "":
            return resolved
        data["proxy"] = ""
        return _write_temp_json_config(data, "paymentpay-reg-noproxy-")
    if data.get("proxy", "") == proxy_url:
        return resolved
    data["proxy"] = proxy_url
    return _write_temp_json_config(data, "paymentpay-reg-phase1proxy-")


def _first_phase_checkout_config(
    card_config_path: str,
    card_cfg: dict | None = None,
    cardw_config_path: str = "",
) -> str:
    """Create a payment config for generating the hosted link on phase-one proxy."""
    try:
        data = json.loads(json.dumps(card_cfg if isinstance(card_cfg, dict) else _read_card_cfg(card_config_path)))
    except Exception:
        return card_config_path
    if not isinstance(data, dict):
        return card_config_path

    proxy_url = _phase_webshare_local_proxy_url(data)
    data["proxy"] = proxy_url
    fresh = data.setdefault("fresh_checkout", {})
    if isinstance(fresh, dict):
        # card.py's auto-register bridge reads fresh_checkout.proxy before it
        # writes the CTF-reg temp config, so keep phase-one auth and link
        # generation on the same Webshare exit IP.
        fresh["proxy"] = proxy_url
        auth = fresh.setdefault("auth", {})
        if isinstance(auth, dict):
            auto = auth.setdefault("auto_register", {})
            if isinstance(auto, dict):
                auto["use_ctf_proxy"] = bool(proxy_url)
                auto_env = auto.setdefault("env", {})
                if isinstance(auto_env, dict) and proxy_url:
                    auto_env["PAYMENTPAY_PROTOCOL_KEEP_CONFIG_PROXY"] = "1"
                reg_path = cardw_config_path or auto.get("config_path") or ""
                if reg_path:
                    phase_reg = _first_phase_register_config(
                        _resolve_relative_config_path(reg_path, card_config_path),
                        data,
                    )
                    if phase_reg:
                        auto["config_path"] = phase_reg
    return _write_temp_json_config(data, "paymentpay-pay-phase1proxy-")


def _webshare_local_proxy_url(card_cfg: dict) -> str:
    """Return the local gost relay URL used after Webshare has been rotated."""
    ws_cfg = (card_cfg or {}).get("webshare") if isinstance(card_cfg, dict) else {}
    if not isinstance(ws_cfg, dict) or not ws_cfg.get("enabled"):
        return ""
    if not str(ws_cfg.get("api_key") or "").strip():
        return ""
    try:
        listen_port = int(ws_cfg.get("gost_listen_port", 18898) or 18898)
    except (TypeError, ValueError):
        listen_port = 18898
    return f"socks5://127.0.0.1:{listen_port}"


def _webshare_direct_proxy_url(proxy_info: dict, card_cfg: dict | None = None) -> str:
    """Build a direct Webshare proxy URL from API proxy metadata."""
    if not isinstance(proxy_info, dict):
        return ""
    host = str(proxy_info.get("proxy_address") or proxy_info.get("host") or "").strip()
    port = str(proxy_info.get("port") or "").strip()
    user = str(proxy_info.get("username") or proxy_info.get("user") or "").strip()
    password = str(proxy_info.get("password") or proxy_info.get("pass") or "").strip()
    if not host or not port:
        return ""
    scheme = "http"
    ws_cfg = (card_cfg or {}).get("webshare") if isinstance(card_cfg, dict) else {}
    if isinstance(ws_cfg, dict):
        scheme = str(ws_cfg.get("direct_proxy_scheme") or ws_cfg.get("gost_upstream_scheme") or "http").strip() or "http"
    if user and password:
        import urllib.parse as _urlparse
        return f"{scheme}://{_urlparse.quote(user)}:{_urlparse.quote(password)}@{host}:{port}"
    return f"{scheme}://{host}:{port}"


def _webshare_direct_proxy_is_reachable(
    proxy_info: dict,
    card_cfg: dict | None = None,
) -> tuple[bool, str]:
    """Probe the direct Webshare proxy before handing it to a visible browser."""
    proxy_url = _webshare_direct_proxy_url(proxy_info or {}, card_cfg)
    if not proxy_url:
        return False, "missing proxy url"
    ws_cfg = (card_cfg or {}).get("webshare") if isinstance(card_cfg, dict) else {}
    if isinstance(ws_cfg, dict) and ws_cfg.get("browser_probe_enabled", True) is False:
        return True, "probe disabled"
    timeout_s = 8
    if isinstance(ws_cfg, dict):
        try:
            timeout_s = max(2, min(int(ws_cfg.get("browser_probe_timeout_s", 8) or 8), 30))
        except (TypeError, ValueError):
            timeout_s = 8
    probe_urls = ["https://api.ipify.org?format=json"]
    if isinstance(ws_cfg, dict) and ws_cfg.get("browser_probe_urls"):
        raw_urls = ws_cfg.get("browser_probe_urls")
        if isinstance(raw_urls, str):
            probe_urls = [raw_urls]
        elif isinstance(raw_urls, list):
            probe_urls = [str(item) for item in raw_urls if str(item or "").strip()]
    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    for url in probe_urls:
        try:
            # A tiny GET is enough to prove CONNECT/auth/routing works.
            req = urllib.request.Request(str(url), headers={"User-Agent": "Mozilla/5.0"})
            with opener.open(req, timeout=timeout_s) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                if status < 500:
                    return True, f"{url} http={status}"
                return False, f"{url} http={status}"
        except urllib.error.HTTPError as e:
            if int(e.code) < 500:
                return True, f"{url} http={e.code}"
            return False, f"{url} http={e.code}"
        except Exception as e:
            return False, f"{url}: {e}"
    return False, "no probe urls"


def _capsolver_proxy_string_from_proxy_info(proxy_info: dict | None) -> str:
    """Build CapSolver classic 'host:port[:user:pass]' from Webshare proxy_info."""
    if not isinstance(proxy_info, dict):
        return ""
    host = str(proxy_info.get("proxy_address") or proxy_info.get("host") or "").strip()
    port = str(proxy_info.get("port") or "").strip()
    user = str(proxy_info.get("username") or proxy_info.get("user") or "").strip()
    password = str(proxy_info.get("password") or proxy_info.get("pass") or "").strip()
    if not host or not port or host in ("127.0.0.1", "localhost", "::1"):
        return ""
    if user and password:
        return f"{host}:{port}:{user}:{password}"
    return f"{host}:{port}"


def _inject_datadome_resolved_proxy(data: dict, proxy_info: dict | None) -> None:
    """Stash the upstream Webshare proxy into captcha.datadome._resolved_proxy.

    Only applied when DataDome is enabled and the user did not supply
    captcha.datadome.proxy explicitly. Firefox itself still routes via the local
    gost relay (cfg["proxy"]); this resolved proxy is consumed by the in-extension
    CapSolver bridge so DataDome sees the same exit IP that the browser uses.
    """
    if not isinstance(data, dict):
        return
    captcha_cfg = data.get("captcha")
    if not isinstance(captcha_cfg, dict):
        return
    dd_cfg = captcha_cfg.get("datadome")
    if not isinstance(dd_cfg, dict) or not dd_cfg.get("enabled"):
        return
    if str(dd_cfg.get("proxy") or "").strip():
        # User-supplied proxy wins; do not override.
        return
    cap_proxy = _capsolver_proxy_string_from_proxy_info(proxy_info)
    if not cap_proxy:
        return
    dd_cfg["_resolved_proxy"] = cap_proxy


def _checkout_browser_open_config(
    card_config_path: str,
    card_cfg: dict | None = None,
    proxy_info: dict | None = None,
    firefox_restart_returns_to_parent: bool = False,
) -> str:
    """Create a browser-open config that points the visible browser at the local gost relay."""
    try:
        data = json.loads(json.dumps(card_cfg if isinstance(card_cfg, dict) else _read_card_cfg(card_config_path)))
    except Exception:
        return card_config_path
    if not isinstance(data, dict):
        return card_config_path
    if firefox_restart_returns_to_parent:
        browser_cfg = data.get("paypal_browser")
        if not isinstance(browser_cfg, dict):
            browser_cfg = {}
            data["paypal_browser"] = browser_cfg
        browser_cfg["firefox_restart_returns_to_parent"] = True
    proxy_url = _webshare_local_proxy_url(data) or _webshare_direct_proxy_url(proxy_info or {}, data)
    if not proxy_url:
        # Even without a proxy_url override, still try to wire DataDome runtime
        # (user may have configured captcha.datadome.proxy directly).
        if firefox_restart_returns_to_parent or (((data.get("captcha") or {}).get("datadome") or {}).get("enabled")):
            _inject_datadome_resolved_proxy(data, proxy_info)
            return _write_temp_json_config(data, "paymentpay-open-usproxy-")
        return card_config_path
    data["proxy"] = proxy_url
    _inject_datadome_resolved_proxy(data, proxy_info)
    return _write_temp_json_config(data, "paymentpay-open-usproxy-")


def _prepare_paypal_browser_open_proxy(
    card_cfg: dict,
    team_client=None,
    force_refresh: bool = False,
    exclude_proxies: list[dict] | None = None,
) -> dict:
    """Ensure Webshare is on the phase-two proxy before opening PayPal."""
    ws_cfg = (card_cfg or {}).get("webshare") if isinstance(card_cfg, dict) else {}
    if not isinstance(ws_cfg, dict) or not ws_cfg.get("enabled"):
        print("[Webshare] PayPal 第二阶段未启用 webshare，沿用当前代理配置")
        return {}
    if not str(ws_cfg.get("api_key") or "").strip():
        print("[Webshare] PayPal 第二阶段缺少 webshare.api_key，沿用当前代理配置")
        return {}

    phase_country = _webshare_phase_country(ws_cfg, "phase2", "US")
    ws_cfg["lock_country"] = phase_country
    ws_cfg["gost_upstream_scheme"] = str(ws_cfg.get("gost_upstream_scheme") or "socks5h")
    listen_port = int(ws_cfg.get("gost_listen_port", 18898))
    probe_timeout = _gost_probe_timeout_s(ws_cfg)
    client = WebshareClient(str(ws_cfg.get("api_key") or ""))

    def proxy_key(proxy: dict) -> tuple[str, str]:
        return (
            str((proxy or {}).get("proxy_address") or (proxy or {}).get("host") or "").strip(),
            str((proxy or {}).get("port") or "").strip(),
        )

    current_proxy = {}
    try:
        current_proxy = client.get_current_proxy()
    except Exception as e:
        print(f"[Webshare] PayPal 第二阶段查询当前代理失败，将尝试切换 {phase_country}: {e}")
    current_country = str(current_proxy.get("country_code") or current_proxy.get("country") or "").strip().upper()
    current_key = proxy_key(current_proxy)
    excluded_keys = {
        key for key in (proxy_key(proxy) for proxy in (exclude_proxies or []))
        if key[0] or key[1]
    }
    if force_refresh:
        # Historical name kept for callers; retry switches within the existing
        # Webshare pool and must not consume replacement quota.
        print(f"[Webshare] PayPal 第二阶段错误重试，从现有代理池切换 {phase_country} 节点（不刷新额度）")
        proxy_info = {}
    elif current_proxy.get("valid") and current_country == phase_country:
        if _ensure_gost_alive(card_cfg, team_client=team_client, current_proxy=current_proxy):
            print(f"[Webshare] PayPal 第二阶段当前代理已是 {phase_country}，gost 中继已可用，直接用于浏览器")
            proxy_info = current_proxy
        else:
            print(f"[Webshare] PayPal 第二阶段当前 {phase_country} 代理的 gost 中继不可用，将扫描池内 {phase_country} 代理")
            proxy_info = {}
    else:
        print(f"[Webshare] PayPal 第二阶段先扫描池内 {phase_country} 节点")
        proxy_info = {}

    if not proxy_info:
        matched_count = 0
        relay_failures: list[str] = []
        try:
            page_size = int(ws_cfg.get("scan_page_size", 100) or 100)
            max_pages = int(ws_cfg.get("scan_max_pages", 10) or 10)
            for candidate in client.iter_proxies(page_size=page_size, max_pages=max_pages):
                candidate_country = str(candidate.get("country_code") or candidate.get("country") or "").strip().upper()
                if not candidate.get("valid") or candidate_country != phase_country:
                    continue
                candidate_key = proxy_key(candidate)
                if force_refresh and current_key and candidate_key == current_key:
                    print(f"[Webshare] 跳过当前 {phase_country} 代理，继续寻找可切换节点: {candidate.get('proxy_address')}:{candidate.get('port')}")
                    continue
                if force_refresh and candidate_key in excluded_keys:
                    # The browser may have used a pool proxy that Webshare no
                    # longer reports as "current"; retry must still avoid it.
                    print(f"[Webshare] 跳过上一轮已用 {phase_country} 代理，继续寻找可切换节点: {candidate.get('proxy_address')}:{candidate.get('port')}")
                    continue
                matched_count += 1
                candidate_addr = f"{candidate.get('proxy_address')}:{candidate.get('port')}"
                print(f"[Webshare] 复用池内 {phase_country} 代理: {candidate_addr}")
                try:
                    relay_ready = _restart_gost_from_webshare_proxy(
                        candidate,
                        card_cfg,
                        listen_port,
                        probe_timeout,
                        team_client=team_client,
                        label=f"池内 {phase_country} Webshare 代理",
                    )
                except Exception as e:
                    # Keep scanning later country-matched nodes before falling
                    # back to refresh, so one bad proxy does not waste quota.
                    relay_failures.append(f"{candidate_addr}: {e}")
                    print(f"[Webshare] {candidate_addr} gost 中继异常，继续扫描: {e}")
                    continue
                if relay_ready:
                    proxy_info = candidate
                    break
                relay_failures.append(f"{candidate_addr}: gost 中继/探活失败")
                print(f"[Webshare] {candidate_addr} gost 中继/探活失败，继续扫描")
        except Exception as e:
            if force_refresh:
                raise RuntimeError(f"PayPal 第二阶段扫描池内 {phase_country} 代理失败，无法切换节点: {e}") from e
            print(f"[Webshare] 扫描池内 {phase_country} 代理失败，将尝试 refresh: {e}")
        if not proxy_info and matched_count:
            detail = relay_failures[-1] if relay_failures else "未知 gost 中继失败"
            if force_refresh:
                raise RuntimeError(
                    f"PayPal 第二阶段找到 {matched_count} 个可切换的池内 {phase_country} 节点，"
                    f"但 gost 中继/探活全部失败；最后失败: {detail}"
                )
            print(
                f"[Webshare] 找到 {matched_count} 个池内 {phase_country} 节点，"
                f"但 gost 中继/探活全部失败，将尝试 refresh；最后失败: {detail}"
            )

    if not proxy_info:
        if force_refresh:
            raise RuntimeError(f"PayPal 第二阶段错误重试需要池内已有可切换的 {phase_country} 节点，但没有找到")
        print(f"[Webshare] 池内无可用 {phase_country} 代理，尝试 refresh 切换目标节点")
        proxy_info = _rotate_webshare_ip(card_cfg, team_client=team_client, force=True, start_gost=True)
    country = str(proxy_info.get("country_code") or proxy_info.get("country") or "").strip().upper()
    if country and country != phase_country:
        raise RuntimeError(f"PayPal 第二阶段需要 {phase_country} 节点，当前 Webshare 返回 {country or 'unknown'}")
    if not _ensure_gost_alive(card_cfg, team_client=team_client, current_proxy=proxy_info):
        raise RuntimeError("PayPal 第二阶段 gost 本地中继不可用，无法打开浏览器")
    latency_ms = _proxy_latency_ms(proxy_info)
    if latency_ms is not None:
        print(f"[Webshare] {phase_country} 节点延迟 {latency_ms:.0f}ms")
    return proxy_info


def _paypal_checkout_browser_restart_attempts_from_cfg(card_cfg: dict | None) -> int:
    """Read the checkout-stage browser relaunch limit from the payment config."""
    browser_cfg = (card_cfg or {}).get("paypal_browser") if isinstance(card_cfg, dict) else {}
    if not isinstance(browser_cfg, dict):
        browser_cfg = {}
    try:
        value = int(browser_cfg.get(
            "paypal_checkout_browser_restart_attempts",
            browser_cfg.get("firefox_paypal_generic_error_restart_attempts", 2),
        ))
    except Exception:
        value = 2
    return max(0, min(value, 5))


def _payment_status_from_checkout_browser_status(open_status: str) -> str:
    """Translate browser-only terminal states into account-facing payment statuses."""
    if open_status == "checkout_opened":
        return "fresh_checkout_opened"
    if open_status == "checkout_completed":
        return "succeeded"
    if open_status == "checkout_browser_timeout":
        return PAY_BROWSER_TIMEOUT_STATUS
    return open_status


def _open_paypal_checkout_browser_with_us_retry(
    card_config_path: str,
    open_card_cfg: dict,
    webshare_card_cfg: dict,
    checkout_url: str,
    *,
    timeout: int,
    team_client=None,
    temp_paths: list[str] | None = None,
) -> dict:
    """Open Firefox checkout, switching to another existing US node when PayPal asks for restart."""
    restart_limit = _paypal_checkout_browser_restart_attempts_from_cfg(open_card_cfg)
    restart_count = 0
    used_browser_proxies: list[dict] = []
    while True:
        if restart_count:
            print(
                "[Browser] Firefox PayPal 错误页后关闭浏览器，"
                f"切换 US 节点并重试 ({restart_count}/{restart_limit})"
            )
            browser_proxy_info = _prepare_paypal_browser_open_proxy(
                webshare_card_cfg,
                team_client=team_client,
                force_refresh=True,
                exclude_proxies=used_browser_proxies,
            )
        else:
            browser_proxy_info = _prepare_paypal_browser_open_proxy(
                webshare_card_cfg,
                team_client=team_client,
            )
        if isinstance(browser_proxy_info, dict) and browser_proxy_info:
            # Keep every actual browser-stage upstream out of later retries for
            # this checkout URL, even if Webshare's "current" pointer differs.
            used_browser_proxies.append(dict(browser_proxy_info))
        open_card_config = _checkout_browser_open_config(
            card_config_path,
            open_card_cfg,
            proxy_info=browser_proxy_info,
            firefox_restart_returns_to_parent=True,
        )
        if temp_paths is not None and open_card_config != card_config_path:
            temp_paths.append(open_card_config)

        open_result = open_paypal_checkout_browser(
            open_card_config,
            checkout_url,
            timeout=timeout,
        )
        open_status = open_result.get("status", "unknown")
        if open_status != "checkout_restart_requested":
            if restart_count:
                open_result["restart_count"] = restart_count
            return open_result

        raw = open_result.get("raw") if isinstance(open_result.get("raw"), dict) else {}
        reason = str(raw.get("reason") or "checkout_restart_requested")
        if restart_count >= restart_limit:
            raise PaymentError(f"PayPal checkout 错误页反复出现，已达到 Firefox 重开上限 {restart_limit}: {reason}")
        restart_count += 1


# ──────────────────────────────────────────────
# 3. Pipeline 调度
# ──────────────────────────────────────────────

def pipeline(card_config_path, cardw_config_path=None, use_paypal=False,
             use_gopay=False, gopay_otp_file=None,
             timeout_reg=300, timeout_pay=600,
             pool=None, team_client=None, card_cfg=None, proxy_pool=None,
             fresh_only: bool = False, open_checkout_browser: bool = False):
    """全链路: 注册 → 支付 → (可选) gpt-team 导入探测 → 更新域池
    proxy_pool 非空时从 pool 挑代理，同时覆盖 CTF-reg + CTF-pay 两个 config 的 proxy 字段"""
    card_config_path = str(Path(card_config_path).resolve())

    if card_cfg is None:
        card_cfg = _read_card_cfg(card_config_path)
    cardw_config_path = _load_cardw_path_from_card_cfg(card_cfg, cardw_config_path)

    # 内部 fallback：如果外部没传 pool/team/proxy，也自动构造（单次调用场景）
    owned_pool = False
    if pool is None:
        ts_cfg = card_cfg.get("team_system") or {}
        cd_h = int(ts_cfg.get("domain_cooldown_hours", 24))
        pool = _build_domain_pool_from_cardw(cardw_config_path, cd_h)
        owned_pool = True
    if team_client is None:
        team_client = _build_team_client_from_card_cfg(card_cfg)
    if proxy_pool is None:
        proxy_pool = _build_proxy_pool_from_card_cfg(card_cfg)
    if fresh_only:
        _prepare_paypal_link_only_proxy(card_cfg, team_client=team_client)

    # 挑代理（独立于域）
    picked_proxy = proxy_pool.pick() if proxy_pool and proxy_pool.proxies else ""
    if picked_proxy:
        print(f"[ProxyPool] 本次代理: {picked_proxy}")

    # 挑域 + 写临时 CTF-reg config（同时覆盖 proxy）
    # pool.domains 为空时，若有 provisioner 仍要让 pick() 触发自动开通
    picked_domain = pool.pick() if pool and (pool.domains or pool.provisioner) else ""
    temp_cardw = None
    temp_first_phase_cardw = None
    effective_cardw = cardw_config_path
    if picked_domain or picked_proxy:
        temp_cardw = _rewrite_cardw_with_domain(cardw_config_path, picked_domain, picked_proxy)
        effective_cardw = temp_cardw
        if picked_domain:
            pool.mark_used(picked_domain)
            print(f"[DomainPool] 本次使用域: {picked_domain}")
    if fresh_only:
        first_phase_cardw = _first_phase_register_config(effective_cardw, card_cfg)
        if first_phase_cardw != effective_cardw:
            temp_first_phase_cardw = first_phase_cardw
            effective_cardw = first_phase_cardw

    # CTF-pay 也覆盖 proxy（支付流程走同一代理）
    temp_card = None
    temp_first_phase_card = None
    temp_open_phase_cards: list[str] = []
    effective_card = card_config_path
    if picked_proxy:
        temp_card = _rewrite_card_with_proxy(card_config_path, picked_proxy)
        effective_card = temp_card

    ts = datetime.now(timezone.utc).isoformat()
    record = {"ts": ts, "registration": {}, "payment": {},
              "domain": picked_domain, "proxy": picked_proxy}

    try:
        # Step 1: 注册
        print(f"\n{'='*60}")
        print(f"[pipeline] Step 1/2: 注册 ChatGPT 账号")
        print(f"{'='*60}")
        try:
            reg = register(
                effective_cardw,
                timeout=timeout_reg,
                browser=False if fresh_only else None,
                signup_method="email" if fresh_only else "",
                skip_add_phone=fresh_only,
                keep_config_proxy=bool(fresh_only and _phase_webshare_local_proxy_url(card_cfg)),
            )
            reg_identity = _account_identity(reg, fallback_email=reg.get("email", ""))
            record["registration"] = {
                "status": "ok",
                "email": reg_identity.get("email") or reg.get("email", ""),
                "signup_method": reg.get("signup_method", "email"),
                "account_identifier_type": reg_identity.get("identifier_type", "email"),
                "account_identifier": reg_identity.get("identifier", ""),
                "phone_number": reg_identity.get("phone_number", ""),
            }
        except RegistrationError as e:
            record["registration"] = {"status": "error", "error": str(e)[:200]}
            record["payment"] = {"status": "skipped"}
            _append_result(record)
            raise

        # Step 2: 支付
        print(f"\n{'='*60}")
        reg_identity = _account_identity(reg, fallback_email=reg.get("email", ""))
        reg_display = reg_identity.get("display") or reg.get("email", "?")
        step_label = "生成 checkout 长链接并打开浏览器" if (fresh_only and open_checkout_browser) else ("生成 checkout 长链接" if fresh_only else "Stripe 支付")
        print(f"[pipeline] Step 2/2: {step_label} ({reg_display})")
        print(f"{'='*60}")
        try:
            pay_config_for_generation = effective_card
            if fresh_only:
                pay_config_for_generation = _first_phase_checkout_config(
                    effective_card,
                    _read_card_cfg(effective_card),
                    cardw_config_path=effective_cardw,
                )
                if pay_config_for_generation != effective_card:
                    temp_first_phase_card = pay_config_for_generation
            pay_result = pay(
                pay_config_for_generation,
                session_token=reg.get("session_token"),
                access_token=reg.get("access_token"),
                device_id=reg.get("device_id", ""),
                use_paypal=use_paypal,
                use_gopay=use_gopay,
                gopay_otp_file=gopay_otp_file,
                timeout=timeout_pay,
                fresh_only=fresh_only,
            )
            record["payment"] = {
                "status": pay_result.get("status", "unknown"),
                "email": reg_identity.get("email") or reg.get("email", ""),
            }
            raw_result = pay_result.get("raw") if isinstance(pay_result.get("raw"), dict) else {}
            if raw_result.get("url"):
                record["payment"]["checkout_url"] = raw_result.get("url")
                print(f"[pipeline] checkout 长链接: {raw_result.get('url')}")
            if fresh_only and open_checkout_browser:
                checkout_url = str(raw_result.get("url") or "").strip()
                if not checkout_url:
                    raise PaymentError("fresh checkout 未返回可打开的长链接")
                open_result = _open_paypal_checkout_browser_with_us_retry(
                    effective_card,
                    _read_card_cfg(effective_card),
                    card_cfg,
                    checkout_url,
                    team_client=team_client,
                    timeout=timeout_pay,
                    temp_paths=temp_open_phase_cards,
                )
                open_status = open_result.get("status", "unknown")
                record["payment"]["checkout_browser_status"] = open_status
                record["payment"]["status"] = _payment_status_from_checkout_browser_status(open_status)
                open_raw = open_result.get("raw") if isinstance(open_result.get("raw"), dict) else {}
                if open_raw.get("url"):
                    record["payment"]["opened_url"] = open_raw.get("url")
                pay_result = {**pay_result, "status": record["payment"]["status"], "browser_open": open_result}
        except PaymentError as e:
            record["payment"] = {"status": "error", "email": reg_identity.get("email") or reg.get("email", ""), "error": str(e)[:200]}
            _append_result(record)
            raise

        # Step 3: 支付成功 → gpt-team 导入 + invite 探测
        pay_status = pay_result.get("status", "unknown")
        if pay_status == "succeeded" and team_client:
            try:
                probe_status = _team_probe_after_payment(
                    {**pay_result, "email": reg_identity.get("email") or reg.get("email", "")},
                    team_client, pool, picked_domain,
                )
                record["invite_permission"] = probe_status
            except Exception as e:
                print(f"[Team] probe 异常: {e}")
                record["invite_permission"] = "error"

        # Step 4: 支付成功 → 额外导入到 CPA（CLIProxyAPI）
        cpa_cfg = _cpa_cfg_for_card_payment(card_cfg or {})
        if pay_status == "succeeded" and cpa_cfg.get("enabled"):
            try:
                sid = (pay_result.get("raw") or {}).get("session_id", "") if isinstance(pay_result.get("raw"), dict) else ""
                cpa_status = _cpa_import_after_team(
                    reg_identity.get("email") or reg.get("email", ""),
                    sid,
                    cpa_cfg,
                    account=reg,
                )
                record["cpa_import"] = cpa_status
            except Exception as e:
                print(f"[CPA] 导入异常: {e}")
                record["cpa_import"] = "error"

        _append_result(record)
        emoji = "✓" if pay_status == "succeeded" else "✗"
        perm = record.get("invite_permission", "-")
        print(f"\n[pipeline] {emoji} {reg_display} → {pay_status}  invite={perm}")
        return record
    finally:
        if temp_first_phase_cardw and os.path.exists(temp_first_phase_cardw):
            try: os.unlink(temp_first_phase_cardw)
            except Exception: pass
        if temp_cardw and os.path.exists(temp_cardw):
            try: os.unlink(temp_cardw)
            except Exception: pass
        if temp_first_phase_card and os.path.exists(temp_first_phase_card):
            try: os.unlink(temp_first_phase_card)
            except Exception: pass
        for temp_open_phase_card in temp_open_phase_cards:
            if temp_open_phase_card and os.path.exists(temp_open_phase_card):
                try: os.unlink(temp_open_phase_card)
                except Exception: pass
        if temp_card and os.path.exists(temp_card):
            try: os.unlink(temp_card)
            except Exception: pass


def _run_one(args_tuple):
    """单个 pipeline 任务（供并行调度）"""
    idx, card_config_path, kwargs = args_tuple
    try:
        r = pipeline(card_config_path, **kwargs)
        r["batch_index"] = idx
        return r
    except Exception as e:
        return {"batch_index": idx, "status": "error", "error": str(e)[:200]}


def _run_one_pay_only(args_tuple):
    """PayPal 并发模式下：注册已完成，只串行支付用（预留占位，batch 里不再单独使用）"""
    return {"batch_index": args_tuple[0], "status": "error", "error": "deprecated path"}


def _register_one(args_tuple):
    """单个注册任务。args_tuple = (idx, cardw_config_path, pool_or_None)
    pool 非空时为每个 worker 独立 pick 域 + 改写临时 cardw config。"""
    if len(args_tuple) == 3:
        idx, cardw_config_path, pool = args_tuple
    else:
        idx, cardw_config_path = args_tuple
        pool = None
    picked_domain = ""
    temp_cardw = None
    effective = cardw_config_path
    try:
        if pool and pool.domains:
            picked_domain = pool.pick()
            pool.mark_used(picked_domain)
            temp_cardw = _rewrite_cardw_with_domain(cardw_config_path, picked_domain)
            effective = temp_cardw
        r = register(effective)
        return {"index": idx, "status": "ok", "picked_domain": picked_domain, **r}
    except Exception as e:
        return {"index": idx, "status": "error", "picked_domain": picked_domain, "error": str(e)[:200]}
    finally:
        if temp_cardw and os.path.exists(temp_cardw):
            try: os.unlink(temp_cardw)
            except Exception: pass


def batch(card_config_path, count, delay=30, workers=1, **kwargs):
    """批量运行 N 次。可选 modifier:
       - register_only=True: 每次只 register（不付费），workers 串行
       - pay_only=True:      每次只 pay_only（复用未付账号），workers 串行
       - 都不开:              每次走完整 pipeline（注册+付费）
    """
    use_paypal = kwargs.get("use_paypal", False)
    is_register_only = bool(kwargs.pop("register_only", False))
    is_pay_only = bool(kwargs.pop("pay_only", False))
    use_gopay = bool(kwargs.pop("use_gopay", False))
    fresh_only = bool(kwargs.get("fresh_only", False))
    gopay_otp_file = kwargs.pop("gopay_otp_file", "")

    # 构造共享 pool + team_client（所有 worker 复用）
    card_cfg = _read_card_cfg(card_config_path)
    cardw_path = _load_cardw_path_from_card_cfg(card_cfg, kwargs.get("cardw_config_path"))

    # ── register-only batch：每次 register，串行（避免并行同 IP 触发风控）
    if is_register_only:
        if not cardw_path:
            print("[batch:register-only] 缺 cardw_config_path", file=sys.stderr)
            sys.exit(2)
        print(f"\n[batch] === register-only × {count} 串行 ===")
        results = []
        ok_count = 0
        for i in range(count):
            print(f"\n{'#'*60}\n# 批次 {i+1}/{count}  (register-only)\n{'#'*60}")
            try:
                r = register(cardw_path)
                r["batch_index"] = i
                if r.get("status") == "ok":
                    ok_count += 1
            except Exception as e:
                r = {"batch_index": i, "status": "error", "error": str(e)[:200]}
                print(f"[batch] ✗ 注册异常: {e}")
            results.append(r)
            print(f"[batch] 进度 {i+1}/{count}  累计 ok={ok_count}")
            if i < count - 1 and delay > 0:
                time.sleep(delay)
        print(f"\n[batch] register-only 完成: {ok_count}/{count} 成功")
        return results

    # ── pay-only batch：每次 pay_only（复用未付账号），串行
    if is_pay_only:
        print(f"\n[batch] === pay-only × {count} 串行 ===")
        results = []
        ok_count = 0
        for i in range(count):
            print(f"\n{'#'*60}\n# 批次 {i+1}/{count}  (pay-only)\n{'#'*60}")
            try:
                r = pay_only(
                    card_config_path,
                    use_paypal=use_paypal, use_gopay=use_gopay,
                    gopay_otp_file=gopay_otp_file,
                )
                r["batch_index"] = i
                if r.get("status") == "succeeded":
                    ok_count += 1
            except Exception as e:
                r = {"batch_index": i, "status": "error", "error": str(e)[:200]}
                print(f"[batch] ✗ 支付异常: {e}")
            results.append(r)
            print(f"[batch] 进度 {i+1}/{count}  累计 ok={ok_count}")
            if i < count - 1 and delay > 0:
                time.sleep(delay)
        print(f"\n[batch] pay-only 完成: {ok_count}/{count} 成功")
        return results
    ts_cfg = card_cfg.get("team_system") or {}
    cd_h = int(ts_cfg.get("domain_cooldown_hours", 24))
    pool = _build_domain_pool_from_cardw(cardw_path, cd_h)
    team_client = _build_team_client_from_card_cfg(card_cfg)
    proxy_pool = _build_proxy_pool_from_card_cfg(card_cfg)
    if pool.domains:
        print(f"[DomainPool] 域池大小={len(pool.domains)}  cooldown={cd_h}h")
        for d, st, lr in pool.summary():
            print(f"   - {d:40s} status={st:8s} last={lr}")
    if team_client:
        print(f"[Team] 端点: {ts_cfg.get('base_url')}  user={ts_cfg.get('username')}")
    if proxy_pool.proxies:
        print(f"[ProxyPool] 代理池大小={len(proxy_pool.proxies)}  rotation={proxy_pool.rotation}")
        for p in proxy_pool.proxies:
            print(f"   - {p}")
    kwargs.setdefault("pool", pool)
    kwargs.setdefault("team_client", team_client)
    kwargs.setdefault("card_cfg", card_cfg)
    kwargs.setdefault("proxy_pool", proxy_pool)

    if workers > 1 and use_paypal and not fresh_only:
        # PayPal 模式：并行注册 → 串行支付（共用 PayPal 账号不能并行 2FA）
        from concurrent.futures import ThreadPoolExecutor, as_completed

        cardw_cfg = cardw_path

        print(f"\n[batch] === 阶段 1: 并行注册 ({workers} workers × {count} 账号) ===")
        reg_tasks = [(i, cardw_cfg, pool) for i in range(count)]
        accounts = [None] * count
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(_register_one, t): t[0] for t in reg_tasks}
            for future in as_completed(futures):
                idx = futures[future]
                accounts[idx] = future.result()
                r = accounts[idx]
                mark = "✓" if r["status"] == "ok" else "✗"
                email = r.get("email", "?")
                dom = r.get("picked_domain", "")
                done = sum(1 for a in accounts if a)
                print(f"  {mark} [{done}/{count}] {email}  domain={dom}")

        reg_ok = [a for a in accounts if a and a["status"] == "ok"]
        print(f"\n[batch] 注册完成: {len(reg_ok)}/{count} 成功")

        # Step 2: 串行支付 + team probe
        print(f"\n[batch] === 阶段 2: 串行支付 ({len(reg_ok)} 账号) ===")
        results = []
        for i, acc in enumerate(reg_ok):
            print(f"\n{'─'*40}")
            print(f"[batch] 支付 {i+1}/{len(reg_ok)}: {acc['email']}")
            picked_domain = acc.get("picked_domain", "")
            invite_perm = "-"
            try:
                pay_result = pay(
                    card_config_path,
                    session_token=acc.get("session_token"),
                    access_token=acc.get("access_token"),
                    device_id=acc.get("device_id", ""),
                    use_paypal=True,
                )
                record = {
                    "registration": {"status": "ok", "email": acc["email"]},
                    "payment": {"status": pay_result.get("status", "unknown"), "email": acc["email"]},
                    "domain": picked_domain,
                }
                if pay_result.get("status") == "succeeded" and team_client:
                    try:
                        invite_perm = _team_probe_after_payment(
                            {**pay_result, "email": acc["email"]},
                            team_client, pool, picked_domain,
                        )
                        record["invite_permission"] = invite_perm
                    except Exception as e:
                        print(f"[Team] probe 异常: {e}")
                        record["invite_permission"] = "error"
            except Exception as e:
                record = {
                    "registration": {"status": "ok", "email": acc["email"]},
                    "payment": {"status": "error", "email": acc["email"], "error": str(e)[:200]},
                    "domain": picked_domain,
                }
            record["batch_index"] = i
            _append_result(record)
            results.append(record)
            status = record["payment"]["status"]
            mark = "✓" if status == "succeeded" else "✗"
            ok_so_far = sum(1 for r in results if r["payment"]["status"] == "succeeded")
            perm = record.get("invite_permission", "-")
            print(f"  {mark} {acc['email']} → {status}  invite={perm}  (累计 {ok_so_far}/{len(results)})")
            if i < len(reg_ok) - 1:
                time.sleep(delay)

    elif workers <= 1 or fresh_only:
        # 全串行。双备份第一阶段会切 JP 节点并生成 hosted link，串行更稳。
        results = []
        for i in range(count):
            print(f"\n{'#'*60}")
            print(f"# 批次 {i + 1}/{count}")
            print(f"{'#'*60}")
            results.append(_run_one((i, card_config_path, kwargs)))
            if i < count - 1 and delay > 0:
                time.sleep(delay)
    else:
        # 非 PayPal: 全并行
        from concurrent.futures import ThreadPoolExecutor, as_completed
        print(f"\n[batch] 并行模式: {workers} workers × {count} 任务")
        tasks = [(i, card_config_path, kwargs) for i in range(count)]
        results = [None] * count
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(_run_one, t): t[0] for t in tasks}
            for future in as_completed(futures):
                idx = futures[future]
                results[idx] = future.result()

    # 汇总
    print(f"\n{'='*60}")
    print(f"批量结果汇总 ({count} 次, workers={workers})")
    print(f"{'='*60}")
    ok = sum(1 for r in results if r and r.get("payment", {}).get("status") == "succeeded")
    inv_ok = sum(1 for r in results if r and r.get("invite_permission") == "ok")
    inv_no = sum(1 for r in results if r and r.get("invite_permission") == "no_permission")
    fail = len(results) - ok
    print(f"  支付成功: {ok}  失败: {fail}  |  invite=ok: {inv_ok}  invite=no: {inv_no}")
    for r in (results or []):
        if not r:
            continue
        idx = r.get("batch_index", "?")
        email = r.get("registration", {}).get("email") or r.get("payment", {}).get("email", "?")
        status = r.get("payment", {}).get("status", r.get("status", "?"))
        perm = r.get("invite_permission", "-")
        dom = r.get("domain", "-")
        print(f"  [{idx}] {email:40s} → {status:10s} invite={perm:13s} domain={dom}")

    if pool and pool.domains:
        print(f"\n[DomainPool] 最终状态:")
        for d, st, lr in pool.summary():
            print(f"   - {d:40s} status={st:8s} last={lr}")
    return results


# ──────────────────────────────────────────────
# 工具函数
# ──────────────────────────────────────────────

def _append_result(record):
    try:
        get_db().add_pipeline_result(record)
    except Exception:
        pass


def _norm_email(value: str) -> str:
    return str(value or "").strip().lower()


def _is_phone_local_email(value: str) -> bool:
    email = _norm_email(value)
    return email.startswith("phone-") and email.endswith("@phone.local")


def _account_identity(account: dict | None = None, fallback_email: str = "") -> dict:
    """Normalize a registered account into email + primary login identity."""
    account = account if isinstance(account, dict) else {}
    raw_type = str(account.get("account_identifier_type") or "").strip().lower()
    signup_method = str(account.get("signup_method") or "").strip().lower()
    identifier_type = "phone" if raw_type == "phone" or signup_method == "phone" else "email"
    email = _norm_email(account.get("bound_email") or account.get("email") or fallback_email)
    if identifier_type == "phone" and _is_phone_local_email(email):
        email = _norm_email(fallback_email if not _is_phone_local_email(fallback_email) else "")
    phone_number = str(account.get("phone_number") or "").strip()
    if identifier_type == "phone":
        identifier = str(account.get("account_identifier") or phone_number).strip()
    else:
        identifier = _norm_email(account.get("account_identifier") or email or fallback_email)
    if identifier_type == "email" and not email:
        email = _norm_email(identifier)
    display = identifier if identifier_type == "phone" else email
    return {
        "identifier_type": identifier_type,
        "identifier": identifier,
        "email": email,
        "display": display or email or fallback_email,
        "phone_number": phone_number or (identifier if identifier_type == "phone" else ""),
        "phone_activation_id": str(account.get("phone_activation_id") or "").strip(),
        "phone_country_id": str(account.get("phone_country_id") or "").strip(),
        "phone_country_label": str(account.get("phone_country_label") or "").strip(),
    }


def _safe_account_label(value: str) -> str:
    label = str(value or "").strip()
    out = []
    for ch in label:
        out.append(ch if ch.isalnum() or ch in ("@", ".", "_", "-") else "-")
    cleaned = "".join(out).strip(".-_")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return (cleaned or "account")[:96]


def _cpa_name_account_label(identity: dict) -> str:
    if identity.get("identifier_type") == "phone":
        digits = "".join(ch for ch in str(identity.get("identifier") or identity.get("phone_number") or "") if ch.isdigit())
        return f"phone-{digits}" if digits else "phone-account"
    return _safe_account_label(identity.get("email") or identity.get("identifier") or "account")


def _rt_login_kwargs_from_account(account: dict, *, email: str = "", password: str = "") -> dict:
    identity = _account_identity(account, fallback_email=email)
    return {
        "email": identity.get("email") or _norm_email(email),
        "password": password if password != "" else str((account or {}).get("password") or ""),
        "account_identifier_type": identity.get("identifier_type") or "email",
        "account_identifier": identity.get("identifier") or identity.get("email") or _norm_email(email),
        "phone_number": identity.get("phone_number") or "",
        "phone_activation_id": identity.get("phone_activation_id") or "",
        "phone_country_id": identity.get("phone_country_id") or "",
        "phone_country_label": identity.get("phone_country_label") or "",
    }


def _rt_email_only_no_phone_env() -> dict[str, str]:
    """Environment contract for selected RT runs that must not touch any phone provider."""
    return {
        "RT_EMAIL_ONLY_NO_PHONE": "1",
        "RT_PHONE_PROTOCOL_OAUTH_FIRST": "0",
        "USMS8_RT_ADD_PHONE_ENABLED": "0",
        "WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE": "1",
        "OPENAI_PHONE_NUMBER": "",
        "OPENAI_PHONE_OTP": "",
        "OPENAI_PHONE_OTP_CMD": "",
    }


def _rt_email_only_login_account(account: dict, *, fallback_email: str = "") -> dict:
    """Return a login-only account copy that uses email identity and clears phone fields."""
    source = account if isinstance(account, dict) else {}
    login_email = _norm_email(source.get("bound_email") or source.get("email") or fallback_email)
    if _is_phone_local_email(login_email):
        login_email = _norm_email(fallback_email if not _is_phone_local_email(fallback_email) else "")
    if not login_email or "@" not in login_email:
        return {}
    updated = dict(source)
    updated.update({
        "email": login_email,
        "bound_email": login_email,
        "signup_method": "email",
        "account_identifier_type": "email",
        "account_identifier": login_email,
        "phone_number": "",
        "phone_activation_id": "",
        "phone_country_id": "",
        "phone_country_label": "",
    })
    return updated


def _paid_or_consumed_emails() -> set[str]:
    """Emails that should not be retried by --pay-only.

    Normal full pipeline writes registration/payment state to SQLite, while
    `card.py` writes terminal payment records to the same DB.  Some
    payment errors happen before card.py can recover the email, so we consult
    both streams.  `User is already paid` is treated as consumed even when the
    state is recorded as error: retrying the same account would only loop.
    """
    consumed: set[str] = set()

    for d in get_db().iter_pipeline_results():
        pay_block = d.get("payment") if isinstance(d.get("payment"), dict) else {}
        reg_block = d.get("registration") if isinstance(d.get("registration"), dict) else {}
        status = str(pay_block.get("status") or d.get("status") or "").lower()
        email = _norm_email(
            pay_block.get("email")
            or reg_block.get("email")
            or d.get("chatgpt_email")
            or d.get("email")
        )
        err = str(pay_block.get("error") or d.get("error") or "")
        if email and (status == "succeeded" or "user is already paid" in err.lower()):
            consumed.add(email)

    for d in get_db().iter_card_results():
        status = str(d.get("status") or "").lower()
        email = _norm_email(d.get("chatgpt_email") or d.get("email"))
        err = str(d.get("error") or "")
        if email and (status == "succeeded" or "user is already paid" in err.lower()):
            consumed.add(email)

    return consumed


def _select_recent_registered_account_for_pay_only() -> dict | None:
    """Pick the newest registered account that has not already succeeded.

    This makes `--pay-only` useful for the common case where registration
    completed but payment was blocked by captcha/OTP/DataDome/etc.  The selected
    account is returned with its original session/access/device credentials.
    """
    accounts = _load_registered_accounts()
    if not accounts:
        return None

    consumed = _paid_or_consumed_emails()
    seen: set[str] = set()
    for acc in reversed(accounts):
        if not isinstance(acc, dict):
            continue
        email = _norm_email(acc.get("email"))
        if not email or email in seen:
            continue
        seen.add(email)
        if email in consumed:
            continue
        if not (acc.get("session_token") or acc.get("access_token")):
            continue
        selected = dict(acc)
        selected["email"] = email
        return selected
    return None


def pay_only(card_config_path, *, use_paypal=False, use_gopay=False,
             gopay_otp_file=None, timeout_pay=600, prefer_recent=True,
             target_email: str = "", manual_login_email: str = "",
             manual_login_password: str = "",
             fresh_only: bool = False, open_checkout_browser: bool = False):
    """Retry payment only.

    Default behavior is now:
      1. use the newest account in SQLite storage that has not
         already succeeded/been consumed;
      2. fall back to credentials embedded in the payment config if no reusable
         account exists.

    This preserves the old config-token path while preventing freshly
    registered-but-unpaid accounts from being wasted.

    In dual-backup selected mode, fresh_only=True means "login this existing
    account, generate a hosted checkout URL, then optionally open the configured browser".
    """
    manual_login_email = (manual_login_email or os.getenv("WEBUI_MANUAL_LOGIN_EMAIL", "")).strip()
    if manual_login_email and manual_login_password == "":
        manual_login_password = os.getenv("WEBUI_MANUAL_LOGIN_PASSWORD", "")

    if manual_login_email:
        account = None
        print(f"[pay-only] 使用手动指定现有账号登录: {manual_login_email}")
    elif target_email:
        # 显式指定账号——不走 consumed 过滤，让用户对选中行操作（即使曾经付费过
        # 也允许重试，便于测试）。读不到时回退正常逻辑。
        target_norm = target_email.strip()
        row = get_db().find_latest_registered_account_by_identifier(target_norm) or None
        if row:
            account = row
            print(f"[pay-only] 使用指定账号: {target_norm}")
        elif fresh_only:
            print(f"[pay-only] ⚠ 指定账号 {target_norm} 在 DB 没找到，fresh link 不回退其他账号")
            account = None
        else:
            print(f"[pay-only] ⚠ 指定账号 {target_norm} 在 DB 没找到，回退默认逻辑")
            account = _select_recent_registered_account_for_pay_only() if prefer_recent else None
    else:
        account = _select_recent_registered_account_for_pay_only() if prefer_recent else None
    account_identity = _account_identity(account, fallback_email=(account or {}).get("email", "")) if account else {}
    email = _norm_email(account_identity.get("email") or (account or {}).get("email")) if account else ""
    try:
        card_cfg = _read_card_cfg(card_config_path)
    except Exception:
        card_cfg = {}
    if account:
        print(
            "[pay-only] 复用最近未支付注册账号: "
            f"{email} "
            f"session_token={'yes' if account.get('session_token') else 'no'} "
            f"access_token={'yes' if account.get('access_token') else 'no'} "
            f"device_id={'yes' if account.get('device_id') else 'no'}"
        )
    elif not manual_login_email:
        print("[pay-only] 未找到可复用注册账号，回退使用 config 里的 session_token/access_token")

    fresh_login_email = ""
    fresh_login_password = ""
    if fresh_only and account:
        # Selected dual-backup pay-only must log into that row first so the
        # checkout is generated from a freshly fetched accessToken.
        fresh_login_email = email or (account.get("email") or "").strip()
        fresh_login_password = account.get("password") or ""
        if not fresh_login_email:
            raise PaymentError("选中账号缺少邮箱，无法登录生成 checkout 长链接")
    if fresh_only and target_email and not account and not manual_login_email:
        raise PaymentError(f"选中账号 {target_email} 不存在，已停止以免误用其他账号生成 checkout")

    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "mode": "pay_only",
        "registration": {"status": "reused" if account else "config", "email": email},
        "payment": {},
        "domain": email.split("@", 1)[1] if "@" in email else "",
        "proxy": "",
    }
    temp_configs: list[str] = []
    try:
        pay_config_for_generation = card_config_path
        if fresh_only:
            _prepare_paypal_link_only_proxy(card_cfg)
            pay_config_for_generation = _first_phase_checkout_config(card_config_path, card_cfg)
            if pay_config_for_generation != card_config_path:
                temp_configs.append(pay_config_for_generation)
        result = pay(
            pay_config_for_generation,
            session_token=None if fresh_login_email else (account.get("session_token") if account else None),
            access_token=None if fresh_login_email else (account.get("access_token") if account else None),
            device_id=None if fresh_login_email else (account.get("device_id", "") if account else None),
            use_paypal=use_paypal,
            use_gopay=use_gopay,
            gopay_otp_file=gopay_otp_file,
            timeout=timeout_pay,
            manual_login_email=fresh_login_email or (manual_login_email if not account else ""),
            manual_login_password=fresh_login_password if fresh_login_email else (manual_login_password if not account else ""),
            fresh_only=fresh_only,
            allow_access_token_only_for_checkout=bool(fresh_only and fresh_login_email and use_paypal),
        )
        status = result.get("status", "unknown")
        raw = result.get("raw") if isinstance(result.get("raw"), dict) else {}
        if raw.get("url"):
            record["payment"]["checkout_url"] = raw.get("url")
        if fresh_only and open_checkout_browser:
            checkout_url = str(raw.get("url") or "").strip()
            if not checkout_url:
                raise PaymentError("fresh checkout 未返回可打开的长链接")
            open_result = _open_paypal_checkout_browser_with_us_retry(
                card_config_path,
                card_cfg,
                card_cfg,
                checkout_url,
                team_client=None,
                timeout=timeout_pay,
                temp_paths=temp_configs,
            )
            open_status = open_result.get("status", "unknown")
            status = _payment_status_from_checkout_browser_status(open_status)
            open_raw = open_result.get("raw") if isinstance(open_result.get("raw"), dict) else {}
            if open_raw.get("url"):
                record["payment"]["opened_url"] = open_raw.get("url")
            result = {**result, "status": status, "browser_open": open_result}
        pay_email = _norm_email(email or raw.get("chatgpt_email") or raw.get("email"))
        record["payment"] = {"status": status, "email": pay_email}
        if raw.get("url"):
            record["payment"]["checkout_url"] = raw.get("url")
        if fresh_only and isinstance(result.get("browser_open"), dict):
            open_raw = result["browser_open"].get("raw") if isinstance(result["browser_open"].get("raw"), dict) else {}
            if open_raw.get("url"):
                record["payment"]["opened_url"] = open_raw.get("url")
        cpa_cfg = _cpa_cfg_for_card_payment(card_cfg or {})
        if status == "succeeded" and cpa_cfg.get("enabled"):
            try:
                sid = raw.get("session_id", "") if isinstance(raw, dict) else ""
                cpa_status = _cpa_import_after_team(pay_email, sid, cpa_cfg, account=account or {})
                record["cpa_import"] = cpa_status
            except Exception as e:
                print(f"[CPA] 导入异常: {e}")
                record["cpa_import"] = "error"
        _append_result(record)
        return result
    except PaymentError as e:
        record["payment"] = {"status": "error", "email": email, "error": str(e)[:200]}
        _append_result(record)
        raise
    finally:
        for temp_path in temp_configs:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.unlink(temp_path)
                except Exception:
                    pass


# ──────────────────────────────────────────────
# Access-token-only：对已注册账号重新登录并写回 access_token
# ──────────────────────────────────────────────


def access_token_only_for_email(card_config_path: str, target_email: str) -> dict:
    """Log into an existing account and store the freshly returned access token."""
    target = str(target_email or "").strip()
    if "@" in target:
        target = _norm_email(target)
    if not target:
        return {"status": "no_email"}

    account = get_db().find_latest_registered_account_by_identifier(target) or {}
    if not account:
        print(f"[access-token] ⚠ DB 找不到账号: {target}")
        return {"status": "no_account", "email": target}

    login_account = _rt_email_only_login_account(account, fallback_email=account.get("email", "") or target)
    if not login_account:
        print(f"[access-token] ⚠ 找不到可用于登录的邮箱: {target}")
        return {"status": "no_email_login", "email": target}

    login_email = _norm_email(login_account.get("email") or target)
    password = str(login_account.get("password") or "")
    try:
        card_cfg = _read_card_cfg(card_config_path)
    except Exception as e:
        return {"status": "read_card_cfg_failed", "email": login_email, "error": str(e)[:200]}
    card_cfg["_loaded_from"] = str(Path(card_config_path).resolve())

    fresh_cfg = json.loads(json.dumps(card_cfg.get("fresh_checkout") or {}))
    # Access-token-only is a direct login operation; do not inherit payment/Webshare proxy.
    fresh_cfg["proxy"] = ""
    auth_cfg = fresh_cfg.setdefault("auth", {})
    auto_cfg = auth_cfg.setdefault("auto_register", {})
    auto_cfg.setdefault("config_path", _load_cardw_path_from_card_cfg(card_cfg))
    auto_cfg.update({
        "login_email": login_email,
        "login_password": password,
        "prefer_existing_account_login": True,
        "prefer_existing_bundle_auth": False,
        "reuse_existing_auth": False,
        "allow_access_token_only": True,
        "use_ctf_proxy": False,
        "max_register_attempts": 1,
    })

    inserted_card_dir = False
    if str(CARD_DIR) not in sys.path:
        sys.path.insert(0, str(CARD_DIR))
        inserted_card_dir = True
    try:
        from card import _provision_openai_auth_via_local_bundle
    except Exception as e:
        print(f"[access-token] import card.py 失败: {e}")
        return {"status": "import_failed", "email": login_email, "error": str(e)[:200]}
    finally:
        if inserted_card_dir:
            try:
                sys.path.remove(str(CARD_DIR))
            except ValueError:
                pass

    print(f"[access-token] 启动登录获取 accessToken: {login_email}")
    try:
        auth_result = _provision_openai_auth_via_local_bundle(card_cfg, fresh_cfg)
    except Exception as e:
        print(f"[access-token] {login_email} 登录失败: {type(e).__name__}: {str(e)[:200]}")
        return {"status": "login_failed", "email": login_email, "error": str(e)[:200]}

    access_token = str((auth_result or {}).get("access_token") or "").strip()
    if not access_token:
        print(f"[access-token] {login_email} 登录完成但没有 accessToken")
        return {"status": "no_access_token", "email": login_email}

    auth_update = {
        "access_token": access_token,
    }
    for key in ("session_token", "csrf_token", "id_token", "cookie_header"):
        if key in auth_result:
            auth_update[key] = str(auth_result.get(key) or "")
    workspace_id = str((auth_result or {}).get("workspace_id") or "").strip()
    if workspace_id:
        auth_update["workspace_id"] = workspace_id
    device_id = str((auth_result or {}).get("device_id") or (auth_result or {}).get("oai_device_id") or "").strip()
    if device_id:
        auth_update["device_id"] = device_id

    identity = _account_identity(account, fallback_email=login_email)
    row_id = get_db().update_latest_registered_account_auth_tokens(
        identity.get("identifier") or login_email,
        auth_update,
        identity.get("identifier_type", "email"),
    )
    if not row_id:
        print(f"[access-token] UPDATE 0 行，写库未生效: {login_email}")
        return {"status": "update_zero", "email": login_email}

    print(f"[access-token] ✅ {login_email} accessToken 已写库 (len={len(access_token)} id={row_id})")
    return {
        "status": "succeeded",
        "email": login_email,
        "id": row_id,
        "access_token_len": len(access_token),
    }


def access_token_only_targets(card_config_path: str, target_emails: list[str]) -> dict:
    """Batch access-token refresh for selected inventory accounts."""
    results = []
    ok = 0
    fail = 0
    for em in target_emails:
        em = (em or "").strip()
        if not em:
            continue
        result = access_token_only_for_email(card_config_path, em)
        results.append(result)
        if result.get("status") == "succeeded":
            ok += 1
        else:
            fail += 1
    print(f"\n[access-token] 完成: ok={ok} fail={fail} 共 {len(results)}")
    return {"results": results, "ok": ok, "fail": fail}


# ──────────────────────────────────────────────
# RT-only：对已注册账号补抓 refresh_token（不付款）
# ──────────────────────────────────────────────


def _persist_rt_account_metadata(account: dict, row_id: int, refresh_token: str,
                                 oauth_client_id: str, tokens: dict | None = None) -> tuple[str, str, int]:
    """After RT capture, persist rotated RT plus ChatGPT account id when recoverable."""
    account = dict(account or {})
    latest_rt = str(refresh_token or "").strip()
    target_row_id = int(row_id or account.get("id") or 0)
    if not latest_rt or not target_row_id:
        return "", latest_rt, target_row_id
    try:
        token_body = tokens if isinstance(tokens, dict) else _oai_exchange_refresh_to_access_token(
            latest_rt,
            client_id=oauth_client_id,
        )
        if not isinstance(token_body, dict):
            token_body = {}
        rotated_rt = str(token_body.get("refresh_token") or "").strip()
        if rotated_rt and rotated_rt != latest_rt:
            identity = _account_identity(account, fallback_email=account.get("email", ""))
            updated_row_id = get_db().update_latest_registered_account_refresh_token(
                identity.get("identifier") or identity.get("email") or account.get("email", ""),
                rotated_rt,
                identity.get("identifier_type", "email"),
            )
            if updated_row_id:
                latest_rt = rotated_rt
                target_row_id = updated_row_id
                print(f"[rt-only] refresh_token 已更新为交换后的最新值 (id={target_row_id})")

        access_token = str(token_body.get("access_token") or "").strip()
        id_token = str(token_body.get("id_token") or "").strip()
        if not (access_token or id_token):
            return "", latest_rt, target_row_id

        from webui.backend.routes.inventory import _account_id_for_credentials_export

        export_account = dict(account)
        export_account["id"] = target_row_id
        export_account["refresh_token"] = latest_rt
        account_id = str(_account_id_for_credentials_export(export_account, access_token, id_token) or "").strip()
        if account_id:
            try:
                stored = get_db().get_registered_account(target_row_id)
                if not str(stored.get("workspace_id") or "").strip():
                    get_db().update_registered_account_workspace_id(target_row_id, account_id)
            except Exception:
                pass
            print(f"[rt-only] ✅ chatgpt_account_id 已写库: {account_id}")
            return account_id, latest_rt, target_row_id
    except Exception as e:
        print(f"[rt-only] chatgpt_account_id 补写失败: {type(e).__name__}: {str(e)[:180]}")
    return "", latest_rt, target_row_id


def rt_only_for_email(card_config_path: str, target_email: str, *, email_only: bool = False) -> dict:
    """对单个 email/phone 跑 RT 交换：用 DB 里现有 password/session 走 Codex OAuth
    拿 refresh_token，写回 registered_accounts。不会付款不会改账号 plan。
    """
    target = str(target_email or "").strip()
    if "@" in target:
        target = _norm_email(target)
    if not target:
        return {"status": "no_email"}

    account = get_db().find_latest_registered_account_by_identifier(target) or {}
    if not account:
        print(f"[rt-only] ⚠ DB 找不到账号: {target}")
        return {"status": "no_account", "email": target}
    identity = _account_identity(account, fallback_email=account.get("email", ""))
    login_email = identity.get("email") or account.get("email", "")
    display = identity.get("display") or login_email or target
    storage_account = dict(account)
    login_account = _rt_email_only_login_account(account, fallback_email=login_email or target) if email_only else dict(account)
    if email_only and not login_account:
        print(f"[rt-only] ⚠ 无手机号模式找不到可用于邮箱登录的地址: {display}")
        return {
            "status": "no_email_login",
            "email": login_email or target,
            "account_identifier": identity.get("identifier", ""),
        }

    # 借 card.py 的 RT 交换函数。card.py top-level 副作用较大但只需 import 一次。
    inserted_card_dir = False
    if str(CARD_DIR) not in sys.path:
        sys.path.insert(0, str(CARD_DIR))
        inserted_card_dir = True
    try:
        from card import (
            _build_proxy_url_from_cfg,
            _codex_oauth_client_id_from_config,
        )
    except Exception as e:
        print(f"[rt-only] import card.py 失败: {e}")
        return {"status": "import_failed", "error": str(e)[:200]}
    finally:
        try: sys.path.remove(str(CARD_DIR))
        except ValueError: pass

    try:
        with open(card_config_path, "r", encoding="utf-8") as f:
            card_cfg = json.load(f)
    except Exception as e:
        return {"status": "read_card_cfg_failed", "error": str(e)[:200]}

    mail_cfg = {}
    reg_cfg_path = ROOT / "CTF-reg" / "config.paypal-proxy.json"
    if reg_cfg_path.exists():
        try:
            with open(reg_cfg_path, "r", encoding="utf-8") as f:
                mail_cfg = (json.load(f).get("mail") or {})
        except Exception:
            mail_cfg = {}

    if not mail_cfg:
        print(f"[rt-only] 缺 mail_cfg（{reg_cfg_path}），无法接收 OTP")
        return {"status": "no_mail_cfg", "email": login_email}

    print(
        f"[rt-only] 启动 Codex OAuth → {identity.get('identifier_type')}={display} "
        f"email={login_email or '-'} password={'有' if account.get('password') else '无(passwordless)'}"
    )
    proxy_url = _build_proxy_url_from_cfg(card_cfg.get("proxy"))
    oauth_client_id = _codex_oauth_client_id_from_config(card_cfg)
    existing_rt = str(account.get("refresh_token") or "").strip()
    if existing_rt:
        existing_tokens = {}
        try:
            existing_tokens = _oai_exchange_refresh_to_access_token(existing_rt, client_id=oauth_client_id)
        except Exception:
            existing_tokens = {}
        if str((existing_tokens or {}).get("access_token") or "").strip():
            account_id, latest_rt, row_id = _persist_rt_account_metadata(
                account,
                int(account.get("id") or 0),
                existing_rt,
                oauth_client_id,
                tokens=existing_tokens,
            )
            print(f"[rt-only] {display} 已有可用 refresh_token (len={len(existing_rt)}), 跳过")
            result = {
                "status": "already_has_rt",
                "email": login_email,
                "account_identifier": identity.get("identifier", ""),
                "refresh_token_len": len(latest_rt or existing_rt),
                "id": row_id,
            }
            if account_id:
                result["chatgpt_account_id"] = account_id
            return result
        print(f"[rt-only] {display} 现有 refresh_token 已失效，重新获取")
    tried_icloud_emails: set[str] = set()
    current_account = login_account
    rt = ""
    fail = ""
    while True:
        identity = _account_identity(current_account, fallback_email=login_email)
        login_email = identity.get("email") or current_account.get("email", "")
        display = identity.get("display") or login_email or target
        if login_email:
            tried_icloud_emails.add(_norm_email(login_email))
        try:
            env_updates = _rt_email_only_no_phone_env() if email_only else {}
            with (_temporary_env(env_updates) if env_updates else nullcontext()):
                rt, fail = _exchange_rt_with_classification(
                    login_email or current_account.get("email", ""),
                    current_account.get("password", "") or "",
                    mail_cfg,
                    proxy_url,
                    account=current_account,
                    oauth_client_id=oauth_client_id,
                )
        except Exception as e:
            print(f"[rt-only] 异常: {type(e).__name__}: {str(e)[:200]}")
            return {"status": "exception", "error": str(e)[:200], "email": login_email}
        if rt:
            break
        if (
            fail == "icloud_email_registered"
            and _icloud_email_source_enabled()
            and identity.get("identifier_type") == "phone"
        ):
            _mark_icloud_registered_email_for_rt(login_email)
            try:
                next_email = _checkout_next_icloud_email_for_rt()
            except Exception as e:
                print(f"[rt-only] iCloud 邮箱池取下一封失败: {e}")
                return {
                    "status": "icloud_pool_exhausted",
                    "email": login_email,
                    "account_identifier": identity.get("identifier", ""),
                    "error": str(e)[:200],
                }
            if not next_email or _norm_email(next_email) in tried_icloud_emails:
                print("[rt-only] iCloud 邮箱池已从头到尾尝试完，未找到可用于绑定的邮箱")
                return {
                    "status": "icloud_pool_exhausted",
                    "email": login_email,
                    "account_identifier": identity.get("identifier", ""),
                }
            print(f"[rt-only] iCloud 邮箱已注册，切换下一封继续获取 refresh_token: {next_email}")
            current_account = _replace_registered_account_email_for_rt(current_account, next_email)
            login_email = next_email
            continue
        print(f"[rt-only] ❌ {display} 未获得 refresh_token ({fail or 'unknown'})")
        return {
            "status": "no_rt",
            "email": login_email,
            "account_identifier": identity.get("identifier", ""),
            "fail_reason": fail,
        }

    try:
        db = get_db()
        identity = _account_identity(storage_account, fallback_email=login_email)
        row_id = db.update_latest_registered_account_refresh_token(
            identity.get("identifier") or login_email,
            rt,
            identity.get("identifier_type", "email"),
        )
        if not row_id:
            print(f"[rt-only] UPDATE 0 行（id={row_id}），写库未生效")
            return {"status": "update_zero", "email": login_email, "id": row_id}
        account_id, latest_rt, row_id = _persist_rt_account_metadata(
            storage_account,
            row_id,
            rt,
            oauth_client_id,
        )
        print(f"[rt-only] ✅ {display} refresh_token 已写库 (len={len(latest_rt or rt)} id={row_id})")
        result = {
            "status": "succeeded",
            "email": login_email,
            "account_identifier": identity.get("identifier", ""),
            "account_identifier_type": identity.get("identifier_type", "email"),
            "refresh_token_len": len(latest_rt or rt),
            "id": row_id,
        }
        if account_id:
            result["chatgpt_account_id"] = account_id
        return result
    except Exception as e:
        print(f"[rt-only] 拿到 RT 但写库失败: {e}")
        return {"status": "write_failed", "email": login_email, "error": str(e)[:200]}


def rt_only_targets(card_config_path: str, target_emails: list[str], *, email_only: bool = False) -> dict:
    """批量 RT-only：串行跑每个 email，汇总结果。"""
    results = []
    ok = 0
    skip = 0
    fail = 0
    for em in target_emails:
        em = (em or "").strip()
        if not em:
            continue
        r = (
            rt_only_for_email(card_config_path, em, email_only=True)
            if email_only
            else rt_only_for_email(card_config_path, em)
        )
        results.append(r)
        st = r.get("status", "")
        if st == "succeeded":
            ok += 1
        elif st in ("already_has_rt",):
            skip += 1
        else:
            fail += 1
            if _is_fatal_phone_capacity_reason(r.get("fail_reason")):
                print(f"[rt-only] 手机接码资源已无可用 ({r.get('fail_reason')}), 停止剩余任务")
                break
    print(f"\n[rt-only] 完成: ok={ok} skip={skip} fail={fail} 共 {len(results)}")
    return {"results": results, "ok": ok, "skip": skip, "fail": fail}


def _load_external_rt_context(card_config_path: str) -> tuple[dict, str, str]:
    """Load mail/proxy/client-id settings for external registered email RT."""
    try:
        card_cfg = _read_card_cfg(card_config_path)
    except Exception:
        card_cfg = {}
    inserted_card_dir = False
    if str(CARD_DIR) not in sys.path:
        sys.path.insert(0, str(CARD_DIR))
        inserted_card_dir = True
    try:
        from card import (
            _build_proxy_url_from_cfg,
            _codex_oauth_client_id_from_config,
        )
        proxy_url = _build_proxy_url_from_cfg(card_cfg.get("proxy"))
        oauth_client_id = _codex_oauth_client_id_from_config(card_cfg)
    except Exception as e:
        print(f"[external-rt] 读取 card.py OAuth 配置失败: {e}")
        proxy_url = str(card_cfg.get("proxy") or "")
        oauth_client_id = ""
    finally:
        if inserted_card_dir:
            try:
                sys.path.remove(str(CARD_DIR))
            except ValueError:
                pass

    mail_cfg = card_cfg.get("mail") if isinstance(card_cfg.get("mail"), dict) else {}
    reg_cfg_path = ROOT / "CTF-reg" / "config.paypal-proxy.json"
    if reg_cfg_path.exists():
        try:
            with open(reg_cfg_path, "r", encoding="utf-8") as f:
                reg_mail = (json.load(f).get("mail") or {})
            if isinstance(reg_mail, dict) and reg_mail:
                mail_cfg = reg_mail
        except Exception:
            pass
    return mail_cfg if isinstance(mail_cfg, dict) else {}, proxy_url, oauth_client_id


def _valid_external_rt_email(value: str) -> bool:
    email = _norm_email(value)
    if not email or "," in email or any(ch.isspace() for ch in email):
        return False
    local, sep, domain = email.partition("@")
    return bool(
        local
        and sep
        and "." in domain
        and not domain.startswith(".")
        and not domain.endswith(".")
        and domain in ICLOUD_OTP_DOMAINS
    )


def _is_icloud_otp_email(value: str) -> bool:
    email = _norm_email(value)
    domain = email.rsplit("@", 1)[-1] if "@" in email else ""
    return domain in ICLOUD_OTP_DOMAINS


def _webui_email_otp_url() -> str:
    try:
        from webui.backend import email_otp

        return str(email_otp.otp_url() or "").strip()
    except Exception:
        return ""


@contextmanager
def _temporary_env(updates: dict[str, str]):
    """Temporarily set process env while one serial external RT target runs."""
    previous: dict[str, str | None] = {}
    try:
        for key, value in (updates or {}).items():
            previous[key] = os.environ.get(key)
            os.environ[key] = str(value)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _external_rt_otp_env(email: str) -> dict[str, str]:
    # External pasted-email RT disables automatic phone providers. If a manual
    # phone pool exists, card.py may still use it and will stop when it is spent.
    updates = {
        "WEBUI_EXTERNAL_RT_ONLY": "1",
        "WEBUI_EXTERNAL_RT_SKIP_ADD_PHONE": "1",
        "OPENAI_PHONE_NUMBER": "",
        "OPENAI_PHONE_OTP": "",
        "OPENAI_PHONE_OTP_CMD": "",
        "USMS8_RT_ADD_PHONE_ENABLED": "0",
    }
    if not _is_icloud_otp_email(email):
        return updates
    url = (os.getenv("WEBUI_EMAIL_OTP_URL") or "").strip() or _webui_email_otp_url()
    updates["WEBUI_EMAIL_OTP_SOURCE"] = "icloud"
    if url:
        updates["WEBUI_EMAIL_OTP_URL"] = url
    return updates


def external_rt_for_email(card_config_path: str, target_email: str,
                          password: str = "zdl6630441..") -> dict:
    """Run RT capture for one external registered email and insert on success."""
    email = _norm_email(target_email)
    if not _valid_external_rt_email(email):
        return {"status": "invalid_email", "email": email}
    password = str(password or "").strip() or "zdl6630441.."
    db = get_db()
    existing = db.find_latest_registered_account(email)
    if str(existing.get("refresh_token") or "").strip():
        print(f"[external-rt] {email} 已在库存且已有 refresh_token，跳过")
        return {"status": "already_has_rt", "email": email, "id": existing.get("id")}

    mail_cfg, proxy_url, oauth_client_id = _load_external_rt_context(card_config_path)
    account = dict(existing or {
        "email": email,
        "signup_method": "email",
        "account_identifier_type": "email",
        "account_identifier": email,
    })
    account["email"] = email
    account["password"] = password
    otp_env = _external_rt_otp_env(email)
    if _is_icloud_otp_email(email):
        print(f"[external-rt] iCloud 邮箱验证码走 {ICLOUD_FORWARD_EMAIL} 转发 IMAP: {email}")
    print(f"[external-rt] 启动 OAuth 补 RT: {email} password=统一密码")
    try:
        with _temporary_env(otp_env):
            rt, fail = _exchange_rt_with_classification(
                email,
                password,
                mail_cfg,
                proxy_url,
                account=account,
                oauth_client_id=oauth_client_id,
            )
    except Exception as e:
        _set_account_oauth_status(email, "transient_failed", "exception")
        print(f"[external-rt] {email} 异常: {type(e).__name__}: {str(e)[:200]}")
        return {"status": "exception", "email": email, "error": str(e)[:200]}

    if rt:
        row_id = db.upsert_external_registered_email_refresh_token(
            email,
            password,
            rt,
            datetime.now(timezone.utc).isoformat(),
        )
        if row_id:
            _set_account_oauth_status(email, "succeeded")
            print(f"[external-rt] ✅ {email} refresh_token 已写入账号库存 id={row_id} len={len(rt)}")
            return {"status": "succeeded", "email": email, "id": row_id, "refresh_token_len": len(rt)}
        _set_account_oauth_status(email, "transient_failed", "write_failed")
        return {"status": "write_failed", "email": email}

    fail = fail or "unknown"
    if fail in {"invalid_password", "account_dead"}:
        _set_account_oauth_status(email, "dead", fail)
    else:
        _set_account_oauth_status(email, "transient_failed", fail)
    if fail == "external_rt_add_phone_skipped":
        print(f"[external-rt] {email} 遇到 add-phone，按外部补 RT 规则跳过")
        return {"status": "add_phone_skipped", "email": email, "fail_reason": fail}
    print(f"[external-rt] ❌ {email} 未获得 refresh_token ({fail})")
    return {"status": fail if fail == "invalid_password" else "no_rt", "email": email, "fail_reason": fail}


def external_rt_targets(card_config_path: str, target_emails: list[str],
                        password: str = "zdl6630441..") -> dict:
    """Batch external registered email RT capture. Runs serially by design."""
    results = []
    ok = skip = fail = 0
    seen: set[str] = set()
    normalized_targets: list[str] = []
    for raw in target_emails:
        email = _norm_email(raw)
        if not email or email in seen:
            continue
        seen.add(email)
        normalized_targets.append(email)
    preview = ", ".join(normalized_targets[:5])
    suffix = f" ... 共 {len(normalized_targets)}" if len(normalized_targets) > 5 else ""
    print(f"[external-rt] 输入邮箱列表 count={len(normalized_targets)}: {preview}{suffix}")
    for email in normalized_targets:
        result = external_rt_for_email(card_config_path, email, password)
        results.append(result)
        status = result.get("status", "")
        if status == "succeeded":
            ok += 1
        elif status in {"already_has_rt", "invalid_password", "add_phone_skipped"}:
            skip += 1
        else:
            fail += 1
            if _is_fatal_phone_capacity_reason(result.get("fail_reason")):
                print(f"[external-rt] 手机接码资源已无可用 ({result.get('fail_reason')}), 停止剩余任务")
                break
    print(f"\n[external-rt] 完成: ok={ok} skip={skip} fail={fail} 共 {len(results)}")
    return {"results": results, "ok": ok, "skip": skip, "fail": fail}


def pay_only_targets(card_config_path: str, target_emails: list[str], *,
                     use_paypal=False, use_gopay=False, gopay_otp_file=None,
                     fresh_only: bool = False, open_checkout_browser: bool = False) -> dict:
    """批量 pay-only：对指定 email 列表逐个跑支付或双备份 checkout link。"""
    results = []
    ok = 0
    fail = 0
    for em in target_emails:
        em = (em or "").strip()
        if not em:
            continue
        try:
            r = pay_only(
                card_config_path,
                use_paypal=use_paypal,
                use_gopay=use_gopay,
                gopay_otp_file=gopay_otp_file,
                target_email=em,
                fresh_only=fresh_only,
                open_checkout_browser=open_checkout_browser,
            )
            results.append({"email": em, "result": r})
            if (r or {}).get("status") in {"succeeded", "fresh_checkout_generated", "fresh_checkout_opened", "checkout_completed"}:
                ok += 1
            else:
                fail += 1
        except Exception as e:
            print(f"[pay-only-targets] {em} 异常: {e}")
            results.append({"email": em, "status": "error", "error": str(e)[:200]})
            fail += 1
    print(f"\n[pay-only-targets] 完成: ok={ok} fail={fail} 共 {len(results)}")
    return {"results": results, "ok": ok, "fail": fail}


# ──────────────────────────────────────────────
# free_only mode helpers (OAuth 状态管理 + 失败分类)
# ──────────────────────────────────────────────

_OAUTH_TRANSIENT_COOLDOWN_S = 6 * 3600  # transient_failed default cooldown
_OAUTH_RATE_LIMIT_COOLDOWN_S = 20  # AuthApiFailure(rate_limit_exceeded) is a short per-round pause.
_OAUTH_IMMEDIATE_RETRY_REASONS = {
    "unknown",
    "exception",
    "phone_submit_failed",
    "auth_retry_error",
    "token_exchange_network",
    "rt_browser_network",
}


def _load_oauth_status_map() -> dict:
    try:
        return get_db().load_oauth_status_map()
    except Exception:
        return {}


def _save_oauth_status_map(m: dict) -> None:
    """Persist an oauth status map to SQLite.

    Kept for internal callers that operate on the whole map; runtime state is
    not exported to JSON.
    """
    try:
        for email, row in (m or {}).items():
            if isinstance(row, dict):
                get_db().set_oauth_status(
                    email,
                    str(row.get("status") or ""),
                    str(row.get("fail_reason") or ""),
                    str(row.get("ts") or ""),
                )
    except Exception as e:
        print(f"[free] 保存 oauth status 失败: {e}")


def _set_account_oauth_status(email: str, status: str, fail_reason: str = "") -> None:
    """status: pending / succeeded / dead / transient_failed"""
    if not email:
        return
    ts = datetime.now(timezone.utc).isoformat()
    try:
        get_db().set_oauth_status(email, status, fail_reason, ts)
    except Exception:
        pass


def _get_account_oauth_status(email: str):
    if not email:
        return None
    try:
        return _load_oauth_status_map().get(email.lower())
    except Exception:
        return None


def _oauth_transient_uses_cooldown(fail_reason: str) -> bool:
    """Only cooldown failures that are likely to burn OTP/SMS capacity when retried."""
    reason = str(fail_reason or "").strip().lower()
    return reason not in _OAUTH_IMMEDIATE_RETRY_REASONS


def _oauth_transient_cooldown_seconds(fail_reason: str) -> int:
    """Return the cooldown window for a transient OAuth failure reason."""
    if not _oauth_transient_uses_cooldown(fail_reason):
        return 0
    reason = str(fail_reason or "").strip().lower()
    if reason == "rate_limit_exceeded":
        return _OAUTH_RATE_LIMIT_COOLDOWN_S
    return _OAUTH_TRANSIENT_COOLDOWN_S


def _should_skip_oauth_account(email: str) -> bool:
    """True = skip; unknown DOM/navigation failures stay immediately retryable."""
    s = _get_account_oauth_status(email)
    if not s:
        return False
    status = s.get("status", "")
    if status in ("succeeded", "dead"):
        return True
    if status == "transient_failed":
        cooldown_s = _oauth_transient_cooldown_seconds(s.get("fail_reason", ""))
        if cooldown_s <= 0:
            return False
        try:
            t = datetime.fromisoformat(s.get("ts", ""))
            return (datetime.now(timezone.utc) - t).total_seconds() < cooldown_s
        except Exception:
            return False
    return False


def _load_registered_accounts() -> list:
    try:
        return get_db().iter_registered_accounts()
    except Exception:
        return []


def _find_latest_registered_account_for_email(email: str) -> dict:
    """Return the newest registered-account row for `email`, if any."""
    return get_db().find_latest_registered_account(email)


def _find_latest_registered_account_for_identifier(identifier: str, identifier_type: str = "") -> dict:
    """Return newest registered account by email or phone identity."""
    return get_db().find_latest_registered_account_by_identifier(identifier, identifier_type)


def _password_from_email(email: str) -> str:
    """跟 browser_register 一致：local + domain（含点）；< 8 字符附加 2026OpenAI。"""
    p = (email or "").replace("@", "")
    if len(p) < 8:
        p = f"{p}2026OpenAI"
    return p


def _oauth_log_has_rate_limit_exceeded(log: str) -> bool:
    """Detect OpenAI authorize rate limiting in raw text or encoded /error payloads."""
    low = (log or "").lower()
    if "rate_limit_exceeded" in low:
        return True
    try:
        import base64
        import re

        for payload in re.findall(r"[?&]payload=([A-Za-z0-9_-]+={0,2})", log or ""):
            padded = payload + ("=" * ((4 - len(payload) % 4) % 4))
            data = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
            if str(data.get("errorCode") or "").lower() == "rate_limit_exceeded":
                return True
    except Exception:
        return False
    return False


def _classify_oauth_failure(log: str) -> str:
    """从 _exchange_refresh_token_with_session 的 print log 推断失败原因。

    优先级：account_dead > add_phone_blocked > otp_timeout >
    consent_failed > no_callback > unknown
    """
    if not log:
        return "unknown"
    low = log.lower()
    if _oauth_log_has_rate_limit_exceeded(log):
        return "rate_limit_exceeded"
    if (
        "密码登录失败" in log
        or "invalid password" in low
        or "wrong password" in low
        or "incorrect password" in low
        or "password/verify" in low and any(code in low for code in ("400", "401", "403"))
    ):
        return "invalid_password"
    if "绑定邮箱已注册" in log or "icloud_email_registered" in low:
        return "icloud_email_registered"
    if _is_manual_phone_otp_exhausted_text(log):
        return "manual_phone_otp_exhausted"
    if (
        "external_rt_add_phone_skipped" in low
        or "外部补 rt 遇到 add-phone" in low
    ):
        return "external_rt_add_phone_skipped"
    if "[rt-no-phone]" in low or "无手机号补 rt" in low:
        return "rt_email_only_phone_required"
    if "usms8_prefix_exhausted" in low or "prefix 配置项已无可用前缀" in log:
        return "usms8_prefix_exhausted"
    if (
        "email OTP 被拒" in log
        or "email otp 连续被拒" in low
        or "incorrect code" in low
        or "invalid code" in low
    ):
        return "otp_rejected"
    if (
        "/oauth/token" in low
        and (
            "curl: (7)" in low
            or "curl: (28)" in low
            or "curl: (35)" in low
            or "curl: (52)" in low
            or "curl: (56)" in low
            or "tls connect" in low
            or "unexpected eof" in low
            or "connection reset" in low
            or "broken pipe" in low
            or "timed out" in low
            or "timeout" in low
        )
    ):
        return "token_exchange_network"
    if (
        "[rt]" in low
        and (
            "ns_error_net_interrupt" in low
            or "ns_error_abort" in low
            or "net::err_network_changed" in low
            or "net::err_connection_reset" in low
            or "net::err_connection_closed" in low
        )
    ):
        # Browser navigation failures happen before callback capture; keep them
        # separate from registration/OTP errors and from /oauth/token failures.
        return "rt_browser_network"
    if "auth 错误页" in log or "auth retry" in low or "oops, an error occurred" in low:
        return "auth_retry_error"
    if (
        "手机号填写失败" in log
        or "邮箱填写失败" in log
        or "intercepts pointer events" in low
        or "element is not attached to the dom" in low
        or "element is not enabled" in low
        or "phone_submit_failed" in low
    ):
        return "phone_submit_failed"
    if "invalid_grant" in log or "no longer exists" in low or "doesn't exist" in low:
        return "account_dead"
    if "/add-phone" in log and "[RT] consent" not in log:
        return "add_phone_blocked"
    if (
        "CF KV 等 OTP 超时" in log
        or "OTP 获取超时" in log
        or ("OTP" in log and "超时" in log)
    ):
        return "otp_timeout"
    if "未捕获到 callback URL" in log or "callback 无 code" in log:
        return "no_callback"
    # OpenAI 拒绝 OAuth authorize 参数（最常见：client_id 占位符 / 失效 token）
    if "AuthApiFailure" in log or "auth.openai.com/error?payload=" in log:
        return "auth_api_failure"
    if "consent" in log and "code=" not in log and "[RT] callback 无" not in log:
        return "consent_failed"
    return "unknown"


def _store_refresh_token_for_account(account: dict, email: str, refresh_token: str) -> int:
    """Write a newly acquired RT back to the newest row for this login identity."""
    if not refresh_token:
        return 0
    identity = _account_identity(account, fallback_email=email)
    identifier = identity.get("identifier") or identity.get("email") or email
    identifier_type = identity.get("identifier_type") or "email"
    try:
        row_id = get_db().update_latest_registered_account_refresh_token(identifier, refresh_token, identifier_type)
    except Exception as e:
        print(f"[free] refresh_token 写库失败: {e}")
        return 0
    if not row_id:
        print(f"[free] refresh_token 写库未命中账号: {identity.get('display') or email}")
    return row_id


def _exchange_rt_with_classification(
    email: str,
    password: str,
    mail_cfg: dict,
    proxy_url: str,
    *,
    account: dict | None = None,
    oauth_client_id: str = "",
):
    """包 card._exchange_refresh_token_with_session 加失败分类。

    返回 (rt, fail_reason)：rt 非空时 fail_reason 为空串。
    print 输出 tee 到真 stdout（webui runner 能看到进度）+ 缓冲（用于 grep 分类）。
    """
    import io

    # card.py 内部会 from cf_kv_otp_provider import ...（在 CTF-reg/）
    # 要确保两个目录都在 sys.path，否则 OTP 路径 ImportError 立即返 ""。
    if str(CARDW_DIR) not in sys.path:
        sys.path.insert(0, str(CARDW_DIR))
    if str(CARD_DIR) not in sys.path:
        sys.path.insert(0, str(CARD_DIR))
    import card as card_mod  # noqa: E402

    class _Tee(io.TextIOBase):
        def __init__(self, buf, real):
            self.buf = buf
            self.real = real

        def write(self, s):
            try:
                self.buf.write(s)
            except Exception:
                pass
            return self.real.write(s)

        def flush(self):
            try:
                self.real.flush()
            except Exception:
                pass

    buf = io.StringIO()
    real_stdout = sys.stdout
    sys.stdout = _Tee(buf, real_stdout)
    rt = ""
    login_kwargs = _rt_login_kwargs_from_account(account or {"email": email}, email=email, password=password)
    try:
        try:
            rt = card_mod._exchange_refresh_token_with_session(
                email=login_kwargs["email"],
                password=login_kwargs["password"],
                mail_cfg=mail_cfg,
                proxy_url=proxy_url,
                oauth_client_id=oauth_client_id,
                account_identifier_type=login_kwargs["account_identifier_type"],
                account_identifier=login_kwargs["account_identifier"],
                phone_number=login_kwargs["phone_number"],
                phone_activation_id=login_kwargs["phone_activation_id"],
                phone_country_id=login_kwargs["phone_country_id"],
                phone_country_label=login_kwargs["phone_country_label"],
            )
        except Exception as e:
            print(f"[free] _exchange_rt 异常: {e}")
            return "", "exception"
    finally:
        sys.stdout = real_stdout

    log = buf.getvalue()
    if rt:
        return rt, ""
    return "", _classify_oauth_failure(log)


def _icloud_email_source_enabled() -> bool:
    return (os.getenv("WEBUI_EMAIL_OTP_SOURCE") or "").strip().lower() == "icloud"


def _import_mail_provider_for_icloud():
    inserted = False
    if str(CARDW_DIR) not in sys.path:
        sys.path.insert(0, str(CARDW_DIR))
        inserted = True
    try:
        import mail_provider

        return mail_provider
    finally:
        if inserted:
            try:
                sys.path.remove(str(CARDW_DIR))
            except ValueError:
                pass


def _mark_icloud_registered_email_for_rt(email: str) -> bool:
    provider = _import_mail_provider_for_icloud()
    return bool(provider.mark_icloud_email_registered(email))


def _checkout_next_icloud_email_for_rt() -> str:
    provider = _import_mail_provider_for_icloud()
    return str(provider.checkout_icloud_fresh_email() or "").strip().lower()


def _replace_registered_account_email_for_rt(account: dict, new_email: str) -> dict:
    target = str(new_email or "").strip().lower()
    if not target:
        return account
    updated = dict(account or {})
    updated["email"] = target
    updated["bound_email"] = target
    identity = _account_identity(updated)
    db_account = _find_latest_registered_account_for_identifier(
        identity.get("identifier") or "",
        identity.get("identifier_type") or "",
    )
    if db_account.get("id"):
        try:
            get_db().update_registered_account_bound_email(int(db_account["id"]), target)
        except Exception as e:
            print(f"[free] iCloud 绑定邮箱写库失败: {e}")
    return updated


def _read_card_cfg(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_cardw_path_from_card_cfg(card_cfg, fallback_cardw=None):
    if fallback_cardw:
        return str(Path(fallback_cardw).resolve())
    p = (card_cfg.get("fresh_checkout", {}).get("auth", {})
                 .get("auto_register", {}).get("config_path", ""))
    return str(Path(p).resolve()) if p else str(CARDW_DIR / "config.noproxy.json")


def _load_secrets():
    """从 SQLite 运行时库读取 Cloudflare/KV 等敏感凭证。"""
    try:
        data = get_db().get_runtime_json(SECRETS_KEY, {})
        return data if isinstance(data, dict) else {}
    except Exception as e:
        print(f"[secrets] 读数据库失败: {e}")
        return {}


# ──────────────────────────────────────────────
# Daemon：持续维护 gpt-team 系统可用账号数
# ──────────────────────────────────────────────

def _cleanup_temp_leftovers(max_age_s: int = 1800, verbose: bool = False) -> dict:
    """清理孤儿临时文件以防 /tmp（tmpfs）被 SIGKILL 残留吃爆。
    只清 mtime 超过 max_age_s 的：
    - /tmp/chatgpt_reg_*        （Camoufox 注册临时 profile）
    - /tmp/xvfb-run.*           （xvfb-run auth 目录，需无 Xvfb 引用）
    - output/tmp/pipeline_*.json     （当前实例临时 config）
    - CTF-pay / CTF-reg 旧版残留临时 config
    """
    now = time.time()
    stats = {"profiles": 0, "xvfb": 0, "cfg_pay": 0, "cfg_cardw": 0, "bytes": 0}

    # 1. Camoufox profile dirs
    try:
        for p in Path("/tmp").glob("chatgpt_reg_*"):
            if not p.is_dir():
                continue
            try:
                if now - p.stat().st_mtime < max_age_s:
                    continue
                size = 0
                for f in p.rglob("*"):
                    try:
                        if f.is_file():
                            size += f.stat().st_size
                    except Exception:
                        pass
                shutil.rmtree(p, ignore_errors=True)
                stats["profiles"] += 1
                stats["bytes"] += size
            except Exception:
                pass
    except Exception:
        pass

    # 2. xvfb-run.* 目录（保留活跃 Xvfb 引用的）
    active_auth_dirs = set()
    try:
        out = subprocess.check_output(["pgrep", "-af", "Xvfb"], text=True)
        for line in out.splitlines():
            if "-auth " in line:
                auth_path = line.split("-auth ", 1)[1].split()[0]
                active_auth_dirs.add(str(Path(auth_path).parent))
    except Exception:
        pass
    try:
        for d in Path("/tmp").glob("xvfb-run.*"):
            if str(d) in active_auth_dirs or not d.is_dir():
                continue
            try:
                if now - d.stat().st_mtime < max_age_s:
                    continue
                shutil.rmtree(d, ignore_errors=True)
                stats["xvfb"] += 1
            except Exception:
                pass
    except Exception:
        pass

    # 3. 项目内临时 config（pipeline 产生的 temp json）
    for base, pattern, key in [
        (PIPELINE_TMP_DIR, "pipeline_pay_*.json", "cfg_pay"),
        (PIPELINE_TMP_DIR, "pipeline_cardw_*.json", "cfg_cardw"),
        (CARD_DIR, "pipeline_pay_*.json", "cfg_pay"),
        (CARDW_DIR, "pipeline_cardw_*.json", "cfg_cardw"),
    ]:
        try:
            for p in base.glob(pattern):
                try:
                    if now - p.stat().st_mtime < max_age_s:
                        continue
                    p.unlink()
                    stats[key] += 1
                except Exception:
                    pass
        except Exception:
            pass

    touched = stats["profiles"] + stats["xvfb"] + stats["cfg_pay"] + stats["cfg_cardw"]
    if touched and verbose:
        print(f"[cleanup] profile={stats['profiles']}  xvfb={stats['xvfb']}  "
              f"cfg_pay={stats['cfg_pay']}  cfg_cardw={stats['cfg_cardw']}  "
              f"释放 {stats['bytes']/1024/1024:.0f}MB")
    return stats


def _cleanup_dead_cf_subdomains(provisioner, gpt_team_db_path: str,
                                  dry_run: bool = False) -> dict:
    """CF zone record quota 清理：gpt-team DB 里所有 is_banned/is_disabled/expired 的
    账号，它们的邮箱子域如果在 DB 里没有任何活账号，就把 CF 上该子域的 DNS 记录删掉。
    每子域释放约 4 条 records（3 MX + 1 TXT/SPF）。返回 stats dict。"""
    import sqlite3
    from collections import defaultdict
    stats = {"checked": 0, "dead_subs": 0, "cleaned_subs": 0, "records_removed": 0,
             "errors": 0}
    if not provisioner:
        return stats
    if not gpt_team_db_path or not os.path.exists(gpt_team_db_path):
        print(f"[CF-cleanup] 跳过：gpt-team DB 不存在 ({gpt_team_db_path})")
        return stats
    # 当前 provisioner 覆盖的 zone（单 zone 用 zone_name 属性；多 zone 走 zone_names）
    zones = []
    if hasattr(provisioner, "zone_names"):
        zones = [z.lower() for z in provisioner.zone_names]
    elif hasattr(provisioner, "zone_name"):
        zn = (provisioner.zone_name or "").lower()
        if "," in zn:
            zones = [z.strip() for z in zn.split(",") if z.strip()]
        elif zn:
            zones = [zn]
    if not zones:
        return stats

    try:
        conn = sqlite3.connect(gpt_team_db_path)
    except Exception as e:
        print(f"[CF-cleanup] 连 gpt-team DB 失败: {e}")
        return stats
    by_sub = defaultdict(lambda: {"alive": 0, "dead": 0})
    try:
        # dead 判定：banned / disabled / expired / no_invite_permission
        q = """SELECT email, is_banned, is_disabled,
               CASE WHEN expire_at IS NULL OR expire_at=''
                 OR DATETIME(REPLACE(expire_at,'/','-')) < DATETIME('now','localtime')
               THEN 1 ELSE 0 END AS expired,
               COALESCE(no_invite_permission, 0) AS no_perm
               FROM gpt_accounts"""
        for email, banned, disabled, expired, no_perm in conn.execute(q):
            if not email or "@" not in email:
                continue
            sub = email.split("@", 1)[1].lower()
            # 必须是子域（严格 endswith "." + zone），apex 根域本身绝不碰
            if not any(sub.endswith("." + z) for z in zones):
                continue
            if sub in {z.lower() for z in zones}:  # 双保险
                continue
            stats["checked"] += 1
            # no_invite_permission 的账号对业务没用，视同 dead
            if banned or disabled or expired or no_perm:
                by_sub[sub]["dead"] += 1
            else:
                by_sub[sub]["alive"] += 1
    except Exception as e:
        print(f"[CF-cleanup] 查 DB 失败: {e}")
        return stats
    finally:
        conn.close()

    # 1. DB 里所有账号对应子域都 dead → 清
    fully_dead_db = set(s for s, v in by_sub.items() if v["alive"] == 0 and v["dead"] > 0)
    # 2. CF 上有 MX 但 DB 里完全没对应账号的孤儿子域 → 也清
    cf_subs = set()
    try:
        cf_subs = {s.lower() for s in provisioner.list_subdomains()}
    except Exception as e:
        print(f"[CF-cleanup] 列 CF 子域失败: {e}")
    db_subs = set(by_sub.keys())
    orphan_subs = {s for s in cf_subs if s not in db_subs and any(
        s.endswith("." + z) for z in zones)}
    stats["orphan_subs"] = len(orphan_subs)

    to_clean = fully_dead_db | orphan_subs
    stats["dead_subs"] = len(fully_dead_db)
    if not to_clean:
        return stats
    if dry_run:
        print(f"[CF-cleanup] dry-run: DB 死透 {len(fully_dead_db)} + CF 孤儿 {len(orphan_subs)} = "
              f"共 {len(to_clean)} 个子域可清")
        return stats
    for sub in to_clean:
        try:
            n = provisioner.delete_subdomain(sub)
            stats["cleaned_subs"] += 1
            stats["records_removed"] += int(n or 0)
        except Exception:
            stats["errors"] += 1
    print(f"[CF-cleanup] DB 死透 {stats['dead_subs']} + CF 孤儿 {stats['orphan_subs']} "
          f"→ 清 {stats['cleaned_subs']} 个，释放 {stats['records_removed']} 条 records"
          + (f"，失败 {stats['errors']}" if stats["errors"] else ""))
    return stats


def daemon(card_config_path, cardw_config_path=None, use_paypal=False):
    """
    状态机：常驻维护 gpt-team 系统里 '可用邀请' 账号数 ≥ target_ok_accounts。
    - 可用定义：isOpen & !isBanned & !isDisabled & !noInvitePermission & seat 未满
    - 限流：每小时 / 每日上限（避免短时间批量触发风控）
    - 保护：连续失败 ≥ max_consecutive_failures 时冷却 consecutive_fail_cooldown_s
    - 状态持久化：SQLite runtime_meta[daemon_state]
    - 优雅退出：SIGINT/SIGTERM 完成当前循环后停止
    """
    import signal
    card_cfg = _read_card_cfg(card_config_path)
    cardw_path = _load_cardw_path_from_card_cfg(card_cfg, cardw_config_path)

    d_cfg = card_cfg.get("daemon") or {}
    target = int(d_cfg.get("target_ok_accounts", 20))
    poll_s = int(d_cfg.get("poll_interval_s", 600))
    rate = d_cfg.get("rate_limit") or {}
    rate_per_hour = int(rate.get("per_hour", 3))
    rate_per_day = int(rate.get("per_day", 30))
    max_cfail = int(d_cfg.get("max_consecutive_failures", 5))
    cfail_cool_s = int(d_cfg.get("consecutive_fail_cooldown_s", 1800))
    jitter = d_cfg.get("jitter_before_run_s") or [60, 180]
    seat_limit = int(d_cfg.get("seat_limit", 5))
    # gpt-team 的 batch-import 默认把新账号放入 "recovery" 补号池（is_open=0 + account_usage='recovery'），
    # 对外售卖时 admin 手动改 sales 并开启。daemon 默认维护补号池数量。
    usage_pool = str(d_cfg.get("usage_pool", "recovery")).lower()

    ts_cfg = card_cfg.get("team_system") or {}
    cd_h = int(ts_cfg.get("domain_cooldown_hours", 24))
    pool = _build_domain_pool_from_cardw(cardw_path, cd_h)
    team_client = _build_team_client_from_card_cfg(card_cfg)
    _proxy_pool = _build_proxy_pool_from_card_cfg(card_cfg)  # 预留，暂不参与 pipeline 分发

    if not team_client:
        raise RuntimeError("daemon 需要 team_system.enabled=true")

    stop = {"flag": False}
    def _sig(*_a):
        print("\n[daemon] 收到停止信号，跑完当前循环即退出 ...")
        stop["flag"] = True
    for sg in (signal.SIGINT, signal.SIGTERM):
        try: signal.signal(sg, _sig)
        except Exception: pass

    # Webshare 自动轮换配置
    ws_cfg = card_cfg.get("webshare") or {}
    ws_enabled = bool(ws_cfg.get("enabled"))
    ws_threshold = int(ws_cfg.get("refresh_threshold", 3))
    ws_cooldown_s = int(ws_cfg.get("no_rotation_cooldown_s", 10800))  # 3h
    zone_rotate_after = int(ws_cfg.get("zone_rotate_after_ip_rotations", 2))
    zone_rotate_on_reg_fails = int(ws_cfg.get("zone_rotate_on_reg_fails", 3))
    if ws_enabled and ws_cfg.get("api_key"):
        try:
            _ws_q = WebshareClient(ws_cfg["api_key"]).get_replacement_quota()
            print(f"[Webshare] 启动时额度：available={_ws_q['available']}/{_ws_q['total']}  "
                  f"threshold={ws_threshold} no_perm 触发轮换；无额度时连续 {ws_threshold} no_perm 冷却 {ws_cooldown_s/3600:.1f}h")
            if _ws_q["available"] <= 0:
                print(f"[Webshare] ⚠ 无剩余替换次数，本次启动将禁用自动轮换（走冷却回退）")
        except Exception as e:
            print(f"[Webshare] 启动额度查询失败（不影响运行）: {e}")

    # 状态
    state = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "total_attempts": 0, "total_succeeded": 0, "total_failed": 0,
        "consecutive_failures": 0,
        "rate_hour_ts": [], "rate_day_ts": [],
        "last_error": "", "last_check_iso": "",
        "last_stats": {},
        "ip_no_perm_streak": 0,
        "current_proxy_ip": "",
        "total_ip_rotations": 0,
        "webshare_rotation_disabled": False,
        "no_perm_cooldown_until": 0,
        "current_zone": "",
        "zone_ip_rotations": 0,
        "total_zone_rotations": 0,
        "zone_reg_fail_streak": 0,
    }
    try:
        old = get_db().get_runtime_json(DAEMON_STATE_KEY, {})
        if isinstance(old, dict):
            for k in ("total_attempts", "total_succeeded", "total_failed",
                      "consecutive_failures", "rate_hour_ts", "rate_day_ts",
                      "last_error", "last_stats",
                      "ip_no_perm_streak", "current_proxy_ip", "total_ip_rotations",
                      "webshare_rotation_disabled", "no_perm_cooldown_until",
                      "current_zone", "zone_ip_rotations", "total_zone_rotations",
                      "zone_reg_fail_streak"):
                if k in old: state[k] = old[k]
    except Exception as e:
        print(f"[daemon] 读历史 state 失败: {e}")

    # 初始化 current_zone（若 provisioner 是多 zone）
    zone_list = []
    prov = getattr(pool, "provisioner", None)
    if prov and hasattr(prov, "zone_names"):
        zone_list = list(prov.zone_names)
    elif prov and hasattr(prov, "zone_name"):
        zn = prov.zone_name
        if "," not in zn:
            zone_list = [zn]
    if zone_list:
        if not state.get("current_zone") or state["current_zone"] not in zone_list:
            state["current_zone"] = zone_list[0]
        if hasattr(prov, "set_active_zone"):
            prov.set_active_zone(state["current_zone"])
        print(f"[Zone] 可用 zones={zone_list}  当前 active={state['current_zone']}  "
              f"每 {zone_rotate_after} 次 IP 轮换后切 zone")

    def _save():
        try:
            get_db().set_runtime_json(DAEMON_STATE_KEY, state)
        except Exception as e:
            print(f"[daemon] 存 state 失败: {e}")

    # 启动时做一次激进清理（上次 SIGKILL 残留）
    _c0 = _cleanup_temp_leftovers(max_age_s=300, verbose=True)
    if sum(v for k, v in _c0.items() if k != "bytes"):
        print(f"[cleanup] 启动清理完毕")
    # CF 死子域清理：启动时 + 循环中按 cf_cleanup_every_n_runs 周期触发
    cf_db_path = (card_cfg.get("daemon") or {}).get(
        "gpt_team_db_path", "/path/to/gpt-team/backend/db/database.sqlite"
    )
    cf_cleanup_every = int((card_cfg.get("daemon") or {}).get(
        "cf_cleanup_every_n_runs", 30
    ))
    _cleanup_dead_cf_subdomains(getattr(pool, "provisioner", None), cf_db_path)
    # 启动时检查 gost（断了自动拉起）
    _ensure_gost_alive(card_cfg, team_client)

    _hour_label = f"{rate_per_hour}/h" if rate_per_hour > 0 else "无限"
    _day_label = f"{rate_per_day}/d" if rate_per_day > 0 else "无限"
    print(f"[daemon] 启动：pool={usage_pool}  target={target}  poll={poll_s}s  rate={_hour_label}, {_day_label}  seat_limit={seat_limit}")
    print(f"[daemon] 历史累计: attempts={state['total_attempts']} ok={state['total_succeeded']} fail={state['total_failed']}")

    kwargs = {"card_cfg": card_cfg, "pool": pool, "team_client": team_client, "use_paypal": use_paypal}

    while not stop["flag"]:
        # 无 Webshare 轮换额度 + 连续 no_perm 触发的冷却闸门
        now_ts = time.time()
        cd_until = float(state.get("no_perm_cooldown_until", 0) or 0)
        if cd_until > now_ts:
            wait_s = cd_until - now_ts
            print(f"[daemon] ⏸ no_perm 冷却中，剩 {wait_s/60:.0f} min（到 "
                  f"{datetime.fromtimestamp(cd_until).strftime('%m-%d %H:%M')})")
            _save()
            for _ in range(int(min(wait_s, poll_s))):
                if stop["flag"]: break
                time.sleep(1)
            continue

        state["last_check_iso"] = datetime.now(timezone.utc).isoformat()
        try:
            stats = team_client.count_usable_accounts(seat_limit=seat_limit, usage=usage_pool)
            state["last_stats"] = stats
            usable = stats["usable"]
        except Exception as e:
            print(f"[daemon] 查账号数异常: {e}")
            state["last_error"] = f"count: {e}"
            _save()
            for _ in range(60):
                if stop["flag"]: break
                time.sleep(1)
            continue

        print(f"[daemon] {state['last_check_iso']}  {usage_pool} 池可用 {usable}/{target}  "
              f"(total={stats['total_active']} full={stats['full']} "
              f"no_perm={stats['no_invite_permission']} banned/dis={stats['banned_or_disabled']} "
              f"expired={stats['expired']})")

        if usable >= target:
            _save()
            for _ in range(poll_s):
                if stop["flag"]: break
                time.sleep(1)
            continue

        # 限流
        now = time.time()
        state["rate_hour_ts"] = [t for t in state["rate_hour_ts"] if now - t < 3600]
        state["rate_day_ts"] = [t for t in state["rate_day_ts"] if now - t < 86400]
        if rate_per_hour > 0 and len(state["rate_hour_ts"]) >= rate_per_hour:
            wait_s = 3600 - (now - state["rate_hour_ts"][0]) + 5
            print(f"[daemon] 小时限额已满 ({rate_per_hour}/h)，等 {wait_s/60:.1f} min")
            _save()
            for _ in range(int(min(wait_s, poll_s))):
                if stop["flag"]: break
                time.sleep(1)
            continue
        if rate_per_day > 0 and len(state["rate_day_ts"]) >= rate_per_day:
            wait_s = 86400 - (now - state["rate_day_ts"][0]) + 5
            print(f"[daemon] 日限额已满 ({rate_per_day}/d)，等 {wait_s/3600:.1f} h")
            _save()
            for _ in range(int(min(wait_s, poll_s))):
                if stop["flag"]: break
                time.sleep(1)
            continue

        # 连续失败保护
        if state["consecutive_failures"] >= max_cfail:
            print(f"[daemon] 连续失败 {state['consecutive_failures']}/{max_cfail}，冷却 {cfail_cool_s/60:.0f} min")
            _save()
            for _ in range(cfail_cool_s):
                if stop["flag"]: break
                time.sleep(1)
            state["consecutive_failures"] = 0
            continue

        # 抖动
        js = random.uniform(float(jitter[0]), float(jitter[1]))
        print(f"[daemon] 抖动 {js:.0f}s 后开跑（可用缺口 {target-usable}）...")
        for _ in range(int(js)):
            if stop["flag"]: break
            time.sleep(1)
        if stop["flag"]: break

        # 跑 1 次 pipeline
        state["total_attempts"] += 1
        run_ts = time.time()
        state["rate_hour_ts"].append(run_ts)
        state["rate_day_ts"].append(run_ts)
        # 每轮前确认 gost 活着（避免 camoufox geoip 失败）
        _ensure_gost_alive(card_cfg, team_client)
        try:
            rec = pipeline(card_config_path, **kwargs)
            status = rec.get("payment", {}).get("status", "?")
            perm = rec.get("invite_permission", "-")
            if status == "succeeded":
                state["total_succeeded"] += 1
                state["consecutive_failures"] = 0
                state["zone_reg_fail_streak"] = 0
                state["last_error"] = ""
                print(f"[daemon] ✓ pipeline 成功  invite={perm}  累计 ok={state['total_succeeded']}")
            else:
                state["total_failed"] += 1
                state["consecutive_failures"] += 1
                state["last_error"] = f"pay={status}"
                print(f"[daemon] ✗ pipeline 失败 (pay={status})  连续失败={state['consecutive_failures']}")
        except DatadomeSliderError as e:
            # 可见滑块：card.py 的 drag solver 已尝试且失败。换 IP 也救不了
            # （PayPal 账号风控才是根源），所以不 rotate，只计失败 + 触发自然冷却
            state["total_failed"] += 1
            state["consecutive_failures"] += 1
            state["last_error"] = "datadome_slider"
            perm = "-"
            print(f"[daemon] ⚠ DataDome 滑块 solver 失败  连续失败={state['consecutive_failures']}  "
                  f"（不轮换 IP，换 IP 不解决账号风控）")
        except RegistrationError as e:
            # 注册失败：分两类
            # - OTP 超时 / 域风控 → 计 zone-级 streak，累到阈值切 zone
            # - InvalidIP / geoip / proxy 脱链 等基础设施类 → 不计 zone streak
            state["total_failed"] += 1
            state["consecutive_failures"] += 1
            state["last_error"] = f"reg: {str(e)[:160]}"
            perm = "-"
            err_low = str(e).lower()
            is_infra = any(k in err_low for k in (
                "invalidip", "failed to get ip", "geoip",
                "cannot open display", "proxy", "connection refused",
                "socks5", "camoufox"
            ))
            if is_infra:
                print(f"[daemon] ✗ 注册失败（基础设施问题，不计 zone streak）"
                      f" 连续失败={state['consecutive_failures']}")
            else:
                state["zone_reg_fail_streak"] = state.get("zone_reg_fail_streak", 0) + 1
                print(f"[daemon] ✗ 注册失败 zone_reg_fail={state['zone_reg_fail_streak']}/{zone_rotate_on_reg_fails}  "
                      f"连续失败={state['consecutive_failures']}")
        except Exception as e:
            state["total_failed"] += 1
            state["consecutive_failures"] += 1
            state["last_error"] = str(e)[:200]
            perm = "-"
            print(f"[daemon] ✗ pipeline 异常: {str(e)[:200]}  连续失败={state['consecutive_failures']}")

        # 注册失败连续累积到阈值 → 切 zone（OpenAI signup 域风控专用路径）
        if (zone_list and len(zone_list) > 1
            and state.get("zone_reg_fail_streak", 0) >= zone_rotate_on_reg_fails):
            cur_zone = state.get("current_zone", zone_list[0])
            try:
                idx = zone_list.index(cur_zone)
            except ValueError:
                idx = -1
            next_zone = zone_list[(idx + 1) % len(zone_list)]
            print(f"[daemon] 🔀 zone={cur_zone} 注册连挂 "
                  f"{state['zone_reg_fail_streak']} 次（疑似 OpenAI 域风控），"
                  f"切 zone → {next_zone}")
            kept = [d for d in pool.domains
                     if d.lower().endswith("." + next_zone.lower())
                     or d.lower() == next_zone.lower()]
            pool.domains = kept
            if hasattr(prov, "set_active_zone"):
                prov.set_active_zone(next_zone)
            state["current_zone"] = next_zone
            state["zone_reg_fail_streak"] = 0
            state["zone_ip_rotations"] = 0
            state["consecutive_failures"] = 0  # 切 zone 给新 zone 重置 fail 计数
            state["total_zone_rotations"] = state.get("total_zone_rotations", 0) + 1
            print(f"[daemon] zone 切换完成，累计 zone 轮换={state['total_zone_rotations']}")

        # IP no_perm streak（始终追踪，与 Webshare 额度状态无关）
        if ws_enabled:
            if perm == "no_permission":
                state["ip_no_perm_streak"] += 1
                print(f"[daemon] IP no_perm 连续={state['ip_no_perm_streak']}/{ws_threshold}")
            elif perm == "ok":
                if state["ip_no_perm_streak"] or state.get("zone_ip_rotations", 0):
                    print(f"[daemon] no_perm/zone 计数清零（IP streak={state['ip_no_perm_streak']} "
                          f"zone_rotations={state.get('zone_ip_rotations', 0)}）")
                state["ip_no_perm_streak"] = 0
                state["zone_ip_rotations"] = 0
                # ok 一单也说明 IP 还能用，清掉历史 rotation_disabled 标记，给下次一个机会
                if state.get("webshare_rotation_disabled"):
                    print(f"[daemon] invite=ok → 清 webshare_rotation_disabled")
                    state["webshare_rotation_disabled"] = False

            if state["ip_no_perm_streak"] >= ws_threshold:
                if not state.get("webshare_rotation_disabled"):
                    print(f"[daemon] 达到 {ws_threshold} 次 no_perm，触发 Webshare 轮换 IP ...")
                    try:
                        new_px = _rotate_webshare_ip(card_cfg, team_client=team_client,
                                                       prev_ip=state.get("current_proxy_ip", ""))
                        state["current_proxy_ip"] = new_px.get("proxy_address", "")
                        state["total_ip_rotations"] += 1
                        state["zone_ip_rotations"] = state.get("zone_ip_rotations", 0) + 1
                        state["ip_no_perm_streak"] = 0
                        print(f"[daemon] ✓ IP 已换 → {state['current_proxy_ip']}  "
                              f"累计 IP 轮换={state['total_ip_rotations']}  "
                              f"当前 zone 内={state['zone_ip_rotations']}/{zone_rotate_after}")
                    except WebshareQuotaExhausted as e:
                        state["webshare_rotation_disabled"] = True
                        print(f"[daemon] ⚠ Webshare 替换额度耗尽: {e}")
                    except Exception as e:
                        # 非 quota 异常（网络/DNS 抖动等）不锁死 rotation，只打 log
                        print(f"[daemon] ✗ IP 轮换失败（本次跳过，下次 no_perm 再试）: {e}")

                # 若轮换不可用（额度耗尽 / 异常），进 3h 冷却让 IP 自然回血
                if state.get("webshare_rotation_disabled") and \
                   state["ip_no_perm_streak"] >= ws_threshold:
                    cd_end = time.time() + ws_cooldown_s
                    state["no_perm_cooldown_until"] = cd_end
                    state["ip_no_perm_streak"] = 0
                    print(f"[daemon] ⏸ 无轮换能力 + 连续 {ws_threshold} no_perm，冷却 "
                          f"{ws_cooldown_s/3600:.1f}h 到 "
                          f"{datetime.fromtimestamp(cd_end).strftime('%m-%d %H:%M')}")

            # 在当前 zone 内 IP 轮换次数累计到阈值 → 切 zone
            if (zone_list and len(zone_list) > 1
                and state.get("zone_ip_rotations", 0) >= zone_rotate_after):
                cur_zone = state.get("current_zone", zone_list[0])
                try:
                    idx = zone_list.index(cur_zone)
                except ValueError:
                    idx = -1
                next_zone = zone_list[(idx + 1) % len(zone_list)]
                print(f"[daemon] 🔀 当前 zone={cur_zone} 内已 IP 轮换 "
                      f"{state['zone_ip_rotations']} 次仍 no_perm，切换 zone → {next_zone}")
                # 把池里不属于新 zone 的子域清掉（让下一单强制从新 zone provision）
                kept = [d for d in pool.domains if d.lower().endswith("." + next_zone.lower())
                         or d.lower() == next_zone.lower()]
                removed = len(pool.domains) - len(kept)
                pool.domains = kept
                if hasattr(prov, "set_active_zone"):
                    prov.set_active_zone(next_zone)
                state["current_zone"] = next_zone
                state["zone_ip_rotations"] = 0
                state["total_zone_rotations"] = state.get("total_zone_rotations", 0) + 1
                print(f"[daemon] zone 切换完成。池中移除 {removed} 个旧 zone 子域；"
                      f"累计 zone 轮换={state['total_zone_rotations']}")

        _save()
        # 每轮 pipeline 后清一次 30min 前的孤儿，防 /tmp 被 SIGKILL 残留吃爆
        _cleanup_temp_leftovers(max_age_s=1800, verbose=False)
        # 每 cf_cleanup_every_n_runs 单清一次 CF 死子域（0=禁用）
        if cf_cleanup_every > 0 and state["total_attempts"] % cf_cleanup_every == 0:
            try:
                _cleanup_dead_cf_subdomains(getattr(pool, "provisioner", None), cf_db_path)
            except Exception as e:
                print(f"[CF-cleanup] 周期清理异常: {e}")
        # 下一轮前短 sleep
        for _ in range(10):
            if stop["flag"]: break
            time.sleep(1)

    _save()
    print(f"[daemon] 已退出。累计 attempts={state['total_attempts']} ok={state['total_succeeded']} fail={state['total_failed']}")


def _build_domain_pool_from_cardw(cardw_path, cooldown_hours=24):
    try:
        with open(cardw_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        mail_cfg = data.get("mail", {})
        lst = mail_cfg.get("catch_all_domains", []) or []
        ap_cfg = mail_cfg.get("auto_provision") or {}
    except Exception as e:
        print(f"[DomainPool] 读 {cardw_path} 失败: {e}")
        lst, ap_cfg = [], {}

    provisioner = None
    if ap_cfg.get("enabled"):
        secrets = _load_secrets().get("cloudflare") or {}
        token = secrets.get("api_token", "").strip()
        # 支持 zone_names (list) 或单 zone_name，向后兼容
        zones_cfg = ap_cfg.get("zone_names")
        if zones_cfg and isinstance(zones_cfg, list):
            zones = [z for z in zones_cfg if z and isinstance(z, str) and z.strip()]
        else:
            single = ap_cfg.get("zone_name") or secrets.get("zone_name") or ""
            zones = [single] if single else []

        if token and zones:
            subs = []
            for zone in zones:
                try:
                    subs.append(CloudflareDomainProvisioner(
                        api_token=token,
                        zone_name=zone.strip(),
                        forward_to=secrets.get("forward_to", ""),
                        min_seg_len=int(ap_cfg.get("min_seg_len", 2)),
                        max_seg_len=int(ap_cfg.get("max_seg_len", 5)),
                        min_segs=int(ap_cfg.get("min_segs", 1)),
                        max_segs=int(ap_cfg.get("max_segs", 4)),
                        dns_propagation_s=int(ap_cfg.get("dns_propagation_s", 20)),
                    ))
                except Exception as e:
                    print(f"[CF] 构造 provisioner zone={zone} 失败: {e}")
            if len(subs) == 1:
                provisioner = subs[0]
                print(f"[CF] 已启用自动开通：zone={subs[0].zone_name}  "
                      f"min_available={ap_cfg.get('min_available',2)}")
            elif len(subs) > 1:
                provisioner = MultiZoneDomainProvisioner(subs)
                print(f"[CF] 已启用多 zone 自动开通：zones={[p.zone_name for p in subs]}  "
                      f"min_available={ap_cfg.get('min_available',2)}")
        else:
            print(f"[CF] auto_provision 已启用但缺 token 或 zone（api_token={bool(token)}, zones={zones}）")

    # auto-loop / daemon 单 zone 锁定：WEBUI_FORCE_ZONE 让本次进程只用指定 zone
    # 的域（含其子域），并把 multi-zone provisioner 切到该 zone。
    forced_zone = (os.environ.get("WEBUI_FORCE_ZONE", "") or "").strip().lower()
    if forced_zone:
        kept = [d for d in lst if d.lower() == forced_zone or d.lower().endswith("." + forced_zone)]
        if kept:
            print(f"[DomainPool] WEBUI_FORCE_ZONE={forced_zone} → 池过滤 {len(lst)}→{len(kept)} 个域")
            lst = kept
        else:
            print(f"[DomainPool] WEBUI_FORCE_ZONE={forced_zone} 但池里无匹配域，保留原 {len(lst)} 个")
        if provisioner and hasattr(provisioner, "set_active_zone"):
            try:
                provisioner.set_active_zone(forced_zone)
            except Exception:
                pass

    min_avail = int(ap_cfg.get("min_available", 2))
    return DomainPool(lst, DOMAIN_STATE_KEY, cooldown_hours,
                       provisioner=provisioner, min_available=min_avail)


def _build_team_client_from_card_cfg(card_cfg):
    ts = card_cfg.get("team_system") or {}
    if not ts.get("enabled"):
        return None
    base_url = ts.get("base_url", "").strip()
    if not base_url:
        return None
    return TeamSystemClient(
        base_url=base_url,
        username=ts.get("username", ""),
        password=ts.get("password", ""),
        timeout_s=int(ts.get("timeout_s", 60)),
    )


# ──────────────────────────────────────────────
# 代理池（预留，目前不参与 pipeline，等填入 proxies.list 后接管）
# ──────────────────────────────────────────────


class WebshareQuotaExhausted(RuntimeError):
    """Webshare 本月替换额度耗尽。"""
    pass


class WebshareClient:
    """Webshare.io API v2 最小客户端：refresh + 读当前代理 + 额度查询。"""

    BASE = "https://proxy.webshare.io/api/v2"

    def __init__(self, api_key: str, timeout_s: int = 30):
        import urllib.request
        self.api_key = api_key.strip()
        self.timeout_s = timeout_s
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
        )

    def _req(self, path: str, method: str = "GET", body: dict = None):
        import urllib.request
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            f"{self.BASE}{path}", data=data,
            headers={"Authorization": f"Token {self.api_key}",
                     "Content-Type": "application/json"},
            method=method,
        )
        return self._opener.open(req, timeout=self.timeout_s)

    def get_plan(self) -> dict:
        """GET /subscription/plan/ 返回 active plan dict（含替换额度）。"""
        with self._req("/subscription/plan/") as r:
            data = json.loads(r.read().decode())
        for p in (data.get("results") or []):
            if p.get("status") == "active":
                return p
        return (data.get("results") or [{}])[0]

    def get_replacement_quota(self) -> dict:
        """返回 {total, used, available, cycle_end_iso}"""
        p = self.get_plan()
        return {
            "total": int(p.get("proxy_replacements_total", 0) or 0),
            "used": int(p.get("proxy_replacements_used", 0) or 0),
            "available": int(p.get("proxy_replacements_available", 0) or 0),
            "updated_at": p.get("updated_at", ""),
        }

    def list_proxies(self, page: int = 1, page_size: int = 100) -> dict:
        """读取现有 direct 代理池的一页，不触发替换。"""
        import urllib.parse
        page = max(1, int(page or 1))
        page_size = max(1, min(int(page_size or 100), 100))
        query = urllib.parse.urlencode({"mode": "direct", "page": page, "page_size": page_size})
        with self._req(f"/proxy/list/?{query}") as r:
            return json.loads(r.read().decode())

    def get_proxy_count(self) -> int:
        """返回当前 direct 代理池大小，用于判断整池刷新需要多少替换额度。"""
        data = self.list_proxies(page=1, page_size=1)
        return int(data.get("count", 0) or 0)

    def iter_proxies(self, page_size: int = 100, max_pages: int = 10):
        """遍历现有代理池；只读，不消耗 Webshare 替换额度。"""
        page = 1
        max_pages = max(1, int(max_pages or 1))
        while page <= max_pages:
            data = self.list_proxies(page=page, page_size=page_size)
            results = data.get("results") or []
            for proxy in results:
                yield proxy
            if not data.get("next") or not results:
                break
            page += 1

    def refresh_pool(self, country: str = "", count: int = 1) -> None:
        """POST /proxy/list/refresh/ 触发整池 IP 轮换，204 即成功。
        country 非空时带 {"countries":{country.upper(): count}} body 锁定国家。
        耗尽额度时抛 WebshareQuotaExhausted。"""
        import urllib.error
        body = None
        if country:
            body = {"countries": {country.upper(): int(count)}}
        try:
            with self._req("/proxy/list/refresh/", method="POST", body=body) as r:
                if r.status != 204:
                    raise RuntimeError(f"Webshare refresh 非 204: {r.status}")
        except urllib.error.HTTPError as e:
            body_text = ""
            try:
                body_text = e.read().decode("utf-8", errors="ignore")[:300]
            except Exception:
                pass
            low = (body_text or "").lower()
            replacement_short = (
                "notenoughreplacementsavailable" in low
                or "not enough replacements" in low
                or ("proxy replacement" in low and "available" in low)
            )
            if e.code in (402, 429) or "quota" in low or "exhaust" in low or "limit" in low or replacement_short:
                raise WebshareQuotaExhausted(f"http={e.code} body={body_text}") from e
            raise RuntimeError(f"Webshare refresh HTTP {e.code}: {body_text}") from e

    def get_current_proxy(self) -> dict:
        """GET /proxy/list/ 返回第一个 proxy。未校验 valid。"""
        with self._req("/proxy/list/?mode=direct&page=1&page_size=5") as r:
            data = json.loads(r.read().decode())
        results = data.get("results") or []
        if not results:
            raise RuntimeError("Webshare 代理列表为空")
        return results[0]

    def wait_for_fresh_proxy(self, prev_ip: str = "", max_wait_s: int = 120,
                              poll_interval_s: int = 5) -> dict:
        """轮询直到：valid=True 且 ip != prev_ip。返回 proxy 字典。"""
        deadline = time.time() + max_wait_s
        last = None
        while time.time() < deadline:
            try:
                p = self.get_current_proxy()
                last = p
                if p.get("valid") and (not prev_ip or p.get("proxy_address") != prev_ip):
                    return p
            except Exception as e:
                print(f"[Webshare] 查询代理异常: {e}")
            time.sleep(poll_interval_s)
        if last is not None:
            return last
        raise RuntimeError("Webshare 等待新代理超时")


def _gost_upstream_scheme_for_command(upstream_scheme: str) -> str:
    """Normalize curl-style SOCKS scheme names to the syntax gost accepts."""
    scheme = str(upstream_scheme or "http").strip().lower() or "http"
    if scheme == "socks5h":
        return "socks5"
    return scheme


def _resolve_gost_binary(configured_path: str = "",
                         candidates: tuple[str, ...] | None = None) -> str:
    """Resolve gost even when WebUI is launched by macOS without Homebrew in PATH."""
    configured = str(configured_path or "").strip()
    if configured:
        configured_file = Path(configured).expanduser()
        if configured_file.is_file() and os.access(configured_file, os.X_OK):
            return str(configured_file)
        configured_from_path = shutil.which(configured)
        if configured_from_path:
            return configured_from_path
        raise RuntimeError(f"gost_binary 不可用: {configured}")

    found = shutil.which("gost")
    if found:
        return found

    # GUI/launchd processes often have a minimal PATH, so check common install paths.
    for candidate in candidates or ("/opt/homebrew/bin/gost", "/usr/local/bin/gost", "/usr/bin/gost"):
        candidate_file = Path(candidate).expanduser()
        if candidate_file.is_file() and os.access(candidate_file, os.X_OK):
            return str(candidate_file)
    raise RuntimeError("gost 未安装或不在 PATH，请安装 gost 或配置 webshare.gost_binary")


def _gost_pids_for_listen_port(listen_port: int) -> list[int]:
    """Find gost processes that own the exact local SOCKS listen port."""
    listen_pat = f"-L=socks5://:{listen_port}"
    try:
        out = subprocess.check_output(["pgrep", "-f", "gost"], text=True)
    except subprocess.CalledProcessError:
        return []
    victims = []
    for line in out.splitlines():
        pid_s = line.strip().split(None, 1)[0] if line.strip() else ""
        if not pid_s:
            continue
        try:
            cmd = subprocess.check_output(["ps", "-p", pid_s, "-o", "command="], text=True)
        except Exception:
            cmd = line
        if listen_pat in cmd:
            try: victims.append(int(pid_s))
            except ValueError: pass
    return victims


def _local_tcp_port_open(port: int, host: str = "127.0.0.1", timeout_s: float = 0.5) -> bool:
    """Check a local listening port without depending on platform-specific ss/lsof output."""
    import socket
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            return True
    except Exception:
        return False


def _gost_probe_timeout_s(ws_cfg: dict | None) -> int:
    """Return a conservative gost probe timeout; Webshare SOCKS can be slow."""
    try:
        return max(3, min(int((ws_cfg or {}).get("gost_probe_timeout_s", 8) or 8), 30))
    except (TypeError, ValueError):
        return 8


def _swap_gost_relay(new_ip: str, new_port: int, username: str, password: str,
                       listen_port: int = 18898, upstream_scheme: str = "http",
                       probe_timeout_s: int = 3, gost_binary: str = "") -> None:
    """把监听 listen_port 的 gost 换成新上游。安全匹配进程命令行中的 -L=socks5://:<port> 片段。"""
    import signal
    victims = _gost_pids_for_listen_port(listen_port)
    for pid in victims:
        try:
            os.kill(pid, signal.SIGTERM)
            print(f"[gost] 停止旧 gost PID={pid}")
        except Exception as e:
            print(f"[gost] 杀 PID={pid} 失败: {e}")
    # 等旧端口释放
    deadline = time.time() + 8
    while time.time() < deadline:
        if not _local_tcp_port_open(listen_port):
            break
        time.sleep(0.3)

    command_scheme = _gost_upstream_scheme_for_command(upstream_scheme)
    upstream = f"{command_scheme}://{username}:{password}@{new_ip}:{new_port}"
    cmd = [_resolve_gost_binary(gost_binary), f"-L=socks5://:{listen_port}", f"-F={upstream}"]
    log_path = f"/tmp/gost-{listen_port}.log"
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        p = subprocess.Popen(cmd, stdout=fd, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, start_new_session=True)
    finally:
        os.close(fd)
    time.sleep(0.5)
    if p.poll() is not None:
        raise RuntimeError(f"gost 启动即退出，见 {log_path}")
    # 同步验证上游真能通——避免"代码已轮 IP，gost 还冷启"窗口里调用方
    # 第一个请求踩 SOCKS5 失败被误归到 proxy_dead → 又触发轮换的螺旋。
    settle_deadline = time.time() + 15
    while time.time() < settle_deadline:
        if _probe_gost_upstream(listen_port, timeout_s=probe_timeout_s):
            print(f"[gost] 启动新中继 PID={p.pid}  {upstream}  (探活通过)")
            return
        time.sleep(0.5)
    raise RuntimeError(
        f"gost 启动后 15s 探活仍失败，IP={new_ip}:{new_port}（见 {log_path}）"
    )


def _probe_gost_upstream(listen_port: int, timeout_s: int = 5) -> bool:
    """探活：curl 走 socks5://127.0.0.1:<port> 出公网。200 算活；其它（407、SOCKS5 97 等）算死。"""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", str(timeout_s),
             "-x", f"socks5h://127.0.0.1:{listen_port}",
             "https://api.ipify.org"],
            capture_output=True, text=True, timeout=timeout_s + 2,
        )
        return r.stdout.strip() == "200"
    except Exception:
        return False


def _restart_gost_from_webshare_proxy(
    px: dict,
    card_cfg: dict,
    listen_port: int,
    probe_timeout: int,
    team_client=None,
    label: str = "当前 Webshare 代理",
    probe_after_restart: bool = True,
) -> bool:
    """Restart the local gost relay from already-fetched Webshare proxy metadata."""
    if not isinstance(px, dict) or not px.get("valid"):
        return False
    ws_cfg = (card_cfg or {}).get("webshare") or {}
    upstream_scheme = str(ws_cfg.get("gost_upstream_scheme", "http"))
    try:
        swap_kwargs = {
            "listen_port": listen_port,
            "upstream_scheme": upstream_scheme,
            "probe_timeout_s": probe_timeout,
        }
        # Only pass an override when configured; otherwise _swap_gost_relay resolves PATH/fallbacks itself.
        if ws_cfg.get("gost_binary"):
            swap_kwargs["gost_binary"] = str(ws_cfg.get("gost_binary") or "")
        _swap_gost_relay(px["proxy_address"], int(px["port"]),
                          px["username"], px["password"],
                          **swap_kwargs)
    except Exception as e:
        print(f"[gost] {label}重建失败: {e}")
        return False
    if (not probe_after_restart) or _probe_gost_upstream(listen_port, timeout_s=probe_timeout):
        if team_client and ws_cfg.get("sync_team_proxy", True):
            team_scheme = str(ws_cfg.get("team_proxy_scheme", "socks5"))
            try:
                team_client.update_global_proxy(
                    f"{team_scheme}://{px['username']}:{px['password']}@{px['proxy_address']}:{px['port']}"
                )
            except Exception as e:
                print(f"[gost] team 代理同步失败: {e}")
        return True
    print(f"[gost] {label}重建后探活仍失败")
    return False


def _ensure_gost_alive(card_cfg: dict, team_client=None, current_proxy: dict | None = None) -> bool:
    """启动/循环前调。先检 listen，再做上游探活；优先复用当前代理重建中继。"""
    ws_cfg = (card_cfg or {}).get("webshare") or {}
    if not ws_cfg.get("enabled"):
        return False
    api_key = (ws_cfg.get("api_key") or "").strip()
    listen_port = int(ws_cfg.get("gost_listen_port", 18898))
    probe_timeout = _gost_probe_timeout_s(ws_cfg)
    if not api_key:
        return False
    # 检 listen
    listening = _local_tcp_port_open(listen_port)
    # listen 在 → 还要探上游能否出网
    if listening:
        if _probe_gost_upstream(listen_port, timeout_s=probe_timeout):
            return True
        print(f"[gost] listen :{listen_port} 在但上游探活失败 → 先用当前 Webshare 代理重建中继")
        if _restart_gost_from_webshare_proxy(
            current_proxy or {},
            card_cfg,
            listen_port,
            probe_timeout,
            team_client=team_client,
            label="已知当前 Webshare 代理",
        ):
            return True
        try:
            client = WebshareClient(api_key)
            px = client.get_current_proxy()
            if _restart_gost_from_webshare_proxy(
                px,
                card_cfg,
                listen_port,
                probe_timeout,
                team_client=team_client,
                label="当前 Webshare 代理",
            ):
                return True
            if not px.get("valid"):
                print(f"[gost] 当前 Webshare 代理 valid=false，继续尝试 refresh + swap")
        except Exception as e:
            print(f"[gost] 当前 Webshare 代理重建失败: {e}")
        print(f"[gost] listen :{listen_port} 在但上游仍不可用 → 触发 refresh + swap 自愈")
        try:
            _rotate_webshare_ip(card_cfg, team_client=team_client)
            # rotate 完再探一次
            if _probe_gost_upstream(listen_port, timeout_s=probe_timeout):
                return True
            print(f"[gost] rotate 后探活仍失败")
            return False
        except Exception as e:
            print(f"[gost] 上游死，rotate 自愈也失败: {e}")
            return False
    print(f"[gost] listen :{listen_port} 无监听，自动拉起")
    px = current_proxy if isinstance(current_proxy, dict) and current_proxy.get("valid") else None
    if px is None:
        try:
            client = WebshareClient(api_key)
            px = client.get_current_proxy()
        except Exception as e:
            print(f"[gost] 查询 Webshare 当前 IP 失败: {e}")
            return False
    return _restart_gost_from_webshare_proxy(
        px,
        card_cfg,
        listen_port,
        probe_timeout,
        team_client=team_client,
        label="当前 Webshare 代理",
        probe_after_restart=False,
    )


# Rotate 冷却：模块级时间戳 + 上次结果缓存。任何调用方（auto-loop 分类 /
# pipeline._ensure_gost_alive / 手动 /api/proxy/rotate-ip）共享，避免短时间内
# 重复 refresh 烧 Webshare 配额。冷却内的调用直接返回上次 IP，不查 API。
_LAST_ROTATE_TS: float = 0.0
_LAST_ROTATE_PX: dict | None = None


def _rotate_webshare_ip(card_cfg: dict, team_client=None, prev_ip: str = "",
                          force: bool = False, start_gost: bool = True) -> dict:
    """整合：refresh → 轮询新 IP → 换 gost → 同步 team 全局代理。返回新 proxy dict。

    cooldown 由 cardw.webshare.rotate_cooldown_s 控制（默认 300s）；
    传 force=True 跳过冷却（手动按钮 /api/proxy/rotate-ip 用得着）。"""
    global _LAST_ROTATE_TS, _LAST_ROTATE_PX
    ws_cfg = (card_cfg or {}).get("webshare") or {}
    if not ws_cfg.get("enabled"):
        raise RuntimeError("webshare 未启用")
    api_key = (ws_cfg.get("api_key") or "").strip()
    if not api_key:
        raise RuntimeError("webshare.api_key 为空")
    listen_port = int(ws_cfg.get("gost_listen_port", 18898))
    upstream_scheme = str(ws_cfg.get("gost_upstream_scheme", "http"))
    probe_timeout = _gost_probe_timeout_s(ws_cfg)
    team_scheme = str(ws_cfg.get("team_proxy_scheme", "socks5"))
    sync_team = bool(ws_cfg.get("sync_team_proxy", True))
    poll_wait = int(ws_cfg.get("poll_timeout_s", 120))
    cooldown = int(ws_cfg.get("rotate_cooldown_s", 300))

    if not force and cooldown > 0 and _LAST_ROTATE_PX:
        elapsed = time.time() - _LAST_ROTATE_TS
        if elapsed < cooldown:
            print(
                f"[Webshare] 距上次 rotate {elapsed:.0f}s < 冷却 {cooldown}s，"
                f"跳过新 refresh（沿用 IP={_LAST_ROTATE_PX.get('proxy_address')}）"
            )
            return _LAST_ROTATE_PX

    client = WebshareClient(api_key)
    try:
        quota = client.get_replacement_quota()
        print(f"[Webshare] 替换额度：available={quota['available']}/{quota['total']} used={quota['used']}")
        if quota["available"] <= 0:
            raise WebshareQuotaExhausted(f"quota: {quota}")
        try:
            proxy_count = client.get_proxy_count()
        except Exception as e:
            proxy_count = 0
            print(f"[Webshare] 查询代理池数量异常（继续 refresh）: {e}")
        if proxy_count > 0 and quota["available"] < proxy_count:
            raise WebshareQuotaExhausted(
                f"quota insufficient for full pool refresh: available={quota['available']} proxy_count={proxy_count}"
            )
    except WebshareQuotaExhausted:
        raise
    except Exception as e:
        print(f"[Webshare] 查询额度异常（继续 refresh）: {e}")

    lock_country = str(ws_cfg.get("lock_country", "")).strip().upper()
    if lock_country:
        print(f"[Webshare] refresh pool，锁国家={lock_country}（prev_ip={prev_ip or '?'}）")
    else:
        print(f"[Webshare] refresh pool（prev_ip={prev_ip or '?'}）")
    client.refresh_pool(country=lock_country)
    new_px = client.wait_for_fresh_proxy(prev_ip=prev_ip, max_wait_s=poll_wait)
    new_ip = new_px["proxy_address"]
    new_port = int(new_px["port"])
    user = new_px["username"]
    pw = new_px["password"]
    print(f"[Webshare] 新 IP: {new_ip}:{new_port}  "
          f"{new_px.get('country_code')}/{new_px.get('asn_name')}  valid={new_px.get('valid')}")

    if start_gost:
        swap_kwargs = {
            "listen_port": listen_port,
            "upstream_scheme": upstream_scheme,
            "probe_timeout_s": probe_timeout,
        }
        # Keep the normal call shape stable unless a custom gost path is configured.
        if ws_cfg.get("gost_binary"):
            swap_kwargs["gost_binary"] = str(ws_cfg.get("gost_binary") or "")
        _swap_gost_relay(new_ip, new_port, user, pw,
                          **swap_kwargs)
    else:
        print("[gost] 本次不启动本地中继，调用方将直接使用 Webshare 代理")

    if sync_team and team_client:
        team_url = f"{team_scheme}://{user}:{pw}@{new_ip}:{new_port}"
        try:
            r = team_client.update_global_proxy(team_url)
            print(f"[Team] 全局代理已更新 → {r.get('proxyUrl', team_url)}")
        except Exception as e:
            print(f"[Team] 更新全局代理失败: {e}")

    _LAST_ROTATE_TS = time.time()
    _LAST_ROTATE_PX = new_px
    return new_px


class ProxyPool:
    """代理轮换池（stub）。未来扩展：健康检查、失败标记、LRU 轮换。
    当前行为：有 list 则返回第一个（保持稳定），无 list 返回空字符串（走配置默认代理）。"""

    def __init__(self, proxies=None, rotation="static", state_file=None):
        self.proxies = [p for p in (proxies or []) if p and str(p).strip()]
        self.rotation = rotation  # static / random / lru
        self.state_file = state_file

    def pick(self) -> str:
        if not self.proxies:
            return ""
        if self.rotation == "random":
            return random.choice(self.proxies)
        return self.proxies[0]

    def mark_fail(self, proxy):
        # TODO: 实现失败标记 + 冷却
        pass


def _build_proxy_pool_from_card_cfg(card_cfg) -> "ProxyPool":
    pp = (card_cfg or {}).get("proxies") or {}
    if not pp.get("enabled"):
        return ProxyPool()
    return ProxyPool(proxies=pp.get("list", []), rotation=pp.get("rotation", "static"))


def _rewrite_cardw_with_domain(src_path, domain, proxy_url=""):
    """读 CTF-reg config，把 catch_all_domain 覆盖为 domain，可选覆盖 proxy，写到临时文件返回路径"""
    with open(src_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    mail = data.setdefault("mail", {})
    mail["catch_all_domain"] = domain
    if proxy_url:
        data["proxy"] = proxy_url
    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", prefix="pipeline_cardw_",
        dir=str(PIPELINE_TMP_DIR), delete=False,
    )
    json.dump(data, tmp, ensure_ascii=False, indent=2)
    tmp.close()
    return tmp.name


def _rewrite_card_with_proxy(src_path, proxy_url):
    """读 CTF-pay config，覆盖 proxy 字段，写到临时文件返回路径"""
    with open(src_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    data["proxy"] = proxy_url
    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", prefix="pipeline_pay_px_",
        dir=str(PIPELINE_TMP_DIR), delete=False,
    )
    json.dump(data, tmp, ensure_ascii=False, indent=2)
    tmp.close()
    return tmp.name


def _find_latest_refresh_token_for_email(email, session_id=""):
    try:
        return get_db().latest_refresh_token_for_email(email, session_id)
    except Exception as e:
        print(f"[results] 读 refresh_token 失败: {e}")
    return ""


def _find_latest_refresh_token_for_account(account_or_email, session_id=""):
    account = account_or_email if isinstance(account_or_email, dict) else {}
    identity = _account_identity(account, fallback_email=account_or_email if isinstance(account_or_email, str) else "")
    direct_rt = str(account.get("refresh_token") or "").strip()
    if direct_rt:
        return direct_rt
    email = identity.get("email") or ""
    if email:
        rt = _find_latest_refresh_token_for_email(email, session_id)
        if rt:
            return rt
        try:
            latest = get_db().find_latest_registered_account(email)
            rt = str((latest or {}).get("refresh_token") or "").strip()
            if rt:
                return rt
        except Exception:
            pass
    identifier = identity.get("identifier") or ""
    if identifier and identity.get("identifier_type") == "phone":
        try:
            latest = get_db().find_latest_registered_account_by_identifier(identifier, "phone")
            return str((latest or {}).get("refresh_token") or "").strip()
        except Exception:
            pass
    return ""


def _augment_card_result_last_match(email, session_id, extra_fields):
    """倒序找到首条匹配 email(+session_id) 的支付记录并补字段。"""
    try:
        return get_db().augment_card_result_last_match(email, session_id, extra_fields)
    except Exception as e:
        print(f"[results] 写回字段失败: {e}")
        return False


# ──────────────────────────────────────────────
# 自产自销（self-dealer）相关 helper
# 业务形态：1 个 owner 付费开 Team + N 个 member 被邀请上车 + 全部推 CPA
# 复用现成：register / pay / _exchange_refresh_token_with_session / _cpa_import_after_team
# ──────────────────────────────────────────────

_OAI_CODEX_CLIENT_ID = "YOUR_OPENAI_CODEX_CLIENT_ID"


def _oai_exchange_refresh_to_access_token(refresh_token: str,
                                          client_id: str = _OAI_CODEX_CLIENT_ID) -> dict:
    """refresh_token grant → 完整 token dict (access_token/id_token/refresh_token)。
    走环境 HTTPS_PROXY；若没有，走 urllib 默认（可能直连 auth.openai.com 失败）。"""
    import urllib.request as _urlreq, urllib.parse as _urlparse, urllib.error as _urlerr
    data = _urlparse.urlencode({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "scope": "openid email profile offline_access",
    }).encode()
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or ""
    opener = _urlreq.build_opener(_urlreq.ProxyHandler(
        {"http": proxy, "https": proxy} if proxy else {}
    ))
    req = _urlreq.Request(
        "https://auth.openai.com/oauth/token", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except _urlerr.HTTPError as e:
        body = ""
        try: body = e.read().decode()[:300]
        except Exception: pass
        raise RuntimeError(f"refresh_token 交换失败 http={e.code} body={body}") from e


def _is_refresh_token_usable(refresh_token: str, client_id: str = _OAI_CODEX_CLIENT_ID) -> bool:
    """Probe whether a stored refresh_token still exchanges into a live access_token."""
    rt = str(refresh_token or "").strip()
    if not rt:
        return False
    try:
        body = _oai_exchange_refresh_to_access_token(rt, client_id=client_id)
    except Exception:
        return False
    return bool(str((body or {}).get("access_token") or "").strip())


def _oai_team_id_from_access_token(access_token: str) -> str:
    """解 access_token JWT → chatgpt_account_id（= workspace id）。"""
    import base64 as _b64
    parts = access_token.split(".")
    if len(parts) < 2:
        return ""
    p = parts[1]
    p += "=" * (-len(p) % 4)
    payload = json.loads(_b64.urlsafe_b64decode(p).decode())
    return (payload.get("https://api.openai.com/auth") or {}).get("chatgpt_account_id", "") or ""


def _oai_send_team_invite(owner_at: str, team_id: str, member_email: str,
                          owner_device_id: str = "", proxy_url: str = "") -> dict:
    """Owner 向 member_email 发送团队邀请。
    调 POST https://chatgpt.com/backend-api/accounts/{team_id}/invites，body 沿用 gpt-team 的写法。
    Returns: {"status": int, "body": str, "invite_id": str or ""}"""
    import curl_cffi.requests as cr
    s = cr.Session(impersonate="chrome136")
    if proxy_url:
        pu = proxy_url.replace("socks5://", "socks5h://")
        s.proxies = {"http": pu, "https": pu}
    r = s.post(
        f"https://chatgpt.com/backend-api/accounts/{team_id}/invites",
        headers={
            "authorization": f"Bearer {owner_at}",
            "chatgpt-account-id": team_id,
            "content-type": "application/json",
            "accept": "*/*",
            "origin": "https://chatgpt.com",
            "referer": "https://chatgpt.com/admin",
            "oai-device-id": owner_device_id or "",
        },
        json={
            "email_addresses": [member_email],
            "role": "standard-user",
            "seat_type": "default",
            "resend_emails": True,
        }, timeout=30,
    )
    invite_id = ""
    try:
        j = r.json()
        invs = j.get("account_invites") or []
        if invs and isinstance(invs[0], dict):
            invite_id = invs[0].get("id", "") or ""
    except Exception:
        pass
    return {"status": r.status_code, "body": r.text, "invite_id": invite_id}


def _oai_accept_team_invite(member_at: str, team_id: str,
                            member_device_id: str = "", proxy_url: str = "") -> dict:
    """Member 接受邀请：POST https://chatgpt.com/backend-api/accounts/{team_id}/invites/accept。
    该 endpoint 是从 chatgpt 前端 JS (auth.login/_accept_account_id cookie handler) 逆出来的。"""
    import curl_cffi.requests as cr
    s = cr.Session(impersonate="chrome136")
    if proxy_url:
        pu = proxy_url.replace("socks5://", "socks5h://")
        s.proxies = {"http": pu, "https": pu}
    r = s.post(
        f"https://chatgpt.com/backend-api/accounts/{team_id}/invites/accept",
        headers={
            "authorization": f"Bearer {member_at}",
            "content-type": "application/json",
            "accept": "*/*",
            "origin": "https://chatgpt.com",
            "referer": "https://chatgpt.com/",
            "oai-device-id": member_device_id or "",
        }, data="", timeout=30,
    )
    return {"status": r.status_code, "body": r.text}


def _find_team_id_from_results(email: str) -> str:
    """倒序扫支付记录，找 chatgpt_email=email 的 team_account_id。"""
    try:
        return get_db().find_team_id_from_results(email)
    except Exception as e:
        print(f"[self-dealer] 读 team_id 失败: {e}")
    return ""


def _cpa_import_after_team(
    email: str,
    sid: str,
    cpa_cfg: dict,
    *,
    refresh_token: str = "",
    is_free: bool = False,
    account: dict | None = None,
) -> str:
    """支付成功后把账号导入 CPA (CLIProxyAPI)。best-effort，异常不抛。

    Args:
        refresh_token: 显式传入的 rt（free_only 路径用）；不传时从
            SQLite 支付记录按 email/sid 查（pay 流程默认行为）。
        is_free: True → CPA 推送 plan_tag 改用 cpa_cfg.free_plan_tag
            （免费账号档位）；False → 用 plan_tag（team / 付费档位）。

    Returns: ok / skipped / no_rt / fail_refresh / fail_upload
    """
    import urllib.request, urllib.parse, urllib.error, base64, hashlib
    if not cpa_cfg or not cpa_cfg.get("enabled"):
        return "skipped"
    base_url = (cpa_cfg.get("base_url") or "").rstrip("/")
    admin_key = (cpa_cfg.get("admin_key") or "").strip()
    reg_acc = account if isinstance(account, dict) and account else _find_latest_registered_account_for_identifier(email)
    identity = _account_identity(reg_acc, fallback_email=email)
    cpa_email = identity.get("email") or _norm_email(email)
    display_id = identity.get("display") or cpa_email
    if not base_url or not admin_key or not cpa_email:
        return "skipped"

    def _attach_identity_metadata(body: dict) -> dict:
        if identity.get("identifier_type") == "phone":
            body.update({
                "account_identifier_type": "phone",
                "account_identifier": identity.get("identifier", ""),
                "phone_number": identity.get("phone_number", ""),
                "phone_activation_id": identity.get("phone_activation_id", ""),
                "phone_country_id": identity.get("phone_country_id", ""),
                "phone_country_label": identity.get("phone_country_label", ""),
                "bound_email": cpa_email,
            })
        return body

    def _cpa_file_name(plan_tag_value: str) -> str:
        label = _cpa_name_account_label(identity)
        hash_source = identity.get("identifier") or cpa_email
        tag = hashlib.md5(hash_source.encode()).hexdigest()[:8]
        return f"codex-{tag}-{label}-{plan_tag_value}.json"

    rt = (refresh_token or "").strip() or _find_latest_refresh_token_for_account(reg_acc or cpa_email, sid)
    if not rt:
        # 真实支付后，refresh_token 可能因为 add-phone / rate-limit / 401 等原因
        # 无法及时拿到；此时至少保留已注册账号里的 access_token 做“裸导入”
        #，让 CPA 端先落库，后续再补 RT。
        at = (reg_acc.get("access_token") or "").strip()
        id_tok = (reg_acc.get("id_token") or "").strip() or at
        if not at:
            print(f"[CPA] {display_id} 无 refresh_token 且无 access_token，跳过")
            return "no_rt"
        account_id = _oai_team_id_from_access_token(at)
        expired_iso = ""
        try:
            p = at.split(".")[1]
            p += "=" * (4 - len(p) % 4)
            payload = json.loads(base64.urlsafe_b64decode(p).decode())
            if payload.get("exp"):
                expired_iso = datetime.fromtimestamp(payload["exp"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            pass
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        body = _attach_identity_metadata({
            "id_token": id_tok,
            "access_token": at,
            "refresh_token": rt,
            "account_id": account_id,
            "email": cpa_email,
            "last_refresh": now_iso,
            "expired": expired_iso,
            "type": "codex",
        })
        print(f"[CPA] {display_id} 无 refresh_token，回退使用现有 access_token 裸导入")
        plan_tag = (cpa_cfg.get("plan_tag") or "team").strip() or "team"
        if is_free:
            plan_tag = (cpa_cfg.get("free_plan_tag") or "free").strip() or "free"
        name = _cpa_file_name(plan_tag)
        try:
            try:
                import curl_cffi.requests as cr
                sess = cr.Session(impersonate="chrome136")
                sess.proxies = {}
                sess.trust_env = False
                r = sess.post(
                    f"{base_url}/v0/management/auth-files",
                    params={"name": name},
                    json=body,
                    headers={"Authorization": f"Bearer {admin_key}",
                             "Content-Type": "application/json"},
                    timeout=int(cpa_cfg.get("timeout_s", 20)),
                )
                if r.status_code >= 400:
                    raise RuntimeError(f"http={r.status_code} body={r.text[:200]}")
                print(f"[CPA] ✓ {display_id} 已导入 → {base_url}  account_id={account_id[:8] or '?'}")
                return "ok"
            except ImportError:
                pass
            req = urllib.request.Request(
                f"{base_url}/v0/management/auth-files?name={urllib.parse.quote(name)}",
                data=json.dumps(body).encode(),
                headers={"Authorization": f"Bearer {admin_key}",
                         "Content-Type": "application/json",
                         "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0 Safari/537.36"},
                method="POST",
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 不走本地 proxy
            with opener.open(req, timeout=int(cpa_cfg.get("timeout_s", 20))) as r:
                resp = r.read().decode()
            print(f"[CPA] ✓ {display_id} 已导入 → {base_url}  account_id={account_id[:8] or '?'}")
            return "ok"
        except urllib.error.HTTPError as e:
            try: eb = e.read().decode()[:200]
            except Exception: eb = ""
            print(f"[CPA] ✗ {display_id} 上传失败 http={e.code} {eb}")
            return "fail_upload"
        except Exception as e:
            print(f"[CPA] ✗ {display_id} 上传异常: {e}")
            return "fail_upload"

    # 刷一次 refresh_token → 拿绑了 team 的 access_token + id_token
    client_id = cpa_cfg.get("oauth_client_id") or "app_EMoamEEZ73f0CkXaXp7hrann"
    at, id_tok, account_id = "", "", ""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 不走本地 proxy
    try:
        data = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": client_id,
            "scope": "openid email profile offline_access",
        }).encode()
        req = urllib.request.Request(
            "https://auth.openai.com/oauth/token", data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Accept": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=20) as r:
            tok = json.loads(r.read().decode())
        at = tok.get("access_token", "") or ""
        id_tok = tok.get("id_token", "") or at
        rt = tok.get("refresh_token", rt) or rt
        if at:
            try:
                p = at.split(".")[1]
                p += "=" * (4 - len(p) % 4)
                payload = json.loads(base64.urlsafe_b64decode(p).decode())
                account_id = (payload.get("https://api.openai.com/auth") or {}).get("chatgpt_account_id", "") or ""
            except Exception:
                pass
    except Exception as e:
        print(f"[CPA] {display_id} refresh_token 交换失败（仍尝试裸导入）: {e}")

    # 构造 codex 文件
    expired_iso = ""
    if at:
        try:
            p = at.split(".")[1]
            p += "=" * (4 - len(p) % 4)
            payload = json.loads(base64.urlsafe_b64decode(p).decode())
            if payload.get("exp"):
                expired_iso = datetime.fromtimestamp(payload["exp"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            pass
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = _attach_identity_metadata({
        "id_token": id_tok, "access_token": at, "refresh_token": rt,
        "account_id": account_id, "email": cpa_email,
        "last_refresh": now_iso, "expired": expired_iso, "type": "codex",
    })
    plan_tag = (cpa_cfg.get("plan_tag") or "team").strip() or "team"
    if is_free:
        plan_tag = (cpa_cfg.get("free_plan_tag") or "free").strip() or "free"
    name = _cpa_file_name(plan_tag)
    try:
        # 走 curl_cffi（chrome TLS+UA 指纹）规避 CF WAF；不可用则降级 urllib
        try:
            import curl_cffi.requests as cr
            sess = cr.Session(impersonate="chrome136")
            sess.proxies = {}
            sess.trust_env = False
            r = sess.post(
                f"{base_url}/v0/management/auth-files",
                params={"name": name},
                json=body,
                headers={"Authorization": f"Bearer {admin_key}",
                         "Content-Type": "application/json"},
                timeout=int(cpa_cfg.get("timeout_s", 20)),
            )
            if r.status_code >= 400:
                raise RuntimeError(f"http={r.status_code} body={r.text[:200]}")
            print(f"[CPA] ✓ {display_id} 已导入 → {base_url}  account_id={account_id[:8] or '?'}")
            return "ok"
        except ImportError:
            pass
        req = urllib.request.Request(
            f"{base_url}/v0/management/auth-files?name={urllib.parse.quote(name)}",
            data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {admin_key}",
                     "Content-Type": "application/json",
                     "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0 Safari/537.36"},
            method="POST",
        )
        with opener.open(req, timeout=int(cpa_cfg.get("timeout_s", 20))) as r:
            resp = r.read().decode()
        print(f"[CPA] ✓ {display_id} 已导入 → {base_url}  account_id={account_id[:8] or '?'}")
        return "ok"
    except urllib.error.HTTPError as e:
        try: eb = e.read().decode()[:200]
        except Exception: eb = ""
        print(f"[CPA] ✗ {display_id} 上传失败 http={e.code} {eb}")
        return "fail_upload"
    except Exception as e:
        print(f"[CPA] ✗ {display_id} 上传异常: {e}")
        return "fail_upload"


def _team_probe_after_payment(pay_record, team_client, pool, domain):
    """支付成功后：读 RT → 导入 team → 写回 probe 结果 → 更新域状态。
    返回 probe 返回的 status 字符串（ok/no_permission/failed/error/none）。"""
    if not team_client:
        return "none"
    email = ""
    sid = ""
    raw = pay_record.get("raw") or {}
    if isinstance(raw, dict):
        ru = raw.get("return_url", "") or ""
        sid = raw.get("session_id", "") or ""
        if "chatgpt_email" in raw:
            email = raw.get("chatgpt_email", "")
    email = email or pay_record.get("email", "") or ""
    if not email:
        print("[Team] 无 email，跳过 probe")
        return "none"
    rt = _find_latest_refresh_token_for_email(email, sid)
    if not rt:
        print(f"[Team] {email} 无 refresh_token，跳过 probe")
        return "none"
    print(f"[Team] 导入 {email} 到 gpt-team 并探测邀请权限 ...")
    probe = team_client.import_probe(rt)
    st = probe.get("status", "unknown")
    if st == "ok":
        print(f"[Team] ✅ {email} invite=ok  accountId={probe.get('account_id')}")
    elif st == "no_permission":
        print(f"[Team] ⚠️  {email} invite=NO_PERMISSION  域 {domain} 将冷却")
    elif st == "failed":
        print(f"[Team] ❌ {email} 导入失败: {probe.get('error')}")
    else:
        print(f"[Team] ❓ {email} status={st}  err={probe.get('error','')[:200]}")
    # 更新支付结果记录
    _augment_card_result_last_match(email, sid, {
        "invite_permission": st,
        "team_gpt_account_pk": probe.get("account_id"),
        "email_domain": domain,
    })
    # 更新域池
    if pool and domain:
        pool.mark_result(domain, st if st in ("ok", "no_permission") else "unknown")
    return st


# ──────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────

def self_dealer(card_config_path, cardw_config_path=None, use_paypal=False,
                members_count=4, timeout_reg=300, timeout_pay=600,
                invite_accept_gap_s=3,
                resume_owner_email: str = ""):
    """自产自销（state machine 2nd form）：
      Step 1 (1 次)：注册 - 支付 - 推送 team+cpa    →  现成 pipeline()
      Step 2 (N 次)：注册 - 邀请上车 - 推送 cpa     →  register() + invite/accept + relogin + cpa_push
    注册 & 推送流程一字不改，只是 member 循环里在 register() 前照 pipeline() 的做法
    重新 pick 代理 + pick 域 + rewrite 临时 cardw，保证每次注册用新代理/域。
    """
    card_config_path = str(Path(card_config_path).resolve())
    card_cfg = _read_card_cfg(card_config_path)
    cardw_path = _load_cardw_path_from_card_cfg(card_cfg, cardw_config_path)
    cpa_cfg = (card_cfg or {}).get("cpa") or {}
    if not cpa_cfg.get("enabled"):
        print("[self-dealer] 警告：CPA 未启用，CPA 推送将跳过")

    if resume_owner_email:
        print("=" * 72)
        print(f"[self-dealer] 跳过 Step 1：复用已存在的 owner = {resume_owner_email}")
        print("=" * 72)
        owner_email = resume_owner_email
    else:
        print("=" * 72)
        print(f"[self-dealer] Step 1/2：Owner 注册 + 支付 + 推送 team+CPA（复用 pipeline()）")
        print("=" * 72)
        owner_record = pipeline(
            card_config_path, cardw_config_path=cardw_path,
            use_paypal=use_paypal, timeout_reg=timeout_reg, timeout_pay=timeout_pay,
        )
        owner_email = (owner_record.get("payment") or {}).get("email") \
            or (owner_record.get("registration") or {}).get("email") or ""
        if (owner_record.get("payment") or {}).get("status") != "succeeded":
            raise RuntimeError("[self-dealer] Owner 支付未成功，无法继续邀请")
        if not owner_email:
            raise RuntimeError("[self-dealer] 取不到 owner email")

    team_id = _find_team_id_from_results(owner_email)
    owner_rt = _find_latest_refresh_token_for_email(owner_email)
    if not (team_id and owner_rt):
        raise RuntimeError(f"[self-dealer] 从支付数据库读 owner 数据失败 team_id={bool(team_id)} rt={bool(owner_rt)}")
    print(f"\n[self-dealer] ✓ Owner 就绪：{owner_email}  team_id={team_id}  rt_len={len(owner_rt)}")

    tok = _oai_exchange_refresh_to_access_token(owner_rt)
    owner_at = tok.get("access_token", "") or ""
    if not owner_at:
        raise RuntimeError("[self-dealer] owner access_token 交换失败")
    mint_team_id = _oai_team_id_from_access_token(owner_at)
    if mint_team_id and mint_team_id != team_id:
        print(f"[self-dealer] ⚠ owner access_token 默认 workspace={mint_team_id} 与 pay-team={team_id} 不一致，仍按 pay-team 邀请")

    reg_cfg = {}
    try:
        reg_cfg = json.loads(Path(cardw_path).read_text(encoding="utf-8"))
    except Exception:
        pass
    mail_cfg = reg_cfg.get("mail", {}) or {}
    # invite/accept/relogin 统一用 card_cfg.proxies.list[0]（本地 gost 中继，
    # 与 pipeline() 给注册 rewrite 的是同一条）。cardw.proxy 原值凭证可能失效。
    api_proxies = (card_cfg or {}).get("proxies", {}).get("list") or []
    proxy_url = (api_proxies[0] if api_proxies else "") or reg_cfg.get("proxy", "") or ""
    print(f"[self-dealer] invite/accept/relogin 代理: {proxy_url}")

    # member 注册前的 pool 准备——完全照搬 pipeline() 的做法，不动任何流程，
    # 只是把 pipeline() 里的 pool/proxy_pool/pick+rewrite 逻辑抽到 member 循环里
    ts_cfg = card_cfg.get("team_system") or {}
    cd_h = int(ts_cfg.get("domain_cooldown_hours", 24))
    try:
        domain_pool = _build_domain_pool_from_cardw(cardw_path, cd_h)
    except Exception as e:
        print(f"[self-dealer] 构建 domain_pool 异常: {e}")
        domain_pool = None
    try:
        proxy_pool = _build_proxy_pool_from_card_cfg(card_cfg)
    except Exception as e:
        print(f"[self-dealer] 构建 proxy_pool 异常: {e}")
        proxy_pool = None

    sys.path.insert(0, str(CARD_DIR))
    import card as card_mod  # noqa: E402

    members_report = []
    print("\n" + "=" * 72)
    print(f"[self-dealer] Step 2/2：循环 {members_count} 次（注册 - 邀请上车 - 推送 CPA）")
    print("=" * 72)

    for i in range(1, members_count + 1):
        print(f"\n--- [self-dealer] Member {i}/{members_count} ---")
        entry = {"index": i, "email": "", "status": "pending"}
        try:
            # 与 pipeline() 一致：每次挑代理 + 挑域 + rewrite 临时 cardw
            picked_proxy = proxy_pool.pick() if proxy_pool and proxy_pool.proxies else ""
            if picked_proxy:
                print(f"[self-dealer] ProxyPool 本次代理: {picked_proxy}")
            picked_domain = ""
            if domain_pool and (domain_pool.domains or domain_pool.provisioner):
                try:
                    picked_domain = domain_pool.pick() or ""
                    if picked_domain:
                        domain_pool.mark_used(picked_domain)
                        print(f"[self-dealer] DomainPool 本次使用域: {picked_domain}")
                except Exception as e:
                    print(f"[self-dealer] 挑域异常: {e}")

            effective_cardw = cardw_path
            temp_cardw = None
            if picked_domain or picked_proxy:
                try:
                    temp_cardw = _rewrite_cardw_with_domain(cardw_path, picked_domain, picked_proxy)
                    effective_cardw = temp_cardw
                except Exception as e:
                    print(f"[self-dealer] rewrite cardw 异常: {e}; 沿用原 cardw")

            try:
                reg = register(effective_cardw, timeout=timeout_reg)
            except Exception as e:
                print(f"[self-dealer] ✗ member {i} 注册失败: {e}")
                entry["status"] = f"register_error: {str(e)[:120]}"
                continue
            finally:
                if temp_cardw and os.path.exists(temp_cardw):
                    try: os.unlink(temp_cardw)
                    except Exception: pass

            mem_email = reg.get("email") or ""
            mem_at = reg.get("access_token") or ""
            mem_did = reg.get("device_id") or ""
            mem_pwd = reg.get("password") or ""
            entry["email"] = mem_email
            if not (mem_email and mem_at and mem_pwd):
                print(f"[self-dealer] ✗ member {i} 注册结果字段缺失")
                entry["status"] = "register_incomplete"
                continue

            # 邀请
            inv = _oai_send_team_invite(owner_at, team_id, mem_email, proxy_url=proxy_url)
            print(f"[self-dealer] invite status={inv['status']}  invite_id={inv['invite_id'][:20] if inv['invite_id'] else '-'}")
            if inv["status"] not in (200, 201):
                entry["status"] = f"invite_failed http={inv['status']} body={inv['body'][:120]}"
                continue

            time.sleep(max(0, invite_accept_gap_s))

            # 接受
            acc = _oai_accept_team_invite(mem_at, team_id, mem_did, proxy_url=proxy_url)
            print(f"[self-dealer] accept status={acc['status']}  body={acc['body'][:100]}")
            if acc["status"] not in (200, 201):
                entry["status"] = f"accept_failed http={acc['status']} body={acc['body'][:120]}"
                continue

            # 重登拿 refresh_token（Camoufox）
            try:
                rt = card_mod._exchange_refresh_token_with_session(
                    email=mem_email, password=mem_pwd, mail_cfg=mail_cfg, proxy_url=proxy_url,
                )
            except Exception as e:
                print(f"[self-dealer] ✗ {mem_email} 重登异常: {e}")
                entry["status"] = f"relogin_error: {str(e)[:120]}"
                continue
            if not rt:
                entry["status"] = "no_rt"
                continue

            # 追加一条支付成功记录，让 _cpa_import_after_team 能读到
            sid = f"self-dealer-m{i}-{mem_email.split('@')[0][:20]}"
            res_entry = {
                "ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "status": "succeeded",
                "chatgpt_email": mem_email,
                "session_id": sid,
                "channel": "self_dealer_member",
                "refresh_token": rt,
                "team_account_id": team_id,
            }
            try:
                get_db().add_card_result(res_entry)
            except Exception as e:
                print(f"[self-dealer] 写支付记录失败: {e}")

            # CPA 推送
            try:
                status = _cpa_import_after_team(mem_email, sid, cpa_cfg)
            except Exception as e:
                status = f"cpa_error: {str(e)[:100]}"
            entry["status"] = status
        except Exception as e:
            import traceback
            print(f"[self-dealer] ✗ member {i} 未捕获异常: {e}")
            traceback.print_exc()
            if not entry.get("status") or entry["status"] == "pending":
                entry["status"] = f"unhandled: {str(e)[:120]}"
        members_report.append(entry)

    # 汇总
    print("\n" + "=" * 72)
    print("[self-dealer] 汇总")
    print("=" * 72)
    print(f"  Owner:   {owner_email}")
    print(f"  Team ID: {team_id}")
    print(f"  Members ({members_count}):")
    ok_cnt = 0
    for e in members_report:
        marker = "✓" if e["status"] == "ok" else "✗"
        if e["status"] == "ok":
            ok_cnt += 1
        print(f"    {marker} [{e['index']}] {e['email']:55s} → {e['status']}")
    print(f"\n  成功推 CPA 的 member: {ok_cnt}/{members_count}  （owner 单独计）")
    return {"owner": owner_email, "team_id": team_id, "members": members_report}


def free_register_loop(card_config_path, cardw_config_path=None, count: int = 0):
    """free_only mode：注册免费 ChatGPT 号 + 单独跑 OAuth 拿 rt + 推 CPA(free)。

    跟 daemon/self_dealer 不同：不进入支付步骤。

    count = 0 表示无限（直到 SIGTERM）；> 0 跑 count 次后退出。
    """
    import hashlib

    card_cfg = _read_card_cfg(card_config_path)
    cardw_path = _load_cardw_path_from_card_cfg(card_cfg, cardw_config_path)
    cpa_cfg = (card_cfg or {}).get("cpa") or {}
    mail_cfg = card_cfg.get("mail") or {}
    proxy_url = card_cfg.get("proxy", "")

    # 启 gost（如果配了 webshare）
    _ensure_gost_alive(card_cfg)

    # OAuth Codex client_id：card.py:_exchange_refresh_token_with_session 读
    # OAUTH_CODEX_CLIENT_ID env var；从 cpa.oauth_client_id 推过去（subprocess
    # 调用 card 模块时该 env 必须已设，否则 OpenAI 返 AuthApiFailure）。
    _client_id = (cpa_cfg.get("oauth_client_id") or "").strip()
    if _client_id and not os.environ.get("OAUTH_CODEX_CLIENT_ID"):
        os.environ["OAUTH_CODEX_CLIENT_ID"] = _client_id
        print(f"[free] 自动设 OAUTH_CODEX_CLIENT_ID = {_client_id}")
    metadata_oauth_client_id = _codex_oauth_client_id_for_refresh_exchange(card_cfg)

    # 域池
    pool = _build_domain_pool_from_cardw(cardw_path)

    print(
        f"[free-register] start count={count or '∞'} "
        f"cpa.enabled={cpa_cfg.get('enabled')} "
        f"proxy={proxy_url or '<none>'}"
    )

    succeeded = failed = 0
    iteration = 0
    while True:
        iteration += 1
        if count > 0 and iteration > count:
            break

        print(f"\n=== [free-register] {iteration}/{count or '∞'} ===")

        picked_domain = pool.pick() if pool and (pool.domains or pool.provisioner) else ""
        temp_cardw = None
        effective_cardw = cardw_path
        if picked_domain:
            temp_cardw = _rewrite_cardw_with_domain(cardw_path, picked_domain, "")
            effective_cardw = temp_cardw
            pool.mark_used(picked_domain)
            print(f"[free-register] 用域: {picked_domain}")

        try:
            try:
                reg = register(effective_cardw)
            except RegistrationError as e:
                if _is_usms8_prefix_exhausted_text(str(e)) or _is_manual_phone_otp_exhausted_text(str(e)):
                    reason = (
                        "manual_phone_otp_exhausted"
                        if _is_manual_phone_otp_exhausted_text(str(e))
                        else "usms8_prefix_exhausted"
                    )
                    print(f"[free-register] 手机接码资源已无可用 ({reason})，注册子进程触发熔断，停止所有任务")
                    raise FatalTaskStop(reason) from e
                print(f"[free-register] {iteration} 注册失败: {e}")
                failed += 1
                time.sleep(5)
                continue

            email = reg.get("email", "")
            password = reg.get("password") or _password_from_email(email)
            sid = reg.get("device_id", "") or hashlib.md5(email.encode()).hexdigest()[:16]

            tried_icloud_emails: set[str] = set()
            while True:
                email = str(reg.get("bound_email") or reg.get("email") or "").strip().lower()
                if not email:
                    email = str(reg.get("email") or "").strip().lower()
                tried_icloud_emails.add(email)
                rt = str(reg.get("refresh_token") or "").strip()
                fail = ""
                if rt:
                    # Protocol registration may already complete Codex OAuth.
                    # Reuse it so free-register does not spend a second email/SMS OTP.
                    print(f"[free] [{iteration}] register {email} 已带 refresh_token，跳过重复补 RT")
                else:
                    # ChatGPT registration is already persisted by register();
                    # wait briefly before starting the independent Codex RT pass.
                    print(f"[free] [{iteration}] ChatGPT 注册已入库，2s 后单独补 refresh_token")
                    time.sleep(2)
                    rt, fail = _exchange_rt_with_classification(email, password, mail_cfg, proxy_url, account=reg)
                if rt:
                    break
                identity = _account_identity(reg, fallback_email=email)
                if (
                    fail == "icloud_email_registered"
                    and _icloud_email_source_enabled()
                    and identity.get("identifier_type") == "phone"
                ):
                    _mark_icloud_registered_email_for_rt(email)
                    next_email = _checkout_next_icloud_email_for_rt()
                    if not next_email or next_email in tried_icloud_emails:
                        raise RuntimeError("iCloud 邮箱池已从头到尾尝试完，未找到可用于绑定的邮箱")
                    print(f"[free] [{iteration}] iCloud 邮箱已注册，切换下一封继续获取 refresh_token")
                    reg = _replace_registered_account_email_for_rt(reg, next_email)
                    email = next_email
                    password = reg.get("password") or password or _password_from_email(email)
                    continue
                break

            if rt:
                print(f"[free] [{iteration}] register {email} → succeeded rt_len={len(rt)}")
                row_id = _store_refresh_token_for_account(reg, email, rt)
                if row_id:
                    account_id, latest_rt, row_id = _persist_rt_account_metadata(
                        reg,
                        row_id,
                        rt,
                        metadata_oauth_client_id,
                    )
                    if latest_rt and latest_rt != rt:
                        rt = latest_rt
                        reg = dict(reg)
                        reg["refresh_token"] = rt
                    if account_id:
                        # Keep the in-memory account aligned for any immediate CPA import/logging.
                        reg = dict(reg)
                        reg["workspace_id"] = account_id
                    print(f"[free] [{iteration}] refresh_token 已写入账号池 id={row_id}")
                _set_account_oauth_status(email, "succeeded")
                if cpa_cfg.get("enabled"):
                    cpa_st = _cpa_import_after_team(
                        email, sid, cpa_cfg, refresh_token=rt, is_free=True, account=reg,
                    )
                    print(f"[free] [{iteration}] cpa({email}) → {cpa_st}")
                succeeded += 1
            else:
                if fail == "account_dead":
                    _set_account_oauth_status(email, "dead", fail)
                    print(f"[free] [{iteration}] register {email} → dead ({fail})")
                else:
                    _set_account_oauth_status(email, "transient_failed", fail)
                    print(f"[free] [{iteration}] register {email} → transient_failed ({fail})")
                failed += 1
                if _is_fatal_phone_capacity_reason(fail):
                    print(f"[free-register] 手机接码资源已无可用 ({fail})，停止剩余任务")
                    break
        finally:
            if temp_cardw and os.path.exists(temp_cardw):
                try:
                    os.unlink(temp_cardw)
                except Exception:
                    pass

        time.sleep(5)

    print(f"\n[free-register] 完成 succeeded={succeeded} failed={failed}")


def free_backfill_rt_loop(card_config_path, cardw_config_path=None):
    """free_only mode：读数据库里的注册账号给老号补 rt + 推 CPA(free)。

    跳过：已有 refresh_token / oauth_status==succeeded / oauth_status==dead /
    transient_failed 在 6h cooldown 内的账号。
    """
    import hashlib

    card_cfg = _read_card_cfg(card_config_path)
    cpa_cfg = (card_cfg or {}).get("cpa") or {}
    mail_cfg = card_cfg.get("mail") or {}
    proxy_url = card_cfg.get("proxy", "")

    _ensure_gost_alive(card_cfg)

    # OAuth Codex client_id（同 free_register_loop，避免 AuthApiFailure）
    _client_id = (cpa_cfg.get("oauth_client_id") or "").strip()
    if _client_id and not os.environ.get("OAUTH_CODEX_CLIENT_ID"):
        os.environ["OAUTH_CODEX_CLIENT_ID"] = _client_id
        print(f"[free] 自动设 OAUTH_CODEX_CLIENT_ID = {_client_id}")
    metadata_oauth_client_id = _codex_oauth_client_id_for_refresh_exchange(card_cfg)

    accounts = _load_registered_accounts()
    if not accounts:
        print("[free-backfill] 数据库注册账号为空，无可处理账号")
        return

    todo = []
    skip_has_rt = skip_succeeded = skip_dead = skip_cooldown = 0
    seen_emails = set()
    for acc in accounts:
        email = (acc.get("email") or "").strip()
        if not email or email.lower() in seen_emails:
            continue
        seen_emails.add(email.lower())
        if acc.get("refresh_token"):
            skip_has_rt += 1
            continue
        s = _get_account_oauth_status(email)
        if s:
            status = s.get("status", "")
            if status == "succeeded":
                skip_succeeded += 1
                continue
            if status == "dead":
                skip_dead += 1
                continue
            if status == "transient_failed" and _should_skip_oauth_account(email):
                skip_cooldown += 1
                continue
        todo.append(acc)

    print(
        f"[free-backfill] 共 {len(accounts)} 账号, todo={len(todo)} "
        f"(skip: has_rt={skip_has_rt} succeeded={skip_succeeded} "
        f"dead={skip_dead} cooldown={skip_cooldown})"
    )

    if not todo:
        return

    succeeded = failed = 0
    for i, acc in enumerate(todo, 1):
        email = acc.get("email", "")
        password = acc.get("password") or _password_from_email(email)
        sid = acc.get("device_id", "") or hashlib.md5(email.encode()).hexdigest()[:16]
        acc_identity = _account_identity(acc, fallback_email=email)

        print(f"\n=== [free-backfill] [{i}/{len(todo)}] {acc_identity.get('display') or email} ===")

        rt, fail = _exchange_rt_with_classification(email, password, mail_cfg, proxy_url, account=acc)

        if rt:
            print(f"[free] [{i}/{len(todo)}] backfill {email} → succeeded rt_len={len(rt)}")
            row_id = _store_refresh_token_for_account(acc, email, rt)
            if row_id:
                account_id, latest_rt, row_id = _persist_rt_account_metadata(
                    acc,
                    row_id,
                    rt,
                    metadata_oauth_client_id,
                )
                if latest_rt and latest_rt != rt:
                    rt = latest_rt
                    acc = dict(acc)
                    acc["refresh_token"] = rt
                if account_id:
                    # Keep the in-memory account aligned for the immediate CPA import.
                    acc = dict(acc)
                    acc["workspace_id"] = account_id
                print(f"[free] [{i}/{len(todo)}] refresh_token 已写入账号池 id={row_id}")
            _set_account_oauth_status(email, "succeeded")
            if cpa_cfg.get("enabled"):
                cpa_st = _cpa_import_after_team(
                    email, sid, cpa_cfg, refresh_token=rt, is_free=True, account=acc,
                )
                print(f"[free] [{i}/{len(todo)}] cpa({email}) → {cpa_st}")
            succeeded += 1
        else:
            if fail == "account_dead":
                _set_account_oauth_status(email, "dead", fail)
                print(f"[free] [{i}/{len(todo)}] backfill {email} → dead ({fail})")
            else:
                _set_account_oauth_status(email, "transient_failed", fail)
                print(f"[free] [{i}/{len(todo)}] backfill {email} → transient_failed ({fail})")
            failed += 1

        time.sleep(3)

    print(f"\n[free-backfill] 完成 succeeded={succeeded} failed={failed}")


def main():
    parser = argparse.ArgumentParser(
        description="Pipeline: ChatGPT 注册 → Stripe/PayPal 支付",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python pipeline.py --config CTF-pay/config.paypal.json --paypal
  python pipeline.py --register-only --cardw-config CTF-reg/config.paypal-proxy.json
  python pipeline.py --pay-only --config CTF-pay/config.paypal.json --paypal
  python pipeline.py --config CTF-pay/config.paypal.json --paypal --batch 5
  python pipeline.py --config CTF-pay/config.paypal.json --paypal-link-only
  python pipeline.py --config CTF-pay/config.paypal-ip2.json --paypal --self-dealer 4
        """,
    )
    parser.add_argument("--config", default="CTF-pay/config.paypal.json",
                        help="card.py 支付配置文件")
    parser.add_argument("--cardw-config", default=None,
                        help="CTF-reg 注册配置文件 (默认从 --config 中读取)")
    parser.add_argument("--paypal", action="store_true",
                        help="使用 PayPal 支付")
    parser.add_argument("--paypal-link-only", action="store_true",
                        help="双备份第一阶段：纯协议邮箱注册后只生成 hosted checkout 长链接")
    parser.add_argument("--paypal-open-link", action="store_true",
                        help="双备份第二阶段：生成长链接后切美国节点并用配置的浏览器打开；可配合 --pay-only --target-emails")
    parser.add_argument("--gopay", action="store_true",
                        help="使用 GoPay tokenization (印尼 e-wallet, ChatGPT Plus)")
    parser.add_argument("--gopay-otp-file", default=None,
                        help="webui 模式: gopay.py 从该文件读取 WhatsApp OTP")
    parser.add_argument("--register-only", action="store_true",
                        help="仅注册，不支付")
    parser.add_argument("--pay-only", action="store_true",
                        help="仅支付（优先复用最近注册但未支付账号；没有则使用配置文件中的 session_token）")
    parser.add_argument("--batch", type=int, default=0,
                        help="批量运行 N 次")
    parser.add_argument("--delay", type=float, default=30,
                        help="批量模式下每次间隔秒数 (默认 30)")
    parser.add_argument("--workers", type=int, default=3,
                        help="并行 worker 数 (默认 3)")
    parser.add_argument("--daemon", action="store_true",
                        help="常驻 daemon：维护 gpt-team 系统可用账号数（读 config.daemon 段）")
    parser.add_argument("--self-dealer", type=int, default=0, metavar="N",
                        help="自产自销：1 个 owner 付费开 Team + N 个 member 邀请上车 + 全部推 CPA")
    parser.add_argument("--self-dealer-resume", default="", metavar="OWNER_EMAIL",
                        help="自产自销 resume 模式：跳过 Step 1，用已注册付费过的 owner（从支付数据库读 team_id + rt）")
    parser.add_argument("--free-register", action="store_true",
                        help="free_only 模式：循环注册免费 ChatGPT 号 + OAuth 拿 rt + 推 CPA(free)")
    parser.add_argument("--free-backfill-rt", action="store_true",
                        help="free_only 模式：读数据库老号记录补 rt + 推 CPA(free)，跳过已 succeeded/dead")
    parser.add_argument("--count", type=int, default=0, metavar="N",
                        help="--free-register 模式下注册 N 次后退出（0 = 无限）")
    parser.add_argument("--target-emails", default="", metavar="EMAILS",
                        help="逗号分隔的目标 email/手机号 identity 列表。配合 --pay-only 或 --rt-only 用，"
                             "对 webui inventory 选中的具体账号操作")
    parser.add_argument("--rt-only", action="store_true",
                        help="只对 --target-emails 跑 RT 交换：用现有 password/session "
                             "走 Codex OAuth 拿 refresh_token 写回 DB（不付款）")
    parser.add_argument("--rt-email-only", action="store_true",
                        help="配合 --rt-only 使用：仅用邮箱登录/邮箱验证码补 RT，禁用所有手机号接码与 add-phone")
    parser.add_argument("--access-token-only", action="store_true",
                        help="只对 --target-emails 跑登录：获取 access_token 并写回 DB（不付款、不补 RT）")
    parser.add_argument("--external-rt-only", action="store_true",
                        help="对外部已注册邮箱跑 RT 交换：成功后新增/更新 DB 账号库存（不付款）")
    parser.add_argument("--external-rt-emails", default="", metavar="EMAILS",
                        help="逗号分隔的外部已注册邮箱列表；WebUI 前端只允许一行一个邮箱")
    parser.add_argument("--external-rt-password", default="zdl6630441..",
                        help="外部已注册邮箱统一登录密码")
    args = parser.parse_args()
    target_emails_list: list[str] = []
    if args.target_emails:
        target_emails_list = [e.strip() for e in args.target_emails.split(",") if e.strip()]

    if args.paypal and args.gopay:
        print("[ERROR] --paypal 与 --gopay 互斥", file=sys.stderr)
        sys.exit(2)
    if (args.paypal_link_only or args.paypal_open_link) and args.gopay:
        print("[ERROR] --paypal-link-only/--paypal-open-link 与 --gopay 互斥", file=sys.stderr)
        sys.exit(2)
    paypal_selected_pay_only_link = bool(
        (args.paypal_link_only or args.paypal_open_link)
        and args.pay_only
        and target_emails_list
    )
    if (args.paypal_link_only or args.paypal_open_link) and (
        args.register_only
        or (args.pay_only and not paypal_selected_pay_only_link)
        or args.rt_only
        or args.access_token_only
        or args.external_rt_only
        or args.free_register
        or args.free_backfill_rt
        or args.daemon
        or args.self_dealer > 0
    ):
        print("[ERROR] --paypal-link-only/--paypal-open-link 只支持注册生成长链接，或配合 --pay-only --target-emails 跑选中账号长链接", file=sys.stderr)
        sys.exit(2)
    if args.free_register and args.free_backfill_rt:
        print("[ERROR] --free-register 与 --free-backfill-rt 互斥", file=sys.stderr)
        sys.exit(2)
    if args.rt_email_only and not args.rt_only:
        print("[ERROR] --rt-email-only 必须配合 --rt-only 使用", file=sys.stderr)
        sys.exit(2)

    try:
        paypal_phase_fresh = bool(args.paypal_link_only or args.paypal_open_link)
        effective_paypal = bool(args.paypal or paypal_phase_fresh)
        if args.free_register:
            free_register_loop(args.config, cardw_config_path=args.cardw_config,
                                count=args.count)
            return
        if args.free_backfill_rt:
            free_backfill_rt_loop(args.config, cardw_config_path=args.cardw_config)
            return
        if args.daemon:
            daemon(args.config, cardw_config_path=args.cardw_config, use_paypal=effective_paypal)
            return
        if args.self_dealer > 0:
            self_dealer(args.config, cardw_config_path=args.cardw_config,
                        use_paypal=effective_paypal, members_count=args.self_dealer,
                        resume_owner_email=args.self_dealer_resume)
            return

        external_rt_emails_list: list[str] = []
        if args.external_rt_emails:
            external_rt_emails_list = [e.strip() for e in args.external_rt_emails.split(",") if e.strip()]
        if args.external_rt_only:
            if not external_rt_emails_list:
                print("[ERROR] --external-rt-only 必须配合 --external-rt-emails 使用", file=sys.stderr)
                sys.exit(2)
            r = external_rt_targets(args.config, external_rt_emails_list, password=args.external_rt_password)
            print(f"\n结果: ok={r['ok']} skip={r['skip']} fail={r['fail']}")
            return

        if args.access_token_only:
            if not target_emails_list:
                print("[ERROR] --access-token-only 必须配合 --target-emails 使用", file=sys.stderr)
                sys.exit(2)
            r = access_token_only_targets(args.config, target_emails_list)
            print(f"\n结果: ok={r['ok']} fail={r['fail']}")
            return

        if args.rt_only:
            if not target_emails_list:
                print("[ERROR] --rt-only 必须配合 --target-emails 使用", file=sys.stderr)
                sys.exit(2)
            if args.rt_email_only:
                os.environ.update(_rt_email_only_no_phone_env())
            r = rt_only_targets(args.config, target_emails_list, email_only=args.rt_email_only)
            print(f"\n结果: ok={r['ok']} skip={r['skip']} fail={r['fail']}")
            return

        if args.pay_only and target_emails_list:
            r = pay_only_targets(
                args.config, target_emails_list,
                use_paypal=effective_paypal, use_gopay=args.gopay,
                gopay_otp_file=args.gopay_otp_file,
                fresh_only=paypal_phase_fresh,
                open_checkout_browser=args.paypal_open_link,
            )
            print(f"\n结果: ok={r['ok']} fail={r['fail']}")
            return

        # batch 是循环外壳，跟 register-only / pay-only 正交组合
        if args.batch > 0:
            batch(args.config, args.batch, delay=args.delay, workers=args.workers,
                  use_paypal=effective_paypal, cardw_config_path=args.cardw_config,
                  register_only=args.register_only, pay_only=args.pay_only,
                  use_gopay=args.gopay, gopay_otp_file=args.gopay_otp_file,
                  fresh_only=paypal_phase_fresh,
                  open_checkout_browser=args.paypal_open_link)

        elif "--batch" in sys.argv:
            print(f"[ERROR] --batch 参数必须 ≥ 1（当前 {args.batch}）", file=sys.stderr)
            sys.exit(2)

        elif args.register_only:
            cardw_cfg = args.cardw_config
            if not cardw_cfg:
                with open(args.config) as f:
                    cfg = json.load(f)
                cardw_cfg = cfg.get("fresh_checkout", {}).get("auth", {}).get(
                    "auto_register", {}).get("config_path", "CTF-reg/config.noproxy.json")
            result = register(cardw_cfg)
            print(json.dumps(result, ensure_ascii=False, indent=2))

        elif args.pay_only:
            result = pay_only(
                args.config,
                use_paypal=effective_paypal,
                use_gopay=args.gopay,
                gopay_otp_file=args.gopay_otp_file,
            )
            print(f"\n结果: {result.get('status', '?')}")

        else:
            pipeline(args.config, cardw_config_path=args.cardw_config,
                     use_paypal=effective_paypal, use_gopay=args.gopay,
                     gopay_otp_file=args.gopay_otp_file,
                     fresh_only=paypal_phase_fresh,
                     open_checkout_browser=args.paypal_open_link)

    except FatalTaskStop as e:
        print(f"\n[FATAL] {e}", file=sys.stderr)
        sys.exit(1)
    except (RegistrationError, PaymentError) as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[中断]")
        sys.exit(130)


if __name__ == "__main__":
    main()
