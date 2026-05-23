import re
import httpx
from pydantic import BaseModel
from ._common import CheckResult, PreflightResult, aggregate


class CaptchaInput(BaseModel):
    api_url: str
    client_key: str
    datadome: dict | None = None


def _captcha_task_type(api_url: str, task_type: str) -> str:
    """CapSolver uses `ProxyLess`; most compatible providers use `Proxyless`."""
    if "capsolver.com" in (api_url or "").lower() and task_type.endswith("TaskProxyless"):
        return task_type[:-len("TaskProxyless")] + "TaskProxyLess"
    return task_type


def _is_capsolver(api_url: str) -> bool:
    return "capsolver.com" in (api_url or "").lower()


_DATADOME_UA_RE = re.compile(r"Chrome/(13[7-9]|14[0-6])\.0\.0\.0", re.IGNORECASE)


def _check_datadome(checks: list[CheckResult], dd_cfg: dict, api_url: str) -> None:
    """Validate captcha.datadome shape per CapSolver DatadomeSliderTask docs."""
    if not isinstance(dd_cfg, dict) or not dd_cfg.get("enabled"):
        return
    if not _is_capsolver(api_url):
        checks.append(CheckResult(
            name="datadome",
            status="warn",
            message="DataDome 集成只在 api_url 指向 capsolver.com 时生效",
        ))
        return

    proxy_raw = str(dd_cfg.get("proxy") or dd_cfg.get("_resolved_proxy") or "").strip()
    if not proxy_raw:
        checks.append(CheckResult(
            name="datadome.proxy",
            status="warn",
            message="captcha.datadome.proxy 为空；将尝试从 webshare 派生(双备份默认行为)",
        ))
    else:
        normalized = proxy_raw
        if "://" in normalized:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(normalized)
                host = parsed.hostname or ""
                port = parsed.port
                if not host or not port:
                    raise ValueError("missing host/port")
                normalized = f"{host}:{port}" + (
                    f":{parsed.username}:{parsed.password}"
                    if parsed.username and parsed.password
                    else ""
                )
            except Exception as e:
                checks.append(CheckResult(
                    name="datadome.proxy",
                    status="fail",
                    message=f"无法解析 captcha.datadome.proxy: {e}",
                ))
                return
        parts = normalized.split(":")
        if len(parts) < 2 or not parts[0] or not parts[1].isdigit():
            checks.append(CheckResult(
                name="datadome.proxy",
                status="fail",
                message="captcha.datadome.proxy 必须形如 host:port[:user:pass]",
            ))
        elif parts[0] in ("127.0.0.1", "localhost", "::1"):
            checks.append(CheckResult(
                name="datadome.proxy",
                status="fail",
                message="captcha.datadome.proxy 不能是本地中继；CapSolver 解题需要可路由的出口",
            ))
        else:
            checks.append(CheckResult(
                name="datadome.proxy",
                status="ok",
                message=f"captcha.datadome.proxy={parts[0]}:{parts[1]}",
            ))

    user_agent = str(dd_cfg.get("user_agent") or "").strip()
    if user_agent and not _DATADOME_UA_RE.search(user_agent):
        checks.append(CheckResult(
            name="datadome.user_agent",
            status="warn",
            message="user_agent 不在 CapSolver 推荐的 Chrome 137-146 范围内，可能导致 DataDome 拒绝",
            details=user_agent,
        ))


def check(body: dict) -> PreflightResult:
    cfg = CaptchaInput.model_validate(body)
    extra_checks: list[CheckResult] = []
    if cfg.datadome:
        _check_datadome(extra_checks, cfg.datadome, cfg.api_url)
    if _is_capsolver(cfg.api_url):
        try:
            with httpx.Client(timeout=15.0) as c:
                r = c.post(cfg.api_url.rstrip("/") + "/getBalance", json={"clientKey": cfg.client_key})
        except httpx.HTTPError as e:
            return aggregate([CheckResult(name="api", status="fail", message=str(e)), *extra_checks])
        try:
            data = r.json()
        except Exception:
            return aggregate([CheckResult(name="api", status="fail",
                                          message=f"non-JSON HTTP {r.status_code}",
                                          details=r.text[:1000]),
                              *extra_checks])
        if data.get("errorId") == 0:
            return aggregate([CheckResult(name="api", status="ok",
                                          message=f"balance {data.get('balance', '?')}"),
                              *extra_checks])
        return aggregate([CheckResult(name="api", status="fail",
                                      message=data.get("errorDescription") or "getBalance rejected",
                                      details=str(data)),
                          *extra_checks])

    payload = {
        "clientKey": cfg.client_key,
        "task": {
            "type": _captcha_task_type(cfg.api_url, "FunCaptchaTaskProxyless"),
            "websiteURL": "https://example.com",
            "websitePublicKey": "00000000-0000-0000-0000-000000000000",
        },
    }
    try:
        with httpx.Client(timeout=15.0) as c:
            r = c.post(cfg.api_url.rstrip("/") + "/createTask", json=payload)
    except httpx.HTTPError as e:
        return aggregate([CheckResult(name="api", status="fail",
                                      message=str(e)),
                          *extra_checks])
    try:
        data = r.json()
    except Exception:
        return aggregate([CheckResult(name="api", status="fail",
                                      message=f"non-JSON HTTP {r.status_code}",
                                      details=r.text[:1000]),
                          *extra_checks])
    if data.get("errorId") == 0 and data.get("taskId"):
        return aggregate([CheckResult(name="api", status="ok",
                                      message=f"taskId {data['taskId']}"),
                          *extra_checks])
    return aggregate([CheckResult(name="api", status="fail",
                                  message=data.get("errorDescription") or "createTask rejected",
                                  details=str(data)),
                      *extra_checks])
