import httpx
from pydantic import BaseModel
from ._common import CheckResult, PreflightResult, aggregate


class CaptchaInput(BaseModel):
    api_url: str
    client_key: str


def _captcha_task_type(api_url: str, task_type: str) -> str:
    """CapSolver uses `ProxyLess`; most compatible providers use `Proxyless`."""
    if "capsolver.com" in (api_url or "").lower() and task_type.endswith("TaskProxyless"):
        return task_type[:-len("TaskProxyless")] + "TaskProxyLess"
    return task_type


def _is_capsolver(api_url: str) -> bool:
    return "capsolver.com" in (api_url or "").lower()


def check(body: dict) -> PreflightResult:
    cfg = CaptchaInput.model_validate(body)
    if _is_capsolver(cfg.api_url):
        try:
            with httpx.Client(timeout=15.0) as c:
                r = c.post(cfg.api_url.rstrip("/") + "/getBalance", json={"clientKey": cfg.client_key})
        except httpx.HTTPError as e:
            return aggregate([CheckResult(name="api", status="fail", message=str(e))])
        try:
            data = r.json()
        except Exception:
            return aggregate([CheckResult(name="api", status="fail",
                                          message=f"non-JSON HTTP {r.status_code}",
                                          details=r.text[:1000])])
        if data.get("errorId") == 0:
            return aggregate([CheckResult(name="api", status="ok",
                                          message=f"balance {data.get('balance', '?')}")])
        return aggregate([CheckResult(name="api", status="fail",
                                      message=data.get("errorDescription") or "getBalance rejected",
                                      details=str(data))])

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
                                      message=str(e))])
    try:
        data = r.json()
    except Exception:
        return aggregate([CheckResult(name="api", status="fail",
                                      message=f"non-JSON HTTP {r.status_code}",
                                      details=r.text[:1000])])
    if data.get("errorId") == 0 and data.get("taskId"):
        return aggregate([CheckResult(name="api", status="ok",
                                      message=f"taskId {data['taskId']}")])
    return aggregate([CheckResult(name="api", status="fail",
                                  message=data.get("errorDescription") or "createTask rejected",
                                  details=str(data))])
