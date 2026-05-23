import os
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from .backend.routes import setup as setup_routes
from .backend.routes import auth as auth_routes
from .backend.routes import wizard as wizard_routes
from .backend.routes import preflight as preflight_routes
from .backend.routes import sniff as sniff_routes
from .backend.routes import config as config_routes
from .backend.routes import inventory as inventory_routes
from .backend.routes import run as run_routes
from .backend.routes import cloudflare_kv as cf_kv_routes
from .backend.routes import whatsapp as whatsapp_routes
from .backend.routes import link_state as link_state_routes
from .backend.routes import proxy as proxy_routes
from .backend.routes import auto_loop as auto_loop_routes


FRONTEND_DIST = Path(__file__).parent / "frontend" / "dist"
FRONTEND_NO_CACHE_HEADERS = {
    "Cache-Control": "no-store, max-age=0, must-revalidate",
    "Pragma": "no-cache",
    "Expires": "0",
}


class NoCacheStaticFiles(StaticFiles):
    def file_response(self, full_path, stat_result, scope, status_code: int = 200):
        # The WebUI is rebuilt in-place during local operation; never let a browser
        # keep an older JS chunk that can leave controls disabled after fixes.
        return FileResponse(
            full_path,
            status_code=status_code,
            stat_result=stat_result,
            headers=FRONTEND_NO_CACHE_HEADERS,
        )


def _frontend_response(path: Path, status_code: int = 200) -> FileResponse:
    return FileResponse(path, status_code=status_code, headers=FRONTEND_NO_CACHE_HEADERS)


def _include_api_routes(app: FastAPI, prefix: str = "") -> None:
    """Expose the API both at root and under /webui for the bundled SPA build."""
    app.include_router(setup_routes.router, prefix=prefix)
    app.include_router(auth_routes.router, prefix=prefix)
    app.include_router(wizard_routes.router, prefix=prefix)
    app.include_router(preflight_routes.router, prefix=prefix)
    app.include_router(sniff_routes.router, prefix=prefix)
    app.include_router(config_routes.router, prefix=prefix)
    app.include_router(inventory_routes.router, prefix=prefix)
    app.include_router(run_routes.router, prefix=prefix)
    app.include_router(cf_kv_routes.router, prefix=prefix)
    app.include_router(whatsapp_routes.router, prefix=prefix)
    app.include_router(link_state_routes.router, prefix=prefix)
    app.include_router(proxy_routes.router, prefix=prefix)
    app.include_router(auto_loop_routes.router, prefix=prefix)


def create_app() -> FastAPI:
    app = FastAPI(title="Gpt-Agreement-Payment webui")
    _include_api_routes(app)
    _include_api_routes(app, prefix="/webui")

    @app.get("/api/healthz")
    def healthz():
        return {"status": "ok"}

    if FRONTEND_DIST.exists():
        assets_dir = FRONTEND_DIST / "assets"
        if assets_dir.exists():
            # Mount under both / and /webui/ so the same build serves direct
            # (127.0.0.1:8765/) and reverse-proxied (.../webui/) deployments.
            app.mount("/assets", NoCacheStaticFiles(directory=assets_dir), name="assets")
            app.mount("/webui/assets", NoCacheStaticFiles(directory=assets_dir), name="assets_webui")

        def _serve(full_path: str):
            if full_path.startswith("api/"):
                return _frontend_response(FRONTEND_DIST / "index.html", status_code=404)
            f = FRONTEND_DIST / full_path
            try:
                f.resolve().relative_to(FRONTEND_DIST.resolve())
            except ValueError:
                return _frontend_response(FRONTEND_DIST / "index.html")
            if f.is_file():
                return _frontend_response(f)
            return _frontend_response(FRONTEND_DIST / "index.html")

        @app.get("/webui/{full_path:path}")
        def spa_webui(full_path: str):
            return _serve(full_path)

        @app.get("/{full_path:path}")
        def spa(full_path: str):
            return _serve(full_path)

    return app


def _server_host_port() -> tuple[str, int]:
    """Read the bind address from env so multiple local WebUIs can coexist."""
    host = (os.environ.get("WEBUI_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = int((os.environ.get("WEBUI_PORT") or "8765").strip())
        if port <= 0 or port > 65535:
            raise ValueError
    except Exception:
        port = 8765
    return host, port


if __name__ == "__main__":
    import uvicorn
    _host, _port = _server_host_port()
    uvicorn.run(create_app(), host=_host, port=_port)
