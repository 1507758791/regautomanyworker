from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel
from ..db import get_db
from ..auth import CurrentUser, session_cookie_name

router = APIRouter(prefix="/api", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(req: LoginRequest, response: Response):
    db = get_db()
    if not db.verify_user(req.username, req.password):
        raise HTTPException(status_code=401, detail="invalid credentials")
    sid = db.create_session(req.username)
    cookie_name = session_cookie_name()
    response.set_cookie(
        cookie_name,
        sid,
        httponly=True,
        samesite="lax",
        max_age=7 * 24 * 3600,
        path="/",
    )
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, response: Response):
    cookie_name = session_cookie_name()
    session_id = request.cookies.get(cookie_name)
    if session_id:
        get_db().delete_session(session_id)
    response.delete_cookie(cookie_name, path="/")
    return {"ok": True}


@router.get("/me")
def me(user: str = CurrentUser):
    return {"username": user}
