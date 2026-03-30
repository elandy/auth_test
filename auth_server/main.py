import html
from urllib.parse import urlencode
from jose.utils import base64url_encode
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from fastapi import FastAPI, HTTPException, Form, Query, Request, Response
from jose import jwt
import secrets
import time
from fastapi.responses import RedirectResponse, HTMLResponse
import hashlib
import base64

app = FastAPI()

PRIVATE_KEY = open("private.pem").read()

ALGORITHM = "RS256"
ISSUER = "http://auth-server"
AUDIENCE = "resource-server"

SESSIONS = {}

AUTH_CODES = {}
CODE_TTL = 300  # 5 minutes

# fake user DB
USERS = {
    "alex": "password123"
}

@app.get("/.well-known/jwks.json")
def jwks():
    public_key = open("public.pem", "rb").read()
    key = serialization.load_pem_public_key(public_key, backend=default_backend())
    numbers = key.public_numbers()
    e = base64url_encode(numbers.e.to_bytes(3, "big")).decode()
    n = base64url_encode(numbers.n.to_bytes(256, "big")).decode()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "kid": "1",
                "alg": "RS256",
                "n": n,
                "e": e,
            }
        ]
    }

@app.post("/token")
def issue_token(
    grant_type: str = Form(...),
    code: str = Form(None),
    code_verifier: str = Form(...),
):
    if grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="Unsupported grant")

    if code not in AUTH_CODES:
        raise HTTPException(status_code=400, detail="Invalid code")

    data = AUTH_CODES.pop(code)  # one-time use

    if data["exp"] < time.time():
        raise HTTPException(status_code=400, detail="Code expired")

    # compute expected challenge
    digest = hashlib.sha256(code_verifier.encode()).digest()
    computed_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    if computed_challenge != data["code_challenge"]:
        raise HTTPException(status_code=400, detail="Invalid PKCE verification")

    payload = {
        "sub": data["sub"],
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": int(time.time()) + 600,
    }

    token = jwt.encode(
        payload,
        PRIVATE_KEY,
        algorithm=ALGORITHM,
        headers={"kid": "1"}
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }

@app.get("/authorize")
def authorize(
    request: Request,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
):
    user = get_current_user(request)

    if not user:
        # redirect to login
        next_url = "/authorize?" + urlencode({
            "response_type": response_type,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
        })

        login_url = "/login?" + urlencode({"next": next_url})
        return RedirectResponse(url=login_url)

    if code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="Unsupported challenge method")

    code = secrets.token_urlsafe(32)

    AUTH_CODES[code] = {
        "sub": user["sub"],
        "client_id": client_id,
        "code_challenge": code_challenge,
        "exp": time.time() + CODE_TTL,
    }

    redirect = f"{redirect_uri}?code={code}&state={state}"

    return RedirectResponse(url=redirect)

def is_safe_redirect(url: str):
    return url.startswith("/")

@app.post("/login")
def login(
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form("/")
):
    if not is_safe_redirect(next):
        next = "/"

    user_password = USERS.get(username)
    if user_password is None or user_password != password:
        return RedirectResponse(
            url=f"/login?next={next}&error=invalid_credentials",
            status_code=302
        )

    session_id = secrets.token_urlsafe(32)

    SESSIONS[session_id] = {
        "sub": username
    }
    response = RedirectResponse(url=next, status_code=302)

    response.set_cookie(
        key="session_id",
        value=session_id,
        httponly=True,
    )

    return response

def get_current_user(request: Request):
    session_id = request.cookies.get("session_id")

    if not session_id or session_id not in SESSIONS:
        return None

    return SESSIONS[session_id]

@app.get("/login")
def login_form(next: str = "/", error: str = None):
    error_html = "<p style='color:red'>Invalid credentials</p>" if error else ""

    return HTMLResponse(f"""
        {error_html}
        <form method="post" action="/login">
            <input name="username" placeholder="username" />
            <input name="password" type="password" />
            <input type="hidden" name="next" value="{next}" />
            <button type="submit">Login</button>
        </form>
    """)