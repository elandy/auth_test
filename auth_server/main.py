import html
from urllib.parse import urlencode, quote, unquote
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
PUBLIC_KEY = open("public.pem", "rb").read()

ALGORITHM = "RS256"
ISSUER = "http://localhost:8001"
AUDIENCE = "resource-server"

SESSIONS = {}

AUTH_CODES = {}
CODE_TTL = 300  # 5 minutes

# fake user DB
USERS = {
    "alex": "password123"
}

CLIENTS = {
    "test-client": {
        "redirect_uri": "http://localhost:9000/callback",
        "public": True,
    }
}

@app.get("/.well-known/jwks.json")
def jwks():
    key = serialization.load_pem_public_key(PUBLIC_KEY, backend=default_backend())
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

@app.get("/.well-known/openid-configuration")
def openid_config():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": "http://localhost:8001/authorize",
        "token_endpoint": "http://localhost:8001/token",
        "jwks_uri": "http://localhost:8001/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["read"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
    }

@app.post("/token")
def issue_token(
    grant_type: str = Form(...),
    code: str = Form(None),
    code_verifier: str = Form(...),
    redirect_uri: str = Form(...),
    client_id: str = Form(...)
):
    if grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="Unsupported grant")

    now = time.time()
    for code_key in list(AUTH_CODES.keys()):
        if AUTH_CODES[code_key]["exp"] < now:
            del AUTH_CODES[code_key]

    data = AUTH_CODES.get(code)
    if not data:
        raise HTTPException(status_code=400, detail="Invalid code")

    if redirect_uri != data["redirect_uri"]:
        raise HTTPException(status_code=400, detail="Invalid redirect URI")

    if client_id != data["client_id"]:
        raise HTTPException(status_code=400, detail="Invalid client")

    if data["exp"] < time.time():
        raise HTTPException(status_code=400, detail="Code expired")

    # compute expected challenge
    digest = hashlib.sha256(code_verifier.encode()).digest()
    computed_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    if computed_challenge != data["code_challenge"]:
        raise HTTPException(status_code=400, detail="Invalid PKCE verification")

    AUTH_CODES.pop(code)
    now = int(time.time())
    payload = {
        "sub": data["sub"],
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "jti": secrets.token_urlsafe(16),
        "scope": data["scope"]
    }

    token = jwt.encode(
        payload,
        PRIVATE_KEY,
        algorithm=ALGORITHM,
        headers={"kid": "1"}
    )
    id_payload = {
        "sub": data["sub"],
        "iss": ISSUER,
        "aud": client_id,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
    }
    return {
        "access_token": token,
        "token_type": "bearer",
        "id_token": jwt.encode(
            id_payload,
            PRIVATE_KEY,
            algorithm="RS256",
            headers={"kid": "1"},
        ),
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
    client = CLIENTS.get(client_id)
    if client is None:
        raise HTTPException(400, "Unknown client")
    if redirect_uri != client["redirect_uri"]:
        raise HTTPException(400, "Invalid redirect URI")

    user = get_current_user(request)
    if not user:
        # redirect to login
        next_url = "/authorize?" + urlencode({
            "response_type": response_type,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        })
        login_url = "/login?" + urlencode({"next": next_url})
        return RedirectResponse(url=login_url)

    if code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="Unsupported challenge method")

    code = secrets.token_urlsafe(32)

    AUTH_CODES[code] = {
        "sub": user["sub"],
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "exp": time.time() + CODE_TTL,
        "scope": "read",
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
    next = unquote(next)
    print("NEXT RECEIVED:", next)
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
    response = RedirectResponse(url=next, status_code=303)

    response.set_cookie(
        key="session_id",
        value=session_id,
        httponly=True,
        samesite="Lax",
        secure=False,      # True outside localhost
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
            <input type="hidden" name="next" value="{quote(next)}" />
            <button type="submit">Login</button>
        </form>
    """)