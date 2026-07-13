from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, HTMLResponse
import httpx
import secrets
import hashlib
import base64

app = FastAPI()

AUTH_SERVER = "http://localhost:8001"
RESOURCE_SERVER = "http://localhost:8000"

CLIENT_ID = "test-client"
REDIRECT_URI = "http://localhost:9000/callback"

# in-memory storage (per session would be better, but keep it simple)
STATE = None
CODE_VERIFIER = None


def generate_pkce():
    verifier = secrets.token_urlsafe(32)

    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    return verifier, challenge


@app.get("/")
def home():
    return HTMLResponse("""
        <a href="/login">Login with OAuth</a>
    """)


@app.get("/login")
def login():
    global STATE, CODE_VERIFIER

    STATE = secrets.token_urlsafe(16)
    CODE_VERIFIER, challenge = generate_pkce()

    url = (
        f"{AUTH_SERVER}/authorize"
        f"?response_type=code"
        f"&client_id={CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&state={STATE}"
        f"&code_challenge={challenge}"
        f"&code_challenge_method=S256"
    )

    return RedirectResponse(url)


@app.get("/callback")
async def callback(request: Request):
    global STATE, CODE_VERIFIER

    code = request.query_params.get("code")
    state = request.query_params.get("state")

    if state != STATE:
        return HTMLResponse("Invalid state", status_code=400)

    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": CODE_VERIFIER,
                "redirect_uri": REDIRECT_URI,
                "client_id": CLIENT_ID,
            },
        )
    print("TOKEN RESPONSE STATUS:", response.status_code)
    print("TOKEN RESPONSE BODY:", response.text)
    token = response.json()["access_token"]

    # call resource server
    async with httpx.AsyncClient() as client:
        api_response = await client.get(
            f"{RESOURCE_SERVER}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )

    return {
        "access_token": token,
        "api_response": api_response.json(),
    }