from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError
import httpx
from jose.utils import base64url_decode
import time

JWKS_URL = "http://localhost:8001/.well-known/jwks.json"
jwks_cache = None
jwks_last_fetch = 0
JWKS_TTL = 300  # seconds

app = FastAPI()
security = HTTPBearer()

ALGORITHM = "RS256"
ISSUER = "http://localhost:8001"
AUDIENCE = "resource-server"

def get_jwks():
    global jwks_cache, jwks_last_fetch

    if jwks_cache is None or time.time() - jwks_last_fetch > JWKS_TTL:
        response = httpx.get(JWKS_URL)
        jwks_cache = response.json()
        jwks_last_fetch = time.time()

    return jwks_cache

def get_public_key(token):
    jwks = get_jwks()

    headers = jwt.get_unverified_header(token)
    kid = headers["kid"]

    for key in jwks["keys"]:
        if key["kid"] == kid:
            return key

    raise HTTPException(
        status_code=401,
        detail="Unknown signing key"
    )

def verify_jwt(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        key = get_public_key(token)
        payload = jwt.decode(
            token,
            key,
            algorithms=[ALGORITHM],
            audience=AUDIENCE,
            issuer=ISSUER,
        )
        scope = payload.get("scope", "")
        if "read" not in scope.split():
            raise HTTPException(
                status_code=403,
                detail="Missing scope"
            )
        return payload
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


@app.get("/protected")
def protected(user=Depends(verify_jwt)):
    return {"user": user}