# OAuth 2.0 / OpenID Connect Learning Project

A minimal implementation of an OAuth 2.0 Authorization Code Flow with PKCE and OpenID Connect concepts using FastAPI.

The goal of this project is to understand how modern authentication systems work internally by implementing the main components usually provided by identity providers such as Auth0, Okta, Keycloak, or Azure AD.

## Architecture

The project contains three services:

```
                    +----------------+
                    |     User       |
                    +-------+--------+
                            |
                            |
                            v
                    +---------------+
                    | Client API    |
                    | (OAuth client)|
                    +-------+-------+
                            |
                            | Authorization Code Flow
                            |
                            v
                    +---------------+
                    | Auth Server   |
                    | (Identity    |
                    | Provider)    |
                    +-------+-------+
                            |
                            | JWT Access Token
                            |
                            v
                    +---------------+
                    | Resource      |
                    | Server API    |
                    +---------------+
```

### Components

### Client API

Acts as the OAuth client application.

Responsibilities:

* Redirects users to the authorization server
* Generates PKCE values
* Receives the authorization code
* Exchanges the code for tokens
* Uses the access token to call protected APIs

Location:

```
client/main.py
```

---

### Authorization Server

Acts as the Identity Provider (IdP).

Responsibilities:

* Authenticates users
* Maintains user sessions
* Issues authorization codes
* Validates PKCE challenges
* Creates signed JWT access tokens
* Publishes public keys through JWKS
* Issues ID tokens for OIDC

Location:

```
auth_server/main.py
```

---

### Resource Server

Represents a protected API.

Responsibilities:

* Receives Bearer access tokens
* Retrieves the IdP public key from JWKS
* Validates JWT signatures
* Checks issuer and audience claims
* Enforces scopes

Location:

```
resource_server/main.py
```

---

# Implemented Flow

## OAuth 2.0 Authorization Code Flow with PKCE

The implemented authentication flow:

```
1. User visits Client

2. Client generates:
   - state
   - code_verifier
   - code_challenge

3. Client redirects user to:

   Auth Server /authorize

4. User authenticates

5. Auth Server creates an authorization code

6. Auth Server redirects back:

   Client /callback?code=...

7. Client exchanges:

   authorization_code
   +
   code_verifier

   for:

   access_token

8. Client calls Resource Server:

   Authorization: Bearer <access_token>

9. Resource Server validates JWT and returns protected data
```

---

# Security Features Implemented

## PKCE

Proof Key for Code Exchange prevents authorization code theft.

The client creates:

```
code_verifier
```

and sends only:

```
SHA256(code_verifier)
```

during the authorization request.

When exchanging the authorization code, the client sends the original verifier.

The authorization server verifies:

```
SHA256(code_verifier) == stored_code_challenge
```

---

## State Parameter

The client generates a random state value:

```
state=random_value
```

The authorization server returns it unchanged.

The client verifies that the returned state matches the original request, preventing CSRF attacks.

---

## Redirect URI Validation

The authorization server validates that:

```
redirect_uri
```

matches the URI registered for the client.

This prevents authorization codes from being sent to unauthorized applications.

---

## JWT Access Tokens

The authorization server creates signed JWTs:

Example payload:

```json
{
  "sub": "alex",
  "iss": "http://localhost:8001",
  "aud": "resource-server",
  "iat": 1783913024,
  "exp": 1783913624,
  "scope": "read"
}
```

The token contains:

* `sub`: user identity
* `iss`: token issuer
* `aud`: intended recipient
* `exp`: expiration time
* `scope`: permissions

---

## Asymmetric JWT Signing

The authorization server signs tokens using:

```
Private Key
     |
     v
   JWT Signature
```

The resource server verifies tokens using:

```
Public Key
     |
     v
JWT Signature Verification
```

The private key never leaves the authorization server.

---

## JWKS Endpoint

The authorization server exposes:

```
GET /.well-known/jwks.json
```

Example:

```json
{
  "keys": [
    {
      "kid": "1",
      "kty": "RSA",
      "alg": "RS256"
    }
  ]
}
```

The resource server retrieves the public key and uses it to verify JWT signatures.

---

# OAuth 2.0 vs OpenID Connect

This project implements both concepts:

## OAuth 2.0

Responsible for authorization:

> Can this application access this resource?

Example:

```
Access Token
```

Used by:

```
Client -> Resource Server
```

---

## OpenID Connect

Adds authentication:

> Who is the user?

Example:

```
ID Token
```

Used by:

```
Client -> Identity Provider
```

The ID token contains identity information and is intended for the client application.

---

# Running the Project

## Requirements

-Python 3.12+
- [uv](https://docs.astral.sh/uv/) (recommended)

Install dependencies:

```bash
uv sync
```
This creates the virtual environment and installs all dependencies defined in pyproject.toml.

Activate the environment:
Windows:
```bash
.venv\Scripts\activate
```
Linux/macOS:
```bash
source .venv/bin/activate
```

Generate RSA keys:

```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

Place the keys in the authorization server directory.

---

## Start All Services

Run:

```bash
python run.py
```

The services start on:

```
Client:
http://localhost:9000

Auth Server:
http://localhost:8001

Resource Server:
http://localhost:8000
```

---

## Test the Flow

1. Open:

```
http://localhost:9000
```

2. Click:

```
Login with OAuth
```

3. Authenticate:

```
username:
alex

password:
password123
```

4. The client receives an access token and calls:

```
GET /protected
```

The resource server validates the JWT and returns the user information.

---

# Project Structure

```
auth_test/
│
├── client/
│   └── main.py
│
├── auth_server/
│   ├── main.py
│   ├── private.pem
│   └── public.pem
│
├── resource_server/
│   └── main.py
│
└── run.py
```

---

# Possible Future Improvements

This project intentionally keeps the implementation simple.

Possible extensions:

* Refresh token support
* Token revocation
* Persistent database storage
* Redis-backed sessions
* Multiple clients
* Confidential clients with client secrets
* User consent screens
* Proper OIDC nonce validation
* Key rotation with multiple JWKS keys
* Docker Compose deployment
* HTTPS support

---

# Purpose

This repository is a learning project to understand the internal mechanics behind OAuth 2.0, OpenID Connect, JWTs, and Identity Provider architectures.

It is not intended to replace production identity providers, but to demonstrate the core protocols and security concepts behind them.
