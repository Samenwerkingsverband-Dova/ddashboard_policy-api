import base64
import binascii
import os
from functools import lru_cache

import jwt
from jwt import PyJWKClient
from jwt.exceptions import InvalidTokenError


class TokenError(Exception):
    """Raised when an authentication token is missing or invalid."""


_HMAC_ALGORITHMS = {"HS256", "HS384", "HS512"}
_ASYMMETRIC_ALGORITHMS = {
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
}


def _issuer() -> str:
    return (
        os.getenv("FUSIONAUTH_ISSUER")
        or os.getenv("JWT_ISSUER")
        or "deelfietsdashboard.nl"
    )


def _audience() -> str:
    return (
        os.getenv("FUSIONAUTH_AUDIENCE")
        or os.getenv("JWT_AUDIENCE")
        or os.getenv("APP_ID")
        or "bf901170-a2db-4f91-8ca7-24921e961193"
    )


def _hmac_secret():
    return os.getenv("FUSIONAUTH_JWT_SECRET") or os.getenv("JWT_SECRET")


def _public_key():
    pem = os.getenv("FUSIONAUTH_PUBLIC_KEY") or os.getenv("JWT_PUBLIC_KEY")
    if pem:
        return pem.replace("\\n", "\n")
    path = os.getenv("FUSIONAUTH_PUBLIC_KEY_FILE") or os.getenv("JWT_PUBLIC_KEY_FILE")
    if path:
        with open(path, "r", encoding="utf-8") as key_file:
            return key_file.read()
    return None


def _jwks_url():
    return os.getenv("FUSIONAUTH_JWKS_URL") or os.getenv("JWT_JWKS_URL")


@lru_cache(maxsize=8)
def _jwks_client(url: str) -> PyJWKClient:
    return PyJWKClient(url)


def extract_bearer_token(authorization):
    """Extract a single Bearer token from an Authorization header.

    Rejects malformed headers and headers containing multiple credentials.
    """
    if not authorization or not isinstance(authorization, str):
        raise TokenError("Missing Authorization header")
    parts = authorization.strip().split()
    if len(parts) != 2:
        raise TokenError("Invalid Authorization header")
    scheme, token = parts
    if scheme.lower() != "bearer":
        raise TokenError("Invalid Authorization scheme")
    if token.count(".") != 2 or not all(token.split(".")):
        raise TokenError("Invalid token format")
    return token


def verify_token(token: str) -> dict:
    """Verify signature, issuer, audience and claims of a FusionAuth JWT."""
    try:
        header = jwt.get_unverified_header(token)
    except Exception as exc:
        raise TokenError("Invalid token header") from exc

    alg = header.get("alg")
    if not isinstance(alg, str) or not alg or alg.lower() == "none":
        raise TokenError("Unsupported token algorithm")

    hmac_keys = []
    if alg in _HMAC_ALGORITHMS:
        secret = _hmac_secret()
        if not secret:
            raise TokenError("JWT verification key is not configured")
        hmac_keys.append(secret)
        try:
            decoded_secret = base64.b64decode(secret, validate=True)
        except (binascii.Error, ValueError):
            decoded_secret = None
        if decoded_secret and decoded_secret != secret.encode():
            hmac_keys.append(decoded_secret)
    elif alg in _ASYMMETRIC_ALGORITHMS:
        public_key = _public_key()
        if public_key:
            key = public_key
        else:
            jwks_url = _jwks_url()
            if not jwks_url:
                raise TokenError("JWT verification key is not configured")
            try:
                key = _jwks_client(jwks_url).get_signing_key_from_jwt(token).key
            except Exception as exc:
                raise TokenError("Unable to resolve token signing key") from exc
    else:
        raise TokenError("Unsupported token algorithm")

    keys = hmac_keys if alg in _HMAC_ALGORITHMS else [key]
    payload = None
    last_error = None
    for candidate in keys:
        try:
            payload = jwt.decode(
                token,
                candidate,
                algorithms=[alg],
                issuer=_issuer(),
                audience=_audience(),
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "require": ["exp", "iss", "aud", "email"],
                },
            )
            break
        except InvalidTokenError as exc:
            last_error = exc
    if payload is None:
        raise TokenError("Invalid token") from last_error

    email = payload.get("email")
    if not isinstance(email, str) or not email:
        raise TokenError("Token does not contain an email address")
    return payload


def verify_authorization_header(authorization) -> dict:
    return verify_token(extract_bearer_token(authorization))
