"""API authentication middleware for HIS Vuln Risk Quant."""

from fastapi import HTTPException, Request
from fastapi.security import APIKeyHeader
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

# API Key header configuration
API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


class AuthMiddleware(BaseHTTPMiddleware):
    """Authentication middleware supporting API Key and JWT stub."""

    # Paths that don't require authentication
    EXEMPT_PATHS = {
        "/health",
        "/ready",
        "/docs",
        "/openapi.json",
        "/redoc",
    }

    def __init__(self, app, api_key: str | None = None):
        """Initialize auth middleware.

        Args:
            app: FastAPI application
            api_key: Pre-shared API key for API Key authentication.
                    If None, authentication is disabled (for development).
        """
        super().__init__(app)
        self.api_key = api_key

    async def dispatch(self, request: Request, call_next):
        """Check authentication before processing request.

        Args:
            request: Incoming request
            call_next: Next middleware/handler

        Returns:
            Response from downstream handler or 401 error
        """
        # Skip authentication for exempt paths
        if request.url.path in self.EXEMPT_PATHS:
            return await call_next(request)

        # Check API Key authentication
        if self.api_key:
            api_key = request.headers.get("X-API-Key")
            if api_key != self.api_key:
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": "Unauthorized",
                        "detail": "Invalid or missing API key. Provide X-API-Key header."
                    }
                )

        # JWT authentication stub (not implemented - see documentation)
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            # TODO: Implement JWT token validation
            # For now, reject Bearer tokens as unimplemented
            return JSONResponse(
                status_code=501,
                content={
                    "error": "Not Implemented",
                    "detail": "JWT authentication is not yet implemented. "
                              "Use API Key authentication or disable authentication."
                }
            )

        return await call_next(request)


def get_api_key_from_config() -> str | None:
    """Get API key from config file or environment.

    Returns:
        API key string if configured, None otherwise.
    """
    import os
    from pathlib import Path

    # Check environment variable first
    api_key = os.getenv("API_KEY")
    if api_key:
        return api_key

    # Check config.yaml
    # routes.py is at his_vuln_risk_quant/src/api/routes.py
    # project_root = his-vuln-risk-quant/
    project_root = Path(__file__).parent.parent.parent.parent
    config_path = project_root / "config.yaml"

    if config_path.exists():
        import yaml
        try:
            with open(config_path) as f:
                config = yaml.safe_load(f)
            return config.get("api_key")
        except Exception:
            pass

    return None


# Stub for JWT verification endpoint (for future implementation)
async def verify_jwt_token(token: str) -> dict | None:
    """Verify JWT token and return payload.

    Args:
        token: JWT token string

    Returns:
        Token payload dict if valid, None otherwise.

    Note:
        This is a stub. Implementation should:
        1. Verify token signature using secret key
        2. Check expiration (exp claim)
        3. Check issuer (iss claim) if configured
        4. Return token payload on success
    """
    # TODO: Implement JWT verification using PyJWT or similar
    # from jwt import decode, JWTError
    #
    # try:
    #     payload = decode(
    #         token,
    #         settings.SECRET_KEY,
    #         algorithms=["HS256"],
    #         options={"verify_exp": True}
    #     )
    #     return payload
    # except JWTError:
    #     return None
    return None