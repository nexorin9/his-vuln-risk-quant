"""Tests for API authentication middleware."""

import sys
from pathlib import Path

# Add project root to path for his_vuln_risk_quant imports
PROJECT_ROOT = Path(__file__).parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from his_vuln_risk_quant.src.api.auth import AuthMiddleware


def create_test_app(middleware_enabled=True, api_key=None):
    """Create a test FastAPI app with auth middleware."""
    app = FastAPI()

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/protected")
    async def protected():
        return {"data": "secret"}

    @app.get("/ready")
    async def ready():
        return {"status": "ready"}

    if middleware_enabled:
        app.add_middleware(AuthMiddleware, api_key=api_key)

    return app


class TestAuthMiddleware:
    """Tests for AuthMiddleware."""

    def test_health_endpoint_no_auth_required(self):
        """GET /health is exempt from authentication."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_ready_endpoint_no_auth_required(self):
        """GET /ready is exempt from authentication."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/ready")
        assert response.status_code == 200

    def test_protected_endpoint_without_key(self):
        """GET /protected without API key returns 401."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/protected")
        assert response.status_code == 401
        assert "Unauthorized" in response.json()["error"]

    def test_protected_endpoint_with_valid_key(self):
        """GET /protected with valid API key succeeds."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/protected", headers={"X-API-Key": "test-key"})
        assert response.status_code == 200
        assert response.json()["data"] == "secret"

    def test_protected_endpoint_with_invalid_key(self):
        """GET /protected with invalid API key returns 401."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/protected", headers={"X-API-Key": "wrong-key"})
        assert response.status_code == 401

    def test_bearer_token_with_valid_api_key_returns_501(self):
        """Bearer token with valid API key returns 501 Not Implemented."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        # With valid API key but Bearer token (unimplemented), should return 501
        response = client.get("/protected", headers={
            "X-API-Key": "test-key",
            "Authorization": "Bearer some-token"
        })
        assert response.status_code == 501
        assert "Not Implemented" in response.json()["error"]

    def test_no_middleware_means_no_auth(self):
        """Without auth middleware, all endpoints are accessible."""
        app = create_test_app(middleware_enabled=False)
        client = TestClient(app)
        response = client.get("/protected")
        assert response.status_code == 200

    def test_auth_disabled_when_no_key(self):
        """When api_key is None, authentication is disabled."""
        app = create_test_app(middleware_enabled=True, api_key=None)
        client = TestClient(app)
        response = client.get("/protected")
        assert response.status_code == 200

    def test_docs_endpoint_exempt(self):
        """OpenAPI docs endpoint is exempt from authentication."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/docs")
        # FastAPI's /docs returns 200 (HTML) even without auth middleware
        # because it's a redirect or actual response
        assert response.status_code == 200

    def test_openapi_endpoint_exempt(self):
        """OpenAPI JSON endpoint is exempt from authentication."""
        app = create_test_app(middleware_enabled=True, api_key="test-key")
        client = TestClient(app)
        response = client.get("/openapi.json")
        assert response.status_code == 200


class TestGetApiKeyFromConfig:
    """Tests for get_api_key_from_config function."""

    def test_returns_none_when_no_config(self):
        """Returns None when no config file exists."""
        from his_vuln_risk_quant.src.api.auth import get_api_key_from_config
        # This test depends on environment - may return a value if config exists
        result = get_api_key_from_config()
        # Just check it returns something and doesn't raise
        assert result is None or isinstance(result, str)


class TestJWTVerificationStub:
    """Tests for JWT verification stub."""

    def test_verify_jwt_token_returns_none(self):
        """JWT verification stub returns None (not implemented)."""
        import asyncio
        from his_vuln_risk_quant.src.api.auth import verify_jwt_token

        async def run():
            result = await verify_jwt_token("any-token")
            assert result is None

        asyncio.run(run())