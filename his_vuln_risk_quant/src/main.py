"""HIS Vuln Risk Quant - FastAPI main application."""

import logging
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from his_vuln_risk_quant.src.api.auth import AuthMiddleware, get_api_key_from_config

# Package root = his-vuln-risk-quant/ (contains src/)
# Round root = parent of package root
PACKAGE_ROOT = Path(__file__).parent  # his-vuln-risk-quant/src -> his-vuln-risk-quant
ROUND_ROOT = PACKAGE_ROOT.parent

if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))
if str(ROUND_ROOT) not in sys.path:
    sys.path.insert(0, str(ROUND_ROOT))

load_dotenv(PACKAGE_ROOT / ".env")

# Configure logging
LOG_LEVEL = logging.getLogger().level or logging.INFO
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan events."""
    logger.info("Starting HIS Vuln Risk Quant API")
    (PACKAGE_ROOT / "data").mkdir(exist_ok=True)
    (PACKAGE_ROOT / "logs").mkdir(exist_ok=True)
    yield
    logger.info("Shutting down HIS Vuln Risk Quant API")


app = FastAPI(
    title="HIS Vuln Risk Quant",
    description=(
        "HIS漏洞风险量化引擎：输入CVE列表+医院资产清单，"
        "结合CVSS评分和业务影响权重，输出分系统量化风险报告和等保合规文档。"
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Authentication middleware (API Key based)
api_key = get_api_key_from_config()
if api_key:
    app.add_middleware(AuthMiddleware, api_key=api_key)


@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    """Log all API requests to audit log with timing and request ID."""
    from his_vuln_risk_quant.src.audit.logger import get_audit_logger
    audit = get_audit_logger()
    request_id = str(uuid.uuid4())[:8]
    start_time = time.time()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    except Exception as exc:
        raise exc
    finally:
        duration_ms = int((time.time() - start_time) * 1000)
        user = request.headers.get("X-API-Key", request.headers.get("Authorization", "anonymous"))
        if user.startswith("Bearer "):
            user = user[7:]
        # Skip health and readiness endpoints to reduce noise
        path = request.url.path
        if path not in ["/health", "/ready", "/docs", "/openapi.json"]:
            audit.log_api_call(
                method=request.method,
                path=path,
                status_code=status_code,
                duration_ms=duration_ms,
                user=user,
                input_summary={"method": request.method, "path": path, "query": str(request.query_params)}
            )


@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Log all incoming requests."""
    logger.info("%s %s", request.method, request.url.path)
    response = await call_next(request)
    logger.info("Response status: %s", response.status_code)
    return response


# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Return JSON error response for unhandled exceptions."""
    logger.exception("Unhandled exception: %s", exc)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "detail": str(exc),
            "path": str(request.url.path),
        },
    )


# Import and include routes
from his_vuln_risk_quant.src.api.routes import router

app.include_router(router)


def main():
    """Run the API server."""
    HOST = "127.0.0.1"
    PORT = 8000
    uvicorn.run(
        "his_vuln_risk_quant.src.main:app",
        host=HOST,
        port=PORT,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
