import uvicorn

from app.config import settings

if __name__ == "__main__":
    uvicorn.run(
        "app.main:asgi",
        host="0.0.0.0",
        port=settings.PORT,
        proxy_headers=False,   # client IPs are derived from TRUST_PROXY_HOPS in app/common/request.py
        server_header=False,
        access_log=False,      # structured request logs come from CoreMiddleware
        log_level="warning",
    )
