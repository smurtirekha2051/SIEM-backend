from fastapi import Request

from app.config import settings


def client_ip(request: Request) -> str:
    """Client address with the same semantics as Express `trust proxy = N` (TRUST_PROXY_HOPS reverse proxies)."""
    peer = request.client.host if request.client else ""
    hops = settings.TRUST_PROXY_HOPS
    if hops > 0:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            chain = [p.strip() for p in forwarded.split(",") if p.strip()] + [peer]
            return chain[max(len(chain) - 1 - hops, 0)]
    return peer
