"""Environment configuration, validated at import time (same variables and rules as the Node.js version)."""
import os
import sys
from typing import Literal, Optional

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

load_dotenv()

Bool = Literal["true", "false"]


class Settings(BaseModel):
    model_config = ConfigDict(extra="ignore")

    # NODE_ENV is still honoured so an existing .env keeps working; APP_ENV is the new name.
    APP_ENV: Literal["development", "production"] = "development"
    PORT: int = Field(4000, ge=1)
    DATABASE_URL: str = Field(min_length=1)
    JWT_SECRET: str = Field(min_length=32)
    ACCESS_TOKEN_TTL_SECONDS: int = Field(900, ge=60)
    REFRESH_TOKEN_TTL_DAYS: int = Field(7, ge=1)
    CORS_ORIGINS: str = ""
    TRUST_PROXY_HOPS: int = Field(0, ge=0)
    ENABLE_SWAGGER: Bool = "true"
    LOG_LEVEL: Literal["fatal", "error", "warn", "info", "debug", "silent"] = "info"

    GEMINI_API_KEY: Optional[str] = None
    GEMINI_MODEL: str = "gemini-3.8-flash"
    AI_AUTO_ANALYZE: Bool = "false"

    ABUSEIPDB_API_KEY: Optional[str] = None
    IP_CACHE_TTL_MINUTES: int = Field(360, ge=1)

    # IP geolocation for the threat map. Public IPs are sent to the chosen provider; private ranges never are.
    GEOIP_ENABLED: Bool = "true"
    GEOIP_PROVIDER: Literal["auto", "ipwhois", "geojs"] = "auto"
    GEOIP_CACHE_TTL_DAYS: int = Field(30, ge=1)
    GEOIP_MAX_LOOKUPS_PER_REQUEST: int = Field(30, ge=1)
    ORG_LOCATION_LAT: Optional[float] = Field(None, ge=-90, le=90)
    ORG_LOCATION_LON: Optional[float] = Field(None, ge=-180, le=180)
    ORG_LOCATION_LABEL: Optional[str] = None

    BRUTE_FORCE_THRESHOLD: int = Field(5, ge=2)
    PORT_SCAN_THRESHOLD: int = Field(15, ge=2)
    DETECTION_WINDOW_MINUTES: int = Field(10, ge=1)
    EXFIL_BYTES_THRESHOLD: int = Field(500_000_000, ge=1)

    @field_validator("GEMINI_API_KEY", "ABUSEIPDB_API_KEY", "ORG_LOCATION_LABEL", mode="before")
    @classmethod
    def _blank_to_none(cls, v):
        v = v.strip() if isinstance(v, str) else v
        return v or None

    # ---- derived values -------------------------------------------------------------------
    @property
    def swagger_enabled(self) -> bool:
        return self.ENABLE_SWAGGER == "true"

    @property
    def ai_auto_analyze(self) -> bool:
        return self.AI_AUTO_ANALYZE == "true"

    @property
    def geoip_enabled(self) -> bool:
        return self.GEOIP_ENABLED == "true"

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def org_location(self) -> Optional[dict]:
        if self.ORG_LOCATION_LAT is None or self.ORG_LOCATION_LON is None:
            return None
        return {
            "lat": self.ORG_LOCATION_LAT,
            "lon": self.ORG_LOCATION_LON,
            "label": self.ORG_LOCATION_LABEL or "Protected network",
        }


def _load() -> Settings:
    raw = {k: v for k, v in os.environ.items() if v.strip() != ""}  # a blank value means "not set"
    if "APP_ENV" not in raw and "NODE_ENV" in raw:
        raw["APP_ENV"] = raw["NODE_ENV"]
    try:
        return Settings.model_validate(raw)
    except ValidationError as err:
        problems = "\n".join(
            f"  {'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in err.errors()
        )
        print(f"Invalid environment configuration:\n{problems}", file=sys.stderr)
        raise SystemExit(1)


settings = _load()
