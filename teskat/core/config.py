"""Validated timeout settings for the built-in inspectors."""
from pydantic import BaseModel, ConfigDict, Field


class WebSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout_seconds: float = Field(default=5.0, ge=1, le=60, strict=True)


class SystemSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout_seconds: float = Field(default=8.0, ge=1, le=60, strict=True)
