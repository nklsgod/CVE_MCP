"""Settings, read from environment variables only."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    # repr=False keeps keys out of logs and tracebacks.
    nvd_api_key: str | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        return cls(nvd_api_key=env.get("NVD_API_KEY", "").strip() or None)
