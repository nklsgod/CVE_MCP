"""Settings: secrets from environment variables, everything else from an optional YAML file."""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .safe_yaml import load_model


class Feed(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=60)
    url: str = Field(pattern=r"^https://", max_length=500)
    trust: Literal["B", "C"] = "C"


DEFAULT_FEEDS = [
    Feed(name="SANS ISC", url="https://isc.sans.edu/rssfeed_full.xml", trust="B"),
    Feed(name="Unit 42", url="https://unit42.paloaltonetworks.com/feed/", trust="B"),
    Feed(name="Cisco Talos", url="https://blog.talosintelligence.com/rss/", trust="B"),
    Feed(name="Rapid7", url="https://www.rapid7.com/rss.xml", trust="B"),
    Feed(name="Microsoft Security", url="https://www.microsoft.com/en-us/security/blog/feed/", trust="B"),
    Feed(name="Securelist", url="https://securelist.com/feed/", trust="B"),
    Feed(name="GreyNoise", url="https://www.greynoise.io/blog/rss.xml", trust="B"),
    Feed(name="watchTowr Labs", url="https://labs.watchtowr.com/rss/", trust="B"),
    Feed(name="Project Zero", url="https://projectzero.google/feed.xml", trust="B"),
    Feed(name="BleepingComputer", url="https://www.bleepingcomputer.com/feed/", trust="C"),
]


class Switches(BaseModel):
    """On/off per source. The field names are the `key` of each source."""

    model_config = ConfigDict(extra="forbid")

    nvd: bool = True
    cve_org: bool = True
    epss: bool = True
    cisa_kev: bool = True
    msrc: bool = True
    redhat: bool = True
    ubuntu: bool = True
    exploit_db: bool = True
    nuclei: bool = True
    github: bool = True
    hacker_news: bool = True
    bluesky: bool = True
    mastodon: bool = True
    rss: bool = True
    x: bool = False  # Costs money per post.
    reddit: bool = False  # Needs an API access that Reddit approved.


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sources: Switches = Switches()
    # The X API accepts 10 as the smallest page size.
    x_max_posts: Annotated[int, Field(ge=10, le=20)] = 10
    mastodon_instance: str = "mastodon.social"
    rss_feeds: Annotated[list[Feed], Field(max_length=30)] = DEFAULT_FEEDS

    @field_validator("mastodon_instance")
    @classmethod
    def _host_only(cls, value: str) -> str:
        if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9-]+\.)+[a-z]{2,}", value):
            raise ValueError("must be a host name such as mastodon.social")
        return value


@dataclass(frozen=True)
class Settings:
    # repr=False keeps keys out of logs and tracebacks.
    nvd_api_key: str | None = field(default=None, repr=False)
    github_token: str | None = field(default=None, repr=False)
    mastodon_token: str | None = field(default=None, repr=False)
    x_bearer_token: str | None = field(default=None, repr=False)
    reddit_client_id: str | None = field(default=None, repr=False)
    reddit_client_secret: str | None = field(default=None, repr=False)
    environment_file: Path | None = field(default=None, repr=False)
    config: Config = field(default_factory=Config)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        """Read the process environment. Raises ConfigError if the configuration file is invalid."""
        env = os.environ if env is None else env

        def get(name: str) -> str | None:
            value = env.get(name, "").strip()
            # MCP clients may pass an unresolved placeholder like ${NAME} for a missing variable.
            return None if not value or value.startswith("${") else value

        config_file = get("THREAT_INTEL_CONFIG_FILE")
        environment_file = get("THREAT_INTEL_ENV_FILE")
        return cls(
            nvd_api_key=get("NVD_API_KEY"),
            # A dedicated name, so a broad GITHUB_TOKEN from the shell is never picked up.
            github_token=get("THREAT_INTEL_GITHUB_TOKEN"),
            mastodon_token=get("MASTODON_TOKEN"),
            x_bearer_token=get("X_BEARER_TOKEN"),
            reddit_client_id=get("REDDIT_CLIENT_ID"),
            reddit_client_secret=get("REDDIT_CLIENT_SECRET"),
            environment_file=Path(environment_file).expanduser() if environment_file else None,
            config=load_model(Path(config_file).expanduser(), Config) if config_file else Config(),
        )
