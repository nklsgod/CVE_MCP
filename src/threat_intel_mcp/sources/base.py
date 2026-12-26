"""Common interface of all sources."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

from ..http import Fetched, Http
from ..models import Trust
from ..sanitize import EXCERPT_LIMIT, clean_text, clean_url, clean_value
from ..settings import Settings
from ..versions import AffectedProduct

RecordState = Literal["published", "reserved", "rejected", "absent"]


@dataclass(frozen=True)
class Context:
    """What a source may use. Environment data is deliberately not part of it."""

    http: Http
    settings: Settings
    days: int = 30


@dataclass(eq=False)
class Item:
    """Evidence before it gets its ID."""

    source: str
    author: str | None
    url: str
    published: str | None
    retrieved_at: str
    trust: Trust
    excerpt: str
    truncated: bool
    item_url: str | None = None
    item_url_derived: bool = False


@dataclass
class Finding:
    """A structured value and the evidence that supports it."""

    field: str
    value: Any
    items: list[Item]


@dataclass
class Link:
    url: str
    tags: list[str]
    item: Item


@dataclass
class SourceResult:
    items: list[Item] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    # Only set by the sources that hold the CVE record itself.
    record: RecordState | None = None
    has_record: bool = True
    # Complete product data for the local environment match, not part of the answer.
    affected: list[tuple[AffectedProduct, Item]] = field(default_factory=list)

    def item(
        self,
        source: str,
        page: Fetched,
        excerpt: str,
        *,
        trust: Trust,
        author: str | None = None,
        published: str | None = None,
        limit: int = EXCERPT_LIMIT,
        item_url: Any = None,
        item_url_derived: bool = False,
    ) -> Item:
        text, truncated = clean_text(excerpt, limit)
        item = Item(
            source=source,
            author=clean_value(author, 100) if author else None,
            url=page.url,
            published=clean_value(published, 40) if published else None,
            retrieved_at=page.retrieved_at,
            trust=trust,
            excerpt=text,
            truncated=truncated,
            item_url=clean_url(item_url),
            item_url_derived=item_url_derived,
        )
        self.items.append(item)
        return item

    def add(self, name: str, value: Any, item: Item) -> None:
        self.findings.append(Finding(name, clean_value(value), [item]))

    def add_all(self, name: str, value: Any, items: list[Item]) -> None:
        self.findings.append(Finding(name, clean_value(value), list(items)))

    def link(self, url: Any, tags: Any, item: Item) -> None:
        cleaned = clean_url(url)
        if cleaned:
            names = [clean_value(str(t), 60) for t in (tags or [])][:8]
            self.links.append(Link(cleaned, names, item))


class Source(ABC):
    name: str
    key: str  # Name of the on/off switch in the configuration.
    timeout: float = 20.0

    def skip_reason(self, settings: Settings) -> str | None:
        """Why this source cannot be queried, e.g. a missing key. None means it can."""
        return None

    @abstractmethod
    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        """Collect evidence. Raise SourceError on failure."""
