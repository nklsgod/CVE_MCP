"""The only outbound HTTP path: HTTPS only, SSRF-safe, bounded, cached, rate limited."""

import asyncio
import ipaddress
import json
import socket
import ssl
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

import httpcore2
import httpx2

from . import __version__

MB = 1024 * 1024
MAX_REDIRECTS = 5
MAX_CACHE_ENTRIES = 128
MAX_RATE_WAIT = 10.0
RETRY_STATUS = {429, 502, 503, 504}
DEFAULT_RATE = (10, 1.0)

Resolver = Callable[[str, int], Awaitable[list[str]]]


class SourceError(Exception):
    """A source failed. The message is shown to the client, so it never contains secrets."""


class BlockedUrl(SourceError):
    """The URL or the address behind it is not allowed."""


def is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        # IPv4 addresses embedded in IPv6 must not bypass the check.
        nat64 = ip in ipaddress.ip_network("64:ff9b::/96")
        embedded = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if nat64:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            return is_public_ip(str(embedded))
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def check_url(url: httpx2.URL) -> None:
    if url.scheme != "https":
        raise BlockedUrl("blocked: only HTTPS is allowed")
    if not url.host or url.userinfo:
        raise BlockedUrl("blocked: malformed URL")
    if url.port not in (None, 443):
        raise BlockedUrl("blocked: only port 443 is allowed")
    host = url.host.strip("[]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return  # A name; GuardedBackend checks what it resolves to.
    if not is_public_ip(host):
        raise BlockedUrl("blocked: non-public IP address")


async def _resolve(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class GuardedBackend(httpcore2.AsyncNetworkBackend):
    """Resolves names itself and connects to the checked address.

    Connecting to the address rather than the name closes the DNS rebinding gap. TLS still
    verifies the certificate against the original host name.
    """

    def __init__(self, inner: httpcore2.AsyncNetworkBackend | None = None, resolver: Resolver = _resolve):
        self._inner = inner or httpcore2.AnyIOBackend()
        self._resolver = resolver

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        try:
            addresses = await self._resolver(host, port)
        except OSError as exc:
            raise httpcore2.ConnectError("name resolution failed") from exc
        if not addresses or not all(is_public_ip(a) for a in addresses):
            raise BlockedUrl("blocked: host resolves to a non-public IP address")
        # IPv4 first: hosts without working IPv6 would otherwise wait for a timeout.
        addresses.sort(key=lambda a: ":" in a)
        error: Exception | None = None
        for address in addresses[:4]:
            try:
                return await self._inner.connect_tcp(address, port, timeout, local_address, socket_options)
            except (httpcore2.ConnectError, httpcore2.ConnectTimeout) as exc:
                error = exc
        assert error is not None
        raise error

    async def connect_unix_socket(self, *args: Any, **kwargs: Any) -> httpcore2.AsyncNetworkStream:
        raise BlockedUrl("blocked: unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class GuardedTransport(httpx2.AsyncHTTPTransport):
    def __init__(self) -> None:
        super().__init__(trust_env=False)
        # httpx2 has no public option for a network backend. A test guards this line.
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=httpx2.create_ssl_context(trust_env=False),
            max_connections=20,
            keepalive_expiry=5.0,
            network_backend=GuardedBackend(),
        )


@dataclass(frozen=True)
class Fetched:
    url: str
    status: int
    body: bytes
    retrieved_at: str
    from_cache: bool = False

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except (ValueError, RecursionError) as exc:
            raise SourceError("source returned invalid JSON") from exc


class RateLimit:
    def __init__(self, calls: int, seconds: float):
        self.calls, self.seconds = calls, seconds
        self._times: deque[float] = deque()

    async def acquire(self) -> None:
        while True:
            now = time.monotonic()
            while self._times and now - self._times[0] >= self.seconds:
                self._times.popleft()
            if len(self._times) < self.calls:
                self._times.append(now)
                return
            wait = self.seconds - (now - self._times[0])
            if wait > MAX_RATE_WAIT:
                raise SourceError(f"local rate limit reached, retry in {int(wait) + 1} s")
            await asyncio.sleep(wait + 0.01)


class Http:
    """Shared client. Only sources use it, and it never sees environment data."""

    def __init__(
        self,
        transport: httpx2.AsyncBaseTransport | None = None,
        rates: Mapping[str, tuple[int, float]] | None = None,
        retry_delay: float = 1.0,
    ):
        self._client = httpx2.AsyncClient(
            transport=transport or GuardedTransport(),
            follow_redirects=False,  # Redirects are followed below, with a check per hop.
            trust_env=False,
            timeout=httpx2.Timeout(20.0, connect=8.0),
            headers={"User-Agent": f"threat-intel-mcp/{__version__}"},
        )
        self._rates = dict(rates or {})
        self._limits: dict[str, RateLimit] = {}
        self._cache: OrderedDict[str, tuple[float, Fetched]] = OrderedDict()
        self._locks: dict[str, asyncio.Lock] = {}
        self._retry_delay = retry_delay

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get(
        self,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        ttl: float = 3600,
        max_bytes: int = 5 * MB,
        allow: tuple[int, ...] = (),
    ) -> Fetched:
        """GET a URL. Non-200 statuses raise unless listed in `allow`. Failures are not cached."""
        target = httpx2.URL(url, params=dict(params)) if params else httpx2.URL(url)
        key = str(target)
        lock = self._locks.setdefault(key, asyncio.Lock())
        try:
            async with lock:  # Parallel calls for the same URL share one request.
                hit = self._cache.get(key)
                if hit and hit[0] > time.monotonic():
                    self._cache.move_to_end(key)
                    return replace(hit[1], from_cache=True)
                fetched = await self._fetch("GET", target, dict(headers or {}), max_bytes)
                if fetched.status != 200 and fetched.status not in allow:
                    raise SourceError(f"HTTP {fetched.status}")
                self._cache[key] = (time.monotonic() + ttl, fetched)
                while len(self._cache) > MAX_CACHE_ENTRIES:
                    self._cache.popitem(last=False)
                return fetched
        finally:
            if not lock.locked():
                self._locks.pop(key, None)

    async def post_form(self, url: str, data: Mapping[str, str], headers: Mapping[str, str]) -> Fetched:
        """POST a form, only used to obtain an access token. Never cached, never redirected."""
        fetched = await self._fetch("POST", httpx2.URL(url), dict(headers), MB, dict(data))
        if fetched.status != 200:
            raise SourceError(f"HTTP {fetched.status}")
        return fetched

    async def _fetch(
        self,
        method: str,
        url: httpx2.URL,
        headers: dict[str, str],
        max_bytes: int,
        data: dict[str, str] | None = None,
    ) -> Fetched:
        retried = False
        redirects = 0
        while True:
            check_url(url)
            await self._limit(url.host).acquire()
            try:
                async with self._client.stream(method, url, headers=headers, data=data) as response:
                    if response.status_code in RETRY_STATUS and not retried:
                        retried = True
                        await asyncio.sleep(self._retry_delay)
                        continue
                    location = response.headers.get("location")
                    if method == "GET" and response.is_redirect and location:
                        redirects += 1
                        if redirects > MAX_REDIRECTS:
                            raise SourceError("too many redirects")
                        target = url.join(location)
                        if target.host != url.host:
                            headers = {}  # Never forward API keys to another host.
                        url = target
                        continue
                    body = await self._read(response, max_bytes)
            except httpx2.TimeoutException as exc:
                raise SourceError("timeout") from exc
            except (httpx2.HTTPError, httpx2.InvalidURL) as exc:
                raise SourceError(f"connection failed ({type(exc).__name__})") from exc
            except ssl.SSLError as exc:
                raise SourceError("TLS error") from exc
            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            return Fetched(str(url), response.status_code, body, now)

    @staticmethod
    async def _read(response: httpx2.Response, max_bytes: int) -> bytes:
        body = bytearray()
        # Counts decompressed bytes, so a compression bomb is stopped as well.
        async for chunk in response.aiter_bytes(64 * 1024):
            body += chunk
            if len(body) > max_bytes:
                raise SourceError(f"response larger than {max_bytes // MB} MB")
        return bytes(body)

    def _limit(self, host: str) -> RateLimit:
        if host not in self._limits:
            self._limits[host] = RateLimit(*self._rates.get(host, DEFAULT_RATE))
        return self._limits[host]
