import asyncio
import gzip

import httpcore2
import httpx2
import pytest

from threat_intel_mcp.http import BlockedUrl, GuardedBackend, GuardedTransport, Http, SourceError, is_public_ip

pytestmark = pytest.mark.anyio


def client(handler, **kwargs) -> Http:
    return Http(transport=httpx2.MockTransport(handler), retry_delay=0, **kwargs)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
        "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fe80::1%eth0", "fc00::1", "ff02::1",
        "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:7f00:1::", "not-an-ip",
    ],
)  # fmt: skip
async def test_non_public_addresses(address):
    assert not is_public_ip(address)


async def test_public_addresses():
    assert is_public_ip("8.8.8.8") and is_public_ip("2606:4700::1111") and is_public_ip("64:ff9b::808:808")


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/", "file:///etc/passwd", "https://127.0.0.1/", "https://[::1]/", "https://10.1.2.3/",
        "https://example.com:8443/", "https://user:pw@example.com/",
    ],
)  # fmt: skip
async def test_blocked_urls_directly_and_after_redirect(url):
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx2.Response(302, headers={"location": url})

    with pytest.raises(BlockedUrl):
        await client(handler).get(url)
    assert seen == []
    with pytest.raises(BlockedUrl):
        await client(handler).get("https://start.example.com/")
    assert seen == ["start.example.com"]


class RecordingBackend(httpcore2.AsyncNetworkBackend):
    def __init__(self):
        self.hosts = []

    async def connect_tcp(self, host, *args, **kwargs):
        self.hosts.append(host)
        raise httpcore2.ConnectError("stop")


async def test_names_are_checked_and_pinned_to_the_checked_address():
    async def private(host, port):
        return ["8.8.8.8", "10.0.0.5"]

    async def public(host, port):
        return ["8.8.8.8"]

    inner = RecordingBackend()
    with pytest.raises(BlockedUrl):
        await GuardedBackend(inner, private).connect_tcp("evil.example.com", 443)
    assert inner.hosts == []
    with pytest.raises(httpcore2.ConnectError):
        await GuardedBackend(inner, public).connect_tcp("ok.example.com", 443)
    assert inner.hosts == ["8.8.8.8"]


async def test_real_transport_uses_the_guard():
    """Fails if an httpx2 update stops using the pool that GuardedTransport installs."""

    async def private(host, port):
        return ["169.254.169.254"]

    transport = GuardedTransport()
    transport._pool._network_backend._resolver = private
    http = Http(transport=transport)
    with pytest.raises(BlockedUrl):
        await http.get("https://metadata.example.com/")
    await http.aclose()


async def test_api_key_is_not_forwarded_to_another_host():
    keys = {}

    def handler(request):
        keys[request.url.host] = request.headers.get("apiKey")
        if request.url.host == "a.example.com":
            return httpx2.Response(302, headers={"location": "https://b.example.com/"})
        return httpx2.Response(200, content=b"{}")

    await client(handler).get("https://a.example.com/", headers={"apiKey": "secret"})
    assert keys == {"a.example.com": "secret", "b.example.com": None}


async def test_size_limit_counts_decompressed_bytes():
    bomb = gzip.compress(b"0" * 3_000_000)

    def handler(request):
        return httpx2.Response(200, content=bomb, headers={"content-encoding": "gzip"})

    with pytest.raises(SourceError, match="larger"):
        await client(handler).get("https://example.com/", max_bytes=1024 * 1024)


async def test_redirect_loop_ends():
    def handler(request):
        return httpx2.Response(302, headers={"location": "https://example.com/again"})

    with pytest.raises(SourceError, match="redirects"):
        await client(handler).get("https://example.com/")


async def test_cache_shares_parallel_requests_but_not_failures():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(500 if len(calls) == 1 else 200, content=b"{}")

    http = client(handler)
    with pytest.raises(SourceError, match="500"):
        await http.get("https://example.com/")
    pages = await asyncio.gather(*(http.get("https://example.com/") for _ in range(5)))
    assert len(calls) == 2
    assert [p.from_cache for p in pages].count(False) == 1
    assert len({p.retrieved_at for p in pages}) == 1


async def test_one_retry_on_temporary_errors():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(503 if len(calls) == 1 else 200, content=b"{}")

    assert (await client(handler).get("https://example.com/")).status == 200
    assert len(calls) == 2


async def test_rate_limit_reports_long_waits():
    http = client(lambda r: httpx2.Response(200, content=b"{}"), rates={"example.com": (2, 30.0)})
    await http.get("https://example.com/1")
    await http.get("https://example.com/2")
    with pytest.raises(SourceError, match="rate limit"):
        await http.get("https://example.com/3")
