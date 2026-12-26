import time

import pytest

from threat_intel_mcp.sanitize import clean_text, clean_url, html_to_text, mentions


@pytest.mark.parametrize("unit", ["\xa0", "\n", " \n", "<", "<!--", "<a ", "&#", "</", "<script>", "]]>", "<![CDATA["])
def test_crafted_text_cannot_block_the_server(unit):
    text = unit * (5_000_000 // len(unit))
    start = time.monotonic()
    clean_text(text)
    clean_text(html_to_text(text))
    assert time.monotonic() - start < 3


def test_html_to_text():
    html = "<p>a &lt;b&gt;</p><style>x</style><!-- hidden --><script>y</script><img alt='z' onerror=q><p>c</p>"
    assert clean_text(html_to_text(html))[0] == "a <b>\n\nc"


def test_mentions_needs_the_exact_id():
    assert mentions("see cve-2021-4422.", "CVE-2021-4422")
    assert not mentions("see CVE-2021-44228", "CVE-2021-4422")
    assert not mentions("GCVE-2021-4422", "CVE-2021-4422")


def test_clean_url():
    assert clean_url("https://example.com/a?b=c") and clean_url("http://example.com")
    for bad in ("javascript:x", "https://a b", "https://a/‮", 'https://a/"x', "//a", None, "https://" + "a" * 600):
        assert clean_url(bad) is None
