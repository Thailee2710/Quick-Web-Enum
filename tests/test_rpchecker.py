import asyncio
from unittest.mock import patch

import pytest

from quick_web_enum.core import EndpointFinding
from rpchecker.checker import site_is_online, site_is_online_async

URLS = ["http://example.com/", "https://example.com/"]


def _ok():
    return EndpointFinding(URLS[0], 200, 10, "text/html")


def _fail(error):
    return EndpointFinding(URLS[0], None, 0, "", error=error)


def test_site_is_online_returns_true_when_first_probe_succeeds():
    with patch("rpchecker.checker.build_probe_urls", return_value=URLS), patch(
        "rpchecker.checker.probe_url", return_value=_ok()
    ) as probe:
        assert site_is_online("example.com") is True
    probe.assert_called_once_with(URLS[0], timeout=2)


def test_site_is_online_raises_last_error_when_all_probes_fail():
    with patch("rpchecker.checker.build_probe_urls", return_value=URLS), patch(
        "rpchecker.checker.probe_url", side_effect=[_fail("refused"), _fail("timed out")]
    ), pytest.raises(Exception, match="timed out"):
        site_is_online("example.com")


def test_site_is_online_async_matches_sync_behavior():
    with patch("rpchecker.checker.build_probe_urls", return_value=URLS), patch(
        "rpchecker.checker.probe_url", return_value=_ok()
    ):
        assert asyncio.run(site_is_online_async("example.com")) is True

    with patch("rpchecker.checker.build_probe_urls", return_value=URLS), patch(
        "rpchecker.checker.probe_url", return_value=_fail("refused")
    ), pytest.raises(Exception, match="refused"):
        asyncio.run(site_is_online_async("example.com"))
