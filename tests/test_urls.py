from __future__ import annotations

import pytest

from emailcheck.models import FoundUrl
from emailcheck.urls import MAX_URL_LENGTH, find_html_urls, find_text_urls


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("go to https://a.example/x.", "https://a.example/x"),
        ("(see https://a.example/x)", "https://a.example/x"),
        ("https://en.wiki.example/Foo_(bar)", "https://en.wiki.example/Foo_(bar)"),
        ('"https://a.example/q?x=1&y=2",', "https://a.example/q?x=1&y=2"),
        ("<https://a.example/path>", "https://a.example/path"),
        ("visit www.a.example!", "www.a.example"),
        ("HTTP://A.EXAMPLE/UP", "HTTP://A.EXAMPLE/UP"),
    ],
)
def test_text_url_boundaries(text, expected):
    assert [u.url for u in find_text_urls(text)] == [expected]


def test_text_without_urls():
    assert find_text_urls("no links here, just a.example mentioned") == []


def test_html_ignores_script_and_style_text():
    html = "<style>a{background:url(https://css.example/bg)}</style><script>var u='https://js.example';</script>"
    assert find_html_urls(html) == []


def test_script_src_is_still_reported():
    assert find_html_urls('<script src="https://cdn.example/x.js"></script>') == [
        FoundUrl("https://cdn.example/x.js", "html_src")
    ]


def test_unclosed_anchor_is_still_reported():
    urls = find_html_urls('<a href="https://a.example/x">open me')
    assert FoundUrl("https://a.example/x", "html_href", "open me") in urls


def test_nested_markup_in_anchor_text_is_flattened():
    urls = find_html_urls('<a href="https://a.example"><b>Pay</b>   <i>now</i></a>')
    assert urls == [FoundUrl("https://a.example", "html_href", "Pay now")]


def test_non_http_hrefs_are_kept_for_analyzers():
    urls = find_html_urls('<a href="mailto:x@a.example">m</a><a href="data:text/html,hi">d</a>')
    assert [u.url for u in urls] == ["mailto:x@a.example", "data:text/html,hi"]


def test_very_long_url_is_truncated():
    (url,) = find_html_urls(f'<img src="data:image/png;base64,{"A" * 10_000}">')
    assert len(url.url) == MAX_URL_LENGTH


def test_broken_html_does_not_raise():
    find_html_urls("<a href='x'<<<>>><img src=><form action>&#xZZZ;</a")
