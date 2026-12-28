"""UrlReputationSource backed by URLhaus (abuse.ch), standard library only.

Terms: the URLhaus Community API is free under "fair use"; commercial use
may require abuse.ch's paid API. Every query needs an Auth-Key (free, from
the abuse.ch authentication portal), read from ABUSECH_AUTH_KEY in .env
(the same key MalwareBazaar uses).

URLhaus tracks malware distribution URLs, not phishing pages, so a "clean"
answer means little for credential phishing. It is one source among many.

Endpoint: POST https://urlhaus-api.abuse.ch/v1/url/ with form field "url".
(The query documentation sits behind an abuse.ch login; this follows the
long-standing v1 API. Check it against the docs when you get a key.)
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from emailcheck.intel.reputation import ReputationAnswer

DEFAULT_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
MAX_RESPONSE_BYTES = 1_000_000


class UrlhausReputation:
    name = "URLhaus"

    def __init__(self, auth_key: str, endpoint: str = DEFAULT_ENDPOINT, timeout: float = 5.0) -> None:
        if not auth_key:
            raise ValueError("URLhaus needs an Auth-Key (ABUSECH_AUTH_KEY)")
        self._auth_key = auth_key
        self._endpoint = endpoint
        self._timeout = timeout

    def check_url(self, url: str) -> ReputationAnswer:
        body = urllib.parse.urlencode({"url": url}).encode("ascii")
        request = urllib.request.Request(
            self._endpoint,
            data=body,
            headers={"Auth-Key": self._auth_key, "User-Agent": "emailcheck/0.1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                data = json.loads(response.read(MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as exc:
            return ReputationAnswer(status="error", detail=f"HTTP {exc.code}")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return ReputationAnswer(status="error", detail=type(exc).__name__)
        return parse_urlhaus(data)


def parse_urlhaus(data: object) -> ReputationAnswer:
    if not isinstance(data, dict):
        return ReputationAnswer(status="error", detail="unexpected response")
    status = data.get("query_status")
    if status == "ok":
        threat = data.get("threat") or "malware"
        url_status = data.get("url_status")
        detail = f"{threat}, {url_status}" if url_status else str(threat)
        return ReputationAnswer(status="malicious", detail=detail)
    if status == "no_results":
        return ReputationAnswer(status="clean")
    return ReputationAnswer(status="error", detail=str(status))
