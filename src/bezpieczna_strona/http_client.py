"""Read-only HTTP requests shared by the audit, the site map and the scan job."""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

USER_AGENT = "BezpiecznaStrona-Security-Audit/1.2"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"})
# Some servers list a directory for a few seconds. A shorter limit made the audit miss it without a word.
DEFAULT_TIMEOUT = 8.0
_MAX_BODY = 512 * 1024


@dataclass(frozen=True, slots=True)
class HttpResponse:
    url: str
    final_url: str
    status: int
    content_type: str
    body: str
    headers: dict[str, str]
    set_cookies: tuple[str, ...] = ()
    raw_head: bytes = b""


@dataclass(frozen=True, slots=True)
class Certificate:
    """What the browser would think about the HTTPS certificate."""

    problem_code: int = 0
    problem: str = ""
    days_left: int | None = None


def is_local(url: str) -> bool:
    return (urlsplit(url).hostname or "").lower() in LOCAL_HOSTS


def from_this_computer(url: str) -> str:
    """The scanner in Docker reaches this computer as host.docker.internal, the panel as 127.0.0.1."""
    return re.sub(r"^(https?://)host\.docker\.internal", r"\g<1>127.0.0.1", url, flags=re.IGNORECASE)


def plain_address(url: str) -> str:
    """https://www.Firma.pl:443/a -> https://www.firma.pl/a

    Some servers write the default port in a redirect. ZAP drops it from links, so with the port in the address of
    the scan every link looks like one to another site.
    """
    parts = urlsplit(url)
    login, at, host = parts.netloc.rpartition("@")
    host = host.lower().removesuffix({"http": ":80", "https": ":443"}.get(parts.scheme, ""))
    return urlunsplit(parts._replace(netloc=f"{login}{at}{host}"))


def open_url(
    request: urllib.request.Request,
    timeout: float,
    *handlers: urllib.request.BaseHandler,
    verify: bool = True,
):
    chain = list(handlers)
    if is_local(request.full_url):
        chain.append(urllib.request.ProxyHandler({}))
    if not verify:
        chain.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*chain).open(request, timeout=timeout)


def fetch(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    verify: bool = True,
    follow: bool = True,
) -> HttpResponse | None:
    """The response, also for 4xx and 5xx. None when the server did not answer.

    With `follow=False` a redirect is returned as it came.
    """
    request = urllib.request.Request(
        url, data=data, method=method, headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})}
    )
    redirects = _RedirectCookies() if follow else _NoRedirects()
    try:
        try:
            response = open_url(request, timeout, redirects, verify=verify)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read(_MAX_BODY)
            cookies = [*(redirects.cookies if follow else ()), *(response.headers.get_all("Set-Cookie") or ())]
            return HttpResponse(
                url=url,
                final_url=plain_address(response.geturl() or url),
                status=response.status,
                content_type=(response.headers.get("Content-Type") or "").lower(),
                body=raw.decode("utf-8", errors="replace"),
                headers={name.lower(): value for name, value in response.headers.items()},
                set_cookies=tuple(dict.fromkeys(cookies)),
                raw_head=raw[:16],
            )
    except (OSError, ValueError, http.client.HTTPException):
        return None


def check_certificate(url: str, timeout: float = DEFAULT_TIMEOUT) -> Certificate | None:
    """None when the address does not use HTTPS or the connection failed for another reason."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    address = (parts.hostname, parts.port or 443)
    try:
        with (
            socket.create_connection(address, timeout) as raw,
            ssl.create_default_context().wrap_socket(raw, server_hostname=parts.hostname) as secure,
        ):
            expires = ssl.cert_time_to_seconds(secure.getpeercert()["notAfter"])
    except ssl.SSLCertVerificationError as error:
        return Certificate(problem_code=error.verify_code, problem=error.verify_message)
    except (OSError, KeyError, ValueError):
        return None
    return Certificate(days_left=int((expires - time.time()) // 86_400))


class _RedirectCookies(urllib.request.HTTPRedirectHandler):
    """Keeps the cookies set on the way, before the final page."""

    def __init__(self) -> None:
        self.cookies: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.cookies.extend(headers.get_all("Set-Cookie") or ())
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs) -> None:
        return None
