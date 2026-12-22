"""Pure domain URL parsing compatible with the stdlib ``urlparse`` surface.

Keeps project manifest URL validation free of ``urllib`` and I/O imports while
preserving stdlib normalization, IPv6 bracket validation and port error text.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass

# Leading C0 controls and space are stripped before parsing, matching WHATWG.
_WHATWG_C0_CONTROL_OR_SPACE = "".join(chr(code) for code in range(0x21))
_UNSAFE_URL_CHARACTERS = ("\t", "\r", "\n")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.")
_IPV_FUTURE_RE = re.compile(r"\Av[a-fA-F0-9]+\..+\Z")
_NETLOC_DELIMITERS = "/?#"
_MAX_PORT = 65535
_NFKC_UNSAFE_CHARACTERS = "/?#@:"


@dataclass(frozen=True)
class ParsedUrl:
    """Parsed URL scheme and authority matching stdlib ``urlparse`` accessors.

    ``scheme`` and ``netloc`` preserve parser output; ``hostname`` lowercases
    the host while preserving IPv6 zone suffixes, and ``port`` validates the
    textual port lazily to preserve ``urllib.parse`` error timing and messages.
    """

    scheme: str
    netloc: str

    @property
    def username(self) -> str | None:
        """Return the userinfo username, or None when absent."""
        return self._userinfo[0]

    @property
    def password(self) -> str | None:
        """Return the userinfo password, or None when absent."""
        return self._userinfo[1]

    @property
    def hostname(self) -> str | None:
        """Return the lowercased hostname without IPv6 brackets, or None."""
        hostname = self._hostinfo[0]
        if not hostname:
            return None
        name, percent, zone = hostname.partition("%")
        return name.lower() + percent + zone

    @property
    def port(self) -> int | None:
        """Return the explicit port, raising ValueError like ``urlparse``."""
        port = self._hostinfo[1]
        if port is None:
            return None
        if not (port.isdigit() and port.isascii()):
            raise ValueError(f"Port could not be cast to integer value as {port!r}")
        value = int(port)
        if not 0 <= value <= _MAX_PORT:
            raise ValueError("Port out of range 0-65535")
        return value

    @property
    def _userinfo(self) -> tuple[str | None, str | None]:
        userinfo, have_info, _ = self.netloc.rpartition("@")
        if not have_info:
            return None, None
        username, have_password, password = userinfo.partition(":")
        return username, password if have_password else None

    @property
    def _hostinfo(self) -> tuple[str, str | None]:
        _, _, hostinfo = self.netloc.rpartition("@")
        _, have_open_bracket, bracketed = hostinfo.partition("[")
        if have_open_bracket:
            hostname, _, port = bracketed.partition("]")
            _, _, port = port.partition(":")
        else:
            hostname, _, port = hostinfo.partition(":")
        return hostname, port or None


def _clean_url(url: str) -> str:
    cleaned = url.lstrip(_WHATWG_C0_CONTROL_OR_SPACE)
    for character in _UNSAFE_URL_CHARACTERS:
        cleaned = cleaned.replace(character, "")
    return cleaned


def _split_scheme(url: str) -> tuple[str, str]:
    colon = url.find(":")
    if colon <= 0 or not url[0].isascii() or not url[0].isalpha():
        return "", url
    candidate = url[:colon]
    if any(character not in _SCHEME_CHARS for character in candidate):
        return "", url
    return candidate.lower(), url[colon + 1 :]


def _split_netloc(url: str) -> tuple[str, str]:
    if not url.startswith("//"):
        return "", url
    rest = url[2:]
    end = len(rest)
    for delimiter in _NETLOC_DELIMITERS:
        found = rest.find(delimiter)
        if found >= 0:
            end = min(end, found)
    return rest[:end], rest[end:]


def _raise_bracketed_ipv4_error() -> None:
    raise ValueError("An IPv4 address cannot be in brackets")


def _check_bracketed_host(hostname: str) -> None:
    if hostname.startswith("v"):
        if not _IPV_FUTURE_RE.match(hostname):
            raise ValueError("IPvFuture address is invalid")
        return
    address = ipaddress.ip_address(hostname)
    if isinstance(address, ipaddress.IPv4Address):
        _raise_bracketed_ipv4_error()


def _check_bracketed_netloc(netloc: str) -> None:
    hostname_and_port = netloc.rpartition("@")[2]
    before_bracket, have_open_bracket, bracketed = hostname_and_port.partition("[")
    if have_open_bracket:
        if before_bracket:
            raise ValueError("Invalid IPv6 URL")
        hostname, _, port = bracketed.partition("]")
        if port and not port.startswith(":"):
            raise ValueError("Invalid IPv6 URL")
    else:
        hostname = hostname_and_port.partition(":")[0]
    _check_bracketed_host(hostname)


def _check_netloc(netloc: str) -> None:
    if not netloc or netloc.isascii():
        return
    text = netloc
    for character in "@:#?":
        text = text.replace(character, "")
    normalized = unicodedata.normalize("NFKC", text)
    if text == normalized:
        return
    if any(character in normalized for character in _NFKC_UNSAFE_CHARACTERS):
        raise ValueError(f"netloc '{netloc}' contains invalid characters under NFKC normalization")


def _validate_netloc(netloc: str) -> None:
    has_open = "[" in netloc
    has_close = "]" in netloc
    if has_open != has_close:
        raise ValueError("Invalid IPv6 URL")
    if has_open:
        _check_bracketed_netloc(netloc)
    _check_netloc(netloc)


def parse_url(url: str) -> ParsedUrl:
    """Parse scheme and authority with stdlib ``urlparse`` validation.

    Mirrors the ``scheme``, ``hostname``, ``username``, ``password`` and
    ``port`` behavior used by project manifest validation without importing
    ``urllib`` or performing I/O.

    Args:
        url: URL text to parse.

    Returns:
        Parsed URL with normalized scheme and lazily validated port access.

    Raises:
        ValueError: Bracketed hosts or non-ASCII netloc normalization fail;
            invalid port text raises when the returned port property is read.
    """
    cleaned = _clean_url(url)
    scheme, remainder = _split_scheme(cleaned)
    netloc, _ = _split_netloc(remainder)
    _validate_netloc(netloc)
    return ParsedUrl(scheme=scheme, netloc=netloc)


def urlparse(url: str) -> ParsedUrl:
    """Parse a URL using the pure domain parser.

    Args:
        url: URL text to parse.

    Returns:
        Parsed URL exposing stdlib-compatible accessors.
    """
    return parse_url(url)
