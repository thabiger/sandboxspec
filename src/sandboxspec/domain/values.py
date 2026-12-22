"""Pure value validation for configuration names, paths, settings and endpoints.

These rules perform no I/O and preserve the existing validation order, error
types and messages consumed by safe file adapters and schema loaders.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from pathlib import Path
from typing import Protocol, cast

from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.operations import RuleTemplateMode

MAX_CONFIG_BYTES = 1_000_000
MAX_DEPTH = 32
MAX_ITEMS = 10_000
MAX_NATIVE_VALUE_DEPTH = 10
CONTROL_CHAR_LIMIT = 0x20
HOST_PORT_RANGE_SIZE = 2
WORKSPACE_DIR = ".sandbox"
WORKSPACE_MANIFEST = "sandbox.yaml"
CATALOG_PREFIX = "catalog:"
NAMED_CONFIG_KINDS = ("profiles", "templates")

PROJECT_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,46}[a-z0-9])?$")
PROFILE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,46}$")
SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
GUEST_PATH_RE = re.compile(r"^/")
RESERVED_PROJECT_NAMES = {
    "default",
    "sbx",
    "sandbox",
    "opencode",
    "agent",
    "host",
    "cloud",
}


class ParsedUrl(Protocol):
    """Minimal parsed-URL surface required by inference endpoint validation."""

    @property
    def scheme(self) -> str:
        """Return the URL scheme."""

    @property
    def hostname(self) -> str | None:
        """Return the URL hostname without brackets."""

    @property
    def username(self) -> str | None:
        """Return embedded user information, if any."""

    @property
    def password(self) -> str | None:
        """Return embedded password information, if any."""

    @property
    def port(self) -> int | None:
        """Return the explicit port, or None when omitted."""


def _reject_control(value: str, where: str) -> None:
    if any(ord(char) < CONTROL_CHAR_LIMIT and char not in "\n\t" for char in value):
        raise ConfigError(f"control character is not allowed at {where}")
    if "\x00" in value:
        raise ConfigError(f"NUL byte is not allowed at {where}")


def _mapping(value: object, where: str, *, allowed: set[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    if allowed is not None:
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise ConfigError(f"unsupported keys in {where}: {', '.join(unknown)}")
    return cast("dict[str, object]", value)


def _list(value: object, where: str) -> list[object]:
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list")
    return cast("list[object]", value)


def _str(value: object, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string")
    _reject_control(value, where)
    if not allow_empty and not value:
        raise ConfigError(f"{where} may not be empty")
    return value


def _bool(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be a boolean")
    return value


def _int(value: object, where: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"{where} must be between {minimum} and {maximum}")
    return value


def _enum(value: object, where: str, choices: set[str]) -> str:
    text = _str(value, where)
    if text not in choices:
        raise ConfigError(f"{where} must be one of: {', '.join(sorted(choices))}")
    return text


def validate_setting_key(key: str, where: str = "setting") -> str:
    """Validate a native setting name used in trusted configuration."""
    _str(key, where)
    if not SETTING_KEY_RE.fullmatch(key):
        raise ConfigError(f"{where} is not a valid native setting name: {key!r}")
    return key


def _validate_native_mapping(value: dict[object, object], where: str, *, depth: int) -> None:
    for key, child in value.items():
        if not isinstance(key, str):
            raise ConfigError(f"native mapping key must be a string at {where}")
        validate_setting_key(key, f"{where} key")
        validate_native_value(child, f"{where}.{key}", depth=depth + 1)


def _validate_native_list(value: list[object], where: str, *, depth: int) -> None:
    for index, child in enumerate(value):
        validate_native_value(child, f"{where}[{index}]", depth=depth + 1)


def _validate_native_limits(value: object, where: str, depth: int) -> None:
    if depth > MAX_NATIVE_VALUE_DEPTH:
        raise ConfigError(f"native setting value is nested too deeply at {where}")
    if value is None:
        raise ConfigError(f"null is not supported as a native setting value at {where}")


def _validate_native_float(value: float, where: str) -> None:
    if not math.isfinite(value):
        raise ConfigError(f"non-finite number at {where}")


def _validate_native_shape(value: object, where: str, depth: int) -> None:
    if isinstance(value, float):
        _validate_native_float(value, where)
    elif isinstance(value, str):
        _reject_control(value, where)
    elif isinstance(value, list):
        _validate_native_list(cast("list[object]", value), where, depth=depth)
    elif isinstance(value, dict):
        _validate_native_mapping(cast("dict[object, object]", value), where, depth=depth)
    elif not isinstance(value, (bool, int)):
        raise ConfigError(f"unsupported native value at {where}: {type(value).__name__}")


def validate_native_value(value: object, where: str, *, depth: int = 0) -> None:
    """Validate a JSON-compatible native setting value."""
    _validate_native_limits(value, where, depth)
    _validate_native_shape(value, where, depth)


def validate_project_name(name: object, where: str = "project.name") -> str:
    """Validate a project name against the reserved-name policy."""
    text = _str(name, where)
    if not PROJECT_NAME_RE.fullmatch(text):
        raise ConfigError(f"{where} does not match ^[a-z][a-z0-9-]{{0,46}}[a-z0-9]$: {text!r}")
    if text in RESERVED_PROJECT_NAMES:
        raise ConfigError(f"{where} uses a reserved name: {text}")
    return text


def validate_guest_path(value: object, where: str) -> str:
    """Validate a safe absolute path inside the guest."""
    text = _str(value, where)
    if not text.startswith("/") or text == "/" or ".." in Path(text).parts:
        raise ConfigError(f"{where} must be a safe absolute guest path: {text!r}")
    return text


def validate_host_port(value: object, where: str) -> int:
    """Validate a TCP or UDP host port."""
    return _int(value, where, minimum=1, maximum=65535)


def validate_detect_pattern(value: object, where: str) -> str:
    """Validate a relative POSIX template detection path pattern."""
    pattern = _str(value, where)
    if pattern.startswith("/") or "\\" in pattern:
        raise ConfigError(f"{where} must be a relative POSIX path pattern")
    if "**" in pattern:
        raise ConfigError(f"{where} may not use recursive '**' patterns")
    parts = pattern.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ConfigError(f"{where} may not contain empty, '.', or '..' path segments")
    return pattern


def workspace_config_dir(project_root: str | Path) -> Path:
    """Return the project-owned sandbox configuration directory."""
    return Path(project_root) / WORKSPACE_DIR


def workspace_manifest_path(project_root: str | Path) -> Path:
    """Return the project-owned workspace manifest path."""
    return workspace_config_dir(project_root) / WORKSPACE_MANIFEST


_IPV6_DESTINATION_RE = re.compile(r"\[[0-9a-fA-F:]+\](?::\d+)?")
_IPV6_CIDR_RE = re.compile(r"\[[0-9a-fA-F:]+\](?:/\d{1,3})?")


def _reject_destination_delimiters(text: str, where: str) -> None:
    if any(char.isspace() for char in text):
        raise ConfigError(f"{where} may not contain whitespace")
    if "://" in text or "@" in text:
        raise ConfigError(f"{where} must be a host[:port], not a URL or credential")


def _reject_destination_path(text: str, where: str) -> None:
    if "/" not in text or _IPV6_DESTINATION_RE.fullmatch(text):
        return
    if _IPV6_CIDR_RE.fullmatch(text):
        raise ConfigError(f"{where} CIDR rules are not allowed for managed allow rules")
    raise ConfigError(f"{where} must be an exact host or IP with an explicit port")


def _reject_destination_wildcard(text: str, where: str, *, allow_wildcards: bool) -> None:
    if "*" in text and not allow_wildcards:
        raise ConfigError(f"{where} broad wildcard allow rules are forbidden")


def _reject_destination_shape(text: str, where: str, *, allow_wildcards: bool) -> None:
    _reject_destination_delimiters(text, where)
    _reject_destination_path(text, where)
    _reject_destination_wildcard(text, where, allow_wildcards=allow_wildcards)


def _split_bracketed_destination(text: str, where: str) -> tuple[str, int | None]:
    match = re.fullmatch(r"\[([0-9a-fA-F:]+)\](?::(\d+))?", text)
    if not match:
        raise ConfigError(f"{where} has an invalid IPv6 destination")
    port_text = match.group(2)
    return match.group(1), int(port_text) if port_text else None


def _split_host_and_port(text: str, where: str) -> tuple[str, int | None]:
    if ":" not in text:
        return text, None
    host_part, port_text = text.rsplit(":", 1)
    if not port_text.isdigit():
        raise ConfigError(f"{where} has an invalid port")
    return host_part, int(port_text)


def _split_destination_host_port(text: str, where: str) -> tuple[str, int | None]:
    if text.startswith("["):
        return _split_bracketed_destination(text, where)
    return _split_host_and_port(text, where)


def _validate_destination(
    value: object, where: str, *, allow_wildcards: bool
) -> tuple[str, int | None]:
    text = _str(value, where)
    _reject_destination_shape(text, where, allow_wildcards=allow_wildcards)
    host_part, port = _split_destination_host_port(text, where)
    if not host_part:
        raise ConfigError(f"{where} has an empty host")
    if port is not None:
        validate_host_port(port, f"{where} port")
    if not allow_wildcards and port is None:
        raise ConfigError(f"{where} must include an explicit port")
    return host_part.lower().rstrip("."), port


def _parse_endpoint_url(
    endpoint: str, where: str, parse_url: Callable[[str], ParsedUrl]
) -> ParsedUrl:
    try:
        return parse_url(endpoint)
    except ValueError as exc:
        raise ConfigError(f"{where} is not a valid URL: {exc}") from exc


def _validate_endpoint_authority(parsed: ParsedUrl, where: str) -> None:
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{where} must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise ConfigError(f"{where} must not embed credentials")


def _endpoint_port(parsed: ParsedUrl, where: str) -> int:
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{where} has an invalid port: {exc}") from exc
    if port is not None:
        return port
    return 443 if parsed.scheme == "https" else 80


def _endpoint_host(parsed: ParsedUrl) -> str:
    host = cast("str", parsed.hostname)
    if ":" in host:
        return f"[{host}]"
    return host


def normalize_inference_endpoint(
    value: str,
    where: str = "inference endpoint",
    *,
    parse_url: Callable[[str], ParsedUrl],
) -> tuple[str, str]:
    """Validate an absolute HTTP(S) inference endpoint using an injected URL parser.

    URL parsing is supplied by the caller so this domain rule keeps no
    framework or I/O imports; validation and error messages stay identical.

    Args:
        value: Endpoint string to validate.
        where: Field label used in error messages.
        parse_url: Parser returning an object with scheme/hostname/credential/port.

    Returns:
        The original endpoint and normalized ``host:port`` destination.

    Raises:
        ConfigError: The endpoint is not an absolute credential-free http(s) URL.
    """
    endpoint = _str(value, where)
    parsed = _parse_endpoint_url(endpoint, where, parse_url)
    _validate_endpoint_authority(parsed, where)
    port = _endpoint_port(parsed, where)
    return endpoint, f"{_endpoint_host(parsed)}:{port}"


def inference_endpoint_destination(
    value: str,
    where: str = "inference endpoint",
    *,
    parse_url: Callable[[str], ParsedUrl],
) -> str:
    """Return the exact ``host:port`` network destination for an inference endpoint."""
    return normalize_inference_endpoint(value, where, parse_url=parse_url)[1]


def _validate_destination_template(value: object, where: str, *, allow_wildcards: bool) -> None:
    text = _str(value, where)
    names = variables.validate_template(text, where)
    if not names:
        _validate_destination(text, where, allow_wildcards=allow_wildcards)
        return
    _reject_destination_delimiters(text, where)
    if "/" in text:
        raise ConfigError(f"{where} may not contain a path or CIDR when using variables")
    _reject_destination_wildcard(text, where, allow_wildcards=allow_wildcards)


def _add_rule_reason(result: dict[str, object], rule: dict[str, object], where: str) -> None:
    if "reason" in rule:
        result["reason"] = _str(rule["reason"], f"{where}.reason")


def _add_rule_protocol(result: dict[str, object], rule: dict[str, object], where: str) -> None:
    if "protocol" in rule:
        result["protocol"] = _enum(
            rule["protocol"],
            f"{where}.protocol",
            {"tcp", "udp", "tcp4", "tcp6", "udp4", "udp6"},
        )


def _add_rule_method(result: dict[str, object], rule: dict[str, object], where: str) -> None:
    if "method" in rule:
        method = _str(rule["method"], f"{where}.method").upper()
        if method != "ANY" and not re.fullmatch(r"[A-Z]+", method):
            raise ConfigError(f"{where}.method is not a valid HTTP method")
        result["method"] = method


def _add_rule_path(result: dict[str, object], rule: dict[str, object], where: str) -> None:
    if "path" in rule:
        path = _str(rule["path"], f"{where}.path")
        if not path.startswith("/"):
            raise ConfigError(f"{where}.path must start with /")
        result["path"] = path


def _add_rule_query(result: dict[str, object], rule: dict[str, object], where: str) -> None:
    if "query" in rule:
        query = _mapping(rule["query"], f"{where}.query")
        result["query"] = {
            _str(key, f"{where}.query key"): _str(value, f"{where}.query value")
            for key, value in query.items()
        }


def validate_rule(
    entry: object,
    where: str,
    *,
    decision: str,
    template_mode: RuleTemplateMode = RuleTemplateMode.FORBIDDEN,
) -> dict[str, object]:
    """Validate and normalize one network rule entry.

    Args:
        entry: Raw rule mapping to validate.
        where: Descriptive source path used in configuration errors.
        decision: Rule decision (``allow`` or ``deny``).
        template_mode: Whether destination variables may use strict templates.

    Returns:
        Normalized rule mapping without decision or unknown keys.

    Raises:
        ConfigError: The rule shape, destination, qualifiers or templates are invalid.
    """
    allowed = {"destination", "reason", "protocol", "method", "path", "query"}
    rule = _mapping(entry, where, allowed=allowed)
    if "destination" not in rule:
        raise ConfigError(f"{where}.destination is required")
    allow_wildcards = decision == "deny"
    destination = rule["destination"]
    if template_mode is RuleTemplateMode.ALLOWED:
        _validate_destination_template(
            destination, f"{where}.destination", allow_wildcards=allow_wildcards
        )
    else:
        _validate_destination(destination, f"{where}.destination", allow_wildcards=allow_wildcards)
    result: dict[str, object] = {"destination": destination}
    _add_rule_reason(result, rule, where)
    _add_rule_protocol(result, rule, where)
    _add_rule_method(result, rule, where)
    _add_rule_path(result, rule, where)
    _add_rule_query(result, rule, where)
    return result
