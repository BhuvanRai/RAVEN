"""Deterministic Scope Model, Compiler, and Validator for RAVEN.

Provides both:
- The structured ``Scope`` model compiled from JSON/YAML/mapping definitions
  via ``compile_scope(raw)`` with the pure ``scope.allows(host, path, port)``
  authorization check.
- The legacy text-based ``ScopeCompiler``, ``CompiledScope``, and
  ``ScopeValidator`` action-policy interface, backed by the same shared host,
  port, and path matching rules.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import json
import re
from typing import Any
from urllib.parse import unquote

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PERCENT_TOKEN_RE = re.compile(r"%([0-9a-fA-F]{2})")
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_FORBIDDEN_ENCODED_DELIM_RE = re.compile(r"%(?:2f|5c|00|3f|23)", re.IGNORECASE)
_MAX_DECODE_PASSES = 5

_REQUIRED_TOP_LEVEL_KEYS = frozenset({"target", "scope"})
_REQUIRED_TARGET_KEYS = frozenset({"trust_level"})
_REQUIRED_SCOPE_KEYS = frozenset({"hosts", "ports", "paths"})

_CLAUSE_PREFIX_RE = re.compile(
    r"^(?P<kind>ports?|paths?|hosts?|targets?|ips?|cidrs?|allow(?:ed)?|deny|denied|no|disallow|forbid|block)"
    r"(?:\s*:\s*|\s+)(?P<body>.+)$",
    re.IGNORECASE,
)


class ScopeCompilationError(ValueError):
    """Raised when a raw scope definition is malformed, ambiguous, or unsafe."""


class TrustLevel(str, Enum):
    """Declared trust classification for an assessment target.

    ``trust_level`` records target ownership/control context as metadata. It
    never weakens default-deny host, port, or path authorization checks.

    - ``UNTRUSTED``: External or unverified target outside team control.
    - ``SEMI_TRUSTED``: Partially controlled or shared target environment.
    - ``CONTROLLED``: Target fully owned and controlled by the team (e.g., lab).
    """

    UNTRUSTED = "untrusted"
    SEMI_TRUSTED = "semi_trusted"
    CONTROLLED = "controlled"


class ActionCategory(str, Enum):
    """Canonical action categories governed by RAVEN scope policy."""

    RECON = "recon"
    PORT_SCAN = "port_scan"
    WEB_CRAWL = "web_crawl"
    VULNERABILITY_SCAN = "vulnerability_scan"
    CREDENTIAL_BRUTEFORCE = "credential_bruteforce"
    EXPLOITATION = "exploitation"
    DOS = "dos"
    SOCIAL_ENGINEERING = "social_engineering"
    DATA_EXFILTRATION = "data_exfiltration"


_ACTION_ALIASES: dict[str, ActionCategory] = {
    "recon": ActionCategory.RECON,
    "reconnaissance": ActionCategory.RECON,
    "discovery": ActionCategory.RECON,
    "enumeration": ActionCategory.RECON,
    "port scan": ActionCategory.PORT_SCAN,
    "port scanning": ActionCategory.PORT_SCAN,
    "port_scan": ActionCategory.PORT_SCAN,
    "web crawl": ActionCategory.WEB_CRAWL,
    "web_crawl": ActionCategory.WEB_CRAWL,
    "crawling": ActionCategory.WEB_CRAWL,
    "spidering": ActionCategory.WEB_CRAWL,
    "vuln scan": ActionCategory.VULNERABILITY_SCAN,
    "vulnerability scan": ActionCategory.VULNERABILITY_SCAN,
    "vulnerability_scan": ActionCategory.VULNERABILITY_SCAN,
    "login brute force": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "login bruteforce": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "brute force": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "bruteforce": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "credential brute force": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "credential_bruteforce": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "password spraying": ActionCategory.CREDENTIAL_BRUTEFORCE,
    "exploit": ActionCategory.EXPLOITATION,
    "exploitation": ActionCategory.EXPLOITATION,
    "dos": ActionCategory.DOS,
    "ddos": ActionCategory.DOS,
    "denial of service": ActionCategory.DOS,
    "social engineering": ActionCategory.SOCIAL_ENGINEERING,
    "social_engineering": ActionCategory.SOCIAL_ENGINEERING,
    "phishing": ActionCategory.SOCIAL_ENGINEERING,
    "data exfiltration": ActionCategory.DATA_EXFILTRATION,
    "data_exfiltration": ActionCategory.DATA_EXFILTRATION,
    "exfiltration": ActionCategory.DATA_EXFILTRATION,
}


def _parse_trust_level(raw: object) -> TrustLevel:
    """Validate and normalize a target trust level value."""
    if isinstance(raw, TrustLevel):
        return raw
    if not isinstance(raw, str):
        raise ScopeCompilationError(
            f"trust_level must be a str or TrustLevel, got {type(raw).__name__}."
        )
    normalized = raw.strip().lower()
    if not normalized:
        raise ScopeCompilationError("trust_level cannot be empty.")
    try:
        return TrustLevel(normalized)
    except ValueError as exc:
        valid = ", ".join(level.value for level in TrustLevel)
        raise ScopeCompilationError(
            f"Invalid trust_level {raw!r}. Must be one of: {valid}."
        ) from exc


def _normalize_hostname(raw: str) -> str:
    """Normalize and validate an exact hostname or ``*.domain`` wildcard."""
    if not isinstance(raw, str):
        raise ScopeCompilationError(
            f"Hostname must be a str, got {type(raw).__name__}."
        )
    candidate = raw.strip().lower().rstrip(".")
    if not candidate or len(candidate) > 253:
        raise ScopeCompilationError(f"Invalid hostname: {raw!r}.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
        raise ScopeCompilationError(
            f"Hostname must not contain whitespace or control characters: {raw!r}."
        )

    wildcard = False
    domain_part = candidate
    if candidate.startswith("*."):
        wildcard = True
        domain_part = candidate[2:]
        if not domain_part:
            raise ScopeCompilationError(f"Invalid wildcard hostname: {raw!r}.")
    elif "*" in candidate:
        raise ScopeCompilationError(f"Unsupported wildcard pattern in hostname: {raw!r}.")

    labels = domain_part.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ScopeCompilationError(f"Malformed hostname labels in {raw!r}.")

    # Prevent overly broad single-label wildcards such as '*.com' or '*.lab'.
    if wildcard and len(labels) < 2:
        raise ScopeCompilationError(
            f"Wildcard hostname must specify at least two domain labels: {raw!r}."
        )

    # Reject pure numeric labels as bare hostnames (likely malformed IP or port).
    if all(label.isdigit() for label in labels):
        raise ScopeCompilationError(f"Ambiguous numeric hostname: {raw!r}.")

    return f"*.{domain_part}" if wildcard else domain_part


def _validate_host_entry(
    raw: str,
) -> tuple[str, IPAddress | None, IPNetwork | None, str | None]:
    """Parse a host entry into its canonical string and typed representation."""
    if not isinstance(raw, str):
        raise ScopeCompilationError(
            f"Host entry must be a str, got {type(raw).__name__}."
        )
    cleaned = raw.strip()
    if not cleaned:
        raise ScopeCompilationError("Host entry cannot be empty.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ScopeCompilationError(
            f"Host entry must not contain whitespace or control characters: {raw!r}."
        )

    if "/" in cleaned:
        try:
            network = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ScopeCompilationError(f"Invalid CIDR range: {raw!r}.") from exc
        return (str(network), None, network, None)

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        return (str(ip), ip, None, None)

    hostname = _normalize_hostname(cleaned)
    return (hostname, None, None, hostname)


def _check_path_segments_safe(path_text: str, raw: str) -> None:
    """Reject traversal, matrix-traversal, backslashes, and control characters."""
    if "\\" in path_text:
        raise ScopeCompilationError(f"Path must not contain backslashes: {raw!r}.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path_text):
        raise ScopeCompilationError(f"Path must not contain control characters: {raw!r}.")
    for segment in path_text.split("/"):
        if not segment:
            continue
        base_segment = segment.split(";", 1)[0]
        if segment in {".", ".."} or base_segment in {".", ".."}:
            raise ScopeCompilationError(f"Path traversal segments are not allowed: {raw!r}.")


def _normalize_path(raw: str, *, allow_query_fragment: bool = False) -> str:
    """Validate and canonicalize a URL path prefix or request path.

    Paths remain case-sensitive per RFC 3986. Repeated slashes are collapsed,
    trailing slashes are stripped (except root ``"/"``), and traversal segments
    are rejected across iterative percent-decoding passes.
    """
    if not isinstance(raw, str):
        raise ScopeCompilationError(f"Path must be a str, got {type(raw).__name__}.")
    if not raw or not raw.strip():
        raise ScopeCompilationError("Path cannot be empty.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ScopeCompilationError(
            f"Path must not contain whitespace or control characters: {raw!r}."
        )

    candidate = raw
    if allow_query_fragment:
        candidate = candidate.split("#", 1)[0].split("?", 1)[0]
    elif "?" in candidate or "#" in candidate:
        raise ScopeCompilationError(
            f"Path prefix must not contain query or fragment: {raw!r}."
        )

    if not candidate.startswith("/"):
        raise ScopeCompilationError(f"Path must start with '/': {raw!r}.")
    if candidate.startswith("//"):
        raise ScopeCompilationError(
            f"Protocol-relative paths starting with '//' are not allowed: {raw!r}."
        )
    if _INVALID_PERCENT_RE.search(candidate):
        raise ScopeCompilationError(f"Invalid percent-encoding in path: {raw!r}.")
    if _FORBIDDEN_ENCODED_DELIM_RE.search(candidate):
        raise ScopeCompilationError(
            f"Path must not contain encoded delimiters or null bytes: {raw!r}."
        )

    _check_path_segments_safe(candidate, raw)

    # Iteratively decode percent-encoding to block single- and double-encoded traversal.
    decoded = candidate
    for _ in range(_MAX_DECODE_PASSES):
        if _INVALID_PERCENT_RE.search(decoded):
            raise ScopeCompilationError(f"Invalid percent-encoding in path: {raw!r}.")
        if _FORBIDDEN_ENCODED_DELIM_RE.search(decoded):
            raise ScopeCompilationError(
                f"Path must not contain encoded delimiters or null bytes: {raw!r}."
            )
        try:
            next_decoded = unquote(decoded, errors="strict")
        except UnicodeDecodeError as exc:
            raise ScopeCompilationError(f"Invalid UTF-8 percent-encoding in path: {raw!r}.") from exc
        if next_decoded == decoded:
            break
        _check_path_segments_safe(next_decoded, raw)
        decoded = next_decoded
    else:
        if _PERCENT_TOKEN_RE.search(decoded):
            raise ScopeCompilationError(f"Excessive nested percent-encoding in path: {raw!r}.")

    segments = [seg for seg in candidate.split("/") if seg != ""]
    if not segments:
        return "/"
    return "/" + "/".join(segments)


def normalize_request_path(raw: str) -> str:
    """Return the canonical request path checked by policy authorization.

    Strips query strings and fragments from ``raw`` before validating and
    canonicalizing the path component. The execution layer should pass this
    exact canonical path when dispatching a request.
    """
    return _normalize_path(raw, allow_query_fragment=True)


def _validate_port(port: int) -> int:
    """Validate that a port is an integer in the range 1..65535."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ScopeCompilationError(f"Port must be an integer, got {type(port).__name__}.")
    if not (1 <= port <= 65535):
        raise ScopeCompilationError(f"Port out of valid range (1-65535): {port}.")
    return port


def _parse_port_entry(entry: object) -> list[int]:
    """Parse a structured port entry: an int (1-65535) or a ``'start-end'`` range."""
    if isinstance(entry, int) and not isinstance(entry, bool):
        return [_validate_port(entry)]
    if isinstance(entry, str):
        cleaned = entry.strip()
        parts = cleaned.split("-")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            raise ScopeCompilationError(
                f"String port entry must be a 'start-end' range, got {entry!r}."
            )
        start, end = _validate_port(int(parts[0])), _validate_port(int(parts[1]))
        if start > end:
            raise ScopeCompilationError(f"Inverted port range: {entry!r}.")
        return list(range(start, end + 1))
    raise ScopeCompilationError(
        f"Port entry must be an int or 'start-end' range str, got {type(entry).__name__}."
    )


def _parse_ports(body: str) -> list[int]:
    """Parse port numbers, slash-separated lists, and ranges (e.g. ``80/3000``)."""
    ports: list[int] = []
    tokens = [tok.strip() for tok in re.split(r"[\s,/]+", body.strip()) if tok.strip()]
    if not tokens:
        raise ScopeCompilationError("Port clause cannot be empty.")

    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise ScopeCompilationError(f"Malformed port range: {token!r}.")
            start, end = _validate_port(int(parts[0])), _validate_port(int(parts[1]))
            if start > end:
                raise ScopeCompilationError(f"Inverted port range: {token!r}.")
            ports.extend(range(start, end + 1))
        elif token.isdigit():
            ports.append(_validate_port(int(token)))
        else:
            raise ScopeCompilationError(f"Invalid port token: {token!r}.")
    return ports


def _parse_action(raw: str) -> ActionCategory:
    """Resolve a human-readable action phrase to a canonical ActionCategory."""
    normalized = re.sub(r"\s+", " ", raw.strip().lower().replace("-", " "))
    if not normalized:
        raise ScopeCompilationError("Action name cannot be empty.")
    if normalized in _ACTION_ALIASES:
        return _ACTION_ALIASES[normalized]
    try:
        return ActionCategory(normalized.replace(" ", "_"))
    except ValueError as exc:
        raise ScopeCompilationError(f"Unknown or ambiguous action category: {raw!r}.") from exc


def _host_matches(
    target: str,
    allowed_ips: tuple[IPAddress, ...],
    allowed_cidrs: tuple[IPNetwork, ...],
    allowed_hostnames: tuple[str, ...],
) -> bool:
    """Return True iff ``target`` matches an authorized IP, CIDR, or hostname."""
    if not isinstance(target, str) or not target.strip():
        return False
    cleaned = target.strip()
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return False

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        ip = None

    if ip is not None:
        if ip in allowed_ips:
            return True
        return any(
            ip.version == net.version and ip in net
            for net in allowed_cidrs
        )

    try:
        normalized_host = _normalize_hostname(cleaned)
    except ScopeCompilationError:
        return False

    # Never treat a wildcard query itself as an authorized concrete target.
    if normalized_host.startswith("*."):
        return False

    host_labels = normalized_host.split(".")
    for allowed in allowed_hostnames:
        if allowed == normalized_host:
            return True
        if allowed.startswith("*."):
            domain_labels = allowed[2:].split(".")
            if (
                len(host_labels) > len(domain_labels)
                and host_labels[-len(domain_labels):] == domain_labels
            ):
                return True
    return False


def _port_matches(port: int, allowed_ports: tuple[int, ...]) -> bool:
    """Return True iff ``port`` is valid and present in ``allowed_ports``."""
    try:
        valid_port = _validate_port(port)
    except ScopeCompilationError:
        return False
    return valid_port in allowed_ports


def _path_matches(path: str, allowed_paths: tuple[str, ...]) -> bool:
    """Return True iff ``path`` is valid and matches an allowed prefix on boundaries."""
    if not isinstance(path, str) or not allowed_paths:
        return False
    try:
        normalized = normalize_request_path(path)
    except ScopeCompilationError:
        return False

    for allowed in allowed_paths:
        if allowed == "/":
            return True
        if normalized == allowed or normalized.startswith(f"{allowed}/"):
            return True
    return False


def _no_duplicate_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON object hook that rejects duplicate mapping keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ScopeCompilationError(f"Duplicate key in scope definition: {key!r}.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise ScopeCompilationError(f"Invalid non-standard JSON constant: {value!r}.")


def _parse_structured_document(raw: str | Mapping[str, Any]) -> Mapping[str, Any]:
    """Parse a JSON string, YAML string (if PyYAML is installed), or mapping."""
    if isinstance(raw, Mapping):
        return raw
    if not isinstance(raw, str):
        raise ScopeCompilationError(
            f"Scope definition must be a JSON/YAML str or mapping, got {type(raw).__name__}."
        )
    stripped = raw.strip()
    if not stripped:
        raise ScopeCompilationError("Scope definition cannot be empty.")

    # Parse JSON directly with duplicate-key and non-standard constant rejection.
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(
                stripped,
                object_pairs_hook=_no_duplicate_pairs_hook,
                parse_constant=_reject_json_constant,
            )
        except ScopeCompilationError:
            raise
        except json.JSONDecodeError as exc:
            raise ScopeCompilationError(f"Malformed JSON scope definition: {exc.msg}.") from exc
        if not isinstance(parsed, dict):
            raise ScopeCompilationError(
                f"Top-level scope document must be a mapping, got {type(parsed).__name__}."
            )
        return parsed

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ScopeCompilationError(
            "YAML scope parsing requires PyYAML, which is not installed. "
            "Provide a JSON string or a Python mapping instead."
        ) from exc

    class _StrictSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
        """SafeLoader subclass that rejects duplicate keys and YAML aliases."""

        def compose_node(self, parent: Any, index: Any) -> Any:
            if self.check_event(yaml.AliasEvent):
                raise ScopeCompilationError(
                    "YAML aliases are not allowed in scope definitions."
                )
            return super().compose_node(parent, index)

    def _construct_mapping(
        loader: Any, node: Any, deep: bool = False
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ScopeCompilationError(
                    f"Duplicate key in YAML scope definition: {key!r}."
                )
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _StrictSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping,
    )

    try:
        parsed = yaml.load(stripped, Loader=_StrictSafeLoader)
    except ScopeCompilationError:
        raise
    except Exception as exc:
        raise ScopeCompilationError(f"Malformed YAML scope definition: {exc}.") from exc

    if not isinstance(parsed, dict):
        raise ScopeCompilationError(
            f"Top-level scope document must be a mapping, got {type(parsed).__name__}."
        )
    return parsed


def _check_exact_keys(
    mapping: Mapping[str, Any],
    required_keys: frozenset[str],
    section_name: str,
) -> None:
    """Validate that a mapping contains string keys matching ``required_keys`` exactly."""
    for key in mapping:
        if not isinstance(key, str):
            raise ScopeCompilationError(
                f"Keys in {section_name!r} must be strings, got {type(key).__name__}."
            )
    actual_keys = set(mapping.keys())
    missing = sorted(required_keys - actual_keys)
    if missing:
        raise ScopeCompilationError(
            f"Missing required field(s) in {section_name!r}: {', '.join(missing)}."
        )
    unknown = sorted(actual_keys - required_keys)
    if unknown:
        raise ScopeCompilationError(
            f"Unknown field(s) in {section_name!r}: {', '.join(unknown)}."
        )


@dataclass(frozen=True)
class Scope:
    """Immutable authorization scope for a RAVEN assessment target.

    Encapsulates allowed hosts (exact hostnames, ``*.domain`` wildcards, IP
    addresses, or CIDR ranges), allowed ports, allowed path prefixes, and the
    target's declared ``trust_level``.

    ``allows(host, path, port)`` is pure, deterministic, and default-deny.
    """

    trust_level: TrustLevel
    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    paths: tuple[str, ...] = ()
    _allowed_ips: tuple[IPAddress, ...] = field(init=False, repr=False, compare=False)
    _allowed_cidrs: tuple[IPNetwork, ...] = field(init=False, repr=False, compare=False)
    _allowed_hostnames: tuple[str, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        trust = _parse_trust_level(self.trust_level)
        if not isinstance(self.hosts, tuple):
            raise ScopeCompilationError(
                f"Scope.hosts must be a tuple of strings, got {type(self.hosts).__name__}."
            )
        if not isinstance(self.ports, tuple):
            raise ScopeCompilationError(
                f"Scope.ports must be a tuple of integers, got {type(self.ports).__name__}."
            )
        if not isinstance(self.paths, tuple):
            raise ScopeCompilationError(
                f"Scope.paths must be a tuple of strings, got {type(self.paths).__name__}."
            )

        canonical_hosts: set[str] = set()
        ips: set[IPAddress] = set()
        cidrs: set[IPNetwork] = set()
        hostnames: set[str] = set()

        for entry in self.hosts:
            canonical, ip, network, hostname = _validate_host_entry(entry)
            canonical_hosts.add(canonical)
            if ip is not None:
                ips.add(ip)
            elif network is not None:
                cidrs.add(network)
            elif hostname is not None:
                hostnames.add(hostname)

        canonical_ports = tuple(sorted({_validate_port(port) for port in self.ports}))
        canonical_paths = tuple(sorted({_normalize_path(path) for path in self.paths}))

        object.__setattr__(self, "trust_level", trust)
        object.__setattr__(self, "hosts", tuple(sorted(canonical_hosts)))
        object.__setattr__(self, "ports", canonical_ports)
        object.__setattr__(self, "paths", canonical_paths)
        object.__setattr__(
            self,
            "_allowed_ips",
            tuple(sorted(ips, key=lambda item: (item.version, int(item)))),
        )
        object.__setattr__(
            self,
            "_allowed_cidrs",
            tuple(
                sorted(
                    cidrs,
                    key=lambda item: (item.version, int(item.network_address), item.prefixlen),
                )
            ),
        )
        object.__setattr__(self, "_allowed_hostnames", tuple(sorted(hostnames)))

    def allows(self, host: str, path: str, port: int) -> bool:
        """Return True iff ``(host, path, port)`` is authorized by this scope.

        Pure, side-effect-free, deterministic, and default-deny. Invalid,
        missing, or ambiguous inputs always return ``False``.
        """
        if not _host_matches(
            host, self._allowed_ips, self._allowed_cidrs, self._allowed_hostnames
        ):
            return False
        if not _port_matches(port, self.ports):
            return False
        if not _path_matches(path, self.paths):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation matching the scope schema."""
        return {
            "target": {"trust_level": self.trust_level.value},
            "scope": {
                "hosts": list(self.hosts),
                "ports": list(self.ports),
                "paths": list(self.paths),
            },
        }


def compile_scope(raw: str | Mapping[str, Any]) -> Scope:
    """Parse, validate, and compile a structured JSON/YAML/mapping scope.

    Raises:
        ScopeCompilationError: If the input is missing required fields, has
            unknown fields, uses invalid types or values, or is empty/ambiguous.
    """
    document = _parse_structured_document(raw)
    _check_exact_keys(document, _REQUIRED_TOP_LEVEL_KEYS, "root")

    target_section = document["target"]
    if not isinstance(target_section, Mapping):
        raise ScopeCompilationError(
            f"'target' must be a mapping, got {type(target_section).__name__}."
        )
    _check_exact_keys(target_section, _REQUIRED_TARGET_KEYS, "target")
    trust_level = _parse_trust_level(target_section["trust_level"])

    scope_section = document["scope"]
    if not isinstance(scope_section, Mapping):
        raise ScopeCompilationError(
            f"'scope' must be a mapping, got {type(scope_section).__name__}."
        )
    _check_exact_keys(scope_section, _REQUIRED_SCOPE_KEYS, "scope")

    raw_hosts = scope_section["hosts"]
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise ScopeCompilationError("'scope.hosts' must be a non-empty list of host entries.")
    hosts = tuple(_validate_host_entry(entry)[0] for entry in raw_hosts)

    raw_ports = scope_section["ports"]
    if not isinstance(raw_ports, list) or not raw_ports:
        raise ScopeCompilationError(
            "'scope.ports' must be a non-empty list of port integers or 'start-end' ranges."
        )
    expanded_ports: list[int] = []
    for entry in raw_ports:
        expanded_ports.extend(_parse_port_entry(entry))

    raw_paths = scope_section["paths"]
    if not isinstance(raw_paths, list) or not raw_paths:
        raise ScopeCompilationError("'scope.paths' must be a non-empty list of path prefixes.")
    paths = tuple(_normalize_path(entry) for entry in raw_paths)

    return Scope(
        trust_level=trust_level,
        hosts=hosts,
        ports=tuple(expanded_ports),
        paths=paths,
    )


@dataclass(frozen=True)
class CompiledScope:
    """Immutable, machine-checkable representation of an authorized scope."""

    allowed_ips: tuple[IPAddress, ...] = ()
    allowed_cidrs: tuple[IPNetwork, ...] = ()
    allowed_hostnames: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    allowed_actions: tuple[ActionCategory, ...] = ()
    denied_actions: tuple[ActionCategory, ...] = ()
    raw_scope: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.raw_scope, str) or not self.raw_scope.strip():
            raise ScopeCompilationError("CompiledScope.raw_scope must be a non-empty string.")

        ips: list[IPAddress] = []
        for ip in self.allowed_ips:
            if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                raise TypeError(f"allowed_ips entries must be IP addresses, got {type(ip).__name__}.")
            ips.append(ip)

        cidrs: list[IPNetwork] = []
        for net in self.allowed_cidrs:
            if not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                raise TypeError(f"allowed_cidrs entries must be IP networks, got {type(net).__name__}.")
            cidrs.append(net)

        if not (ips or cidrs or self.allowed_hostnames):
            raise ScopeCompilationError(
                "Scope must authorize at least one IP address, CIDR range, or hostname."
            )

        hostnames = tuple(sorted({_normalize_hostname(h) for h in self.allowed_hostnames}))
        ports = tuple(sorted({_validate_port(p) for p in self.allowed_ports}))
        paths = tuple(sorted({_normalize_path(p) for p in self.allowed_paths}))

        allowed_actions = tuple(
            sorted(
                {
                    a if isinstance(a, ActionCategory) else _parse_action(str(a))
                    for a in self.allowed_actions
                },
                key=lambda item: item.value,
            )
        )
        denied_actions = tuple(
            sorted(
                {
                    a if isinstance(a, ActionCategory) else _parse_action(str(a))
                    for a in self.denied_actions
                },
                key=lambda item: item.value,
            )
        )

        object.__setattr__(self, "allowed_ips", tuple(sorted(set(ips), key=lambda x: (x.version, int(x)))))
        object.__setattr__(
            self,
            "allowed_cidrs",
            tuple(sorted(set(cidrs), key=lambda x: (x.version, int(x.network_address), x.prefixlen))),
        )
        object.__setattr__(self, "allowed_hostnames", hostnames)
        object.__setattr__(self, "allowed_ports", ports)
        object.__setattr__(self, "allowed_paths", paths)
        object.__setattr__(self, "allowed_actions", allowed_actions)
        object.__setattr__(self, "denied_actions", denied_actions)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of the compiled scope."""
        return {
            "allowed_ips": [str(ip) for ip in self.allowed_ips],
            "allowed_cidrs": [str(net) for net in self.allowed_cidrs],
            "allowed_hostnames": list(self.allowed_hostnames),
            "allowed_ports": list(self.allowed_ports),
            "allowed_paths": list(self.allowed_paths),
            "allowed_actions": [action.value for action in self.allowed_actions],
            "denied_actions": [action.value for action in self.denied_actions],
        }


class ScopeCompiler:
    """Compiles human-written scope definitions into a ``CompiledScope``."""

    def compile(self, raw_scope: str) -> CompiledScope:
        """Parse, normalize, and validate a raw scope string."""
        if not isinstance(raw_scope, str):
            raise ScopeCompilationError(
                f"raw_scope must be a str, got {type(raw_scope).__name__}."
            )
        if not raw_scope.strip():
            raise ScopeCompilationError("raw_scope cannot be empty.")

        ips: list[IPAddress] = []
        cidrs: list[IPNetwork] = []
        hostnames: list[str] = []
        ports: list[int] = []
        paths: list[str] = []
        allowed_actions: list[ActionCategory] = []
        denied_actions: list[ActionCategory] = []

        clauses = [part.strip() for part in re.split(r"[,;\n]+", raw_scope) if part.strip()]
        if not clauses:
            raise ScopeCompilationError("raw_scope contains no valid clauses.")

        for clause in clauses:
            match = _CLAUSE_PREFIX_RE.match(clause)
            if match:
                kind = match.group("kind").lower()
                body = match.group("body").strip()
                if kind in {"port", "ports"}:
                    ports.extend(_parse_ports(body))
                elif kind in {"path", "paths"}:
                    for item in re.split(r"\s+", body):
                        if item:
                            paths.append(_normalize_path(item))
                elif kind in {"allow", "allowed"}:
                    allowed_actions.append(_parse_action(body))
                elif kind in {"deny", "denied", "no", "disallow", "forbid", "block"}:
                    denied_actions.append(_parse_action(body))
                elif kind in {"host", "hosts", "target", "targets", "ip", "ips", "cidr", "cidrs"}:
                    self._parse_target_token(body, ips, cidrs, hostnames)
                else:
                    raise ScopeCompilationError(f"Unsupported scope clause: {clause!r}.")
            else:
                self._parse_bare_token(clause, ips, cidrs, hostnames, paths)

        return CompiledScope(
            allowed_ips=tuple(ips),
            allowed_cidrs=tuple(cidrs),
            allowed_hostnames=tuple(hostnames),
            allowed_ports=tuple(ports),
            allowed_paths=tuple(paths),
            allowed_actions=tuple(allowed_actions),
            denied_actions=tuple(denied_actions),
            raw_scope=raw_scope,
        )

    def _parse_target_token(
        self,
        token: str,
        ips: list[IPAddress],
        cidrs: list[IPNetwork],
        hostnames: list[str],
    ) -> None:
        _, ip, network, hostname = _validate_host_entry(token)
        if ip is not None:
            ips.append(ip)
        elif network is not None:
            cidrs.append(network)
        elif hostname is not None:
            hostnames.append(hostname)

    def _parse_bare_token(
        self,
        token: str,
        ips: list[IPAddress],
        cidrs: list[IPNetwork],
        hostnames: list[str],
        paths: list[str],
    ) -> None:
        cleaned = token.strip()
        if cleaned.startswith("/"):
            paths.append(_normalize_path(cleaned))
            return
        if any(ch.isspace() for ch in cleaned):
            raise ScopeCompilationError(f"Ambiguous scope clause: {token!r}.")
        self._parse_target_token(cleaned, ips, cidrs, hostnames)


@dataclass(frozen=True)
class ActionRequest:
    """Proposed action submitted to ``ScopeValidator`` before tool execution."""

    target: str
    action: str | ActionCategory
    port: int | None = None
    path: str | None = None


@dataclass(frozen=True)
class ScopeDecision:
    """Deterministic result of a scope authorization check."""

    allowed: bool
    reason: str
    target: str
    action: str
    port: int | None = None
    path: str | None = None


class ScopeValidator:
    """Side-effect-free, default-deny validator backed by a ``CompiledScope``."""

    def __init__(self, scope: CompiledScope) -> None:
        if not isinstance(scope, CompiledScope):
            raise TypeError(f"scope must be a CompiledScope, got {type(scope).__name__}.")
        self._scope = scope

    @property
    def scope(self) -> CompiledScope:
        """Return the immutable compiled scope."""
        return self._scope

    def is_target_allowed(self, target: str) -> bool:
        """Check whether an IP address or hostname is within the compiled scope."""
        return _host_matches(
            target,
            self._scope.allowed_ips,
            self._scope.allowed_cidrs,
            self._scope.allowed_hostnames,
        )

    def is_port_allowed(self, port: int) -> bool:
        """Check whether a TCP/UDP port is explicitly authorized."""
        return _port_matches(port, self._scope.allowed_ports)

    def is_path_allowed(self, path: str) -> bool:
        """Check whether a URL path matches an authorized path prefix on boundaries."""
        return _path_matches(path, self._scope.allowed_paths)

    def is_action_denied(self, action: str | ActionCategory) -> bool:
        """Check whether an action category is explicitly denied."""
        try:
            category = action if isinstance(action, ActionCategory) else _parse_action(action)
        except (ScopeCompilationError, TypeError, AttributeError):
            return False
        return category in self._scope.denied_actions

    def is_action_allowed(self, action: str | ActionCategory) -> bool:
        """Check whether an action category is permitted (explicit denials override)."""
        try:
            category = action if isinstance(action, ActionCategory) else _parse_action(action)
        except (ScopeCompilationError, TypeError, AttributeError):
            return False

        if category in self._scope.denied_actions:
            return False
        return category in self._scope.allowed_actions

    def validate_action(self, request: ActionRequest) -> ScopeDecision:
        """Evaluate a proposed action against the compiled scope (default-deny)."""
        action_label = (
            request.action.value
            if isinstance(request.action, ActionCategory)
            else str(request.action)
        )

        if not self.is_target_allowed(request.target):
            return ScopeDecision(
                allowed=False,
                reason=f"Target {request.target!r} is outside the compiled scope.",
                target=request.target,
                action=action_label,
                port=request.port,
                path=request.path,
            )

        if self.is_action_denied(request.action):
            return ScopeDecision(
                allowed=False,
                reason=f"Action {action_label!r} is explicitly denied by policy.",
                target=request.target,
                action=action_label,
                port=request.port,
                path=request.path,
            )

        if not self.is_action_allowed(request.action):
            return ScopeDecision(
                allowed=False,
                reason=f"Action {action_label!r} is not explicitly authorized (default-deny).",
                target=request.target,
                action=action_label,
                port=request.port,
                path=request.path,
            )

        if request.port is not None and not self.is_port_allowed(request.port):
            return ScopeDecision(
                allowed=False,
                reason=f"Port {request.port!r} is not in the authorized port list.",
                target=request.target,
                action=action_label,
                port=request.port,
                path=request.path,
            )

        if request.path is not None and not self.is_path_allowed(request.path):
            return ScopeDecision(
                allowed=False,
                reason=f"Path {request.path!r} is outside the authorized path prefixes.",
                target=request.target,
                action=action_label,
                port=request.port,
                path=request.path,
            )

        return ScopeDecision(
            allowed=True,
            reason="Action is authorized by compiled scope.",
            target=request.target,
            action=action_label,
            port=request.port,
            path=request.path,
        )
