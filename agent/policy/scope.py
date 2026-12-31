"""Deterministic Scope Model, Compiler, and Validator for RAVEN.

Converts human-readable scope definitions into an immutable, canonical
``CompiledScope`` and enforces default-deny authorization checks before any
security tool is executed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import re
from typing import Any

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_CLAUSE_PREFIX_RE = re.compile(
    r"^(?P<kind>ports?|paths?|hosts?|targets?|ips?|cidrs?|allow(?:ed)?|deny|denied|no|disallow|forbid|block)"
    r"(?:\s*:\s*|\s+)(?P<body>.+)$",
    re.IGNORECASE,
)


class ScopeCompilationError(ValueError):
    """Raised when a raw scope definition is malformed, ambiguous, or unsafe."""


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


def _normalize_hostname(raw: str) -> str:
    """Normalize and validate an exact hostname or ``*.domain`` wildcard."""
    candidate = raw.strip().lower().rstrip(".")
    if not candidate or len(candidate) > 253:
        raise ScopeCompilationError(f"Invalid hostname: {raw!r}.")
    if any(ch.isspace() for ch in candidate):
        raise ScopeCompilationError(f"Hostname must not contain whitespace: {raw!r}.")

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

    # Reject pure numeric labels as bare hostnames (likely malformed IP or port).
    if all(label.isdigit() for label in labels):
        raise ScopeCompilationError(f"Ambiguous numeric hostname: {raw!r}.")

    return f"*.{domain_part}" if wildcard else domain_part


def _normalize_path(raw: str) -> str:
    """Normalize and validate a URL path prefix."""
    candidate = raw.strip()
    if not candidate:
        raise ScopeCompilationError("Path cannot be empty.")
    if not candidate.startswith("/"):
        raise ScopeCompilationError(f"Path must start with '/': {raw!r}.")
    if any(ch.isspace() for ch in candidate) or "?" in candidate or "#" in candidate:
        raise ScopeCompilationError(f"Path must not contain whitespace, query, or fragment: {raw!r}.")
    if "\\" in candidate:
        raise ScopeCompilationError(f"Path must not contain backslashes: {raw!r}.")

    segments = [seg for seg in candidate.split("/") if seg != ""]
    if any(seg in {".", ".."} for seg in segments):
        raise ScopeCompilationError(f"Path traversal segments are not allowed: {raw!r}.")

    if not segments:
        return "/"
    return "/" + "/".join(segments)


def _validate_port(port: int) -> int:
    """Validate that a port is an integer in the range 1..65535."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ScopeCompilationError(f"Port must be an integer, got {type(port).__name__}.")
    if not (1 <= port <= 65535):
        raise ScopeCompilationError(f"Port out of valid range (1-65535): {port}.")
    return port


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
        cleaned = token.strip()
        if "/" in cleaned:
            try:
                cidrs.append(ipaddress.ip_network(cleaned, strict=False))
                return
            except ValueError as exc:
                raise ScopeCompilationError(f"Invalid CIDR range: {token!r}.") from exc

        try:
            ips.append(ipaddress.ip_address(cleaned))
            return
        except ValueError:
            pass

        hostnames.append(_normalize_hostname(cleaned))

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
        if not isinstance(target, str) or not target.strip():
            return False
        cleaned = target.strip()

        try:
            ip = ipaddress.ip_address(cleaned)
        except ValueError:
            ip = None

        if ip is not None:
            if ip in self._scope.allowed_ips:
                return True
            return any(
                ip.version == net.version and ip in net
                for net in self._scope.allowed_cidrs
            )

        try:
            normalized_host = _normalize_hostname(cleaned)
        except ScopeCompilationError:
            return False

        # Never treat a wildcard query itself as an authorized concrete target.
        if normalized_host.startswith("*."):
            return False

        host_labels = normalized_host.split(".")
        for allowed in self._scope.allowed_hostnames:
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

    def is_port_allowed(self, port: int) -> bool:
        """Check whether a TCP/UDP port is explicitly authorized."""
        try:
            valid_port = _validate_port(port)
        except ScopeCompilationError:
            return False
        return valid_port in self._scope.allowed_ports

    def is_path_allowed(self, path: str) -> bool:
        """Check whether a URL path matches an authorized path prefix on boundaries."""
        if not isinstance(path, str):
            return False
        try:
            normalized = _normalize_path(path)
        except ScopeCompilationError:
            return False

        for allowed in self._scope.allowed_paths:
            if allowed == "/":
                return True
            if normalized == allowed or normalized.startswith(f"{allowed}/"):
                return True
        return False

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
