# RAVEN Scope Model and Policy Contract

`agent/policy/scope.py` defines RAVEN's immutable authorization scope, structured compiler, and default-deny host/port/path checks.

## What `Scope` Represents

`Scope` is an immutable (`frozen=True`) dataclass representing the authorized boundaries for an assessment target:

- `trust_level: TrustLevel` — Target ownership/control classification (`untrusted`, `semi_trusted`, `controlled`).
- `hosts: tuple[str, ...]` — Normalized allowed hostnames, `*.domain` wildcards, IP addresses, or CIDR ranges.
- `ports: tuple[int, ...]` — Sorted tuple of explicitly authorized ports (`1`–`65535`).
- `paths: tuple[str, ...]` — Sorted tuple of canonical allowed path prefixes.

### Trust Levels

`trust_level` is validated target metadata and **never weakens default-deny enforcement**:

- `untrusted`: External or unverified target outside team control.
- `semi_trusted`: Partially controlled or shared environment (e.g., staging with external dependencies).
- `controlled`: Fully owned and controlled target (e.g., local lab or dedicated testbed).

## Structured Schema (JSON / YAML / Mapping)

`compile_scope(raw)` accepts a Python `Mapping`, a JSON string (parsed with stdlib `json`), or a YAML string (when `PyYAML` is installed). Unknown keys, missing keys, duplicate keys, wrong types, non-standard JSON constants (`NaN`/`Infinity`), and empty lists are rejected with `ScopeCompilationError`.

Example YAML:

```yaml
target:
  trust_level: controlled

scope:
  hosts:
    - shop.lab
    - api.shop.lab
    - 10.60.0.0/24
  ports:
    - 80
    - 443
    - "8000-8002"
  paths:
    - /api
```

Equivalent JSON:

```json
{
  "target": { "trust_level": "controlled" },
  "scope": {
    "hosts": ["shop.lab", "api.shop.lab", "10.60.0.0/24"],
    "ports": [80, 443, "8000-8002"],
    "paths": ["/api"]
  }
}
```

### Field Rules

- `target.trust_level`: Required string matching `untrusted`, `semi_trusted`, or `controlled`.
- `scope.hosts`: Required non-empty list of strings (exact hostname, `*.domain` with ≥ 2 domain labels, IPv4/IPv6 address, or IPv4/IPv6 CIDR range).
- `scope.ports`: Required non-empty list of integers (`1`–`65535`, booleans rejected) or `"start-end"` range strings (e.g., `"8000-8002"`). Bare numeric strings like `"80"` are rejected to avoid type ambiguity.
- `scope.paths`: Required non-empty list of path prefixes starting with a single `/` (protocol-relative `//...` rejected) and containing no query string, fragment, whitespace, backslash, control character, invalid percent-encoding, encoded delimiter (`%2f`, `%5c`, `%00`, `%3f`, `%23`), or `.`/`..` traversal segment.

### PyYAML Dependency

`PyYAML` is declared in [requirements.txt](../../requirements.txt) (`PyYAML>=6.0,<7.0`). When installed, `compile_scope()` parses YAML with a `SafeLoader` subclass that rejects duplicate keys and YAML aliases (`*alias`). JSON strings and Python mappings require no third-party dependencies; if `PyYAML` is absent, passing YAML text raises `ScopeCompilationError`.

## Authorization Interface

### `scope.allows(host, path, port) -> bool`

Pure, side-effect-free, deterministic, default-deny check:

- **Default deny:** Missing, invalid, or unlisted `host`, `path`, or `port` returns `False`.
- **Hosts:** Exact lowercased hostname match (trailing `.` stripped), IPv4/IPv6 exact match, same-version CIDR containment, or `*.domain` wildcard (requires ≥ 2 domain labels and strictly more labels than `domain`, so `*.shop.lab` allows `api.shop.lab` and denies `shop.lab`, `evilshop.lab`, `shop.lab.attacker.com`, and `*.shop.lab`).
- **Ports:** Integer in `1`–`65535` (booleans rejected) explicitly present in `scope.ports`.
- **Paths:** Case-sensitive, boundary-aware prefix match (`/api` allows `/api`, `/api/`, `/api/users`; denies `/apiv2`, `/API/users`, `/admin`). Request paths are validated with `normalize_request_path()`, which strips `#fragment` and `?query` from the path component, rejects leading `//` (protocol-relative references), collapses internal repeated slashes, strips trailing slashes (except root `/`), and blocks `.`/`..`, matrix traversal (`..;`), backslashes, null bytes, control chars, invalid `%` escapes, `%2f`/`%5c`/`%00`/`%3f`/`%23`, and single/double percent-encoded traversal.
- **Query string caveat for execution:** `normalize_request_path()` returns only the canonical path component (no `?query` or `#fragment`). The future HTTP execution layer must construct the URL with an explicit scheme/host/port, use this exact canonical path as the URL path component (never `urljoin` on the raw string), and attach any query string separately.

## Legacy Action-Policy Compatibility

`CompiledScope`, `ScopeCompiler`, `ScopeValidator`, `ActionRequest`, `ScopeDecision`, and `ActionCategory` are preserved and share the exact same host, port, and path matching helpers as `Scope.allows()`.

## Runtime Enforcement Status & Limitations

- **Runtime gate not yet integrated:** The repository currently has no planner, graph runtime, or tool-execution pipeline (`agent/main.py`, `agent/planner/`, `agent/graph/`, and `tools/main.py` are placeholders). No fake pipeline was added. When the execution layer is built, every tool call must convert its proposed action to a structured request, check `scope.allows()` / `ScopeValidator.validate_action()` (fail closed if scope is missing/invalid), and dispatch using the exact canonical path returned by `normalize_request_path(raw_path)`.
- **URL parsing caveat:** String path normalization does not replace full HTTP URL parsing (e.g., protocol-relative `//host`, host header mismatches, redirect targets, or backend proxy normalization differences). Callers must parse URLs consistently and re-validate redirect targets before sending requests.
- **Query string contents:** `normalize_request_path()` validates only the path component; query parameters and fragments are not authorized or inspected beyond control/whitespace checks.
