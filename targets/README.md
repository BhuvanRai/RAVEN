# RAVEN TargetAdapter Contract

## Targets, Adapters, and Why a Common Interface Exists

- **Target:** The system or resource RAVEN is inspecting (e.g., a web application, network range, filesystem, or source-code repository).
- **Adapter:** A concrete component that knows how to interact with one target type and translate what it finds into shared data models.
- **`TargetAdapter`** ([adapter.py](adapter.py)): An abstract base class (`abc.ABC`) defining the contract between RAVEN's core system and every adapter.

A common interface lets RAVEN's core stay independent of target-specific protocols, tools, and libraries.

- **Interface (contract):** `TargetAdapter`, `Observation`, `Capability`, and `TargetDescription` in `targets/adapter.py`.
- **Concrete implementations:** Subclasses of `TargetAdapter` implementing both abstract methods—currently only `EchoAdapter` in [echo.py](echo.py).

## Data Structures

- **`Observation`** (`frozen=True` dataclass): One discovered fact about a target.
  - `type: str` — Non-empty observation category/identifier (e.g., `"echo.status"`).
  - `value: Any` — Discovered payload associated with the observation (falsy values and `None` are allowed; no payload schema is imposed yet).
  - `source: str` — Non-empty identifier for the component/adapter that produced the observation.
  - `confidence: float | None = None` — Optional finite score in `[0.0, 1.0]`. Rejects `bool`, non-numeric types, `NaN`, `Inf`, and out-of-range values; normalizes `int` to `float`.
- **`Capability`** (`frozen=True` dataclass): An actual operation supported by an adapter (not a repetition of the `discover`/`describe` interface methods).
  - `name: str` — Non-empty capability identifier (e.g., `"read_in_memory_facts"`).
  - `description: str` — Non-empty explanation of what the capability supports.
- **`TargetDescription`** (`frozen=True` dataclass): Return value of `describe()`.
  - `target_type: str` — Non-empty target type identifier (e.g., `"echo"`, `"web"`, `"network"`, `"filesystem"`, `"repository"`).
  - `capabilities: tuple[Capability, ...]` — Immutable tuple of unique `Capability` instances.

`TargetDescription.capabilities` uses a `tuple` (rather than a `list`) so the frozen dataclass is genuinely immutable and hashable; callers cannot append, clear, or bypass duplicate/type validation after construction. Future adapters building capabilities dynamically should pass `tuple(capabilities)`.

## Abstract Methods

### `discover(self) -> list[Observation]`

- Inspects the configured target without modifying it and returns a `list[Observation]` (or `[]` if nothing is observed).
- Should behave predictably and consistently for an unchanged target.
- **Read-only requirement:** `discover()` must never create, modify, or delete target state; execute state-changing requests or exploitation actions; fabricate unvalidated observations; or act outside the adapter's configured scope.

### `describe(self) -> TargetDescription`

- Returns an immutable `TargetDescription` with the adapter's `target_type` and supported `capabilities`.
- Must not mutate the target or perform invasive discovery actions.

## What `EchoAdapter` Demonstrates

`EchoAdapter` ([echo.py](echo.py)) is a deterministic, in-memory proof of concept with no network, filesystem, or external side effects:

- Implements both `discover()` and `describe()` against a snapshotted in-memory mapping.
- Exposes one concrete capability: `read_in_memory_facts`.
- Sorts keys for deterministic output regardless of input dictionary insertion order.
- Uses `copy.deepcopy()` at initialization and in `discover()` to isolate internal state from caller mutations (input fact values must therefore be deepcopy-compatible; uncopyable objects such as open files or locks are unsupported).

## Synchronous Contract & Serialization Notes

- **Synchronous interface:** `discover()` and `describe()` are currently synchronous (`def`, not `async def`). I/O-bound adapters (e.g., web or network) must manage concurrency internally or coordinate a future interface revision with the team before switching to async.
- **Payload serialization:** `Observation.value` is typed as `Any` to avoid prematurely restricting adapter payloads. Future planner, graph, or PostgreSQL persistence layers will need an agreed serialization contract (for example, JSON-serializable values).

## Rules for Future Adapters

1. Create a module under `targets/` (e.g., `targets/web.py`, `targets/network.py`, `targets/filesystem.py`, `targets/repository.py`).
2. Subclass `TargetAdapter` from `.adapter` and implement **both** `discover()` and `describe()` (incomplete subclasses raise `TypeError` on instantiation).
3. Keep target-specific configuration (URL, host/CIDR, path, timeouts, allowlists, credentials) in the subclass `__init__`—the base interface intentionally prescribes no constructor parameters.
4. Declare meaningful, truthful `Capability` entries describing real adapter operations, passed as a `tuple[Capability, ...]`.
5. Keep `discover()` strictly read-only and scoped, and add unit tests that verify contract compliance without requiring live external targets.
