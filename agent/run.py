"""Deterministic assessment-run lifecycle skeleton for RAVEN (T1.4).

Connects a ``TargetAdapter`` (T1.2) and a compiled ``Scope`` (T1.3) into an
ordered eight-stage loop. Only the initial ``observe`` stage invokes
``target_adapter.discover()``; all other stages are explicit placeholders for
future integration work.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import logging
import uuid

from agent.policy import Scope
from targets import Observation, TargetAdapter


class RunStatus(str, Enum):
    """Lifecycle states of an ``AssessmentRun``."""

    PENDING = "pending"
    RUNNING = "running"
    STOPPED = "stopped"
    FAILED = "failed"


class StageName(str, Enum):
    """Ordered stages executed in every assessment-run iteration."""

    OBSERVE = "observe"
    UPDATE = "update"
    GENERATE_CANDIDATES = "generate_candidates"
    SCORE = "score"
    SELECT = "select"
    VALIDATE = "validate"
    EXECUTE = "execute"
    OBSERVE_AGAIN = "observe_again"


STAGE_ORDER: tuple[StageName, ...] = (
    StageName.OBSERVE,
    StageName.UPDATE,
    StageName.GENERATE_CANDIDATES,
    StageName.SCORE,
    StageName.SELECT,
    StageName.VALIDATE,
    StageName.EXECUTE,
    StageName.OBSERVE_AGAIN,
)


class StageStatus(str, Enum):
    """Outcome of a single executed stage."""

    COMPLETED = "completed"
    FAILED = "failed"


class InvalidLifecycleTransitionError(RuntimeError):
    """Raised when an invalid ``AssessmentRun`` lifecycle transition is attempted."""


@dataclass(frozen=True)
class StageRecord:
    """Immutable record of one stage execution inside an iteration."""

    stage: StageName
    order: int
    status: StageStatus
    placeholder: bool
    output: tuple[Observation, ...] | None = None
    error: str | None = None


@dataclass(frozen=True)
class IterationRecord:
    """Immutable record of all stages executed during one iteration."""

    iteration: int
    stages: tuple[StageRecord, ...]


class AssessmentRun:
    """Orchestration skeleton for a single RAVEN assessment run.

    Executes up to ``max_iterations`` deterministic iterations over
    ``STAGE_ORDER``:

    1. ``observe`` (calls ``target_adapter.discover()``)
    2. ``update`` (placeholder → Graph)
    3. ``generate_candidates`` (placeholder → Reconnaissance / Planner)
    4. ``score`` (placeholder → Planner)
    5. ``select`` (placeholder → Planner)
    6. ``validate`` (placeholder → Policy / T1.3 Scope)
    7. ``execute`` (placeholder → Tool Execution)
    8. ``observe_again`` (placeholder → Reconnaissance / Target Adapter)
    """

    def __init__(
        self,
        target_adapter: TargetAdapter,
        compiled_scope: Scope,
        *,
        run_id: str | None = None,
        max_iterations: int = 1,
        logger: logging.Logger | None = None,
    ) -> None:
        if not isinstance(target_adapter, TargetAdapter):
            raise TypeError(
                f"target_adapter must be a TargetAdapter, got {type(target_adapter).__name__}."
            )
        if not isinstance(compiled_scope, Scope):
            raise TypeError(
                f"compiled_scope must be a Scope, got {type(compiled_scope).__name__}."
            )
        if run_id is None:
            resolved_run_id = uuid.uuid4().hex
        elif isinstance(run_id, str) and run_id.strip():
            resolved_run_id = run_id.strip()
        else:
            raise ValueError("run_id must be a non-empty string.")

        if isinstance(max_iterations, bool) or not isinstance(max_iterations, int):
            raise TypeError(
                f"max_iterations must be an int, got {type(max_iterations).__name__}."
            )
        if max_iterations < 1:
            raise ValueError("max_iterations must be at least 1.")

        self._run_id: str = resolved_run_id
        self._target_adapter: TargetAdapter = target_adapter
        self._compiled_scope: Scope = compiled_scope
        self._max_iterations: int = max_iterations
        self._status: RunStatus = RunStatus.PENDING
        self._history: list[IterationRecord] = []
        self._logger: logging.Logger = (
            logger if logger is not None else logging.getLogger("raven.assessment")
        )

    @property
    def run_id(self) -> str:
        """Unique identifier for this assessment run."""
        return self._run_id

    @property
    def target_adapter(self) -> TargetAdapter:
        """Configured target adapter for this run."""
        return self._target_adapter

    @property
    def compiled_scope(self) -> Scope:
        """Immutable compiled T1.3 scope attached to this run."""
        return self._compiled_scope

    @property
    def max_iterations(self) -> int:
        """Configured iteration limit for the assessment loop."""
        return self._max_iterations

    @property
    def status(self) -> RunStatus:
        """Current lifecycle status of the assessment run."""
        return self._status

    @property
    def history(self) -> tuple[IterationRecord, ...]:
        """Immutable snapshot of iterations and stages executed so far."""
        return tuple(self._history)

    def run(self) -> RunStatus:
        """Execute the assessment loop from ``pending`` to ``stopped`` (or ``failed``).

        Raises:
            InvalidLifecycleTransitionError: If the run is not in ``pending`` status.
            Exception: Re-raises any unexpected exception after marking the run
                ``failed`` and recording the failed stage in ``history``.
        """
        if self._status is not RunStatus.PENDING:
            raise InvalidLifecycleTransitionError(
                f"Cannot start AssessmentRun {self._run_id!r} from status "
                f"{self._status.value!r}; expected {RunStatus.PENDING.value!r}."
            )

        self._status = RunStatus.RUNNING
        self._logger.info(
            "run_id=%s status=%s max_iterations=%d",
            self._run_id,
            self._status.value,
            self._max_iterations,
        )

        stage_handlers = (
            (StageName.OBSERVE, False, self._stage_observe),
            (StageName.UPDATE, True, self._stage_update),
            (StageName.GENERATE_CANDIDATES, True, self._stage_generate_candidates),
            (StageName.SCORE, True, self._stage_score),
            (StageName.SELECT, True, self._stage_select),
            (StageName.VALIDATE, True, self._stage_validate),
            (StageName.EXECUTE, True, self._stage_execute),
            (StageName.OBSERVE_AGAIN, True, self._stage_observe_again),
        )

        for iteration in range(1, self._max_iterations + 1):
            stage_records: list[StageRecord] = []
            for order, (stage, is_placeholder, handler) in enumerate(stage_handlers, start=1):
                self._logger.info(
                    "run_id=%s iteration=%d stage=%s status=started",
                    self._run_id,
                    iteration,
                    stage.value,
                )
                try:
                    output = handler()
                except Exception as exc:
                    error_summary = f"{type(exc).__name__}: {exc}"
                    stage_records.append(
                        StageRecord(
                            stage=stage,
                            order=order,
                            status=StageStatus.FAILED,
                            placeholder=is_placeholder,
                            output=None,
                            error=error_summary,
                        )
                    )
                    self._history.append(
                        IterationRecord(iteration=iteration, stages=tuple(stage_records))
                    )
                    self._status = RunStatus.FAILED
                    self._logger.error(
                        "run_id=%s iteration=%d stage=%s status=failed error=%s",
                        self._run_id,
                        iteration,
                        stage.value,
                        error_summary,
                    )
                    raise

                stage_records.append(
                    StageRecord(
                        stage=stage,
                        order=order,
                        status=StageStatus.COMPLETED,
                        placeholder=is_placeholder,
                        output=output,
                    )
                )
                self._logger.info(
                    "run_id=%s iteration=%d stage=%s status=completed placeholder=%s",
                    self._run_id,
                    iteration,
                    stage.value,
                    is_placeholder,
                )

            self._history.append(
                IterationRecord(iteration=iteration, stages=tuple(stage_records))
            )

        self._status = RunStatus.STOPPED
        self._logger.info(
            "run_id=%s status=%s iterations_completed=%d",
            self._run_id,
            self._status.value,
            len(self._history),
        )
        return self._status

    def _stage_observe(self) -> tuple[Observation, ...]:
        """Invoke the target adapter's read-only ``discover()`` method."""
        observations = self._target_adapter.discover()
        if not isinstance(observations, list) or not all(
            isinstance(item, Observation) for item in observations
        ):
            raise TypeError(
                "TargetAdapter.discover() must return a list of Observation instances."
            )
        return tuple(observations)

    def _stage_update(self) -> None:
        # TODO(Graph): Update the assessment graph with observations from observe.
        return None

    def _stage_generate_candidates(self) -> None:
        # TODO(Reconnaissance / Planner): Generate candidate next actions from graph state.
        return None

    def _stage_score(self) -> None:
        # TODO(Planner): Score generated candidate actions.
        return None

    def _stage_select(self) -> None:
        # TODO(Planner): Select the highest-priority candidate action.
        return None

    def _stage_validate(self) -> None:
        # TODO(Policy - T1.3 Scope): Validate the selected action against compiled_scope.
        return None

    def _stage_execute(self) -> None:
        # TODO(Tool Execution): Execute the policy-approved action via a tool wrapper.
        return None

    def _stage_observe_again(self) -> None:
        # TODO(Reconnaissance / Target Adapter): Collect post-execution observations.
        return None
