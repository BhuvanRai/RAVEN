"""Unit tests for the RAVEN AssessmentRun skeleton (T1.4)."""

from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import FrozenInstanceError
import io
import unittest

from agent import (
    STAGE_ORDER,
    AssessmentRun,
    InvalidLifecycleTransitionError,
    IterationRecord,
    RunStatus,
    StageName,
    StageRecord,
    StageStatus,
)
from agent.main import run_demo
from agent.policy import Scope, compile_scope
from targets import Capability, EchoAdapter, Observation, TargetAdapter, TargetDescription


def _make_scope() -> Scope:
    return compile_scope(
        {
            "target": {"trust_level": "controlled"},
            "scope": {
                "hosts": ["shop.lab"],
                "ports": [80, 443],
                "paths": ["/api"],
            },
        }
    )


class _SpyAdapter(TargetAdapter):
    """Records discover() calls and optionally verifies live run status or raises."""

    def __init__(
        self,
        *,
        on_discover: object = None,
        error: Exception | None = None,
        bad_return: object = None,
    ) -> None:
        self.calls: int = 0
        self.on_discover = on_discover
        self.error = error
        self.bad_return = bad_return

    def discover(self) -> list[Observation]:
        self.calls += 1
        if callable(self.on_discover):
            self.on_discover()
        if self.error is not None:
            raise self.error
        if self.bad_return is not None:
            return self.bad_return  # type: ignore[return-value]
        return [
            Observation(
                type="spy.call",
                value=self.calls,
                source="spy_adapter",
                confidence=1.0,
            )
        ]

    def describe(self) -> TargetDescription:
        return TargetDescription(
            target_type="spy",
            capabilities=(Capability(name="record_calls", description="Count discover calls."),),
        )


class TestAssessmentRun(unittest.TestCase):
    """Tests covering AssessmentRun initialization, lifecycle, order, history, and logs."""

    def test_initializes_as_pending_with_empty_history(self) -> None:
        adapter = EchoAdapter(target_id="shop.lab")
        scope = _make_scope()
        run = AssessmentRun(adapter, scope, run_id="run-init", max_iterations=2)

        self.assertEqual(run.run_id, "run-init")
        self.assertIs(run.target_adapter, adapter)
        self.assertIs(run.compiled_scope, scope)
        self.assertEqual(run.max_iterations, 2)
        self.assertEqual(run.status, RunStatus.PENDING)
        self.assertEqual(run.history, ())

        # Default run_id is generated as a non-empty string.
        auto_run = AssessmentRun(adapter, scope)
        self.assertIsInstance(auto_run.run_id, str)
        self.assertTrue(auto_run.run_id)
        self.assertNotEqual(auto_run.run_id, run.run_id)

    def test_rejects_invalid_constructor_arguments(self) -> None:
        adapter = EchoAdapter()
        scope = _make_scope()

        with self.assertRaises(TypeError):
            AssessmentRun("not-an-adapter", scope)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AssessmentRun(adapter, "not-a-scope")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            AssessmentRun(adapter, scope, run_id="   ")
        with self.assertRaises(ValueError):
            AssessmentRun(adapter, scope, max_iterations=0)
        with self.assertRaises(ValueError):
            AssessmentRun(adapter, scope, max_iterations=-3)
        with self.assertRaises(TypeError):
            AssessmentRun(adapter, scope, max_iterations=True)
        with self.assertRaises(TypeError):
            AssessmentRun(adapter, scope, max_iterations="2")  # type: ignore[arg-type]

    def test_lifecycle_transitions_pending_to_running_to_stopped(self) -> None:
        observed_statuses: list[RunStatus] = []
        run_holder: list[AssessmentRun] = []

        def capture_status() -> None:
            observed_statuses.append(run_holder[0].status)

        adapter = _SpyAdapter(on_discover=capture_status)
        run = AssessmentRun(adapter, _make_scope(), run_id="run-life", max_iterations=2)
        run_holder.append(run)

        self.assertEqual(run.status, RunStatus.PENDING)
        final_status = run.run()

        self.assertEqual(observed_statuses, [RunStatus.RUNNING, RunStatus.RUNNING])
        self.assertEqual(final_status, RunStatus.STOPPED)
        self.assertEqual(run.status, RunStatus.STOPPED)

    def test_executes_all_eight_stages_in_exact_order_and_records_history(self) -> None:
        adapter = _SpyAdapter()
        run = AssessmentRun(adapter, _make_scope(), run_id="run-order", max_iterations=3)

        with self.assertLogs("raven.assessment", level="INFO") as logs:
            run.run()

        self.assertEqual(adapter.calls, 3)
        self.assertEqual(len(run.history), 3)

        expected_order = (
            StageName.OBSERVE,
            StageName.UPDATE,
            StageName.GENERATE_CANDIDATES,
            StageName.SCORE,
            StageName.SELECT,
            StageName.VALIDATE,
            StageName.EXECUTE,
            StageName.OBSERVE_AGAIN,
        )
        self.assertEqual(STAGE_ORDER, expected_order)

        for idx, iteration_record in enumerate(run.history, start=1):
            self.assertIsInstance(iteration_record, IterationRecord)
            self.assertEqual(iteration_record.iteration, idx)
            self.assertEqual(
                tuple(record.stage for record in iteration_record.stages),
                expected_order,
            )
            self.assertEqual(
                tuple(record.order for record in iteration_record.stages),
                (1, 2, 3, 4, 5, 6, 7, 8),
            )
            for record in iteration_record.stages:
                self.assertIsInstance(record, StageRecord)
                self.assertEqual(record.status, StageStatus.COMPLETED)
                self.assertIsNone(record.error)
                if record.stage is StageName.OBSERVE:
                    self.assertFalse(record.placeholder)
                    self.assertEqual(
                        record.output,
                        (
                            Observation(
                                type="spy.call",
                                value=idx,
                                source="spy_adapter",
                                confidence=1.0,
                            ),
                        ),
                    )
                else:
                    self.assertTrue(record.placeholder)
                    self.assertIsNone(record.output)

        # History records are immutable.
        with self.assertRaises(FrozenInstanceError):
            run.history[0].iteration = 99  # type: ignore[misc]

        # Logs identify run_id, iteration, stage, and start/completion events.
        joined_logs = "\n".join(logs.output)
        self.assertIn("run_id=run-order", joined_logs)
        for stage in expected_order:
            self.assertIn(f"stage={stage.value} status=started", joined_logs)
            self.assertIn(f"stage={stage.value} status=completed", joined_logs)

    def test_invalid_lifecycle_transitions_raise(self) -> None:
        run_holder: list[AssessmentRun] = []

        def reenter_run() -> None:
            with self.assertRaises(InvalidLifecycleTransitionError):
                run_holder[0].run()

        adapter = _SpyAdapter(on_discover=reenter_run)
        run = AssessmentRun(adapter, _make_scope(), run_id="run-reenter", max_iterations=1)
        run_holder.append(run)

        self.assertEqual(run.run(), RunStatus.STOPPED)
        with self.assertRaises(InvalidLifecycleTransitionError):
            run.run()

        failing_run = AssessmentRun(
            _SpyAdapter(error=RuntimeError("boom")),
            _make_scope(),
            run_id="run-failed-retry",
            max_iterations=1,
        )
        with self.assertRaises(RuntimeError):
            failing_run.run()
        self.assertEqual(failing_run.status, RunStatus.FAILED)
        with self.assertRaises(InvalidLifecycleTransitionError):
            failing_run.run()

    def test_unexpected_exception_marks_failed_records_history_and_logs(self) -> None:
        adapter = _SpyAdapter(error=RuntimeError("adapter exploded"))
        run = AssessmentRun(adapter, _make_scope(), run_id="run-fail", max_iterations=2)

        with self.assertLogs("raven.assessment", level="INFO") as logs:
            with self.assertRaisesRegex(RuntimeError, "adapter exploded"):
                run.run()

        self.assertEqual(run.status, RunStatus.FAILED)
        self.assertEqual(len(run.history), 1)
        self.assertEqual(len(run.history[0].stages), 1)
        failed_stage = run.history[0].stages[0]
        self.assertEqual(failed_stage.stage, StageName.OBSERVE)
        self.assertEqual(failed_stage.status, StageStatus.FAILED)
        self.assertEqual(failed_stage.error, "RuntimeError: adapter exploded")
        self.assertIsNone(failed_stage.output)

        joined_logs = "\n".join(logs.output)
        self.assertIn("run_id=run-fail", joined_logs)
        self.assertIn("iteration=1", joined_logs)
        self.assertIn("stage=observe status=failed", joined_logs)
        self.assertIn("RuntimeError: adapter exploded", joined_logs)

    def test_invalid_adapter_discover_return_marks_failed(self) -> None:
        adapter = _SpyAdapter(bad_return="not-a-list")
        run = AssessmentRun(adapter, _make_scope(), run_id="run-bad-ret", max_iterations=1)

        with self.assertRaises(TypeError):
            run.run()

        self.assertEqual(run.status, RunStatus.FAILED)
        self.assertEqual(run.history[0].stages[0].status, StageStatus.FAILED)

    def test_multiple_runs_have_independent_histories(self) -> None:
        scope = _make_scope()
        run_a = AssessmentRun(EchoAdapter(target_id="alpha"), scope, run_id="run-a", max_iterations=1)
        run_b = AssessmentRun(EchoAdapter(target_id="beta"), scope, run_id="run-b", max_iterations=2)

        run_a.run()
        run_b.run()

        self.assertEqual(len(run_a.history), 1)
        self.assertEqual(len(run_b.history), 2)
        self.assertEqual(run_a.history[0].stages[0].output[0].value, "alpha")  # type: ignore[index]
        self.assertEqual(run_b.history[0].stages[0].output[0].value, "beta")  # type: ignore[index]

    def test_fake_run_demo_executes_with_echo_adapter(self) -> None:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            assessment = run_demo(max_iterations=2)

        self.assertEqual(assessment.status, RunStatus.STOPPED)
        self.assertEqual(len(assessment.history), 2)
        output = buffer.getvalue()
        self.assertIn("Final status: stopped", output)
        self.assertIn("Recorded iterations: 2", output)
        self.assertIn("observe_again [completed] (placeholder)", output)


if __name__ == "__main__":
    unittest.main()
