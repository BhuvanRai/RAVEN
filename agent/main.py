"""Fake assessment-run demonstration for RAVEN (T1.4)."""

from __future__ import annotations

from agent.policy import compile_scope
from agent.run import AssessmentRun
from config import Settings, configure_logging
from targets import EchoAdapter


def run_demo(max_iterations: int = 2) -> AssessmentRun:
    """Execute a safe in-memory assessment-run demonstration using EchoAdapter."""
    settings = Settings()
    configure_logging(settings.log_level)

    adapter = EchoAdapter(
        target_id="shop.lab",
        facts={"environment": "lab", "status": "ready"},
    )
    scope = compile_scope(
        {
            "target": {"trust_level": "controlled"},
            "scope": {
                "hosts": ["shop.lab"],
                "ports": [80, 443],
                "paths": ["/api"],
            },
        }
    )

    assessment = AssessmentRun(
        target_adapter=adapter,
        compiled_scope=scope,
        run_id="demo-run-001",
        max_iterations=max_iterations,
    )
    assessment.run()

    print(f"\nFinal status: {assessment.status.value}")
    print(f"Recorded iterations: {len(assessment.history)}")
    for iteration_record in assessment.history:
        print(f"Iteration {iteration_record.iteration}:")
        for stage_record in iteration_record.stages:
            detail = (
                f"observations={len(stage_record.output)}"
                if stage_record.output is not None
                else "placeholder"
            )
            print(
                f"  {stage_record.order}. {stage_record.stage.value} "
                f"[{stage_record.status.value}] ({detail})"
            )

    return assessment


if __name__ == "__main__":
    run_demo()
