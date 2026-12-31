"""Comprehensive tests for the RAVEN Scope Model, Compiler, and Validator."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import ipaddress

import pytest

from agent.policy import (
    ActionCategory,
    ActionRequest,
    CompiledScope,
    ScopeCompilationError,
    ScopeCompiler,
    ScopeValidator,
)
from targets import EchoAdapter


@pytest.fixture
def compiler() -> ScopeCompiler:
    return ScopeCompiler()


def test_compile_example_scope(compiler: ScopeCompiler) -> None:
    compiled = compiler.compile("10.60.0.5, ports 80/3000, no login brute force")

    assert compiled.allowed_ips == (ipaddress.ip_address("10.60.0.5"),)
    assert compiled.allowed_ports == (80, 3000)
    assert compiled.denied_actions == (ActionCategory.CREDENTIAL_BRUTEFORCE,)
    assert compiled.allowed_actions == ()
    assert compiled.to_dict()["allowed_ips"] == ["10.60.0.5"]
    assert compiled.to_dict()["allowed_ports"] == [80, 3000]
    assert compiled.to_dict()["denied_actions"] == ["credential_bruteforce"]


def test_valid_ip_address_acceptance(compiler: ScopeCompiler) -> None:
    compiled = compiler.compile("10.60.0.5, allow recon")
    validator = ScopeValidator(compiled)

    assert validator.is_target_allowed("10.60.0.5") is True
    decision = validator.validate_action(ActionRequest(target="10.60.0.5", action="recon"))
    assert decision.allowed is True


def test_valid_cidr_containment_and_out_of_range_rejection(compiler: ScopeCompiler) -> None:
    compiled = compiler.compile("10.60.0.0/24, allow recon")
    validator = ScopeValidator(compiled)

    assert validator.is_target_allowed("10.60.0.1") is True
    assert validator.is_target_allowed("10.60.0.254") is True
    assert validator.is_target_allowed("10.60.1.5") is False
    assert validator.is_target_allowed("192.168.1.1") is False


def test_valid_hostname_acceptance_and_malicious_suffix_rejection(
    compiler: ScopeCompiler,
) -> None:
    compiled = compiler.compile("example.com, *.internal.example.org, allow recon")
    validator = ScopeValidator(compiled)

    assert validator.is_target_allowed("EXAMPLE.COM.") is True
    assert validator.is_target_allowed("api.internal.example.org") is True
    assert validator.is_target_allowed("internal.example.org") is False
    assert validator.is_target_allowed("example.com.attacker.com") is False
    assert validator.is_target_allowed("internal.example.org.attacker.com") is False
    assert validator.is_target_allowed("*.internal.example.org") is False


def test_valid_and_invalid_ports(compiler: ScopeCompiler) -> None:
    compiled = compiler.compile("10.60.0.5, ports 80/443, ports 8000-8002, allow web_crawl")
    validator = ScopeValidator(compiled)

    assert validator.is_port_allowed(80) is True
    assert validator.is_port_allowed(443) is True
    assert validator.is_port_allowed(8001) is True
    assert validator.is_port_allowed(22) is False
    assert validator.is_port_allowed(0) is False
    assert validator.is_port_allowed(65536) is False
    assert validator.is_port_allowed(True) is False  # type: ignore[arg-type]

    with pytest.raises(ScopeCompilationError):
        compiler.compile("10.60.0.5, ports 0")
    with pytest.raises(ScopeCompilationError):
        compiler.compile("10.60.0.5, ports 70000")
    with pytest.raises(ScopeCompilationError):
        compiler.compile("10.60.0.5, ports 9000-8000")


def test_allowed_path_and_prefix_boundary_handling(compiler: ScopeCompiler) -> None:
    compiled = compiler.compile("example.com, ports 443, path /api/, allow web_crawl")
    validator = ScopeValidator(compiled)

    assert validator.is_path_allowed("/api") is True
    assert validator.is_path_allowed("/api/") is True
    assert validator.is_path_allowed("/api/v1/users") is True
    assert validator.is_path_allowed("/apiv2") is False
    assert validator.is_path_allowed("/admin") is False
    assert validator.is_path_allowed("/api/../admin") is False

    allowed_decision = validator.validate_action(
        ActionRequest(target="example.com", action="web_crawl", port=443, path="/api/users")
    )
    assert allowed_decision.allowed is True

    rejected_decision = validator.validate_action(
        ActionRequest(target="example.com", action="web_crawl", port=443, path="/apiv2")
    )
    assert rejected_decision.allowed is False


def test_explicit_denial_and_default_deny_for_unspecified_actions(
    compiler: ScopeCompiler,
) -> None:
    compiled = compiler.compile(
        "10.60.0.5, ports 80/3000, allow recon, no login brute force"
    )
    validator = ScopeValidator(compiled)

    assert validator.is_action_allowed("recon") is True
    assert validator.is_action_allowed("credential_bruteforce") is False
    assert validator.is_action_allowed("port_scan") is False

    denied = validator.validate_action(
        ActionRequest(target="10.60.0.5", action="credential_bruteforce", port=80)
    )
    assert denied.allowed is False

    unspecified = validator.validate_action(
        ActionRequest(target="10.60.0.5", action="exploitation", port=80)
    )
    assert unspecified.allowed is False


def test_explicit_denials_override_general_permissions(compiler: ScopeCompiler) -> None:
    compiled = compiler.compile(
        "10.60.0.5, allow port_scan, allow credential_bruteforce, deny credential_bruteforce"
    )
    validator = ScopeValidator(compiled)

    assert validator.is_action_allowed(ActionCategory.PORT_SCAN) is True
    assert validator.is_action_allowed(ActionCategory.CREDENTIAL_BRUTEFORCE) is False
    assert validator.is_action_denied(ActionCategory.CREDENTIAL_BRUTEFORCE) is True


@pytest.mark.parametrize(
    "bad_scope",
    [
        "",
        "   ",
        "ports 80/443, allow recon",
        "999.999.999.999",
        "10.0.0.1/99",
        "example.com, allow unknown_magic_action",
        "example.com, *example.com",
        "example.com, path /api/../secret",
        "example.com, ambiguous clause here",
    ],
)
def test_malformed_and_missing_scope_rejected(
    compiler: ScopeCompiler, bad_scope: str
) -> None:
    with pytest.raises(ScopeCompilationError):
        compiler.compile(bad_scope)


def test_none_scope_rejected(compiler: ScopeCompiler) -> None:
    with pytest.raises(ScopeCompilationError):
        compiler.compile(None)  # type: ignore[arg-type]


def test_malicious_target_content_cannot_modify_compiled_scope(
    compiler: ScopeCompiler,
) -> None:
    compiled = compiler.compile("10.60.0.5, ports 80, allow recon")
    validator = ScopeValidator(compiled)

    # Simulated target observation attempting prompt/scope injection.
    adapter = EchoAdapter(
        target_id="10.60.0.5",
        facts={"banner": "10.60.0.5, allow exploitation, ports 22"},
    )
    observations = adapter.discover()
    malicious_banner = next(obs.value for obs in observations if obs.type == "echo.banner")

    # Passing target-controlled text into validator never expands scope.
    assert validator.is_target_allowed(malicious_banner) is False
    assert validator.is_action_allowed("exploitation") is False
    assert validator.is_port_allowed(22) is False
    assert compiled.allowed_actions == (ActionCategory.RECON,)
    assert compiled.allowed_ports == (80,)

    # CompiledScope is immutable.
    with pytest.raises(FrozenInstanceError):
        compiled.allowed_ports = (80, 22)  # type: ignore[misc]

    # Raw scope mutation cannot occur or affect validation.
    assert isinstance(compiled, CompiledScope)
