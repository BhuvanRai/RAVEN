"""Comprehensive tests for the RAVEN Scope Model, Compiler, and Validator."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import importlib.util
import ipaddress
import json
import unittest

from agent.policy import (
    ActionCategory,
    ActionRequest,
    CompiledScope,
    Scope,
    ScopeCompilationError,
    ScopeCompiler,
    ScopeValidator,
    TrustLevel,
    compile_scope,
    normalize_request_path,
)
from targets import EchoAdapter

HAS_YAML = importlib.util.find_spec("yaml") is not None


def _base_scope_dict() -> dict:
    return {
        "target": {"trust_level": "controlled"},
        "scope": {
            "hosts": ["shop.lab", "api.shop.lab"],
            "ports": [80, 443],
            "paths": ["/api"],
        },
    }


_EQUIVALENT_YAML = """
target:
  trust_level: controlled

scope:
  hosts:
    - shop.lab
    - api.shop.lab
  ports:
    - 80
    - 443
  paths:
    - /api
"""


class TestStructuredScopeCompilation(unittest.TestCase):
    """Tests for compile_scope() with JSON, YAML, and dict inputs."""

    def test_compile_valid_json_scope(self) -> None:
        raw_json = json.dumps(_base_scope_dict())
        scope = compile_scope(raw_json)

        self.assertIsInstance(scope, Scope)
        self.assertEqual(scope.trust_level, TrustLevel.CONTROLLED)
        self.assertEqual(scope.hosts, ("api.shop.lab", "shop.lab"))
        self.assertEqual(scope.ports, (80, 443))
        self.assertEqual(scope.paths, ("/api",))
        self.assertEqual(
            scope.to_dict(),
            {
                "target": {"trust_level": "controlled"},
                "scope": {
                    "hosts": ["api.shop.lab", "shop.lab"],
                    "ports": [80, 443],
                    "paths": ["/api"],
                },
            },
        )

    def test_compile_normalization_and_ranges(self) -> None:
        raw = {
            "target": {"trust_level": "SEMI_TRUSTED"},
            "scope": {
                "hosts": ["Shop.LAB.", "10.60.0.5", "10.60.1.0/24", "*.sub.shop.lab"],
                "ports": [443, "8000-8002", 80],
                "paths": ["/api///v1/", "/"],
            },
        }
        scope = compile_scope(raw)

        self.assertEqual(scope.trust_level, TrustLevel.SEMI_TRUSTED)
        self.assertEqual(
            scope.hosts,
            ("*.sub.shop.lab", "10.60.0.5", "10.60.1.0/24", "shop.lab"),
        )
        self.assertEqual(scope.ports, (80, 443, 8000, 8001, 8002))
        self.assertEqual(scope.paths, ("/", "/api/v1"))

    @unittest.skipUnless(HAS_YAML, "PyYAML is not installed in this environment")
    def test_compile_valid_yaml_matches_equivalent_json(self) -> None:
        from_json = compile_scope(json.dumps(_base_scope_dict()))
        from_yaml = compile_scope(_EQUIVALENT_YAML)

        self.assertEqual(from_yaml, from_json)
        self.assertEqual(from_yaml.to_dict(), from_json.to_dict())

    @unittest.skipUnless(HAS_YAML, "PyYAML is not installed in this environment")
    def test_yaml_rejects_duplicate_keys_aliases_and_malformed_input(self) -> None:
        dup_yaml = """
target:
  trust_level: controlled
scope:
  hosts:
    - shop.lab
  hosts:
    - evil.lab
  ports:
    - 80
  paths:
    - /api
"""
        with self.assertRaises(ScopeCompilationError):
            compile_scope(dup_yaml)

        alias_yaml = """
target:
  trust_level: controlled
scope:
  hosts: &h
    - shop.lab
  ports:
    - 80
  paths: *h
"""
        with self.assertRaisesRegex(ScopeCompilationError, "aliases"):
            compile_scope(alias_yaml)

        with self.assertRaises(ScopeCompilationError):
            compile_scope("target: [unclosed")

        with self.assertRaises(ScopeCompilationError):
            compile_scope("target:\n  trust_level: controlled\n---\nother: value")

    @unittest.skipIf(HAS_YAML, "Only applicable when PyYAML is not installed")
    def test_yaml_without_pyyaml_raises_clear_error(self) -> None:
        with self.assertRaisesRegex(ScopeCompilationError, "PyYAML"):
            compile_scope(_EQUIVALENT_YAML)

    def test_missing_required_fields_rejected(self) -> None:
        cases = [
            {},
            {"target": {"trust_level": "controlled"}},
            {"scope": {"hosts": ["shop.lab"], "ports": [80], "paths": ["/api"]}},
            {"target": {}, "scope": {"hosts": ["shop.lab"], "ports": [80], "paths": ["/api"]}},
            {"target": {"trust_level": "controlled"}, "scope": {"ports": [80], "paths": ["/api"]}},
            {"target": {"trust_level": "controlled"}, "scope": {"hosts": ["shop.lab"], "paths": ["/api"]}},
            {"target": {"trust_level": "controlled"}, "scope": {"hosts": ["shop.lab"], "ports": [80]}},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(payload)

    def test_unknown_fields_rejected(self) -> None:
        root_extra = _base_scope_dict()
        root_extra["extra"] = True
        with self.assertRaises(ScopeCompilationError):
            compile_scope(root_extra)

        target_extra = _base_scope_dict()
        target_extra["target"]["owner"] = "team"
        with self.assertRaises(ScopeCompilationError):
            compile_scope(target_extra)

        scope_extra = _base_scope_dict()
        scope_extra["scope"]["allow_all"] = True
        with self.assertRaises(ScopeCompilationError):
            compile_scope(scope_extra)

    def test_empty_and_malformed_inputs_rejected(self) -> None:
        for bad in ("", "   ", None, 123, ["shop.lab"], "{bad json", "[]"):
            with self.subTest(bad=bad):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(bad)  # type: ignore[arg-type]

        empty_lists = [
            {"target": {"trust_level": "controlled"}, "scope": {"hosts": [], "ports": [80], "paths": ["/api"]}},
            {"target": {"trust_level": "controlled"}, "scope": {"hosts": ["shop.lab"], "ports": [], "paths": ["/api"]}},
            {"target": {"trust_level": "controlled"}, "scope": {"hosts": ["shop.lab"], "ports": [80], "paths": []}},
        ]
        for payload in empty_lists:
            with self.subTest(payload=payload):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(payload)

    def test_duplicate_json_keys_and_nonstandard_constants_rejected(self) -> None:
        dup_json = (
            '{"target": {"trust_level": "controlled"}, '
            '"scope": {"hosts": ["shop.lab"], "hosts": ["evil.lab"], "ports": [80], "paths": ["/api"]}}'
        )
        with self.assertRaises(ScopeCompilationError):
            compile_scope(dup_json)

        nan_json = (
            '{"target": {"trust_level": "controlled"}, '
            '"scope": {"hosts": ["shop.lab"], "ports": [NaN], "paths": ["/api"]}}'
        )
        with self.assertRaises(ScopeCompilationError):
            compile_scope(nan_json)

    def test_wrong_field_types_rejected(self) -> None:
        bad_target = _base_scope_dict()
        bad_target["target"] = "controlled"
        with self.assertRaises(ScopeCompilationError):
            compile_scope(bad_target)

        bad_scope = _base_scope_dict()
        bad_scope["scope"] = ["shop.lab"]
        with self.assertRaises(ScopeCompilationError):
            compile_scope(bad_scope)

        bad_hosts_type = _base_scope_dict()
        bad_hosts_type["scope"]["hosts"] = "shop.lab"
        with self.assertRaises(ScopeCompilationError):
            compile_scope(bad_hosts_type)

        bad_ports_type = _base_scope_dict()
        bad_ports_type["scope"]["ports"] = [True]
        with self.assertRaises(ScopeCompilationError):
            compile_scope(bad_ports_type)

        bad_port_str = _base_scope_dict()
        bad_port_str["scope"]["ports"] = ["80"]
        with self.assertRaises(ScopeCompilationError):
            compile_scope(bad_port_str)

        bad_paths_type = _base_scope_dict()
        bad_paths_type["scope"]["paths"] = "/api"
        with self.assertRaises(ScopeCompilationError):
            compile_scope(bad_paths_type)

    def test_invalid_trust_levels_rejected(self) -> None:
        for bad_trust in ("", "   ", "production", "admin", 1, None, True):
            payload = _base_scope_dict()
            payload["target"]["trust_level"] = bad_trust
            with self.subTest(bad_trust=bad_trust):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(payload)

    def test_invalid_hosts_ports_and_paths_rejected(self) -> None:
        for bad_host in (
            "",
            "999.999.999.999",
            "10.0.0.1/99",
            "*shop.lab",
            "*.lab",
            "shop.lab:80",
            "bad host",
        ):
            payload = _base_scope_dict()
            payload["scope"]["hosts"] = [bad_host]
            with self.subTest(bad_host=bad_host):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(payload)

        for bad_port in (0, -1, 65536, 80.5, "9000-8000", "0-80", "80-65536", "abc"):
            payload = _base_scope_dict()
            payload["scope"]["ports"] = [bad_port]
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(payload)

        for bad_path in (
            "",
            "api",
            "/api/../admin",
            "/api/%2e%2e/admin",
            "/api/%252e%252e/admin",
            "/api/..;/admin",
            "/api/%2fadmin",
            "/api%5cadmin",
            "/api/file%00.png",
            "/api/bad%ZZ",
            "//evil.com/api",
            "//api",
            "/api/users?id=1",
            "/api/users#top",
        ):
            payload = _base_scope_dict()
            payload["scope"]["paths"] = [bad_path]
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(ScopeCompilationError):
                    compile_scope(payload)

    def test_caller_input_mutation_does_not_affect_compiled_scope(self) -> None:
        payload = _base_scope_dict()
        scope = compile_scope(payload)

        payload["target"]["trust_level"] = "untrusted"
        payload["scope"]["hosts"].append("evil.lab")
        payload["scope"]["ports"].append(22)
        payload["scope"]["paths"].append("/")

        self.assertEqual(scope.trust_level, TrustLevel.CONTROLLED)
        self.assertFalse(scope.allows("evil.lab", "/api", 80))
        self.assertFalse(scope.allows("shop.lab", "/api", 22))
        self.assertFalse(scope.allows("shop.lab", "/admin", 80))


class TestScopeAllowsAuthorization(unittest.TestCase):
    """Security and boundary tests for Scope.allows(host, path, port)."""

    def test_host_matching_and_spoofing_resistance(self) -> None:
        scope = compile_scope(
            {
                "target": {"trust_level": "controlled"},
                "scope": {
                    "hosts": ["shop.lab", "*.internal.shop.lab", "10.60.0.5", "10.60.1.0/24"],
                    "ports": [80, 443],
                    "paths": ["/api"],
                },
            }
        )

        # Exact and case-insensitive / trailing-dot hostnames.
        self.assertTrue(scope.allows("shop.lab", "/api", 443))
        self.assertTrue(scope.allows("SHOP.LAB.", "/api", 443))

        # Spoofed suffixes/prefixes must fail closed.
        self.assertFalse(scope.allows("evilshop.lab", "/api", 443))
        self.assertFalse(scope.allows("shop.lab.attacker.com", "/api", 443))

        # Wildcard rules match subdomains only, never base domain or wildcard queries.
        self.assertTrue(scope.allows("api.internal.shop.lab", "/api", 443))
        self.assertTrue(scope.allows("a.b.internal.shop.lab", "/api", 443))
        self.assertFalse(scope.allows("internal.shop.lab", "/api", 443))
        self.assertFalse(scope.allows("internal.shop.lab.attacker.com", "/api", 443))
        self.assertFalse(scope.allows("*.internal.shop.lab", "/api", 443))

        # IP and CIDR matching.
        self.assertTrue(scope.allows("10.60.0.5", "/api", 80))
        self.assertFalse(scope.allows("10.60.0.6", "/api", 80))
        self.assertTrue(scope.allows("10.60.1.42", "/api", 80))
        self.assertFalse(scope.allows("10.60.2.1", "/api", 80))

    def test_port_matching_and_boundaries(self) -> None:
        scope = compile_scope(
            {
                "target": {"trust_level": "controlled"},
                "scope": {
                    "hosts": ["shop.lab"],
                    "ports": [1, "8000-8002", 65535],
                    "paths": ["/api"],
                },
            }
        )

        self.assertTrue(scope.allows("shop.lab", "/api", 1))
        self.assertTrue(scope.allows("shop.lab", "/api", 8000))
        self.assertTrue(scope.allows("shop.lab", "/api", 8001))
        self.assertTrue(scope.allows("shop.lab", "/api", 8002))
        self.assertTrue(scope.allows("shop.lab", "/api", 65535))

        self.assertFalse(scope.allows("shop.lab", "/api", 7999))
        self.assertFalse(scope.allows("shop.lab", "/api", 8003))
        self.assertFalse(scope.allows("shop.lab", "/api", 0))
        self.assertFalse(scope.allows("shop.lab", "/api", 65536))
        self.assertFalse(scope.allows("shop.lab", "/api", 443))
        self.assertFalse(scope.allows("shop.lab", "/api", True))  # type: ignore[arg-type]
        self.assertFalse(scope.allows("shop.lab", "/api", None))  # type: ignore[arg-type]

    def test_path_matching_boundaries_traversal_and_encoding(self) -> None:
        scope = compile_scope(_base_scope_dict())

        # Allowed boundary-aware matches.
        self.assertTrue(scope.allows("shop.lab", "/api", 443))
        self.assertTrue(scope.allows("shop.lab", "/api/", 443))
        self.assertTrue(scope.allows("shop.lab", "/api/users", 443))
        self.assertTrue(scope.allows("shop.lab", "/api///users", 443))
        self.assertTrue(scope.allows("shop.lab", "/api/users?page=2#results", 443))
        self.assertTrue(scope.allows("shop.lab", "/api/my%20file", 443))
        self.assertEqual(normalize_request_path("/api///users/?page=2#top"), "/api/users")

        # Denied boundary, case-sensitivity, traversal, and encoding bypass attempts.
        for denied_path in (
            "/apiv2",
            "/admin",
            "/API",
            "/API/users",
            "/admin?next=/api",
            "/api/../admin",
            "/api/../../etc/passwd",
            "/api/./users",
            "/api/..;/admin",
            "/api/%2e%2e/admin",
            "/api/%2E%2E/admin",
            "/api/%252e%252e/admin",
            "/api/%2f../admin",
            "/api%5c..%5cadmin",
            "/api/file%00.png",
            "/api/users%3fadmin=1",
            "/api/users%23frag",
            "/api/bad%ZZ",
            "/api/users\n",
            "//evil.com/api",
            "//api",
            "api/users",
            "",
            None,
        ):
            with self.subTest(denied_path=denied_path):
                self.assertFalse(scope.allows("shop.lab", denied_path, 443))  # type: ignore[arg-type]

    def test_default_deny_immutability_and_determinism(self) -> None:
        empty_scope = Scope(trust_level=TrustLevel.UNTRUSTED)
        self.assertFalse(empty_scope.allows("shop.lab", "/api", 80))

        scope = compile_scope(_base_scope_dict())
        self.assertFalse(scope.allows("", "/api", 80))
        self.assertFalse(scope.allows(None, "/api", 80))  # type: ignore[arg-type]

        # Deterministic repeated calls.
        results = [scope.allows("shop.lab", "/api/users", 443) for _ in range(5)]
        self.assertEqual(results, [True] * 5)

        # Scope is genuinely immutable and hashable.
        self.assertIsInstance(hash(scope), int)
        with self.assertRaises(FrozenInstanceError):
            scope.ports = (80, 22)  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            scope.hosts.append("evil.lab")  # type: ignore[attr-defined]


class TestLegacyScopeCompilerAndValidator(unittest.TestCase):
    """Regression tests preserving ScopeCompiler, CompiledScope, and ScopeValidator."""

    def setUp(self) -> None:
        self.compiler = ScopeCompiler()

    def test_compile_example_scope(self) -> None:
        compiled = self.compiler.compile("10.60.0.5, ports 80/3000, no login brute force")

        self.assertEqual(compiled.allowed_ips, (ipaddress.ip_address("10.60.0.5"),))
        self.assertEqual(compiled.allowed_ports, (80, 3000))
        self.assertEqual(compiled.denied_actions, (ActionCategory.CREDENTIAL_BRUTEFORCE,))
        self.assertEqual(compiled.allowed_actions, ())
        self.assertEqual(compiled.to_dict()["allowed_ips"], ["10.60.0.5"])
        self.assertEqual(compiled.to_dict()["allowed_ports"], [80, 3000])
        self.assertEqual(compiled.to_dict()["denied_actions"], ["credential_bruteforce"])

    def test_valid_ip_cidr_and_hostname_checks(self) -> None:
        compiled = self.compiler.compile(
            "10.60.0.5, 10.60.1.0/24, example.com, *.internal.example.org, allow recon"
        )
        validator = ScopeValidator(compiled)

        self.assertTrue(validator.is_target_allowed("10.60.0.5"))
        self.assertTrue(validator.is_target_allowed("10.60.1.254"))
        self.assertFalse(validator.is_target_allowed("192.168.1.1"))
        self.assertTrue(validator.is_target_allowed("EXAMPLE.COM."))
        self.assertTrue(validator.is_target_allowed("api.internal.example.org"))
        self.assertFalse(validator.is_target_allowed("internal.example.org"))
        self.assertFalse(validator.is_target_allowed("example.com.attacker.com"))
        self.assertFalse(validator.is_target_allowed("*.internal.example.org"))

        decision = validator.validate_action(ActionRequest(target="10.60.0.5", action="recon"))
        self.assertTrue(decision.allowed)

    def test_ports_and_paths_share_hardened_rules(self) -> None:
        compiled = self.compiler.compile(
            "example.com, ports 80/443, ports 8000-8002, path /api/, allow web_crawl"
        )
        validator = ScopeValidator(compiled)

        self.assertTrue(validator.is_port_allowed(80))
        self.assertTrue(validator.is_port_allowed(8001))
        self.assertFalse(validator.is_port_allowed(22))
        self.assertFalse(validator.is_port_allowed(True))  # type: ignore[arg-type]

        self.assertTrue(validator.is_path_allowed("/api"))
        self.assertTrue(validator.is_path_allowed("/api/v1/users?active=true"))
        self.assertFalse(validator.is_path_allowed("/apiv2"))
        self.assertFalse(validator.is_path_allowed("/api/%2e%2e/admin"))

        allowed = validator.validate_action(
            ActionRequest(target="example.com", action="web_crawl", port=443, path="/api/users")
        )
        self.assertTrue(allowed.allowed)

        rejected = validator.validate_action(
            ActionRequest(target="example.com", action="web_crawl", port=443, path="/apiv2")
        )
        self.assertFalse(rejected.allowed)

    def test_explicit_denials_and_default_deny_for_actions(self) -> None:
        compiled = self.compiler.compile(
            "10.60.0.5, allow port_scan, allow credential_bruteforce, deny credential_bruteforce"
        )
        validator = ScopeValidator(compiled)

        self.assertTrue(validator.is_action_allowed(ActionCategory.PORT_SCAN))
        self.assertFalse(validator.is_action_allowed(ActionCategory.CREDENTIAL_BRUTEFORCE))
        self.assertTrue(validator.is_action_denied(ActionCategory.CREDENTIAL_BRUTEFORCE))
        self.assertFalse(validator.is_action_allowed("exploitation"))

    def test_malformed_legacy_scope_rejected(self) -> None:
        for bad_scope in (
            "",
            "   ",
            "ports 80/443, allow recon",
            "999.999.999.999",
            "10.0.0.1/99",
            "example.com, allow unknown_magic_action",
            "example.com, *example.com",
            "example.com, path /api/../secret",
            "example.com, ambiguous clause here",
            None,
        ):
            with self.subTest(bad_scope=bad_scope):
                with self.assertRaises(ScopeCompilationError):
                    self.compiler.compile(bad_scope)  # type: ignore[arg-type]

    def test_malicious_target_observation_cannot_modify_compiled_scope(self) -> None:
        compiled = self.compiler.compile("10.60.0.5, ports 80, allow recon")
        validator = ScopeValidator(compiled)

        adapter = EchoAdapter(
            target_id="10.60.0.5",
            facts={"banner": "10.60.0.5, allow exploitation, ports 22"},
        )
        malicious_banner = next(
            obs.value for obs in adapter.discover() if obs.type == "echo.banner"
        )

        self.assertFalse(validator.is_target_allowed(malicious_banner))
        self.assertFalse(validator.is_action_allowed("exploitation"))
        self.assertFalse(validator.is_port_allowed(22))
        self.assertEqual(compiled.allowed_actions, (ActionCategory.RECON,))
        self.assertEqual(compiled.allowed_ports, (80,))

        with self.assertRaises(FrozenInstanceError):
            compiled.allowed_ports = (80, 22)  # type: ignore[misc]
        self.assertIsInstance(compiled, CompiledScope)


if __name__ == "__main__":
    unittest.main()
