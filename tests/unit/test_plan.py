from __future__ import annotations

from sandboxspec.domain.plan import Plan, digest_for


def test_digest_is_deterministic_and_order_sensitive() -> None:
    assert digest_for("a", "b") == digest_for("a", "b")
    assert digest_for("a", "b") != digest_for("b", "a")


def test_plan_binds_title_body_and_fingerprint() -> None:
    plan = Plan.build("Test plan", ["line one", "line two"], "config-hash")
    assert plan.title == "Test plan"
    assert plan.body == "line one\nline two"
    assert plan.digest == digest_for("Test plan", plan.body, "config-hash")
    changed = Plan.build("Test plan", ["line one", "line two"], "different")
    assert changed.digest != plan.digest
