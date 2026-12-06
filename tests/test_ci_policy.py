from dataclasses import replace
from pathlib import Path

import pytest

from vulnminer.ci.policy import PolicyError, load_policy


EXAMPLE = Path(__file__).resolve().parents[1] / "security-policy.yml"


def finding(**fields):
    return {"severity": "Media", "verification_status": "Requiere verificación",
            "category_scores": {"A05:2025": 0.7}, "change_status": "new", **fields}


def test_policy_keeps_severity_separate_from_confidence_and_origin():
    policy = load_policy(EXAMPLE)
    assert policy.reasons(finding(confidence=0.99)) == []
    assert policy.reasons(finding(severity="Alta", confidence=0.01, change_status="preexisting"))
    assert policy.reasons(finding(severity="Crítica", verification_status="Pendiente de revisión"))
    assert policy.reasons(finding(category_scores={})) == ["uncategorized_finding"]
    strict = replace(policy, pending_review="block", preexisting_blocking_severities=frozenset({"medium"}))
    assert strict.reasons(finding(change_status="preexisting")) == ["preexisting_severity:medium"]
    assert strict.reasons(finding(verification_status="Pendiente de revisión")) == ["pending_review"]


@pytest.mark.parametrize("invalid", [
    "unknown: true", "version: 1\nversion: 1", "version: true",
    "version: !!python/object:builtins.object {}", "version: &x 1\nkey: *x",
])
def test_policy_rejects_invalid_yaml(tmp_path, invalid):
    path = tmp_path / "policy.yml"
    path.write_text(invalid, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_policy_requires_file(tmp_path):
    for path in (None, tmp_path / "missing.yml"):
        with pytest.raises(PolicyError):
            load_policy(path)
