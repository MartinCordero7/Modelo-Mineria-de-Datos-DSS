import json
from pathlib import Path

import numpy as np
import pandas as pd

from training.assess_candidate import analyze_project
from training.group_weighting import group_weights
from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.ml.inference import InferenceEngine


def test_group_weights_normalize_group_and_class_mass():
    rows = pd.DataFrame({"similarity_group": ["one"] * 3 + ["two"] * 2, "is_vulnerable": [0, 1, 1, 0, 1]})
    inverse = group_weights(rows, exponent=1)
    np.testing.assert_allclose(np.mean(inverse), 1)
    np.testing.assert_allclose([sum(inverse[:3]), sum(inverse[3:])], [2.5, 2.5])
    combined = group_weights(rows, exponent=0.5, balance_classes=True)
    np.testing.assert_allclose([sum(combined[rows.is_vulnerable == label]) for label in (0, 1)], [2.5, 2.5])


def test_route_authentication_binding_is_linked_without_merging_units(tmp_path):
    path = tmp_path / "routing.js"
    path.write_text(
        "import * as jose from 'jsonwebtoken';\n"
        "const verificationKey = settings.key;\n"
        "const unrelated = settings.other;\n\n"
        "function check(request) { return jose.verify(request.token, verificationKey); }\n"
        "router.get('/profile', check, show);\n",
        encoding="utf-8",
    )
    units = JavaScriptAnalyzer().analyze(path, "profile")
    block = next(unit for unit in units if unit.line_start == 1)
    assert block.line_end == 3
    assert block.authentication_route_lines == (6,)
    assert any(unit.line_start == 5 and unit.authentication_route_lines == (6,) for unit in units)


def test_names_and_shadowed_bindings_do_not_give_route_authentication_context(tmp_path):
    path = tmp_path / "routing.js"
    path.write_text(
        "const jose = require('jsonwebtoken');\n"
        "const verificationKey = settings.key;\n"
        "const JWT_SECRET = settings.other;\n\n"
        "router.get('/profile', (verificationKey) => jose.verify(token, verificationKey));\n",
        encoding="utf-8",
    )
    units = JavaScriptAnalyzer().analyze(path, "profile")
    assert all(not unit.authentication_route_lines for unit in units)


def test_controlled_recovery_preserves_disagreement_and_requires_api_source(tmp_path, monkeypatch):
    engine = InferenceEngine()
    unit = CodeFindingUnit("test", tmp_path / "handler.js", 1, 1, "const value = 1", "javascript", "AST",
                           api_context=True)
    monkeypatch.setattr(engine, "binary_scores", lambda _: np.array([0.3]))
    category = engine.metadata["labels"].index("API3:2023")
    values = np.zeros((1, len(engine.metadata["labels"])))
    values[0, category] = 0.8
    monkeypatch.setattr(engine, "multilabel_scores", lambda _: values)

    assert engine.predict_units([unit]) == []
    assert engine.predict_units([unit], strategy="controlled", api3_threshold=0.81) == []
    assert engine.predict_units([unit], strategy="controlled", api3_threshold=0.75) == [unit]
    assert unit.owasp_api_categories == ["API3:2023"]
    assert unit.is_vulnerable_pred == 0
    assert unit.verification_status == "Pendiente de revisión"
    unit.file_type = "configuration"
    assert engine.predict_units([unit], strategy="controlled", api3_threshold=0.75) == []


def test_active_models_recover_api2_at_the_known_declaration_without_new_alerts(tmp_path):
    fixtures = Path(__file__).parent / "fixtures"
    reference = json.loads((fixtures / "expected_lab_cases.json").read_text(encoding="utf-8"))
    project = fixtures / "proyecto-microservicios"
    previous = analyze_project(project, InferenceEngine(preserve_auth_context=False), tmp_path / "old.json", reference)
    current = analyze_project(project, InferenceEngine(), tmp_path / "current.json", reference)

    assert current["metrics"] == previous["metrics"]
    assert current["total_findings"] == previous["total_findings"]
    assert set(current["demonstrated_labels"]) - set(previous["demonstrated_labels"]) == {"API2:2023"}
    assert set(previous["demonstrated_labels"]) <= set(current["demonstrated_labels"])
