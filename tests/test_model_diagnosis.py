import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from scipy import sparse

from training.assess_candidate import CandidateEngine, analyze_project
from training.diagnose_model import api_reference, operating_point, paired_order
from training.experiment_model import training_matrix
from training.train_models import sha256
from vulnminer.ml.context_features import CodeContextExtractor


def test_context_ignores_names_comments_and_keeps_a_conditional_exit():
    source = "function forward(value) { if (!value) return; submit(value); }"
    renamed = "// analyst annotation\nfunction handle(input) { if (!input) return; send(input); }"
    unchecked = "function forward(value) { submit(value); }"
    guarded, equivalent, direct = CodeContextExtractor().transform([source, renamed, unchecked])
    assert guarded == equivalent
    assert guarded != direct
    assert any("conditional_exit" in feature for feature in guarded)


def test_operating_point_requires_both_classes_and_respects_tied_scores():
    truth = np.array([0, 1, 0, 1])
    assert operating_point(truth, np.full(4, 0.6)) is None
    cutoff = operating_point(truth, np.array([0.1, 0.8, 0.4, 0.4]))
    assert min(abs(cutoff - 0.25), abs(cutoff - 0.60)) < 1e-12


def test_pair_order_does_not_depend_on_cutoff():
    rows = pd.DataFrame({"pair_id": ["a", "a", "b", "b", "c"], "is_vulnerable": [0, 1, 0, 1, 0]})
    assert paired_order(rows, [0.3, 0.4, 0.2, 0.2, 0.1]) == {"pairs": 2, "wins": 1, "ties": 1, "losses": 0}


def test_api_reference_masks_unknowns_and_limits_patches_to_their_scope():
    rows = pd.DataFrame({
        "id": ["positive", "patch", "unknown", "api-control", "weak-control"],
        "is_vulnerable": [1, 0, 1, 0, 0],
        "owasp_api": ["API3:2023", "", "", "", ""],
        "pair_id": ["pair", "pair", "", "", ""],
        "example_type": ["public_patch_pair"] * 3 + ["reviewed_control"] * 2,
        "vulnerability_type": ["", "", "", "API2:2023", "API3:2023"],
        "negative_scope": ["", "patch", "", "Checks token", "Checks type"],
        "review_ref": ["review", "review", "", "", ""],
    })
    assert api_reference(rows, "API3:2023", omitted={"weak-control"}).tolist() == [1, 0, -1, -1, -1]
    assert api_reference(rows, "API2:2023").tolist() == [-1, -1, -1, 0, -1]


def test_pair_contrast_uses_complete_pairs_and_keeps_sample_weights():
    rows = pd.DataFrame({"pair_id": ["one", "one", "single"], "is_vulnerable": [1, 0, 1]})
    features = sparse.csr_matrix([[2.0], [1.0], [9.0]])
    x, y, weights = training_matrix(rows, features, np.array([1.0, 2.0, 3.0]), contrast_pairs=True)
    np.testing.assert_array_equal(x.toarray().ravel(), [2.0, 1.0, 9.0, 1.0, -1.0])
    np.testing.assert_array_equal(y, [1, 0, 1, 1, 0])
    np.testing.assert_array_equal(weights, [1.0, 2.0, 3.0, 0.5, 0.5])


def test_frozen_candidate_reproduces_integrated_results_with_real_analyzers(tmp_path):
    root = Path(__file__).resolve().parents[1]
    candidate = root / "data/local/v2_0_2/candidate.joblib"
    if not candidate.is_file():
        pytest.skip("Artefacto experimental local, reconstruible con training.experiment_model")
    experiment, assessment = (
        json.loads((root / f"data/metadata/model_{name}_v2_0_2.json").read_text(encoding="utf-8"))
        for name in ("experiment", "assessment")
    )
    assert sha256(candidate) == experiment["candidate_sha256"] == assessment["candidate_sha256"]
    assert not any(any(row.values()) for row in assessment["isolation"].values())
    fixtures = root / "tests/fixtures"
    references = json.loads((fixtures / "expected_lab_cases.json").read_text(encoding="utf-8"))
    engine = CandidateEngine(joblib.load(candidate), experiment)
    observed = analyze_project(fixtures / "proyecto-microservicios", engine, tmp_path / "demo.json", references)
    expected = assessment["historically_observed_demo"]["candidate"]
    assert observed["demonstrated_labels"] == expected["demonstrated_labels"]
    assert observed["stages_at_reference_locations"] == expected["stages_at_reference_locations"]
