from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.classification.catalog import OwaspCatalog
from vulnminer.classification.cwe_mapper import CweMapper
from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor
from vulnminer.ml.inference import InferenceEngine
from vulnminer.ml import inference
from vulnminer.ml.pipeline import prepare_multilabel_targets


def test_tokens_and_numeric_features_exclude_outcome_annotations():
    snippet = "def calculate(total): return total * 2"
    annotated = "# hashlib.md5 OWASP A04:2025\n" + snippet + " /* CWE-89 */"
    model = CodeNormalizer()
    assert model.transform([snippet]) == model.transform([annotated])
    features = SecuritySyntacticFeatureExtractor()
    np.testing.assert_array_equal(features.transform([snippet]), features.transform([annotated]))


def test_multiple_category_values_are_encoded_independently():
    rows = pd.DataFrame({"owasp_web": ["A01:2025|A05:2025"], "owasp_api": ["API1:2023"]})
    actual = prepare_multilabel_targets(rows, ["A01:2025", "A05:2025", "API1:2023", "API2:2023"])
    np.testing.assert_array_equal(actual, [[1, 1, 1, 0]])


def test_packaged_models_match_manifest():
    engine = InferenceEngine()
    scores = engine.binary_scores(["def magnitude(x): return abs(x)"])
    assert scores.shape == (1,)
    assert 0 <= scores[0] <= 1
    assert set(engine.metadata["labels"]) == set(engine.metadata["label_thresholds"])
    assert set(engine.metadata["artifact_sha256"]) == {"binary_classifier.joblib", "multilabel_classifier.joblib"}


def test_owasp_catalog_and_cwe_context():
    assert len(OwaspCatalog().get_all_categories()) == 20
    mapper = CweMapper()
    assert mapper.categories_for("CWE-918") == (("A01:2025",), ())
    assert mapper.categories_for("CWE-918", api_context=True) == (("A01:2025",), ("API7:2023",))
    assert mapper.categories_for("CWE-16", api_context=True) == ((), ())


def test_reviewed_api_cases_match_the_packaged_model_assessment():
    engine = InferenceEngine()
    root = Path(__file__).resolve().parents[1]
    path = root / engine.metadata["data_directory"] / "test.csv"
    if not path.is_file():
        pytest.skip("Corpus local reconstruible mediante docs/DATASET.md")
    test = pd.read_csv(path, keep_default_na=False)
    cases = test.loc[test.review_ref.ne("")]
    assert {"API2:2023", "API3:2023"} <= set(cases.owasp_api)
    units = [CodeFindingUnit("referencia", Path(row.id), 1, 1, row.code_snippet,
                             row.language, "Contexto API documentado en la fuente",
                             api_context=True)
             for row in cases.itertuples()]
    predicted = {unit.file_path.name: set(unit.owasp_api_categories)
                 for unit in engine.predict_units(units)}
    expected = {row["id"]: {label for label in row["predicted_labels"] if label.startswith("API")}
                for row in engine.metadata["decisions"]}
    assert all(predicted.get(identifier, set()) == expected[identifier] for identifier in cases.id)


def test_invalid_model_hash_is_rejected_before_deserialization(tmp_path, monkeypatch):
    for name in (*inference.ARTIFACT_NAMES, "model_metadata.json"):
        original = inference.RESOURCE_DIR / name
        (tmp_path / name).write_bytes(original.read_bytes())
    (tmp_path / inference.ARTIFACT_NAMES[1]).write_bytes(b"invalid artifact")
    monkeypatch.setattr(inference, "RESOURCE_DIR", tmp_path)
    monkeypatch.setattr(inference.joblib, "load", lambda *_: pytest.fail("Deserialización anticipada"))
    with pytest.raises(ValueError, match="Integridad"):
        inference.load_models()
