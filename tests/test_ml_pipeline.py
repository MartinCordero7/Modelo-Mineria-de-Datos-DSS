import pytest
import numpy as np
from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor
from vulnminer.ml.pipeline import build_feature_union_pipeline
from vulnminer.ml.inference import InferenceEngine
from vulnminer.analyzers.base import CodeFindingUnit
from pathlib import Path

def test_code_normalizer():
    normalizer = CodeNormalizer()
    samples = ["SELECT * FROM users WHERE id = 1234 AND token = 'secret_string'"]
    transformed = normalizer.transform(samples)
    assert "NUM_LIT" in transformed[0]
    assert "STR_LIT" in transformed[0]

def test_syntactic_feature_extractor():
    extractor = SecuritySyntacticFeatureExtractor()
    code = "import os\ndef ping(ip): return os.system('ping ' + ip)"
    matrix = extractor.transform([code])
    assert matrix.shape == (1, 16)
    # feat_cmd_injection está en el índice 3
    assert matrix[0, 3] == 1.0

def test_inference_engine():
    engine = InferenceEngine()
    unit = CodeFindingUnit(
        service_name="test-svc",
        file_path=Path("test.py"),
        line_start=10,
        line_end=15,
        snippet="def run(user_val): return db.execute('SELECT * FROM tbl WHERE id = ' + user_val)",
        language="python",
        evidence="Dynamic SQL execution"
    )

    findings = engine.predict_units([unit])
    assert len(findings) == 1
    f = findings[0]
    assert f.is_vulnerable_pred == 1
    assert f.confidence > 0.50
    assert f.severity in ["Crítica", "Alta", "Media", "Baja", "Informativa"]
