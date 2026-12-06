import pytest
import numpy as np
from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor
from vulnminer.ml.pipeline import build_feature_union_pipeline
from vulnminer.ml.inference import InferenceEngine
from vulnminer.analyzers.base import CodeFindingUnit
from pathlib import Path

def test_code_normalizer():
    normalizer = CodeNormalizer()
    samples = ["SELECT * FROM users WHERE id = 1234 AND token = 'secret_string' # Safe comment"]
    transformed = normalizer.transform(samples)
    assert "NUM_LIT" in transformed[0]
    assert "STR_LIT" in transformed[0]
    assert "Safe comment" not in transformed[0]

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


def test_cross_language_false_positive_mitigation():
    engine = InferenceEngine()
    assert "typescript" in engine.language_models
    assert "python" in engine.language_models

    safe_ts = CodeFindingUnit(
        service_name="nestjs-api",
        file_path=Path("app.controller.ts"),
        line_start=6,
        line_end=10,
        snippet="constructor(private readonly appService: AppService) {}\n@Get()\ngetHello(): string { return this.appService.getHello(); }",
        language="typescript",
        evidence="Tree-sitter AST [method_definition]"
    )
    safe_js = CodeFindingUnit(
        service_name="gateway",
        file_path=Path("gateway.js"),
        line_start=19,
        line_end=21,
        snippet="app.get('/health', (req, res) => { res.status(200).json({ status: 'UP' }); });",
        language="javascript",
        evidence="Tree-sitter AST [call_expression]"
    )
    vuln_ts = CodeFindingUnit(
        service_name="nestjs-api",
        file_path=Path("product.service.ts"),
        line_start=20,
        line_end=23,
        snippet="async searchRaw(term: string) { return this.productRepository.query(`SELECT * FROM product WHERE name = '${term}'`); }",
        language="typescript",
        evidence="Tree-sitter AST [method_definition]"
    )

    findings = engine.predict_units([safe_ts, safe_js, vuln_ts])
    flagged_files = [Path(f.file_path).name for f in findings]
    assert "app.controller.ts" not in flagged_files
    assert "gateway.js" not in flagged_files
    assert "product.service.ts" in flagged_files
    ts_finding = [f for f in findings if Path(f.file_path).name == "product.service.ts"][0]
    assert ts_finding.cwe_id == "CWE-89"
