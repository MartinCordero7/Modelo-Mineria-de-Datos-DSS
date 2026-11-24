import pytest
from pathlib import Path
from vulnminer.analyzers.python_analyzer import PythonAnalyzer
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "proyecto-microservicios"

def test_python_analyzer():
    analyzer = PythonAnalyzer()
    py_file = FIXTURE_DIR / "order-service" / "app" / "main.py"
    units = analyzer.analyze(py_file, "order-service")

    assert len(units) >= 3
    # Comprobar que extrajo las líneas y fragmentos
    for u in units:
        assert u.language == "python"
        assert u.line_start > 0
        assert len(u.snippet) > 0

def test_javascript_analyzer():
    analyzer = JavaScriptAnalyzer()
    js_file = FIXTURE_DIR / "user-service" / "src" / "users.controller.js"
    units = analyzer.analyze(js_file, "user-service")

    assert len(units) >= 2
    for u in units:
        assert u.language == "javascript"
        assert u.line_start > 0

def test_configuration_analyzer():
    analyzer = ConfigurationAnalyzer()
    compose_file = FIXTURE_DIR / "docker-compose.yml"
    units = analyzer.analyze(compose_file, "root")

    assert len(units) >= 1
    cwe_hints = [u.cwe_hint for u in units]
    assert "CWE-16" in cwe_hints or "CWE-942" in cwe_hints
