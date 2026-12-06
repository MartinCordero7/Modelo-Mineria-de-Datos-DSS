import pytest
from pathlib import Path
from vulnminer.analyzers.python_analyzer import PythonAnalyzer
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer


def test_nestjs_relation_decorator_is_a_single_unit(tmp_path):
    source = tmp_path / "category.entity.ts"
    source.write_text(
        "class Category {\n"
        "  @OneToMany(() => Product, product => product.category)\n"
        "  products!: Product[];\n"
        "}\n",
        encoding="utf-8",
    )

    units = JavaScriptAnalyzer().analyze(source, "catalog")
    relation = [unit for unit in units if unit.line_start == 2]

    assert len(relation) == 1
    assert "@OneToMany" in relation[0].snippet
    assert "products!" in relation[0].snippet


def test_nestjs_guard_provides_api_context(tmp_path):
    source = tmp_path / "roles.guard.ts"
    source.write_text(
        "export class RolesGuard implements CanActivate {\n"
        "  canActivate(context: ExecutionContext) { return context !== undefined; }\n"
        "}\n",
        encoding="utf-8",
    )

    unit = next(unit for unit in JavaScriptAnalyzer().analyze(source, "catalog")
                if "canActivate" in unit.snippet)

    assert unit.api_context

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
