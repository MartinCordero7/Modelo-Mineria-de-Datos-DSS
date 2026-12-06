import json

from typer.testing import CliRunner

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer
from vulnminer.cli.main import app
from vulnminer.discovery.service_detector import ServiceDiscovery
from vulnminer.reporting.html_reporter import HtmlReporter
from vulnminer.utils.sanitizer import mask_sensitive_data


def test_scan_keeps_root_configuration_and_reports_unsupported_paths(tmp_path, monkeypatch):
    project = tmp_path / "workspace"
    service = project / "packages" / "billing"
    service.mkdir(parents=True)
    (project / "compose.yaml").write_text(
        "services:\n  billing:\n    build:\n      context: ./packages/billing\n", encoding="utf-8")
    (service / "package.json").write_text('{"dependencies": {"@nestjs/core": "1.0.0"}}')
    (service / "package-lock.json").write_text('{"packages": {"node_modules/example": {"version": "1.0.0"}}}')
    (service / "app.ts").write_text("export const value = 5;\n")
    (service / "View.java").write_text("class View {}")
    (service / "application.yml").write_text("routes: [\n")
    (service / "large.txt").write_text("ordinary file")
    monkeypatch.chdir(project)
    result = CliRunner().invoke(app, ["scan", ".", "--standards", "owasp2025",
                                    "--format", "json,html", "--output", "../reportes"])
    assert result.exit_code == 0, result.exception
    report = json.loads((tmp_path / "reportes/analisis.json").read_text(encoding="utf-8"))
    assert report["languages_not_supported"] == ["java"]
    assert "compose.yaml" in report["analyzed_paths"]
    assert "packages/billing/package.json" in report["analyzed_paths"]
    assert "packages/billing/package-lock.json" in report["analyzed_paths"]
    assert all(not finding["file"].endswith("package-lock.json") for finding in report["findings"])
    assert any(row["file"] == "packages/billing/application.yml" for row in report["analysis_errors"])
    assert any(row["name"] == "billing" and "NestJS" in row["framework"]
               for row in report["microservices_identified"])
    assert report["standards"] == ["owasp2025"]
    assert not any(f["owasp_api_categories"] for f in report["findings"])
    assert (tmp_path / "reportes/analisis.html").exists()


def test_unsupported_language_is_discovered_without_python_default(tmp_path):
    (tmp_path / "Application.java").write_text("class Application {}")
    services = ServiceDiscovery(str(tmp_path)).discover_services()
    assert services[0].detected_languages == {"java"}
    assert not services[0].files


def test_secret_redaction_drops_the_entire_value():
    source = '{"client_secret": "fixture value", "token": "private-data"}'
    assert "fixture value" not in mask_sensitive_data(source)
    assert "private-data" not in mask_sensitive_data(source)


def test_invalid_cli_arguments_do_not_create_output(tmp_path):
    destination = tmp_path / "output"
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--format", "xml",
                                    "--output", str(destination)])
    assert result.exit_code != 0
    assert not destination.exists()


def test_openapi_operations_keep_distinct_locations_in_compact_json(tmp_path):
    path = tmp_path / "openapi.json"
    path.write_text('{"openapi":"3.0.3","paths":{"/items":{"get":{},"post":{}}}}')
    units = ConfigurationAnalyzer().analyze(path, "catalog")
    assert len(units) == 2
    assert all(unit.api_context for unit in units)
    assert len({unit.to_dict()["id"] for unit in units}) == 2


def test_html_escapes_markup_and_redacts_in_both_evidence_locations(tmp_path):
    content = 'password = "fixture-only-value"\n<b>detail</b>'
    unit = CodeFindingUnit("catalog", tmp_path / "entry.py", 1, 2, content, "python", content)
    destination = tmp_path / "report.html"
    HtmlReporter().generate_report("demo", [], 1, [unit], destination)
    exported = destination.read_text(encoding="utf-8")
    assert "fixture-only-value" not in exported
    assert "<b>detail</b>" not in exported
    assert "&lt;b&gt;detail&lt;/b&gt;" in exported
