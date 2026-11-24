import pytest
from typer.testing import CliRunner
from vulnminer.cli.main import app
from pathlib import Path

runner = CliRunner()
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "proyecto-microservicios"

def test_cli_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "VULNMINER" in result.stdout

def test_cli_scan():
    result = runner.invoke(app, [
        "scan",
        str(FIXTURE_DIR),
        "--standards", "owasp2025,api2023",
        "--format", "json,html",
        "--output", "./reports"
    ])
    assert result.exit_code == 0
    assert "VULNMINER - SECURITY SCAN" in result.stdout
    assert "Microservicios identificados" in result.stdout
    assert "HALLAZGO" in result.stdout

def test_cli_scan_invalid_path():
    result = runner.invoke(app, ["scan", "./ruta_inexistente_12345"])
    assert result.exit_code == 1
    assert "Error" in result.stdout

def test_cli_scan_custom_exclude(tmp_path):
    # Crear un proyecto temporal sin microservicios
    dummy_file = tmp_path / "app.py"
    dummy_file.write_text("x = 1\nprint(x)", encoding="utf-8")
    
    result = runner.invoke(app, ["scan", str(tmp_path), "--exclude", "vendor,node_modules"])
    assert result.exit_code == 0
    assert "Microservicios identificados" in result.stdout
