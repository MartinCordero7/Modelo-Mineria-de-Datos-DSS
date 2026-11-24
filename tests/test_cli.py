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
