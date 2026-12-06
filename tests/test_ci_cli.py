import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.test_ci_git import commit, repository
from tests.test_ci_policy import EXAMPLE
from vulnminer.cli.main import app
from vulnminer.ml import inference


FIXTURE = Path(__file__).parent / "fixtures/proyecto-microservicios"


def run_ci(root, base, head, output, *args, policy=EXAMPLE):
    command = [sys.executable, "-P", "-m", "vulnminer.cli.main", "ci", str(root),
               "--base-sha", base, "--head-sha", head, "--output", str(output), *args]
    if policy is not None:
        command += ["--policy", str(policy)]
    result = subprocess.run(command, cwd=root, capture_output=True, timeout=90)
    file = output / "analisis-ci.json"
    return result, json.loads(file.read_text(encoding="utf-8")) if file.is_file() else None


def test_cli_real_model_exit_codes_and_committed_content(repository, tmp_path):
    (repository / "README.md").write_text("Base\n")
    base = commit(repository, "base")
    (repository / "README.md").write_text("Updated docs\n")
    docs = commit(repository, "docs only")
    result, report = run_ci(repository, base, docs, tmp_path / "pass")
    assert result.returncode == report["result"]["exit_code"] == 0
    assert report["result"]["status"] == "passed"
    assert report["files"]["analyzed_directly"] == []
    assert report["files"]["unsupported"][0]["path"] == "README.md"

    shutil.copytree(FIXTURE, repository, dirs_exist_ok=True)
    source = repository / "order-service/app/main.py"
    with source.open("a", encoding="utf-8") as stream:
        stream.write("\nfixture_value = '\\qfixture-warning-secret'\n")
    (repository / "local_config.yml").write_text('token: "ci-fixture-secret-value"\n')
    head = commit(repository, "existing microservices fixture")
    (repository / "local_config.yml").write_text("this is broken: [\n")
    result, report = run_ci(repository, docs, head, tmp_path / "block", "--repo", "espe/demo",
                            "--pr-number", "17")
    assert result.returncode == report["result"]["exit_code"] == 1
    assert report["result"]["status"] == "blocked"
    assert report["metadata"]["head_sha"] == head
    assert report["metadata"]["model_version"] == "2.0.1"
    assert report["metadata"]["pr_number"] == 17
    assert report["metadata"]["repository"] == "espe/demo"
    assert "local_config.yml" in report["files"]["analyzed_directly"]
    assert report["summary"]["findings_blocking"] == sum(f["blocking"] for f in report["findings"]) > 0
    assert report["summary"]["findings_total"] == len(report["findings"])
    assert any(f["owasp_web_categories"] for f in report["findings"])
    assert all(f["change_status"] == "new" for f in report["findings"])
    assert "uncategorized_finding" in report["result"]["blocking_reasons"]
    assert "ci-fixture-secret-value" not in json.dumps(report)
    assert b"fixture-warning-secret" not in result.stderr

    broken = commit(repository, "malformed configuration")
    result, report = run_ci(repository, head, broken, tmp_path / "error")
    assert result.returncode == report["result"]["exit_code"] == 2
    assert report["result"]["status"] == "error"
    assert report["summary"]["analysis_errors"] > 0
    assert "local_config.yml" in {error.get("path") for error in report["result"]["errors"]}


def test_cli_reports_missing_inputs_and_empty_diff(repository, tmp_path):
    (repository / "app.py").write_text("value = 5\n")
    head = commit(repository, "initial")
    result, report = run_ci(repository, head, head, tmp_path / "empty")
    assert result.returncode == 0
    assert report["files"]["changes"] == []
    assert report["summary"]["files_analyzed"] == 0
    for base, policy in (("f" * 40, EXAMPLE), (head, None)):
        result, report = run_ci(repository, base, head, tmp_path / "bad", policy=policy)
        assert result.returncode == report["result"]["exit_code"] == 2
        assert report["result"]["errors"]


def test_ci_context_and_full_use_real_model_and_preserve_preexisting_findings(repository, tmp_path):
    shutil.copytree(FIXTURE, repository, dirs_exist_ok=True)
    base = commit(repository, "existing microservices")
    changed = repository / "order-service/app/main.py"
    changed.write_bytes(b"\n\n" + changed.read_bytes())
    head = commit(repository, "line shift")
    policy = tmp_path / "strict.yml"
    policy.write_text(EXAMPLE.read_text(encoding="utf-8").replace(
        "[critical, high]", "[critical, high, informational]"), encoding="utf-8")

    command = ["ci", str(repository), "--base-sha", base, "--head-sha", head, "--policy", str(policy)]
    def execute(mode):
        destination = tmp_path / mode
        result = CliRunner().invoke(app, [*command, "--mode", mode, "--output", str(destination)])
        assert result.exit_code == 1, result.exception
        return json.loads((destination / "analisis-ci.json").read_text(encoding="utf-8"))

    report = execute("incremental")
    assert report["scope"]["reason"] == "affected_services"
    assert report["files"]["analyzed_directly"] == ["order-service/app/main.py"]
    assert "order-service/app/security.py" in report["files"]["analyzed_by_context"]
    assert "docker-compose.yml" not in report["files"]["analyzed_by_context"]
    assert all(f["change_status"] == "preexisting" for f in report["findings"])
    assert any(f["blocking"] and f["change_relation"] == "context" for f in report["findings"])
    full = execute("full")
    assert full["scope"]["reason"] == "requested_full"
    assert "docker-compose.yml" in full["files"]["analyzed_by_context"]
    assert full["summary"]["files_analyzed"] > report["summary"]["files_analyzed"]


@pytest.mark.parametrize("failure, expected", [
    ("model", "model_load_error"), ("inference", "inference_error"), ("json", "invalid_report"),
])
def test_ci_fails_closed_for_model_inference_or_invalid_json(repository, tmp_path, monkeypatch, failure, expected):
    (repository / "README.md").write_text("Base\n")
    base = commit(repository, "base")
    (repository / "app.py").write_text("value = 5\n")
    head = commit(repository, "code")
    if failure == "model":
        monkeypatch.setattr(inference, "RESOURCE_DIR", tmp_path)
    elif failure == "inference":
        def fail(*args, **kwargs):
            raise ValueError("fixture secret must not be logged")
        monkeypatch.setattr(inference.InferenceEngine, "predict_units", fail)
    else:
        def invalid(_self, units, **kwargs):
            units[0].confidence = float("nan")
            return units
        monkeypatch.setattr(inference.InferenceEngine, "predict_units", invalid)
    result = CliRunner().invoke(app, ["ci", str(repository), "--base-sha", base, "--head-sha", head,
                                     "--policy", str(EXAMPLE), "--output", str(tmp_path)])
    assert result.exit_code == 2, result.exception
    content = (tmp_path / "analisis-ci.json").read_text(encoding="utf-8")
    assert "fixture secret" not in content + result.output
    report = json.loads(content)
    assert report["result"]["errors"][0]["code"] == expected
    assert report["result"]["status"] == "error"


def test_ci_policy_cannot_downgrade_incomplete_current_analysis(repository, tmp_path):
    (repository / "README.md").write_text("Base\n")
    base = commit(repository, "base")
    (repository / "binary.py").write_bytes(b"\0bytes")
    head = commit(repository, "binary in supported scope")
    policy = tmp_path / "relaxed.yml"
    policy.write_text(EXAMPLE.read_text(encoding="utf-8").replace(
        "incomplete_analysis: error", "incomplete_analysis: warn"), encoding="utf-8")
    result = CliRunner().invoke(app, ["ci", str(repository), "--base-sha", base, "--head-sha", head,
                                     "--policy", str(policy), "--output", str(tmp_path)])
    assert result.exit_code == 2, result.exception
    report = json.loads((tmp_path / "analisis-ci.json").read_text(encoding="utf-8"))
    assert any(error["code"] == "incomplete_analysis" for error in report["result"]["errors"])
    assert report["files"]["unsupported"] == [{"path": "binary.py", "reason": "binary_file"}]


def test_ci_invalid_report_destination_returns_two_and_stderr(repository, tmp_path):
    (repository / "README.md").write_text("Base\n")
    head = commit(repository, "base")
    output = tmp_path / "file"
    output.write_text("occupied")
    result, report = run_ci(repository, head, head, output)
    assert result.returncode == 2
    assert report is None
    assert b"no se pudo generar el reporte" in result.stderr
