"""Orquesta el análisis de CI y prepara el resultado del control."""

import sys
import warnings
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from vulnminer.analysis import STANDARDS, check_output_dir, predict
from vulnminer.ci.comparison import compare, finding_dict
from vulnminer.ci.git import GitError, GitRepository
from vulnminer.ci.policy import PolicyError, load_policy
from vulnminer.ci.scope import analyze_snapshot, choose_scope, service_paths
from vulnminer.discovery.service_detector import ServiceDiscovery
from vulnminer.reporting.json_reporter import JsonReporter


LIMITATIONS = [
    "La decisión corresponde al control VULNMINER. El modelo puede producir falsos positivos y negativos.",
    "La ampliación contextual opera por microservicio o proyecto. Carece de un grafo entre archivos.",
    "La comparación contrapone predicciones. El estado resuelto indica que la predicción ya no aparece.",
    "La evidencia de CI describe señales estáticas y omite fragmentos de código.",
]


def _new_report(path, mode, labels):
    return {
        "schema_version": "1.0",
        "metadata": {
            "vulnminer_version": None, "model_version": None, "model_artifact_sha256": None,
            "dataset_sha256": None, "head_sha": None, "base_sha": None, "merge_base_sha": None,
            "project": path.name, "mode": mode, "standards": list(STANDARDS), "policy": None,
            "started_at_utc": datetime.now(timezone.utc).isoformat(), **labels,
        },
        "scope": {"reason": None, "identified_components": [], "analyzed_component_paths": []},
        "files": {"changes": [], "analyzed_directly": [], "analyzed_by_context": [],
                  "excluded": [], "unsupported": [], "deleted": []},
        "findings": [],
        "comparison": {"status": "not_run", "resolved_findings": [], "unmatched_base_findings": []},
        "result": {"errors": [], "warnings": [], "limitations": LIMITATIONS.copy()},
    }


def _issue(report, stage, code, reason, *, action="error", path=None):
    key = "errors" if action == "error" else "warnings"
    issue = {"stage": stage, "code": code, "reason": reason}
    if path is not None:
        issue["path"] = path
    report["result"][key].append(issue)


def _record_coverage(report, head, base, policy, base_paths):
    for stage, scan, error_action, incomplete_action in (
        ("head", head, "error", "error"),
        ("baseline", base, policy.analysis_errors, policy.incomplete_analysis),
    ):
        for item in scan.errors:
            _issue(report, stage, "analysis_error", item["reason"], path=item["path"], action=error_action)
        for path in scan.missing:
            _issue(report, stage, "incomplete_analysis", "No se pudo analizar un archivo requerido",
                   path=path, action=incomplete_action)
        for item in scan.unsupported:
            if stage == "head" or item["path"] in base_paths:
                _issue(report, stage, "unsupported_file", item["reason"], path=item["path"],
                       action=policy.unsupported_files)


def _analyze_trees(report, repository, engine, policy, changes):
    metadata = report["metadata"]
    head_paths = {change.path for change in changes if change.status != "deleted"}
    base_paths = {change.previous_path or change.path for change in changes if change.status != "added"}
    renames = {change.path: change.previous_path for change in changes if change.previous_path}
    name = metadata["project"] or "project"
    with TemporaryDirectory(prefix="vulnminer-") as temporary:
        parent = Path(temporary)
        head_root, base_root = parent / "head" / name, parent / "base" / name
        head_tree = repository.snapshot(metadata["head_sha"], head_root, head_paths)
        base_tree = repository.snapshot(metadata["merge_base_sha"], base_root, base_paths)
        head_discovery, base_discovery = ServiceDiscovery(head_root), ServiceDiscovery(base_root)
        head_services = service_paths(head_discovery, head_discovery.discover_services())
        base_services = service_paths(base_discovery, base_discovery.discover_services())
        selected, reason = choose_scope(changes, head_services, base_services, metadata["mode"])
        head = analyze_snapshot(head_discovery, head_services, head_tree, selected, head_paths)
        base = analyze_snapshot(base_discovery, base_services, base_tree, selected, base_paths)
        report["scope"].update(reason=reason, identified_components=head.services,
                               analyzed_component_paths=head.analyzed_services)
        report["files"].update(analyzed_directly=head.direct, analyzed_by_context=head.context,
                               excluded=head.excluded, unsupported=head.unsupported)
        report["comparison"].update(
            analyzed_paths=sorted(base.direct + base.context), excluded=base.excluded,
            unsupported=base.unsupported, analysis_errors=base.errors, incomplete_paths=base.missing,
        )
        _record_coverage(report, head, base, policy, base_paths)

    try:
        current, previous = predict(engine, head.units), predict(engine, base.units)
    except Exception:
        _issue(report, "inference", "inference_error", "Falló la inferencia o la transformación supervisada")
        return
    complete = not (head.errors or head.missing or base.errors or base.missing)
    statuses, resolved, ambiguous = compare(previous, current, renames, complete=complete)
    report["comparison"].update(
        status="complete" if complete else "incomplete",
        resolved_findings=[finding_dict(unit, "resolved", relation="baseline") for unit in resolved],
        unmatched_base_findings=[finding_dict(unit, "unknown", relation="baseline") for unit in ambiguous],
    )
    for unit in current:
        status, old = statuses[unit]
        relation = "direct" if unit.display_path in head_paths else "context"
        finding = finding_dict(unit, status, old, relation=relation)
        reasons = policy.reasons(finding)
        finding.update(blocking=bool(reasons), blocking_reasons=reasons)
        report["findings"].append(finding)


def _finish(report, started):
    report["metadata"]["duration_seconds"] = round(perf_counter() - started, 4)
    findings, files, scope, result = (report[key] for key in ("findings", "files", "scope", "result"))
    blocked = [finding for finding in findings if finding["blocking"]]
    components = [item for item in scope["identified_components"] if item["role"] == "servicio"]
    report["summary"] = {
        "microservices_identified": len(components),
        "microservices_analyzed": sum(item["path"] in scope["analyzed_component_paths"] for item in components),
        "files_modified": len(files["changes"]),
        "files_analyzed": len(files["analyzed_directly"]) + len(files["analyzed_by_context"]),
        "files_analyzed_directly": len(files["analyzed_directly"]),
        "files_analyzed_by_context": len(files["analyzed_by_context"]),
        "files_excluded": len(files["excluded"]), "files_unsupported": len(files["unsupported"]),
        "files_deleted": len(files["deleted"]),
        "findings_total": len(findings), "findings_blocking": len(blocked),
        "findings_nonblocking": len(findings) - len(blocked),
        "findings_pending_review": sum(f["verification_status"] == "Pendiente de revisión" for f in findings),
        "findings_resolved": len(report["comparison"]["resolved_findings"]),
        "analysis_errors": len(result["errors"]),
    }
    code = 2 if result["errors"] else 1 if blocked else 0
    result.update(
        status=("passed", "blocked", "error")[code],
        exit_code=code,
        security_decision=("policy_satisfied", "policy_violated", "assessment_failed")[code],
        blocking_reasons=sorted({reason for finding in blocked for reason in finding["blocking_reasons"]}
                                | {error["code"] for error in result["errors"]}),
    )
    return code


def run_ci(path, base_sha, head_sha, policy_path, output, mode, labels):
    started = perf_counter()
    report = _new_report(path, mode, labels)
    try:
        destination = check_output_dir(output) / "analisis-ci.json"
    except (OSError, ValueError, RuntimeError):
        print("VULNMINER CI: directorio de salida inválido.", file=sys.stderr)
        return 2

    stage = "configuration"
    try:
        metadata = report["metadata"]
        metadata["vulnminer_version"] = version("vulnminer")
        if mode not in {"incremental", "full"}:
            raise PolicyError("La modalidad debe ser incremental o full")
        policy = load_policy(policy_path)
        metadata["policy"] = policy.to_dict()
        stage = "git"
        repository = GitRepository(path)
        metadata["base_sha"] = repository.commit(base_sha)
        metadata["head_sha"] = repository.commit(head_sha)
        ancestor = repository.merge_base(metadata["base_sha"], metadata["head_sha"])
        metadata["merge_base_sha"] = ancestor
        changes = repository.changes(ancestor, metadata["head_sha"])
        report["files"].update(changes=[change.to_dict() for change in changes],
                               deleted=[change.path for change in changes if change.status == "deleted"])
        stage = "model"
        from vulnminer.ml.inference import InferenceEngine

        engine = InferenceEngine()
        metadata.update(model_version=engine.metadata["version"], dataset_sha256=engine.metadata["dataset_sha256"],
                        model_artifact_sha256=engine.metadata["artifact_sha256"])
        result = report["result"]
        result["unevaluated_categories"] = engine.catalog.get_unevaluated_categories(engine.metadata, STANDARDS)
        stage = "analysis"
        with warnings.catch_warnings():
            # Una advertencia de Python puede reproducir una línea del archivo analizado.
            warnings.simplefilter("ignore")
            _analyze_trees(report, repository, engine, policy, changes)
    except GitError as exc:
        _issue(report, "git", "git_error", str(exc))
    except PolicyError as exc:
        _issue(report, stage, "policy_error", str(exc))
    except Exception:
        code = "model_load_error" if stage == "model" else "internal_error"
        reason = ("No se pudieron cargar o verificar los artefactos autorizados"
                  if stage == "model" else "Falló una operación requerida para completar el análisis")
        _issue(report, stage, code, reason)

    reporter = JsonReporter()
    try:
        code = _finish(report, started)
        reporter.generate_ci_report(report, destination)
    except (ValueError, TypeError):
        metadata = report["metadata"]
        report = _new_report(path, mode, labels)
        for key in ("vulnminer_version", "model_version", "head_sha", "base_sha", "merge_base_sha"):
            if isinstance(metadata[key], str):
                report["metadata"][key] = metadata[key]
        _issue(report, "report", "invalid_report", "El resultado no se pudo serializar como JSON válido")
        code = _finish(report, started)
        try:
            reporter.generate_ci_report(report, destination)
        except Exception:
            print("VULNMINER CI: no se pudo escribir el reporte de error.", file=sys.stderr)
    except Exception:
        print("VULNMINER CI: no se pudo generar el reporte.", file=sys.stderr)
        return 2
    stream = sys.stderr if code == 2 else sys.stdout
    print(f"VULNMINER CI: {report['result']['status']} ({code}).", file=stream)
    return code
