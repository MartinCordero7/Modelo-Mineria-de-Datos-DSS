"""Validación focalizada de API7 con un clasificador de categoría aislado."""

import argparse
import hashlib
import io
import json
from pathlib import Path
from shutil import copyfile
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import LeaveOneGroupOut
from typer.testing import CliRunner

from training.assess_candidate import analyze_project, reserve_fresh
from training.diagnose_model import api_reference, load_development, operating_point, paired_order, save_json, score_summary
from training.focused_api_evaluation import known_corpora
from training.prepare_dataset import PARTITION_KEYS, partition_values
from training.train_models import binary_metrics, sha256
from vulnminer.analyzers.base import MAX_UNIT_CHARS
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.js_auth_context import walk
from vulnminer.cli import main as cli
from vulnminer.ml.inference import API7, InferenceEngine
from vulnminer.ml.pipeline import binary_scores, build_binary_classifier

METADATA = Path("data/metadata")
PLAN = METADATA / "fourth_api_sources.json"
DEVELOPMENT = METADATA / "fourth_api_development.json"
ASSESSMENT = METADATA / "fourth_api_assessment.json"
LOCAL = Path("data/local/fourth_api")
MODEL = LOCAL / "api7_candidate.joblib"
FIT = LOCAL / "api7_development.csv"
POLICY = {
    "estimator": "logistic_regression", "C": 0.5, "minimum_group_support_each_class": 3,
    "preserve_binary_gate": True, "require_independent_correct_pair": True,
    "minimum_web": 5, "previous_api": ["API1:2023", "API2:2023", "API8:2023"],
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_history():
    known = known_corpora()
    previous = Path("data/local/focused_followup/held_reference.csv")
    if sha256(previous) != read_json(METADATA / "focused_api_assessment.json")["data_sha256"]:
        raise ValueError("La reserva API previa cambió")
    known["focused"] = pd.read_csv(previous, keep_default_na=False)
    return known


def source_pair(spec):
    analyzer = JavaScriptAnalyzer()
    records = []
    for vulnerable, phase in ((1, "before"), (0, "after")):
        version = spec[phase]
        path = LOCAL / "sources" / version["file"]
        contents = path.read_bytes()
        if hashlib.sha256(contents).hexdigest() != version["sha256"]:
            raise ValueError(f"Huella no válida para {path.name}")
        language = "typescript" if path.suffix == ".ts" else "javascript"
        parser = analyzer.typescript if language == "typescript" else analyzer.javascript
        root = parser.parse(contents).root_node
        fragment = [node for node in walk(root) if node.type in {"function_declaration", "method_definition"}
                    and (name := node.child_by_field_name("name")) and name.text.decode() == spec["function_name"]]
        if root.has_error or len(fragment) != 1 or len(fragment[0].text) > MAX_UNIT_CHARS:
            raise ValueError(f"Unidad no reproducible para {path.name}")
        unit = fragment[0]
        repo = "https://github.com/" + spec["project"]
        first, last = unit.start_point.row + 1, unit.end_point.row + 1
        pair = "FOCUS-" + spec["cve"]
        records.append({
            "id": f"{pair}-{phase}", "code_snippet": unit.text.decode(), "language": language,
            "source": "UPSTREAM-PINNED", "source_ref": f"{repo}/blob/{version['revision']}/{spec['path']}#L{first}-L{last}",
            "origin_project": repo, "external_project": repo, "project_id": repo, "file_path": spec["path"],
            "file_type": "source_code", "example_type": "public_patch_pair", "is_vulnerable": vulnerable,
            "owasp_api": API7 if vulnerable else "", "owasp_web": "A01:2025" if vulnerable else "",
            "cwe_id": "CWE-918" if vulnerable else "", "vulnerability_type": "CWE-918",
            "pair_id": pair, "advisory_id": "|".join((spec["cve"], spec["ghsa"])),
            "review_ref": spec["reference"], "review_scope": spec["scope"],
            "negative_scope": "" if vulnerable else "Corrección respecto del aviso enlazado.",
            "line": first, "line_end": last,
        })
    return pd.DataFrame(records)


def development_rows(original, plan, known):
    updated = original.copy()
    for case in plan["development_annotations"]:
        mask = updated.id.eq(case["id"]) & updated.is_vulnerable.eq(1) & updated.owasp_api.eq("")
        if mask.sum() != 1:
            raise ValueError(f"Anotación API7 fuera de desarrollo: {case['id']}")
        updated.loc[mask, ["owasp_api", "review_ref", "review_scope"]] = (API7, case["reference"], case["scope"])
    control = plan["development_control"]
    mask = updated.id.eq(control["id"]) & updated.is_vulnerable.eq(0)
    if mask.sum() != 1:
        raise ValueError("Control API7 fuera de desarrollo")
    updated.loc[mask, ["example_type", "vulnerability_type", "negative_scope"]] = (
        "reviewed_control", API7, control["scope"],
    )
    extra, audit = reserve_fresh(source_pair(plan["pairs"]["development"]), list(known.values()))
    focus = pd.concat([updated, extra], ignore_index=True)
    truth = api_reference(focus, API7)
    return focus.loc[truth >= 0].reset_index(drop=True), audit


class Api7Candidate(InferenceEngine):
    def __init__(self, model, threshold):
        super().__init__()
        self.api7_model = model
        self.api7_index = self.metadata["labels"].index(API7)
        self.metadata["label_thresholds"][API7] = threshold
        self.metadata["version"] = "2.0.1-api7-experimental"

    def multilabel_scores(self, snippets):
        scores = super().multilabel_scores(snippets)
        scores[:, self.api7_index] = binary_scores(self.api7_model, snippets)
        return scores


def category_metrics(rows, scores, threshold):
    truth = rows.is_vulnerable.to_numpy()
    return {
        "threshold": threshold, "metrics": binary_metrics(truth, scores >= threshold, scores),
        "distribution": score_summary(truth, scores), "paired_order": paired_order(rows, scores),
    }


def inventory(sets, engine):
    result = {}
    for label in ("API3:2023", "API4:2023", "API5:2023", API7, "API10:2023"):
        development = {}
        for split, rows in sets.items():
            reference = api_reference(rows, label)
            development[split] = {
                str(value): {"rows": int((reference == value).sum()),
                             "groups": int(rows.loc[reference == value, "similarity_group"].nunique())}
                for value in (0, 1)
            }
        result[label] = {"published_head": label in engine.metadata["labels"], "development": development,
                         "historical_test_support": engine.metadata["label_support"]["test"][label]}
    return result


def develop():
    active = InferenceEngine()
    train, validation, audit = load_development()
    plan = read_json(PLAN)
    focus, selection = development_rows(pd.concat([train, validation], ignore_index=True), plan, load_history())
    support = {str(y): int(focus.loc[focus.is_vulnerable == y, "similarity_group"].nunique()) for y in (0, 1)}
    if min(support.values()) < POLICY["minimum_group_support_each_class"]:
        raise ValueError("Soporte de grupos insuficiente para entrenamiento específico API7")
    truth = focus.is_vulnerable.to_numpy()
    scores = np.empty(len(focus))
    for left, right in LeaveOneGroupOut().split(focus, truth, focus.similarity_group):
        head = build_binary_classifier("logistic_regression", audit["seed"], C=POLICY["C"])
        head.fit(focus.iloc[left].code_snippet, truth[left])
        scores[right] = binary_scores(head, focus.iloc[right].code_snippet)
    threshold = operating_point(truth, scores)
    if threshold is None:
        threshold = active.metadata["label_thresholds"][API7]
    candidate = build_binary_classifier("logistic_regression", audit["seed"], C=POLICY["C"])
    candidate.fit(focus.code_snippet, truth)
    LOCAL.mkdir(parents=True, exist_ok=True)
    joblib.dump(candidate, MODEL, compress=3)
    focus.to_csv(FIT, index=False, lineterminator="\n")
    position = active.metadata["labels"].index(API7)
    baseline_scores = active.multilabel_scores(focus.code_snippet)[:, position]
    candidate_cv = category_metrics(focus, scores, threshold)
    active_metrics = category_metrics(focus, baseline_scores, active.metadata["label_thresholds"][API7])
    pairs = candidate_cv["paired_order"]
    development_passed = (pairs["wins"] > pairs["losses"] and
                          candidate_cv["metrics"]["macro_f1"] > active_metrics["metrics"]["macro_f1"])
    save_json(DEVELOPMENT, {
        "policy": POLICY, "plan_sha256": sha256(PLAN), "fit_sha256": sha256(FIT), "candidate_sha256": sha256(MODEL),
        "active_sha256": active.metadata["artifact_sha256"], "binary_threshold": active.metadata["binary_threshold"],
        "dataset_sha256": audit["dataset_sha256"], "support": support, "addition_audit": selection,
        "scope_ids": focus.id.tolist(), "category_inventory": inventory({"train": train, "val": validation}, active),
        "active_reference": active_metrics, "candidate_leave_one_group_out": candidate_cv,
        "development_passed": bool(development_passed),
    })


def run_cli(project, output, engine):
    with patch.object(cli, "InferenceEngine", return_value=engine):
        result = CliRunner().invoke(cli.app, ["scan", str(project.resolve()), "--standards", "owasp2025,api2023",
                                               "--format", "json,html", "--output", str(output.resolve())])
    if result.exit_code:
        raise RuntimeError("Falló la ejecución del escaneo") from result.exception
    if not (output / "analisis.html").is_file():
        raise RuntimeError("No se generó el reporte HTML")
    return read_json(output / "analisis.json")


def evaluate_pair(rows, spec, engine, name):
    records = []
    scores = []
    position = engine.metadata["labels"].index(API7)
    threshold = engine.metadata["label_thresholds"][API7]
    for row in rows.itertuples(index=False):
        phase = "before" if row.is_vulnerable else "after"
        project = LOCAL / "projects" / f"postiz-{phase}"
        relative = Path("src/middleware.ts")
        file = project / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        copyfile(LOCAL / "sources" / spec[phase]["file"], file)
        units = JavaScriptAnalyzer().analyze(file, "postiz")
        candidate_unit = next(unit for unit in units if unit.line_start == row.line and unit.line_end == row.line_end)
        if candidate_unit.snippet != row.code_snippet:
            raise ValueError("La unidad extraída no coincide con la referencia fijada")
        binary = float(engine.binary_scores([candidate_unit.snippet])[0])
        score = float(engine.multilabel_scores([candidate_unit.snippet])[0, position])
        scores.append(score)
        output = project / "reportes" if name == "active" else LOCAL / "candidate_reports" / phase
        report = run_cli(project, output, engine)
        matches = [finding for finding in report["findings"] if finding["file"] == relative.as_posix()
                   and finding["line"] == row.line and finding["line_end"] == row.line_end
                   and API7 in finding["owasp_api_categories"]]
        records.append({
            "id": row.id, "expected": bool(row.is_vulnerable), "context": engine.has_api_context(candidate_unit, API7),
            "path": relative.as_posix(), "line": row.line, "line_end": row.line_end,
            "binary_score": binary, "binary_approved": binary >= engine.metadata["binary_threshold"],
            "category_score": score, "category_approved": score >= threshold, "api7_reported": bool(matches),
            "evidence": [{key: finding[key] for key in ("id", "evidence", "recommendation", "verification_status")}
                         for finding in matches],
            "reference": row.source_ref, "report_directory": output.as_posix(),
        })
    integrated = [r["api7_reported"] for r in records]
    return {"cases": records, "category_only": category_metrics(rows, np.array(scores), threshold),
            "integrated": binary_metrics(rows.is_vulnerable, integrated)}


def assess():
    active = InferenceEngine()
    frozen = read_json(DEVELOPMENT)
    contents = MODEL.read_bytes()
    if (frozen["plan_sha256"] != sha256(PLAN) or frozen["fit_sha256"] != sha256(FIT)
            or frozen["candidate_sha256"] != hashlib.sha256(contents).hexdigest()
            or frozen["active_sha256"] != active.metadata["artifact_sha256"]):
        raise ValueError("La evaluación requiere un plan y artefactos congelados")
    plan = read_json(PLAN)
    known = load_history()
    known["api7_development"] = pd.read_csv(FIT, keep_default_na=False)
    spec = plan["pairs"]["holdout"]
    if spec["expected_labels_by_revision"] != {"before": [API7], "after": []}:
        raise ValueError("La referencia reservada no coincide con el protocolo API7")
    held, audit = reserve_fresh(source_pair(spec), list(known.values()))
    staged = {
        split: {key: len(partition_values(held, key) & partition_values(rows, key)) for key in PARTITION_KEYS}
        for split, rows in known.items()
    }
    if any(any(values.values()) for values in staged.values()):
        raise ValueError("La reserva comparte una clave con un corpus anterior")
    reserve = LOCAL / "api7_reference.csv"
    held.to_csv(reserve, index=False, lineterminator="\n")
    candidate = Api7Candidate(joblib.load(io.BytesIO(contents)), frozen["candidate_leave_one_group_out"]["threshold"])
    fixtures = Path("tests/fixtures")
    reference = read_json(fixtures / "expected_lab_cases.json")
    project = fixtures / "proyecto-microservicios"
    results = {}
    for name, engine in (("active", active), ("candidate", candidate)):
        result = evaluate_pair(held, spec, engine, name)
        regression = analyze_project(project, engine, LOCAL / f"demo_{name}.json", reference)
        result["functional_regression"] = regression
        result["correct_independent_pair"] = result["integrated"]["confusion_matrix"] == [[1, 0], [0, 1]]
        results[name] = result
    active_demo, alternate_demo = [results[name]["functional_regression"] for name in ("active", "candidate")]
    covered = set(active_demo["demonstrated_labels"])
    reviewed = set(alternate_demo["demonstrated_labels"])
    coverage_ok = covered <= reviewed and set(frozen["policy"]["previous_api"]) <= reviewed
    web_count = sum(label.startswith("A") and not label.startswith("API") for label in reviewed)
    candidate_checks = {
        "development_passed": frozen["development_passed"],
        "independent_pair": results["candidate"]["correct_independent_pair"],
        "retains_coverage": coverage_ok and web_count >= frozen["policy"]["minimum_web"],
        "binary_regression": active_demo["metrics"] == alternate_demo["metrics"],
    }
    save_json(ASSESSMENT, {"candidate_checks": candidate_checks, "reference_sha256": sha256(reserve),
                          "isolation": staged, "audit": audit, "results": results,
                          "candidate_status": "eligible_for_review" if all(candidate_checks.values()) else "experimental"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("development", "assessment"))
    args = parser.parse_args()
    (develop if args.phase == "development" else assess)()
