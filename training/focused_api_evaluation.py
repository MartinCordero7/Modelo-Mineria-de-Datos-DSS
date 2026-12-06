"""Separa la validez del contexto API, las puntuaciones y el filtro binario."""

import argparse
import hashlib
import io
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from training.assess_candidate import CandidateEngine, analyze_project, reserve_fresh
from training.diagnose_model import api_reference, load_development, save_json
from training.prepare_dataset import PARTITION_KEYS, partition_values
from training.revise_dataset import _language, _public_row, checked_archive
from training.train_models import binary_metrics, sha256
from vulnminer.analyzers.base import AnalysisError, CodeFindingUnit, MAX_UNIT_CHARS
from vulnminer.analyzers.config_analyzer import ConfigurationAnalyzer
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.python_analyzer import PythonAnalyzer
from vulnminer.classification.cwe_mapper import CweMapper
from vulnminer.ml.inference import API3, InferenceEngine
from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, prepare_multilabel_targets

METADATA = Path("data/metadata")
OUT = Path("data/local/focused_followup")
DEVELOPMENT = METADATA / "focused_api_development.json"
ASSESSMENT = METADATA / "focused_api_assessment.json"
CASES = METADATA / "focused_api_reserve.json"
SCOPE = ("API2:2023", API3)
POLICY = {"maximum_additional_fp": 1, "maximum_additional_scoped_fp": 0,
          "minimum_positive_groups_for_fusion": 2, "minimum_negative_groups_for_fusion": 2,
          "min_web": 5, "min_api": 4}


def engines():
    active = InferenceEngine()
    candidate = Path("data/local/v2_0_2/candidate.joblib")
    historic = json.loads((METADATA / "model_experiment_v2_0_2.json").read_text(encoding="utf-8"))
    contents = candidate.read_bytes()
    if hashlib.sha256(contents).hexdigest() != historic["candidate_sha256"]:
        raise ValueError("El modelo de categorías experimental no coincide con el archivo congelado")
    scope = CandidateEngine(joblib.load(io.BytesIO(contents)), historic)
    scope.preserve_auth_context = True
    scope.binary_model = active.binary_model
    scope.metadata["binary_threshold"] = active.metadata["binary_threshold"]
    scope.metadata["binary_score_type"] = active.metadata["binary_score_type"]
    scope.scoped_thresholds.pop("API2:2023", None)
    scope.metadata["label_thresholds"]["API2:2023"] = active.metadata["label_thresholds"]["API2:2023"]
    return {"active": active, "scoped_api3": scope}, historic["candidate_sha256"]


def fragment_units(rows, directory):
    directory.mkdir(parents=True, exist_ok=True)
    js, python, config = JavaScriptAnalyzer(), PythonAnalyzer(), ConfigurationAnalyzer()
    analyzers = {"javascript": (js, "case.js"), "typescript": (js, "case.ts"), "python": (python, "case.py"),
                 "yaml": (config, "case.yml"), "dockerfile": (config, "Dockerfile")}
    for i, row in enumerate(rows.itertuples(index=False)):
        parser, filename = analyzers[row.language]
        # Se conserva la unidad original que recibe el modelo. El wrapper
        # sintáctico solo permite inspeccionar un método aislado de su clase.
        path = directory / filename
        attempts = (row.code_snippet, "class Container {\n" + row.code_snippet + "\n}") if parser is js else (
            row.code_snippet,
        )
        extracted = []
        for snippet in attempts:
            path.write_text(snippet, encoding="utf-8")
            try:
                extracted = parser.analyze(path, "fragmento")
                break
            except AnalysisError:
                continue
        if path.is_file():
            path.unlink()
        unit = CodeFindingUnit("fragmento", Path(row.id), 1, len(row.code_snippet.splitlines()), row.code_snippet,
                               row.language, "Fragmento de referencia",
                               file_type="configuration" if parser is config else "source_code",
                               api_context=any(item.api_context for item in extracted))
        unit.authentication_route_lines = tuple(sorted({line for item in extracted
                                                        for line in item.authentication_route_lines}))
        yield unit, bool(extracted)


def score_strategy(engine, rows, units, strategy, threshold=None):
    output = engine.predict_units(units, strategy=strategy, api3_threshold=threshold)
    findings = {unit.file_path.name: unit for unit in output}
    truth = rows.is_vulnerable
    found = rows.id.isin(findings)
    masks = prepare_multilabel_targets(rows)
    categories = {}
    for i, label in enumerate(ALL_MULTILABEL_COLUMNS):
        tagged = np.array([identifier in findings and label in findings[identifier].category_scores
                           for identifier in rows.id])
        reference = api_reference(rows, label) if label.startswith("API") else masks[:, i]
        known = reference >= 0
        if np.any(known):
            categories[label] = binary_metrics(reference[known], tagged[known])
    return {
        "binary": binary_metrics(truth, found),
        "verified_category_matches": sorted(label for label, result in categories.items()
                                            if result["confusion_matrix"][1][1]),
        "categories": categories,
        "pending": sum(unit.verification_status == "Pendiente de revisión" for unit in output),
        "category_only_pending": sum(not unit.is_vulnerable_pred for unit in output),
        "recovered_ids": [name for name, unit in findings.items() if not unit.is_vulnerable_pred],
        "api_predictions": {name: unit.owasp_api_categories for name, unit in findings.items()
                            if unit.owasp_api_categories},
    }


def compare(engine, rows, units, cutoff):
    return {name: score_strategy(engine, rows, units, name, cutoff if name == "controlled" else None)
            for name in ("gated", "parallel", "controlled")}


def category_scores_without_filters(engine, rows):
    """Diagnóstico de categorías supervisadas sobre las mismas referencias con alcance."""
    scores = engine.multilabel_scores(rows.code_snippet)
    result = {}
    for label in SCOPE:
        position = engine.metadata["labels"].index(label)
        actual = api_reference(rows, label)
        known = actual >= 0
        threshold = engine.metadata["label_thresholds"][label]
        values = scores[known, position]
        result[label] = {"threshold": threshold,
                         "metrics": binary_metrics(actual[known], values >= threshold, values)}
    return result


def freeze_cutoff(engine, rows, units):
    label_threshold = engine.metadata["label_thresholds"][API3]
    position = engine.metadata["labels"].index(API3)
    scores = engine.multilabel_scores(rows.code_snippet)[:, position]
    choices = sorted({label_threshold, *[float(score) for score in scores if score > label_threshold]})
    baseline = score_strategy(engine, rows, units, "gated")
    reference = api_reference(rows, API3)
    groups = {n: int(rows.loc[reference == n, "similarity_group"].nunique()) for n in (0, 1)}
    covered = np.array([unit.file_type == "source_code" and engine.has_api_context(unit, API3) for unit in units])
    rejected = engine.binary_scores(rows.code_snippet) < engine.metadata["binary_threshold"]
    admissible = []
    for cutoff in choices:
        recover = (scores >= cutoff) & covered & rejected
        true_recovered = int((recover & (reference == 1)).sum())
        added_fp = int((recover & rows.is_vulnerable.eq(0)).sum())
        scoped_fp = int((recover & (reference == 0)).sum())
        if (true_recovered and added_fp <= POLICY["maximum_additional_fp"]
                and scoped_fp <= POLICY["maximum_additional_scoped_fp"]):
            admissible.append((true_recovered, -added_fp, cutoff))
    support = (groups[1] >= POLICY["minimum_positive_groups_for_fusion"]
               and groups[0] >= POLICY["minimum_negative_groups_for_fusion"])
    best = max(admissible) if admissible else None
    return {
        "selected": best[2] if support and best else None, "diagnostic_cutoff": best[2] if best else label_threshold,
        "group_support": groups, "eligible_cutoffs": len(admissible), "minimum_support_met": support,
        "gated_api3": baseline["categories"][API3],
    }


def development():
    _, validation, audit = load_development()
    models, candidate_sha = engines()
    records = []
    units = []
    for unit, parsed in fragment_units(validation, OUT / "input"):
        units.append(unit)
        records.append(parsed)
    report = {
        "policy": POLICY, "reserve_definition_sha256": sha256(CASES), "candidate_sha256": candidate_sha,
        "active_sha256": models["active"].metadata["artifact_sha256"],
        "validation_sha256": audit["partitions"]["val"]["sha256"], "parsed_rows": sum(records),
        "validation_groups": int(validation.similarity_group.nunique()),
        "api_context_rows": sum(models["active"].has_api_context(unit) for unit in units),
        "heads": {},
    }
    for name, engine in models.items():
        cutoff = freeze_cutoff(engine, validation, units)
        report["heads"][name] = {"cutoff": cutoff, "strategies": compare(engine, validation, units,
                                                                       cutoff["diagnostic_cutoff"]),
                                 "category_only_without_filters": category_scores_without_filters(engine, validation)}
    save_json(DEVELOPMENT, report)


def reviewed_archive_pairs():
    historic_manifest = json.loads((METADATA / "dataset_additions_v2_0_1.json").read_text(encoding="utf-8"))
    review = json.loads(CASES.read_text(encoding="utf-8"))["cases"]
    with checked_archive(Path("data/local/sources"), historic_manifest["jsvul"]) as archive:
        entries = {record["id"]: (split, record) for split in ("train", "val", "test")
                   for line in archive.open(split + ".jsonl") if (record := json.loads(line))}
    rows, skipped = [], {}
    mapper = CweMapper().web_map
    for case in review:
        matches = [(split, row) for split, row in entries.values() if row["label"] == 1
                   and row["project"].lower() == case["project"] and row["name"] == case["function_name"]
                   and case["cve"] in row.get("cve", [])]
        if len(matches) != 1:
            raise ValueError(f"Referencia ambigua o ausente: {case['cve']}")
        split, positive = matches[0]
        corrected_split, corrected = entries[positive["paired_id"]]
        if (corrected_split != split or corrected["label"] != 0 or corrected["project"] != positive["project"]
                or _language(positive["file"]) != _language(corrected["file"])):
            raise ValueError(f"Par no válido: {case['cve']}")
        if any(not 25 <= len(row["body"].strip()) <= MAX_UNIT_CHARS for row in (positive, corrected)):
            skipped[case["cve"]] = "El par excede el tamaño de unidad admitido"
            continue
        aliases = sorted({alias for row in (positive, corrected) for kind in ("cve", "ghsa")
                          for alias in row.get(kind, [])})
        cwes = sorted(set(positive.get("cwe", [])))
        labels = sorted({label for cwe in cwes for label in mapper.get(cwe, [])})
        pair = "JSV-" + hashlib.sha256(positive["id"].encode()).hexdigest()[:20]
        rows.extend(_public_row(row, [case], aliases, pair, labels, cwes, partition=split)
                    for row in (positive, corrected))
    return pd.DataFrame(rows), skipped


def known_corpora():
    paths = {
        "original": ("data/local/dataset_vulnminer.csv", "assessment_v2_0_0", "dataset_sha256"),
        "active": ("data/local/v2_0_1/dataset_vulnminer.csv", "model_experiment_v2_0_2", "dataset_sha256"),
        "first_202": ("data/local/v2_0_2/fresh_test.csv", "model_assessment_v2_0_2", "fresh_sha256"),
        "additional_202": ("data/local/v2_0_2/supplemental_test.csv", "model_supplemental_v2_0_2", "fresh_sha256"),
    }
    result = {}
    for name, (path, manifest, key) in paths.items():
        expected = json.loads((METADATA / f"{manifest}.json").read_text(encoding="utf-8"))[key]
        if sha256(Path(path)) != expected:
            raise ValueError(f"Control histórico sin huella verificada: {name}")
        result[name] = pd.read_csv(path, keep_default_na=False)
    return result


def assessment():
    frozen = json.loads(DEVELOPMENT.read_text(encoding="utf-8"))
    models, candidate_sha = engines()
    if (candidate_sha != frozen["candidate_sha256"] or sha256(CASES) != frozen["reserve_definition_sha256"]
            or models["active"].metadata["artifact_sha256"] != frozen["active_sha256"]):
        raise ValueError("Los criterios o modelos cambiaron después de congelar el desarrollo")
    raw, skipped = reviewed_archive_pairs()
    known = known_corpora()
    held, isolation_audit = reserve_fresh(raw, list(known.values()))
    isolation = {name: {key: len(partition_values(held, key) & partition_values(rows, key))
                        for key in PARTITION_KEYS} for name, rows in known.items()}
    if any(any(check.values()) for check in isolation.values()):
        raise ValueError("Intersección entre reserva API y corpus histórico")
    fixtures = Path("tests/fixtures")
    reference = json.loads((fixtures / "expected_lab_cases.json").read_text(encoding="utf-8"))
    project = fixtures / "proyecto-microservicios"
    out = OUT / "held_reference.csv"
    held.to_csv(out, index=False, lineterminator="\n")
    units_with_status = list(fragment_units(held, OUT / "input"))
    units = [unit for unit, _ in units_with_status]
    legacy = InferenceEngine(preserve_auth_context=False)
    report = {
        "data_sha256": sha256(out), "counts": held.is_vulnerable.value_counts().to_dict(), "isolation": isolation,
        "audit": isolation_audit, "skipped": skipped, "projects": int(held.external_project.nunique()),
        "cases": [
            {"id": row.id, "truth": int(row.is_vulnerable), "label": row.owasp_api, "pair": row.pair_id,
             "reference": row.review_ref, "parsed": parsed, "http_context": unit.api_context,
             "jwt_context": bool(unit.authentication_route_lines)}
            for row, (unit, parsed) in zip(held.itertuples(index=False), units_with_status)
        ],
        "legacy_demo": analyze_project(project, legacy, OUT / "demo_legacy.json", reference),
        "heads": {},
    }
    for name, engine in models.items():
        cutoff = frozen["heads"][name]["cutoff"]["diagnostic_cutoff"]
        report["heads"][name] = {
            "held": compare(engine, held, units, cutoff),
            "category_only_without_filters": category_scores_without_filters(engine, held),
            "held_legacy_context": score_strategy(InferenceEngine(preserve_auth_context=False), held, units, "gated")
            if name == "active" else None,
            "demo": {strategy: analyze_project(
                project, engine, OUT / f"demo_{name}_{strategy}.json", reference,
                **({"strategy": strategy, "api3_threshold": cutoff} if strategy == "controlled" else {"strategy": strategy}),
            ) for strategy in ("gated", "parallel", "controlled")},
        }
    save_json(ASSESSMENT, report)
    print({"independent_cases": len(held), "projects": report["projects"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("development", "assessment"))
    args = parser.parse_args()
    (development if args.phase == "development" else assessment)()
