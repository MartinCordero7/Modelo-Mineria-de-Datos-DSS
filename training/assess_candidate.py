"""Evalúa un candidato congelado con proyectos y pares excluidos del desarrollo."""

import argparse
import hashlib
import io
import json
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd

from training.diagnose_model import LOCAL, REVIEW, api_stages, curves, save_json
from training.evaluate_external import evaluate
from training.experiment_model import EVIDENCE, OUTPUT, measure
from training.prepare_dataset import PARTITION_KEYS, partition_values, prepare, similarity_groups
from training.revise_dataset import import_jsvul
from training.train_models import dummy_metrics, load_partition, sha256
from vulnminer.cli.main import _extract
from vulnminer.discovery.service_detector import ServiceDiscovery
from vulnminer.ml.inference import InferenceEngine
from vulnminer.ml.pipeline import _positive_scores
from vulnminer.reporting.json_reporter import JsonReporter, scan_details

METADATA = Path("data/metadata")
ASSESSMENT = METADATA / "model_assessment_v2_0_2.json"
FIXTURES = Path("tests/fixtures")


def reserve_fresh(raw, known):
    fresh, audit = prepare(raw)
    fresh["previous_group"] = "fresh/" + fresh.similarity_group
    historical = [rows.assign(previous_group=f"{i}/" + rows.similarity_group)
                  for i, rows in enumerate(known)]
    combined = pd.concat([fresh, *historical], ignore_index=True)
    groups = similarity_groups(combined)
    seen = set(groups.iloc[len(fresh):])
    fresh["similarity_group"] = groups.iloc[:len(fresh)]
    novel = fresh.loc[~fresh.similarity_group.isin(seen)]
    complete = novel.groupby("pair_id").is_vulnerable.transform("nunique").eq(2)
    held = novel.loc[complete].sort_values("id").reset_index(drop=True)
    for rows in historical:
        for key in PARTITION_KEYS:
            if partition_values(held, key) & partition_values(rows, key):
                raise ValueError(f"Intersección de la reserva con corpus histórico en {key}")
    if held.is_vulnerable.nunique() != 2:
        raise ValueError("No quedaron pares nuevos completos")
    return held, {"eligible_before_group_checks": len(fresh), "discarded_seen_group": len(fresh) - len(novel),
                  "discarded_incomplete_pair": int((~complete).sum()), "deduplication": audit}


class CandidateEngine(InferenceEngine):
    def __init__(self, artifacts, manifest):
        super().__init__(preserve_auth_context=False)
        self.binary_model = artifacts["binary"]
        self.scoped = artifacts["scoped"]
        self.scoped_thresholds = {
            label: data["threshold"] for label, data in manifest["api"]["group_support"].items()
            if data.get("threshold") is not None
        }
        self.metadata["version"] = "2.0.2-experimental"
        self.metadata["binary_threshold"] = manifest["selected"]["threshold"]
        self.metadata["binary_score_type"] = (
            "sigmoid_margin" if manifest["selected"]["algorithm"] == "svm" else "probability_uncalibrated"
        )
        self.metadata["label_thresholds"].update(self.scoped_thresholds)

    def scoped_scores(self, snippets):
        matrix = self.scoped["features"].transform(snippets)
        return {label: _positive_scores(estimator, matrix) for label, estimator in self.scoped["estimators"].items()}

    def multilabel_scores(self, snippets):
        baseline = super().multilabel_scores(snippets)
        scoped = self.scoped_scores(snippets)
        for label in self.scoped_thresholds:
            baseline[:, self.metadata["labels"].index(label)] = scoped[label]
        return baseline


def analyze_project(project, engine, out, reference, **policy):
    start = perf_counter()
    standards = ("owasp2025", "api2023")
    discovery = ServiceDiscovery(project, set())
    services = discovery.discover_services()
    units, analyzed = _extract(discovery, services)
    stages = {}
    for case in reference:
        candidates = [unit for unit in units if unit.display_path == case["file"]
                      and case["start"] <= unit.line_start <= case["line"] <= unit.line_end <= case["end"]]
        if not candidates:
            continue
        snippets = [unit.snippet for unit in candidates]
        binary = engine.binary_scores(snippets) >= engine.metadata["binary_threshold"]
        raw = engine.multilabel_scores(snippets)
        labels = engine.metadata["labels"]
        thresholds = engine.metadata["label_thresholds"]
        stages[case["id"]] = {
            label: {"category_only": bool((raw[:, j] >= thresholds[label]).any()),
                    "binary_only": bool(binary.any()),
                    "after_binary": bool(((raw[:, j] >= thresholds[label]) & binary).any()),
                   "api_context": any(engine.has_api_context(unit, label) for unit in candidates)}
            for j, label in enumerate(labels) if label in case["labels"] and label.startswith("API")
        }
    findings = []
    for offset in range(0, len(units), 128):
        findings.extend(engine.predict_units(units[offset:offset + 128], standards, **policy))
    details = scan_details(discovery, analyzed, standards, findings, engine, perf_counter() - start)
    report = JsonReporter().generate_report(project.name, project, services, len(analyzed), findings, out,
                                            details=details)
    result = evaluate(report, reference)
    result["stages_at_reference_locations"] = stages
    result["category_only_pending"] = sum(not unit.is_vulnerable_pred for unit in findings)
    return result


def verify_inputs(manifest, directory, history):
    audit = json.loads((directory / "sample_audit.json").read_text(encoding="utf-8"))
    train = load_partition("train", audit, data_dir=directory)
    validation = load_partition("val", audit, (train,), data_dir=directory)
    held = load_partition("test", audit, (train, validation), data_dir=directory)
    known = []
    for path, expected in ((directory / "dataset_vulnminer.csv", manifest["dataset_sha256"]),
                           (history / "dataset_vulnminer.csv",
                            json.loads((METADATA / "assessment_v2_0_0.json").read_text(encoding="utf-8"))["dataset_sha256"])):
        if sha256(path) != expected:
            raise ValueError(f"Corpus histórico no coincide con su hash: {path}")
        known.append(pd.read_csv(path, keep_default_na=False))
    if any(audit["partitions"][part]["sha256"] != expected
           for part, expected in manifest["development_partitions"].items()):
        raise ValueError("Las particiones usadas para congelar el candidato cambiaron")
    return train, validation, held, known


def assess_candidate(args):
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    data = args.candidate.read_bytes()
    if (hashlib.sha256(data).hexdigest() != manifest["candidate_sha256"]
            or sha256(REVIEW) != manifest["review_sha256"]):
        raise ValueError("Los artefactos experimentales no coinciden con el registro congelado")
    active = InferenceEngine()
    if active.metadata["artifact_sha256"] != manifest["active_artifact_sha256"]:
        raise ValueError("Los modelos de referencia cambiaron")
    candidate = CandidateEngine(joblib.load(io.BytesIO(data)), manifest)
    train, validation, old_test, known = verify_inputs(manifest, args.data_dir, args.history)
    sources = json.loads((METADATA / "dataset_additions_v2_0_1.json").read_text(encoding="utf-8"))
    source_split = "train" if args.supplemental else "val"
    if args.supplemental:
        previous_manifest = json.loads(ASSESSMENT.read_text(encoding="utf-8"))
        previous_reserve = args.candidate.parent / "fresh_test.csv"
        if (sha256(previous_reserve) != previous_manifest["fresh_sha256"]
                or manifest["candidate_sha256"] != previous_manifest["candidate_sha256"]):
            raise ValueError("La comprobación adicional requiere la misma congelación y la primera reserva")
        known.append(pd.read_csv(previous_reserve, keep_default_na=False))
    potential, counts = import_jsvul(args.history / "sources", sources, unused_javascript_split=source_split)
    fresh, audit = reserve_fresh(potential, known)
    # Registra también intersecciones directas aunque el agrupamiento se haya reconstruido.
    isolation = {
        part: {key: len(partition_values(fresh, key) & partition_values(rows, key)) for key in PARTITION_KEYS}
        for part, rows in (("train", train), ("validation", validation), ("test_94", old_test), ("corpus_522", known[1]))
    }
    if args.supplemental:
        isolation["first_reserve"] = {key: len(partition_values(fresh, key) & partition_values(known[-1], key))
                                      for key in PARTITION_KEYS}
    if any(any(counters.values()) for counters in isolation.values()):
        raise ValueError("La reserva comparte una clave con una partición evaluada anteriormente")
    reserve_file = args.candidate.parent / ("supplemental_test.csv" if args.supplemental else "fresh_test.csv")
    fresh.to_csv(reserve_file, index=False, lineterminator="\n")
    omitted = set(json.loads(REVIEW.read_text(encoding="utf-8"))["omit_from_scoped_api"])
    results = {}
    for name, engine in (("active", active), ("candidate", candidate)):
        snippets = fresh.code_snippet
        score = engine.binary_scores(snippets)
        cutoff = engine.metadata["binary_threshold"]
        labels = dict(zip(engine.metadata["labels"], engine.multilabel_scores(snippets).T))
        results[name] = {
            "binary": measure(fresh, score, cutoff), "curves": curves(fresh.is_vulnerable, score),
            "api": api_stages(fresh, labels, engine.metadata["label_thresholds"], score >= cutoff, omitted=omitted),
            "errors": [{"id": identifier, "reference": int(y), "score": float(value)}
                       for identifier, y, value in zip(fresh.id, fresh.is_vulnerable, score)
                       if (value >= cutoff) != y],
        }
    results["dummy"] = dummy_metrics(train, fresh)
    reference = json.loads((FIXTURES / "expected_lab_cases.json").read_text(encoding="utf-8"))
    external_results = previous_manifest["historically_observed_demo"] if args.supplemental else {
        name: analyze_project(args.project.resolve(), engine, args.candidate.parent / f"demo_{name}.json", reference)
        for name, engine in (("active", active), ("candidate", candidate))
    }
    observed = external_results["candidate"]["demonstrated_labels"]
    base_labels = external_results["active"]["demonstrated_labels"]
    web = {label for label in observed if not label.startswith("API")}
    api = {label for label in observed if label.startswith("API")}
    final = results["candidate"]["binary"]
    policy = manifest["policy"]
    final_gate = {
        "above_dummy_and_active": final["balanced_accuracy"] > max(results["active"]["binary"]["balanced_accuracy"],
                                                                  results["dummy"]["balanced_accuracy"]),
        "positive_discrimination": final["mcc"] > 0 and final["roc_auc"] > 0.50,
        "balanced_operating_point": (final["balanced_accuracy"] >= policy["minimum_final_balanced_accuracy"]
                                     and min(final["recall"], final["specificity"]) >=
                                     policy["minimum_final_recall_and_specificity"]),
        "web_coverage_retained": {label for label in base_labels if not label.startswith("API")} <= web
        and len(web) >= policy["minimum_web_categories"],
        "api_requirement": len(api) >= policy["minimum_api_categories"],
    }
    result = {
        "candidate_sha256": manifest["candidate_sha256"],
        "fresh_sha256": sha256(reserve_file),
        "policy": f"Pares JS de {source_split} original de JsVul excluidos por la regla de lenguaje de 2.0.1 "
        "y sin revisión API previa. Se eliminan componentes vinculados con los corpus ya vistos.",
        "supplemental_post_assessment": args.supplemental,
        "fresh_samples": len(fresh), "fresh_projects": int(fresh.external_project.nunique()),
        "fresh_groups": int(fresh.similarity_group.nunique()), "eligible_pairs": counts,
        "isolation": isolation, "audit": audit, "fresh": results,
        "historically_observed_demo": external_results,
        "development_gate": manifest["development_gate"], "final_gate": final_gate,
        "status": "supplemental_evidence_only" if args.supplemental else
        "eligible_for_review" if all((*manifest["development_gate"].values(), *final_gate.values()))
        else "experimental_not_promoted",
    }
    save_json(args.output, result)
    print(json.dumps({key: result[key] for key in ("fresh_samples", "fresh_projects", "status", "final_gate")}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=EVIDENCE)
    parser.add_argument("--candidate", type=Path, default=OUTPUT / "candidate.joblib")
    parser.add_argument("--data-dir", type=Path, default=LOCAL)
    parser.add_argument("--history", type=Path, default=Path("data/local"))
    parser.add_argument("--project", type=Path, default=FIXTURES / "proyecto-microservicios")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--supplemental", action="store_true",
                        help="Evidencia adicional con el mismo candidato, independiente de la primera reserva")
    args = parser.parse_args()
    args.output = args.output or (METADATA / "model_supplemental_v2_0_2.json" if args.supplemental else ASSESSMENT)
    if args.supplemental and args.output.resolve() == ASSESSMENT.resolve():
        parser.error("Conserve el registro de la primera reserva")
    assess_candidate(args)


if __name__ == "__main__":
    main()
