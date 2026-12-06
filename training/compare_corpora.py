"""Compara A, B y C en los mismos grupos de evaluación y congela la reserva."""

import argparse
from hashlib import sha256 as digest
import io
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.model_selection import StratifiedGroupKFold

from training.assess_candidate import analyze_project
from training.build_complementary_dataset import API4, AUDIT, LOCAL, MANIFEST, METADATA, SOURCES, checked_contents
from training.diagnose_model import api_reference, load_development, paired_order, save_json, score_summary
from training.train_models import binary_metrics, sha256
from vulnminer.analyzers.js_analyzer import JavaScriptAnalyzer
from vulnminer.analyzers.python_analyzer import PythonAnalyzer
from vulnminer.ml.inference import InferenceEngine
from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, binary_scores, build_binary_classifier, prepare_multilabel_targets

VALIDATION = METADATA / "complementary_validation.json"
ASSESSMENT = METADATA / "complementary_assessment.json"
BUNDLE = LOCAL / "corpus_candidates.joblib"
CONFIGURATIONS = {
    "logistic_regression": {"C": 0.5},
    "random_forest": {"max_depth": 5},
    "svm": {"C": 0.25},
}
POLICY = {
    "folds": 4,
    "binary_threshold": 0.5,
    "category_threshold": 0.5,
    "minimum_recall_and_specificity": 0.20,
    "minimum_web": 5,
    "required_previous_api": ["API1:2023", "API2:2023", "API8:2023"],
    "require_clean_api4_pair": True,
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def common_folds(original, complementary, seed):
    def split(rows):
        splitter = StratifiedGroupKFold(n_splits=POLICY["folds"], shuffle=True, random_state=seed)
        return splitter.split(rows, rows.is_vulnerable, rows.similarity_group)

    if set(original.similarity_group) & set(complementary.similarity_group):
        raise ValueError("Los dos dominios comparten grupos de similitud")
    folds = []
    for (left_a, right_a), (left_b, right_b) in zip(split(original), split(complementary), strict=True):
        held = pd.concat([original.iloc[right_a], complementary.iloc[right_b]], ignore_index=True)
        fit_a, fit_b = original.iloc[left_a], complementary.iloc[left_b]
        if any(frame.is_vulnerable.nunique() != 2 for frame in (fit_a, fit_b, held)):
            raise ValueError("Un pliegue no admite entrenamiento binario")
        folds.append((fit_a, fit_b, held))
    return folds


def fit_binary(rows, name, seed):
    if name == "dummy":
        model = DummyClassifier(strategy="most_frequent")
        return model.fit(np.zeros((len(rows), 1)), rows.is_vulnerable)
    return build_binary_classifier(name, seed, **CONFIGURATIONS[name]).fit(rows.code_snippet, rows.is_vulnerable)


def scores_for(model, snippets):
    if isinstance(model, DummyClassifier):
        return model.predict_proba(np.zeros((len(snippets), 1)))[:, list(model.classes_).index(1)]
    return binary_scores(model, snippets)


def fit_api4(rows, seed):
    reference = api_reference(rows, API4)
    known = reference >= 0
    if len(np.unique(reference[known])) != 2:
        return None
    return build_binary_classifier("logistic_regression", seed, C=0.5).fit(rows.loc[known, "code_snippet"],
                                                                          reference[known])


def category_metrics(rows, scores, cutoff):
    truth = rows.is_vulnerable.to_numpy()
    pred = np.asarray(scores) >= cutoff
    positives = prepare_multilabel_targets(rows)
    per_category = {}
    for index, label in enumerate(ALL_MULTILABEL_COLUMNS):
        mask = positives[:, index].astype(bool)
        if mask.any():
            per_category[label] = {"support": int(mask.sum()), "binary_recall": float(pred[mask].mean())}
    return {
        "binary": binary_metrics(truth, pred, scores),
        "distribution": score_summary(truth, scores),
        "pairs": paired_order(rows, scores),
        "binary_sensitivity_by_reference_category": per_category,
        "by_origin": {name: binary_metrics(truth[idx], pred[idx], np.asarray(scores)[idx])
                      for name, idx in rows.groupby("corpus_origin").indices.items()},
    }


def api4_metrics(rows, scores):
    reference = api_reference(rows, API4)
    relevant = (reference >= 0) & np.isfinite(scores)
    if not relevant.any():
        return None
    metrics = binary_metrics(reference[relevant], scores[relevant] >= POLICY["category_threshold"], scores[relevant])
    return {"metrics": metrics, "ordered_pairs": paired_order(rows.loc[relevant], scores[relevant]),
            "available_scoped_rows": int((reference >= 0).sum())}


def join(fit_a, fit_b):
    return pd.concat([fit_a, fit_b], ignore_index=True)


def training_sets(fit_a, fit_b):
    return {"A": fit_a, "B": fit_b, "C": join(fit_a, fit_b)}


def fold_comparison(folds, seed):
    held = pd.concat([row[2] for row in folds], ignore_index=True)
    scores = {name: {algorithm: [] for algorithm in (*CONFIGURATIONS, "dummy")} for name in ("A", "B", "C")}
    api4 = {name: [] for name in scores}
    for fit_a, fit_b, evaluation in folds:
        for name, fit in training_sets(fit_a, fit_b).items():
            snippets = evaluation.code_snippet
            for algorithm in scores[name]:
                model = fit_binary(fit, algorithm, seed)
                scores[name][algorithm].append(scores_for(model, snippets))
            head = fit_api4(fit, seed)
            api4[name].append(binary_scores(head, snippets) if head else np.full(len(snippets), np.nan))
    results = {}
    for name, trials in scores.items():
        results[name] = {algorithm: category_metrics(held, np.concatenate(values), POLICY["binary_threshold"])
                         for algorithm, values in trials.items()}
        for algorithm, values in trials.items():
            per_fold = [
                binary_metrics(evaluation.is_vulnerable, score >= POLICY["binary_threshold"], score)
                for (_, _, evaluation), score in zip(folds, values)
            ]
            results[name][algorithm]["fold_metrics"] = per_fold
            results[name][algorithm]["mean_fold_roc_auc"] = float(np.mean([row["roc_auc"] for row in per_fold]))
        results[name]["api4"] = api4_metrics(held, np.concatenate(api4[name]))
    return results


def selected_algorithms(results):
    def rank(candidate):
        metrics = candidate["binary"]
        return (candidate["mean_fold_roc_auc"], metrics["balanced_accuracy"], metrics["mcc"], metrics["macro_f1"])

    return {name: max(CONFIGURATIONS, key=lambda algorithm: rank(result[algorithm]))
            for name, result in results.items()}


def development_gate(results, selected):
    original = results["A"][selected["A"]]
    candidate = results["C"][selected["C"]]
    scores = candidate["binary"]
    new = candidate["by_origin"]["complementary"]
    return {
        "beats_trivial": scores["balanced_accuracy"] > 0.5 and scores["mcc"] > 0,
        "group_ranking_improves": candidate["mean_fold_roc_auc"] > original["mean_fold_roc_auc"],
        "new_projects_ranking_improves": new["roc_auc"] > original["by_origin"]["complementary"]["roc_auc"],
        "both_classes": min(scores["recall"], scores["specificity"]) >= POLICY["minimum_recall_and_specificity"],
    }


def develop():
    audit = read_json(AUDIT)
    train, validation, original_audit = load_development()
    active = InferenceEngine()
    complement = LOCAL / "development.csv"
    if sha256(complement) != audit["sha256"]["development"] or sha256(MANIFEST) != audit["manifest_sha256"]:
        raise ValueError("El desarrollo no coincide con el manifiesto")
    if sha256(LOCAL / "holdout.csv") != audit["sha256"]["holdout"]:
        raise ValueError("La reserva se debe fijar antes del entrenamiento")
    seed = original_audit["seed"]
    a = join(train, validation).assign(corpus_origin="historical")
    b = pd.read_csv(complement, keep_default_na=False).assign(corpus_origin="complementary")
    folds = common_folds(a, b, seed)
    results = fold_comparison(folds, seed)
    chosen = selected_algorithms(results)
    bundle = {}
    for name, rows in training_sets(a, b).items():
        bundle[name] = {"binary": fit_binary(rows, chosen[name], seed), "api4": fit_api4(rows, seed),
                        "algorithm": chosen[name]}
    joblib.dump(bundle, BUNDLE, compress=3)
    held = pd.concat([fold[2] for fold in folds], ignore_index=True)
    save_json(VALIDATION, {
        "protocol": POLICY, "seed": seed, "algorithms": CONFIGURATIONS, "chosen": chosen,
        "audit_sha256": sha256(AUDIT), "source_sha256": sha256(MANIFEST), "holdout_sha256": audit["sha256"]["holdout"],
        "active_sha256": active.metadata["artifact_sha256"], "bundle_sha256": sha256(BUNDLE),
        "results": results, "candidate_checks": development_gate(results, chosen),
        "folds": [{"historical_fit": len(fit_a), "new_fit": len(fit_b), "evaluation": len(val),
                   "evaluation_groups": int(val.similarity_group.nunique())} for fit_a, fit_b, val in folds],
        "active_descriptive_reference": category_metrics(held, active.binary_scores(held.code_snippet),
                                                          active.metadata["binary_threshold"]),
    })


class CorpusCandidate(InferenceEngine):
    def __init__(self, models):
        super().__init__()
        self.binary_model = models["binary"]
        self.api4 = models["api4"]
        self.metadata["binary_threshold"] = POLICY["binary_threshold"]
        self.metadata["binary_score_type"] = (
            "sigmoid_margin" if models["algorithm"] == "svm" else "probability_uncalibrated"
        )
        if self.api4 is not None:
            if API4 in self.metadata["labels"]:
                raise ValueError("La salida API4 activa ya existe")
            self.metadata["labels"].append(API4)
            self.metadata["label_thresholds"][API4] = POLICY["category_threshold"]

    def multilabel_scores(self, snippets):
        raw = super().multilabel_scores(snippets)
        if self.api4 is None:
            return raw
        return np.column_stack([raw, binary_scores(self.api4, snippets)])


def extracted_units(rows, manifest):
    analyzers = {"python": PythonAnalyzer(), "javascript": JavaScriptAnalyzer(), "typescript": JavaScriptAnalyzer()}
    lookup = {source["project"]: source for source in manifest["sources"] if source["partition"] == "holdout"}
    for row in rows.itertuples(index=False):
        project = row.external_project.removeprefix("https://github.com/")
        source = lookup[project]
        phase = "before" if row.is_vulnerable else "after"
        unit = next(unit for unit in source["units"] if unit["path"] == row.file_path)
        spec = unit[phase]
        data = checked_contents(SOURCES / source["id"] / spec["cache"], spec["sha256"])
        path = LOCAL / "assessment_sources" / source["id"] / phase / Path(row.file_path).name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        units = analyzers[row.language].analyze(path, project)
        found = [unit for unit in units if (unit.line_start, unit.line_end) == (row.line, row.line_end)]
        yield row, found[0] if len(found) == 1 else None


def assess_pipeline(engine, holdout, plan):
    result = []
    snippets = []
    for row, unit in extracted_units(holdout, plan):
        raw = unit.snippet if unit else row.code_snippet
        snippets.append(raw)
        binary = float(engine.binary_scores([raw])[0])
        category = None
        if API4 in engine.metadata["labels"]:
            head_index = engine.metadata["labels"].index(API4)
            category = float(engine.multilabel_scores([raw])[0, head_index])
        finding = engine.predict_units([unit]) if unit is not None else []
        result.append({
            "id": row.id, "expected": int(row.is_vulnerable), "source_ref": row.source_ref,
            "project": row.external_project, "line": row.line, "line_end": row.line_end,
            "extracted": unit is not None, "same_snippet": raw == row.code_snippet,
            "api_context": bool(unit and engine.has_api_context(unit, API4)),
            "binary_score": binary, "category_score": category,
            "api4_emitted": any(API4 in item.owasp_api_categories for item in finding),
        })
    metrics = binary_metrics(holdout.is_vulnerable, [row["api4_emitted"] for row in result])
    return {"decisions": result, "category_integrated": metrics}


def assess():
    frozen = read_json(VALIDATION)
    active = InferenceEngine()
    contents = BUNDLE.read_bytes()
    if (digest(contents).hexdigest() != frozen["bundle_sha256"] or frozen["source_sha256"] != sha256(MANIFEST)
            or frozen["audit_sha256"] != sha256(AUDIT) or frozen["active_sha256"] != active.metadata["artifact_sha256"]
            or frozen["protocol"] != POLICY):
        raise ValueError("Cambió el protocolo o los artefactos después de congelar el desarrollo")
    reserve = LOCAL / "holdout.csv"
    if sha256(reserve) != frozen["holdout_sha256"]:
        raise ValueError("La reserva independiente no coincide con la huella congelada")
    holdout = pd.read_csv(reserve, keep_default_na=False).assign(corpus_origin="new_holdout")
    bundle = joblib.load(io.BytesIO(contents))
    engines = {"active": active, **{name: CorpusCandidate(models) for name, models in bundle.items()}}
    plan = read_json(MANIFEST)
    fixture = Path("tests/fixtures")
    cases = read_json(fixture / "expected_lab_cases.json")
    results = {}
    for name, engine in engines.items():
        raw = engine.binary_scores(holdout.code_snippet)
        binary = category_metrics(holdout, raw, engine.metadata["binary_threshold"])
        pipeline = assess_pipeline(engine, holdout, plan)
        api4 = api4_metrics(holdout, np.array([decision["category_score"] for decision in pipeline["decisions"]],
                                             dtype=float))
        demo = analyze_project(fixture / "proyecto-microservicios", engine, LOCAL / f"demo_{name}.json", cases)
        results[name] = {"binary_experiment": binary, "api4_without_gates": api4,
                         "integration": pipeline, "functional_regression": demo}
    labels = results["C"]["functional_regression"]["demonstrated_labels"]
    previous = set(results["active"]["functional_regression"]["demonstrated_labels"])
    candidate = results["C"]["binary_experiment"]["binary"]
    comparison = results["A"]["binary_experiment"]["binary"]
    checked_pairs = pd.DataFrame(results["C"]["integration"]["decisions"])
    paired = checked_pairs.groupby("project").apply(
        lambda rows: bool(rows.loc[rows.expected.eq(1), "api4_emitted"].any()
                          and not rows.loc[rows.expected.eq(0), "api4_emitted"].any()), include_groups=False,
    )
    final_checks = {
        "better_final_discrimination": candidate["roc_auc"] > max(0.5, comparison["roc_auc"]),
        "better_final_balance": candidate["balanced_accuracy"] > max(0.5, comparison["balanced_accuracy"])
        and candidate["mcc"] > 0,
        "retains_previous_categories": previous <= set(labels)
        and set(POLICY["required_previous_api"]) <= set(labels)
        and sum(not label.startswith("API") for label in labels) >= POLICY["minimum_web"],
        "api4_independent_correct_pair": bool(paired.any()),
        "functional_regression": results["C"]["functional_regression"]["metrics"] ==
        results["active"]["functional_regression"]["metrics"],
    }
    dummy = binary_metrics(holdout.is_vulnerable, np.full(len(holdout), 1),
                           np.full(len(holdout), 1.0))
    save_json(ASSESSMENT, {"frozen_validation_sha256": sha256(VALIDATION), "holdout_sha256": sha256(reserve),
                          "rows": len(holdout), "projects": int(holdout.external_project.nunique()),
                          "results": results, "dummy_historical_majority": dummy,
                          "final_checks": final_checks,
                          "status": "eligible_for_review" if all((*frozen["candidate_checks"].values(),
                                                                   *final_checks.values())) else "experimental"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("development", "assessment"))
    args = parser.parse_args()
    (develop if args.phase == "development" else assess)()
