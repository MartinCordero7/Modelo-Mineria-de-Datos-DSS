"""Ajusta candidatos con validación agrupada y congela artefactos experimentales."""

import argparse
import json
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
from scipy import sparse
from scipy.special import logit
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

from training.diagnose_model import (
    API_FOCUS, LOCAL, REVIEW, annotate_api_development, api_reference, api_stages, curves, diagnose, load_development,
    operating_point, paired_order, save_json, score_summary,
)
from training.train_models import GRID, binary_metrics, dummy_metrics, sha256, training_weights
from vulnminer.ml.context_features import CodeContextExtractor, SyntaxWithoutSize
from vulnminer.ml.inference import load_models
from vulnminer.ml.pipeline import (
    _estimator, _positive_scores, binary_scores, build_feature_union_pipeline, multilabel_scores,
)

OUTPUT = Path("data/local/v2_0_2")
EVIDENCE = Path("data/metadata/model_experiment_v2_0_2.json")
REPRESENTATIONS = ("legacy", "lexical", "syntactic", "context", "combined")
POLICY = {
    "minimum_development_roc_auc": 0.60,
    "minimum_development_recall_and_specificity": 0.60,
    "minimum_pair_win_fraction": 0.50,
    "minimum_final_balanced_accuracy": 0.55,
    "minimum_final_recall_and_specificity": 0.40,
    "minimum_web_categories": 5,
    "minimum_api_categories": 4,
}


def features_for(name):
    legacy = build_feature_union_pipeline()
    if name == "legacy":
        return legacy
    lexical, syntax = legacy.transformer_list
    syntax[1].steps.insert(1, ("without_length", SyntaxWithoutSize()))
    context = ("context", Pipeline([("extractor", CodeContextExtractor()), ("vectorizer", DictVectorizer())]))
    branches = {"lexical": [lexical], "syntactic": [syntax], "context": [context],
                "combined": [lexical, syntax, context]}
    return FeatureUnion(branches[name], transformer_weights={"context": 0.30}
                        if name == "combined" else None)


def configurations():
    for algorithm, variants in GRID.items():
        balanced = "balanced_subsample" if algorithm == "random_forest" else "balanced"
        for variant in variants:
            for weight in (None, balanced):
                for group_weighted in (False, True):
                    parameters = {**variant, "class_weight": weight}
                    if algorithm == "svm":
                        # Como máximo son unos cientos de columnas en estas matrices.
                        parameters["dual"] = False
                    yield algorithm, parameters, group_weighted, False
                    if algorithm != "random_forest" and weight == balanced:
                        yield algorithm, parameters, group_weighted, True


def grouped_splits(train, seed):
    splitter = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=seed)
    folds = list(splitter.split(train, train.is_vulnerable, train.similarity_group))
    for left, right in folds:
        fit, held = train.iloc[left], train.iloc[right]
        if fit.is_vulnerable.nunique() != 2 or held.is_vulnerable.nunique() != 2:
            raise ValueError("Una partición agrupada carece de ambas clases")
        if set(fit.similarity_group) & set(held.similarity_group):
            raise ValueError("Grupos compartidos en validación cruzada")
    return folds


def measure(rows, scores, cutoff):
    prediction = scores >= cutoff
    result = binary_metrics(rows.is_vulnerable, prediction, scores)
    result["false_negative_rate"] = 1 - result["recall"]
    result["paired"] = paired_order(rows, scores)
    return result


def training_matrix(rows, matrix, sample_weight, contrast_pairs):
    truth = rows.is_vulnerable.to_numpy()
    if not contrast_pairs:
        return matrix, truth, sample_weight
    indexed = rows.reset_index(drop=True)
    paired = indexed.loc[indexed.pair_id.ne("")].groupby("pair_id").filter(
        lambda group: len(group) == 2 and group.is_vulnerable.nunique() == 2,
    )
    if paired.empty:
        return matrix, truth, sample_weight
    members = paired.assign(position=paired.index).pivot(index="pair_id", columns="is_vulnerable", values="position")
    difference = matrix[members[1].to_numpy()] - matrix[members[0].to_numpy()]
    augmented = sparse.vstack([matrix, difference, -difference], format="csr")
    weights = np.ones(len(rows)) if sample_weight is None else sample_weight
    pair_weights = 0.5 * np.minimum(weights[members[1].to_numpy()], weights[members[0].to_numpy()])
    return augmented, np.r_[truth, np.ones(len(members), dtype=int), np.zeros(len(members), dtype=int)], np.r_[
        weights, pair_weights, pair_weights,
    ]


def run_grid(train, folds, seed):
    trials = []
    truth = train.is_vulnerable.to_numpy()
    for representation in REPRESENTATIONS:
        matrices = []
        for left, right in folds:
            transform = features_for(representation)
            matrices.append((transform.fit_transform(train.iloc[left].code_snippet),
                             transform.transform(train.iloc[right].code_snippet)))
        for algorithm, parameters, group_weighted, contrast_pairs in configurations():
            scores = np.empty(len(train))
            rankings = []
            for (left, right), (fit, held) in zip(folds, matrices):
                weights = training_weights(train.iloc[left], group_weighted)
                estimator = _estimator(algorithm, seed, parameters)
                x, y, weight = training_matrix(train.iloc[left], fit, weights.get("classifier__sample_weight"),
                                               contrast_pairs)
                estimator.fit(x, y, sample_weight=weight)
                scores[right] = _positive_scores(estimator, held)
                rankings.append(roc_auc_score(truth[right], scores[right]))
            threshold = operating_point(truth, scores)
            if threshold is None:
                continue
            row = dict(representation=representation, algorithm=algorithm, parameters=parameters,
                       group_weighted=group_weighted, pair_contrast=contrast_pairs,
                       threshold=threshold, fold_roc_auc=rankings,
                       oof=measure(train, scores, threshold))
            trials.append((row, scores))
    return trials


def rank_trial(trial):
    row, _ = trial
    oof = row["oof"]
    pair = oof["paired"]
    pair_order = (pair["wins"] + 0.5 * pair["ties"]) / max(pair["pairs"], 1)
    return (np.mean([np.mean(row["fold_roc_auc"]), oof["balanced_accuracy"], pair_order]),
            oof["mcc"], oof["macro_f1"])


def calibration_diagnostic(train, validation, oof, scores):
    def margins(values):
        return logit(np.clip(values, 1e-6, 1 - 1e-6)).reshape(-1, 1)

    fit = LogisticRegression().fit(margins(oof), train.is_vulnerable)
    calibrated = fit.predict_proba(margins(scores))[:, 1]
    prior = np.full(len(validation), train.is_vulnerable.mean())
    # El margen sigmoide de SVM no se interpreta como probabilidad.
    return {
        "slope": float(fit.coef_[0, 0]), "intercept": float(fit.intercept_[0]),
        "validation": {name: {"brier": brier_score_loss(validation.is_vulnerable, values),
                              "log_loss": log_loss(validation.is_vulnerable, values)}
                       for name, values in (("sigmoid_oof", calibrated), ("train_prior", prior))},
        "used_in_candidate": False,
    }


def api_experiment(train, validation, gate, seed, omitted):
    transform = features_for("combined")
    whole_train = transform.fit_transform(train.code_snippet)
    whole_validation = transform.transform(validation.code_snippet)
    matrices = {}
    estimators, thresholds, raw_scores, support = {}, {}, {}, {}
    for label in API_FOCUS:
        known = api_reference(train, label, omitted)
        counts = {str(y): int(train.loc[known == y, "similarity_group"].nunique()) for y in (0, 1)}
        if not (np.any(known == 0) and np.any(known == 1)):
            support[label] = {"training_groups": counts, "threshold_status": "no_scoped_training_class"}
            continue
        scores = np.full(len(train), np.nan)
        for group in sorted(set(train.loc[known >= 0, "similarity_group"])):
            held_group = train.similarity_group.eq(group).to_numpy()
            fitted = (known >= 0) & ~held_group
            if len(np.unique(known[fitted])) < 2:
                continue
            if group not in matrices:
                cv = features_for("combined")
                variates = cv.fit_transform(train.loc[~held_group, "code_snippet"])
                matrices[group] = (variates, cv.transform(train.loc[held_group, "code_snippet"]))
            fit, held = matrices[group]
            estimator = _estimator("logistic_regression", seed, {"C": 0.5})
            estimator.fit(fit[fitted[~held_group]], known[fitted])
            scores[held_group] = _positive_scores(estimator, held)
        oof = (known >= 0) & np.isfinite(scores)
        if min(counts.values()) >= 2 and len(np.unique(known[oof])) == 2:
            cutoff = operating_point(known[oof], scores[oof])
        else:
            cutoff = None
        mask = known >= 0
        estimator = _estimator("logistic_regression", seed, {"C": 0.5}).fit(whole_train[mask], known[mask])
        estimators[label] = estimator
        raw_scores[label] = _positive_scores(estimator, whole_validation)
        thresholds[label] = cutoff if cutoff is not None else float(np.nextafter(1.0, 2.0))
        support[label] = {"training_groups": counts, "training_rows": int(mask.sum()),
                          "oof_scoped_rows": int(oof.sum()), "threshold": cutoff,
                          "threshold_status": "leave_one_group_out" if cutoff is not None else "abstain_without_oof_support"}
    return {"features": transform, "estimators": estimators}, {
        "group_support": support,
        "scoped_thresholds": thresholds,
        "scoped_stages": api_stages(validation, raw_scores, thresholds, gate, omitted=omitted),
    }


def development_gate(active, trial, validation, dummy):
    paired = validation["paired"]
    return {
        "balanced_accuracy_above_dummy_and_active": validation["balanced_accuracy"] >
        max(dummy["balanced_accuracy"], active["balanced_accuracy"]),
        "positive_mcc": validation["mcc"] > 0 and trial["oof"]["mcc"] > 0,
        "separation": validation["roc_auc"] >= POLICY["minimum_development_roc_auc"],
        "sensitivity_and_specificity": min(validation["recall"], validation["specificity"]) >=
        POLICY["minimum_development_recall_and_specificity"],
        "paired_order": paired["pairs"] > 0 and paired["wins"] / paired["pairs"] > POLICY["minimum_pair_win_fraction"],
    }


def run(train, validation, audit, output, evidence):
    seed = audit["seed"]
    diagnostic = diagnose(train, validation)
    active_meta, active_binary, active_multilabel = load_models()
    active = diagnostic["active_validation"]
    review = json.loads(REVIEW.read_text(encoding="utf-8"))
    omitted = set(review["omit_from_scoped_api"])
    folds = grouped_splits(train, seed)
    trials = run_grid(train, folds, seed)
    selected, oof = max(trials, key=rank_trial)
    transform = features_for(selected["representation"])
    estimator = _estimator(selected["algorithm"], seed, selected["parameters"])
    weights = training_weights(train, selected["group_weighted"])
    x, y, weight = training_matrix(train, transform.fit_transform(train.code_snippet),
                                   weights.get("classifier__sample_weight"), selected["pair_contrast"])
    estimator.fit(x, y, sample_weight=weight)
    model = Pipeline([("features", transform), ("classifier", estimator)])
    started = perf_counter()
    scores = binary_scores(model, validation.code_snippet)
    elapsed = perf_counter() - started
    gate = scores >= selected["threshold"]
    validated = measure(validation, scores, selected["threshold"])
    dummy = dummy_metrics(train, validation)
    baseline = dict(zip(active_meta["labels"], multilabel_scores(active_multilabel, validation.code_snippet).T))
    scoped, api = api_experiment(annotate_api_development(train, review), validation, gate, seed, omitted)
    api["active_label_model_candidate_gate"] = api_stages(
        validation, baseline, active_meta["label_thresholds"], gate, omitted=omitted,
    )
    api["active_label_model_active_gate"] = api_stages(
        validation, baseline, active_meta["label_thresholds"],
        binary_scores(active_binary, validation.code_snippet) >= active_meta["binary_threshold"], omitted=omitted,
    )
    result = {
        "dataset_sha256": audit["dataset_sha256"],
        "development_partitions": {name: audit["partitions"][name]["sha256"] for name in ("train", "val")},
        "active_artifact_sha256": active_meta["artifact_sha256"],
        "review_sha256": sha256(REVIEW),
        "seed": seed, "policy": POLICY, "development_gate": development_gate(active["metrics"], selected, validated, dummy),
        "selected": selected, "validation": validated, "validation_dummy": dummy, "validation_active": active["metrics"],
        "validation_curves": curves(validation.is_vulnerable, scores),
        "validation_score_summary": score_summary(validation.is_vulnerable, scores),
        "validation_inference_ms": round(elapsed * 1000, 3),
        "calibration": calibration_diagnostic(train, validation, oof, scores),
        "folds": [{"rows": len(right), "positives": int(train.iloc[right].is_vulnerable.sum()),
                   "groups": int(train.iloc[right].similarity_group.nunique()),
                   "largest_group": int(train.iloc[right].similarity_group.value_counts().max())} for _, right in folds],
        "ablation": {name: max([trial for trial in trials if trial[0]["representation"] == name],
                               key=rank_trial)[0] for name in REPRESENTATIONS},
        "trials": [trial for trial, _ in trials],
        "api": api,
    }
    output.mkdir(parents=True, exist_ok=True)
    candidate = output / "candidate.joblib"
    joblib.dump({"binary": model, "scoped": scoped}, candidate, compress=3)
    result["candidate_sha256"] = sha256(candidate)
    save_json(evidence, result)
    print(json.dumps({"algorithm": selected["algorithm"], "representation": selected["representation"],
                      "validation": validated, "promotion": result["development_gate"]}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=LOCAL)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--evidence", type=Path, default=EVIDENCE)
    args = parser.parse_args()
    run(*load_development(args.data_dir), args.output, args.evidence)


if __name__ == "__main__":
    main()
