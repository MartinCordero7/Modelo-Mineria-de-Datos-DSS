"""Compara estrategias de peso con el Linear SVM activo y los pliegues existentes."""

from pathlib import Path

import numpy as np
from sklearn.base import clone

from training.diagnose_model import load_development, operating_point, save_json
from training.experiment_model import grouped_splits, measure
from vulnminer.ml.inference import load_models
from vulnminer.ml.pipeline import binary_scores

EVIDENCE = Path("data/metadata/group_weighting_followup.json")
STRATEGIES = ("control", "inverse", "inverse_sqrt", "equal_sampling", "inverse_sqrt_class", "without_dominant")
GATE = {"min_roc_auc": 0.60, "min_gain_balanced_accuracy": 0.01, "max_recall_specificity_loss": 0.03,
        "min_web": 5, "min_api": 4}


def group_weights(rows, exponent, balance_classes=False):
    sizes = rows.groupby("similarity_group").is_vulnerable.transform("size").to_numpy()
    weights = np.power(sizes.astype(float), -exponent)
    if balance_classes:
        truth = rows.is_vulnerable.to_numpy()
        mass = np.bincount(truth, weights=weights)
        weights /= mass[truth]
    return weights / weights.mean()


def training_subset(rows, strategy, dominant, seed):
    if strategy == "without_dominant":
        return rows.loc[rows.similarity_group.ne(dominant)]
    if strategy != "equal_sampling":
        return rows
    groups = rows.groupby("similarity_group", sort=True).indices
    quota = int(np.ceil(len(rows) / len(groups)))
    random = np.random.default_rng(seed)
    indices = np.concatenate([random.choice(index, quota, replace=len(index) < quota) for index in groups.values()])
    return rows.iloc[random.permutation(indices)]


def fit_strategy(reference, rows, strategy, dominant, seed):
    fit = training_subset(rows, strategy, dominant, seed)
    estimator = clone(reference)
    weighted = strategy in {"inverse", "inverse_sqrt", "inverse_sqrt_class"}
    weights = group_weights(fit, 1 if strategy == "inverse" else 0.5,
                            balance_classes=strategy == "inverse_sqrt_class") if weighted else np.ones(len(fit))
    if strategy not in {"control", "without_dominant"}:
        estimator.set_params(classifier__class_weight=None)
    # El muestreo conserva la escala total del problema aunque cambie el número
    # de observaciones tomadas en cada pliegue.
    if strategy in {"equal_sampling", "without_dominant"}:
        weights *= len(rows) / len(fit)
    estimator.fit(fit.code_snippet, fit.is_vulnerable, classifier__sample_weight=weights)
    effective = weights
    if estimator.named_steps["classifier"].class_weight == "balanced":
        truth = fit.is_vulnerable.to_numpy()
        effective = weights * (len(fit) / (2 * np.bincount(truth)[truth]))
    stats = {"rows": len(fit), "unique_rows": int(fit.id.nunique()), "mean_sample_weight": float(weights.mean()),
             "dominant_weight_share": float(effective[fit.similarity_group.eq(dominant)].sum() / effective.sum())}
    return estimator, stats


def development_checks(candidate, active, oof, reference_oof):
    return {
        "discrimination": candidate["roc_auc"] >= GATE["min_roc_auc"] and candidate["roc_auc"] >= active["roc_auc"],
        "balanced_accuracy": candidate["balanced_accuracy"] >= active["balanced_accuracy"] + GATE["min_gain_balanced_accuracy"],
        "mcc_and_macro_f1": candidate["mcc"] > active["mcc"] and candidate["macro_f1"] >= active["macro_f1"],
        "recall_and_specificity": all(candidate[key] >= active[key] - GATE["max_recall_specificity_loss"]
                                      for key in ("recall", "specificity")),
        "group_cv_ranking": oof >= reference_oof,
    }


def compare():
    train, validation, audit = load_development()
    metadata, reference, _ = load_models()
    seed = audit["seed"]
    dominant = train.similarity_group.value_counts().idxmax()
    folds = grouped_splits(train, seed)
    active_scores = binary_scores(reference, validation.code_snippet)
    active = measure(validation, active_scores, metadata["binary_threshold"])
    comparisons = {}
    for strategy in STRATEGIES:
        oof = np.empty(len(train))
        stats = []
        for left, right in folds:
            model, fit = fit_strategy(reference, train.iloc[left], strategy, dominant, seed)
            oof[right] = binary_scores(model, train.iloc[right].code_snippet)
            stats.append(fit)
        threshold = operating_point(train.is_vulnerable.to_numpy(), oof)
        if threshold is None:
            comparisons[strategy] = {"eligible": False, "reason": "No separa ambas clases fuera de pliegue"}
            continue
        model, fit = fit_strategy(reference, train, strategy, dominant, seed)
        scores = binary_scores(model, validation.code_snippet)
        grouped = [measure(train.iloc[right], oof[right], threshold) for _, right in folds]
        comparisons[strategy] = {
            "eligible": True, "threshold": threshold, "training": fit, "fold_training": stats,
            "oof": measure(train, oof, threshold), "folds": grouped,
            "mean_fold_roc_auc": float(np.mean([row["roc_auc"] for row in grouped])),
            "validation": measure(validation, scores, threshold),
            "validation_jsvul": measure(validation.loc[validation.source.eq("JSVUL-18195839")],
                                        scores[validation.source.eq("JSVUL-18195839")], threshold),
        }
    for item in comparisons.values():
        if item["eligible"]:
            item["development_checks"] = development_checks(
                item["validation"], active, item["mean_fold_roc_auc"], comparisons["control"]["mean_fold_roc_auc"],
            )
    # La exclusión es contrafactual y nunca es elegible para publicación.
    result = {
        "promotion_policy_before_assessment": GATE,
        "dataset_sha256": audit["dataset_sha256"], "seed": seed,
        "development_sha256": {key: audit["partitions"][key]["sha256"] for key in ("train", "val")},
        "dominant_group": dominant, "dominant_rows": int(train.similarity_group.eq(dominant).sum()),
        "active_validation": active, "active_threshold": metadata["binary_threshold"],
        "strategies": comparisons,
        "development_eligible_strategies": [name for name, row in comparisons.items()
                                            if name not in {"control", "without_dominant"} and row["eligible"]
                                            and all(row["development_checks"].values())],
    }
    save_json(EVIDENCE, result)
    return result


if __name__ == "__main__":
    result = compare()
    print({name: row.get("validation", {}).get("balanced_accuracy") for name, row in result["strategies"].items()})
