"""Entrena los dos niveles, congela las decisiones y evalúa el conjunto reservado."""

import hashlib
import argparse
import io
import json
import platform
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    confusion_matrix, f1_score, hamming_loss, matthews_corrcoef, precision_score,
    recall_score, roc_auc_score,
)
from sklearn.base import clone
from sklearn.dummy import DummyClassifier
from sklearn.model_selection import StratifiedGroupKFold

from vulnminer.ml.feature_extractor import SecuritySyntacticFeatureExtractor
from vulnminer.ml.pipeline import (
    ALL_MULTILABEL_COLUMNS, binary_scores, build_binary_classifier, build_multilabel_classifier,
    feature_order, multilabel_scores, prepare_multilabel_targets,
)
if __package__:
    from .prepare_dataset import PARTITION_KEYS, partition_values
else:
    from prepare_dataset import PARTITION_KEYS, partition_values

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/processed"
MODEL_DIR = ROOT / "src/vulnminer/resources"
GRID = {
    "logistic_regression": [{"C": 0.5}, {"C": 2.0}],
    "random_forest": [{"max_depth": 5}, {"max_depth": None}],
    "svm": [{"C": 0.25}, {"C": 1.0}],
}
THRESHOLDS = (0.40, 0.45, 0.50, 0.55, 0.60)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def binary_metrics(y, pred, scores=None):
    matrix = confusion_matrix(y, pred, labels=[0, 1])
    tn, fp, fn, tp = matrix.ravel()
    both_classes = bool((tn + fp) and (tp + fn))
    result = {
        "samples": len(y), "support": int(np.sum(y)),
        "accuracy": accuracy_score(y, pred), "balanced_accuracy": balanced_accuracy_score(y, pred)
        if both_classes else None,
        "precision": precision_score(y, pred, zero_division=0),
        "recall": recall_score(y, pred, zero_division=0),
        "f1_score": f1_score(y, pred, zero_division=0),
        "macro_f1": f1_score(y, pred, labels=[0, 1], average="macro", zero_division=0),
        "specificity": float(tn / (tn + fp)) if tn + fp else None,
        "false_positive_rate": float(fp / (tn + fp)) if tn + fp else None,
        "mcc": matthews_corrcoef(y, pred) if both_classes else None,
        "confusion_matrix": matrix.tolist(),
    }
    if scores is not None and both_classes:
        result.update(roc_auc=roc_auc_score(y, scores), average_precision=average_precision_score(y, scores))
    return result


def multilabel_metrics(y, pred, supported):
    # Hamming y micro incluyen toda la matriz. Macro usa etiquetas con positivos de referencia.
    return {
        "hamming_loss": hamming_loss(y, pred),
        "micro_f1": f1_score(y, pred, average="micro", zero_division=0),
        "macro_f1_with_positive_support": (
            f1_score(y[:, supported], pred[:, supported], average="macro", zero_division=0)
            if supported else None
        ),
        "subset_accuracy": accuracy_score(y, pred),
    }


def threshold_for(truth, scores, gate):
    def rank(threshold):
        pred = (scores >= threshold) & gate
        return (f1_score(truth, pred, zero_division=0), precision_score(truth, pred, zero_division=0),
                -abs(threshold - 0.50), threshold)
    return max(THRESHOLDS, key=rank)


def binary_rank(metrics):
    return (
        (metrics["macro_f1"] + metrics["balanced_accuracy"]) / 2,
        metrics["mcc"], min(metrics["recall"], metrics["specificity"]),
        metrics["precision"], -abs(metrics["threshold"] - 0.5),
    )


def binary_threshold_for(truth, scores):
    distinct = np.unique(scores)
    midpoints = (distinct[:-1] + distinct[1:]) / 2
    choices = np.unique(np.r_[0.0, midpoints, 0.5, 1.0])
    return float(max(choices, key=lambda cutoff: binary_rank(
        {"threshold": cutoff, **binary_metrics(truth, scores >= cutoff)}
    )))


def training_weights(rows, use_group_weights):
    if not use_group_weights:
        return {}
    sizes = rows.groupby("similarity_group").id.transform("size")
    weights = 1 / np.sqrt(sizes.to_numpy())
    return {"classifier__sample_weight": weights / weights.mean()}


def dummy_metrics(train, val):
    baseline = DummyClassifier(strategy="most_frequent")
    baseline.fit(np.zeros((len(train), 1)), train.is_vulnerable)
    constant_features = np.zeros((len(val), 1))
    scores = baseline.predict_proba(constant_features)[:, list(baseline.classes_).index(1)]
    return binary_metrics(val.is_vulnerable, baseline.predict(constant_features), scores)


def select_binary(train, val, seed):
    experiments = []
    fitted = []
    weighting = {choice: training_weights(train, choice) for choice in (False, True)}
    for algorithm, variants in GRID.items():
        balanced = "balanced_subsample" if algorithm == "random_forest" else "balanced"
        for variant in variants:
            for class_weight in (None, balanced):
                parameters = {**variant, "class_weight": class_weight}
                for use_group_weights, weights in weighting.items():
                    model = build_binary_classifier(algorithm, seed, **parameters)
                    model.fit(train.code_snippet, train.is_vulnerable, **weights)
                    start = perf_counter()
                    scores = binary_scores(model, val.code_snippet)
                    elapsed = perf_counter() - start
                    cutoff = binary_threshold_for(val.is_vulnerable, scores)
                    entry = dict(algorithm=algorithm, parameters=parameters, threshold=cutoff,
                                 group_weighted=use_group_weights,
                                 inference_ms=round(elapsed * 1000, 3),
                                 **binary_metrics(val.is_vulnerable, scores >= cutoff, scores))
                    experiments.append(entry)
                    fitted.append(model)
    index = max(range(len(experiments)), key=lambda i: binary_rank(experiments[i]))
    experiments.append(dict(algorithm="dummy", parameters={"strategy": "most_frequent"},
                            threshold=None, **dummy_metrics(train, val)))
    return fitted[index], experiments[index], experiments


def select_multilabel(train, val, gate, seed):
    train_y = prepare_multilabel_targets(train)
    val_y = prepare_multilabel_targets(val)
    indices = np.flatnonzero((train_y.sum(axis=0) > 0) & (train_y.sum(axis=0) < len(train))
                             & (val_y.sum(axis=0) > 0))
    labels = [ALL_MULTILABEL_COLUMNS[i] for i in indices]
    if not labels:
        raise ValueError("No hay categorías con soporte tanto en entrenamiento como en validación")
    train_y, val_y = train_y[:, indices], val_y[:, indices]
    experiments = []
    fitted = []
    for algorithm, variants in GRID.items():
        for parameters in variants:
            model = build_multilabel_classifier(algorithm, seed, **parameters)
            model.fit(train.code_snippet, train_y)
            start = perf_counter()
            scores = multilabel_scores(model, val.code_snippet)
            elapsed = perf_counter() - start
            thresholds = [threshold_for(val_y[:, i], scores[:, i], gate) for i in range(len(labels))]
            pred = (scores >= thresholds) & gate[:, None]
            entry = dict(algorithm=algorithm, parameters=parameters,
                         thresholds=dict(zip(labels, thresholds)),
                         inference_ms=round(elapsed * 1000, 3),
                         **multilabel_metrics(val_y, pred, list(range(len(labels)))))
            experiments.append(entry)
            fitted.append(model)
    index = max(range(len(experiments)), key=lambda i: (
        experiments[i]["macro_f1_with_positive_support"], experiments[i]["micro_f1"],
        -experiments[i]["hamming_loss"],
    ))
    return labels, fitted[index], experiments[index], experiments


def assess(test, binary, multi, trained_labels, binary_threshold, label_thresholds):
    scores = binary_scores(binary, test.code_snippet)
    approved = scores >= binary_threshold
    binary_result = binary_metrics(test.is_vulnerable, approved, scores)
    raw = multilabel_scores(multi, test.code_snippet)
    truth = prepare_multilabel_targets(test)
    predictions = np.zeros_like(truth, dtype=bool)
    model_only = np.zeros_like(truth, dtype=bool)
    for i, label in enumerate(trained_labels):
        column = ALL_MULTILABEL_COLUMNS.index(label)
        model_only[:, column] = raw[:, i] >= label_thresholds[label]
        predictions[:, column] = model_only[:, column] & approved
    active = [i for i, count in enumerate(truth.sum(axis=0)) if count > 0]
    categories = {}
    for i, label in enumerate(ALL_MULTILABEL_COLUMNS):
        actual, predicted = truth[:, i], predictions[:, i]
        support = int(actual.sum())
        categories[label] = {
            "support": support, "predicted": int(predicted.sum()), "trained": label in trained_labels,
            "precision": precision_score(actual, predicted, zero_division=0) if support else None,
            "recall": recall_score(actual, predicted, zero_division=0) if support else None,
            "f1_score": f1_score(actual, predicted, zero_division=0) if support else None,
            "confusion_matrix": confusion_matrix(actual, predicted, labels=[0, 1]).tolist(),
        }
    decisions = []
    for i, row in enumerate(test.itertuples(index=False)):
        decisions.append({
            "id": row.id, "language": row.language, "framework": row.framework, "group": row.similarity_group,
            "source": row.source,
            "actual": int(row.is_vulnerable), "predicted": int(approved[i]), "score": float(scores[i]),
            "actual_labels": [ALL_MULTILABEL_COLUMNS[k] for k in np.flatnonzero(truth[i])],
            "predicted_labels": [ALL_MULTILABEL_COLUMNS[k] for k in np.flatnonzero(predictions[i])],
        })
    by_language = {}
    for language in sorted(set(test.language)):
        mask = test.language.eq(language).to_numpy()
        by_language[language] = binary_metrics(test.is_vulnerable[mask], approved[mask], scores[mask])
    extractor = SecuritySyntacticFeatureExtractor()
    syntax = extractor.transform(test.code_snippet)
    static_only = [extractor.has_risk_signal(snippet) for snippet in test.code_snippet]
    negative = test.is_vulnerable.eq(0).to_numpy()
    error_features = {}
    for key, mask in (("false_positive", negative & approved), ("true_negative", negative & ~approved)):
        if mask.any():
            error_features[key] = {
                "count": int(mask.sum()),
                "mean": dict(zip(extractor.get_feature_names_out(), syntax[mask].mean(axis=0).astype(float).tolist())),
            }
    return {
        "binary_test_metrics": binary_result,
        "multilabel_test_metrics": multilabel_metrics(truth, predictions, active),
        "multilabel_ungated_metrics": multilabel_metrics(truth, model_only, active),
        "category_metrics": categories,
        "by_language": by_language,
        "decisions": decisions,
        "negative_feature_profiles": error_features,
        "ablation": {"static_only": binary_metrics(test.is_vulnerable, static_only),
                     "supervised_binary": binary_result, "integrated_binary": binary_result},
    }


def load_partition(name, sample, earlier=(), *, data_dir=DATA):
    path = data_dir / f"{name}.csv"
    if sha256(path) != sample["partitions"][name]["sha256"]:
        raise ValueError(f"Partición {name} no coincide con sample_audit.json")
    frame = pd.read_csv(path, keep_default_na=False)
    for previous in earlier:
        for field in PARTITION_KEYS:
            if partition_values(frame, field) & partition_values(previous, field):
                raise ValueError(f"Particiones contaminadas en {field}")
    return frame


def grouped_cv(model, train, threshold, seed, *, use_group_weights=False):
    by_class = train.groupby("is_vulnerable").similarity_group.nunique()
    if len(by_class) != 2 or by_class.min() < 3:
        return []
    folds = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=seed)
    result = []
    for left, right in folds.split(train, train.is_vulnerable, train.similarity_group):
        fit, evaluation = train.iloc[left], train.iloc[right]
        if fit.is_vulnerable.nunique() < 2:
            continue
        trained = clone(model).fit(fit.code_snippet, fit.is_vulnerable, **training_weights(fit, use_group_weights))
        scores = binary_scores(trained, evaluation.code_snippet)
        result.append(binary_metrics(evaluation.is_vulnerable, scores >= threshold, scores))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA)
    parser.add_argument("--model-dir", type=Path, default=MODEL_DIR)
    parser.add_argument("--reference-binary", type=Path, help="Artefacto publicado de 2.0.0 para contraste al final.")
    args = parser.parse_args()
    sample = json.loads((args.data_dir / "sample_audit.json").read_text(encoding="utf-8"))
    if sha256(args.data_dir / "dataset_vulnminer.csv") != sample["dataset_sha256"]:
        raise ValueError("El corpus completo no coincide con sample_audit.json")
    seed = sample["seed"]
    train = load_partition("train", sample, data_dir=args.data_dir)
    validation = load_partition("val", sample, (train,), data_dir=args.data_dir)
    binary, best_bin, binary_results = select_binary(train, validation, seed)
    gate = binary_scores(binary, validation.code_snippet) >= best_bin["threshold"]
    labels, multi, best_multi, multi_results = select_multilabel(train, validation, gate, seed)
    cv_result = grouped_cv(binary, train, best_bin["threshold"], seed,
                           use_group_weights=best_bin["group_weighted"])

    # Las decisiones anteriores quedan fijas antes de abrir prueba.
    test = load_partition("test", sample, (train, validation), data_dir=args.data_dir)
    assessment = assess(test, binary, multi, labels, best_bin["threshold"], best_multi["thresholds"])
    assessment["ablation"]["dummy_most_frequent"] = dummy_metrics(train, test)
    if args.reference_binary:
        historical = json.loads((ROOT / "data/metadata/assessment_v2_0_0.json").read_text(encoding="utf-8"))
        contents = args.reference_binary.read_bytes()
        if hashlib.sha256(contents).hexdigest() != historical["artifact_sha256"]["binary_classifier.joblib"]:
            raise ValueError("El binario de referencia no coincide con el publicado en 2.0.0")
        reference = joblib.load(io.BytesIO(contents))
        reference_scores = binary_scores(reference, test.code_snippet)
        reference_cutoff = historical["selected_binary"]["threshold"]
        assessment["reference_2_0_0_on_new_test"] = {
            "threshold": reference_cutoff,
            **binary_metrics(test.is_vulnerable, reference_scores >= reference_cutoff, reference_scores),
        }
    supports = {
        name: dict(zip(ALL_MULTILABEL_COLUMNS, prepare_multilabel_targets(frame).sum(axis=0).tolist()))
        for name, frame in {"train": train, "val": validation, "test": test}.items()
    }
    versions = {pkg: version(pkg) for pkg in ("scikit-learn", "numpy", "scipy", "joblib", "pandas")}
    args.model_dir.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name, estimator in (("binary_classifier.joblib", binary), ("multilabel_classifier.joblib", multi)):
        out = args.model_dir / name
        tmp = out.with_suffix(".tmp")
        joblib.dump(estimator, tmp, compress=3)
        tmp.replace(out)
        hashes[name] = sha256(out)
    metadata = {
        "version": sample["dataset_version"],
        "dataset_version": sample["dataset_version"], "dataset_sha256": sample["dataset_sha256"],
        "data_directory": Path(args.data_dir).resolve().relative_to(ROOT).as_posix()
        if Path(args.data_dir).resolve().is_relative_to(ROOT) else None,
        "partition_sha256": {name: split["sha256"] for name, split in sample["partitions"].items()},
        "seed": seed, "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(), "dependencies": versions, "artifact_sha256": hashes,
        "best_binary_model": best_bin["algorithm"], "best_multilabel_model": best_multi["algorithm"],
        "threshold_candidates": THRESHOLDS, "labels": labels,
        "binary_threshold": best_bin["threshold"], "label_thresholds": best_multi["thresholds"],
        "selected_binary": best_bin, "selected_multilabel": best_multi,
        "binary_score_type": "sigmoid_margin" if best_bin["algorithm"] == "svm" else "probability_uncalibrated",
        "validation": {"binary": binary_results, "multilabel": multi_results, "grouped_cv_binary": cv_result},
        "feature_order": {"binary": feature_order(binary), "multilabel": feature_order(multi)},
        "label_support": supports, **assessment,
    }
    target = args.model_dir / "model_metadata.json"
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(metadata, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(target)
    matrix = binary.named_steps["features"].transform(train.code_snippet)
    sparse.save_npz(args.data_dir / "train_features.npz", sparse.csr_matrix(matrix))
    print(f"Binario: {best_bin['algorithm']} | Multietiqueta: {best_multi['algorithm']}")
    print(json.dumps(assessment["binary_test_metrics"], ensure_ascii=False))


if __name__ == "__main__":
    main()
