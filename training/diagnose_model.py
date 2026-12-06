"""Mide separación y calidad de etiquetas sin abrir pruebas reservadas."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

from training.train_models import binary_metrics, load_partition
from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor
from vulnminer.ml.inference import load_models
from vulnminer.ml.pipeline import (
    ALL_MULTILABEL_COLUMNS, binary_scores, feature_order, multilabel_scores, prepare_multilabel_targets,
)

LOCAL = Path("data/local/v2_0_1")
OUTPUT = Path("data/metadata/model_diagnosis_v2_0_2.json")
API_FOCUS = ("API1:2023", "API2:2023", "API3:2023", "API8:2023")
REVIEW = Path("data/metadata/model_label_review_v2_0_2.json")


def save_json(path, result):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def load_development(path=LOCAL):
    audit = json.loads((path / "sample_audit.json").read_text(encoding="utf-8"))
    train = load_partition("train", audit, data_dir=path)
    validation = load_partition("val", audit, (train,), data_dir=path)
    return train, validation, audit


def operating_point(truth, scores):
    # Los escalones de la curva ROC preservan empates sin depender de una grilla fija.
    fpr, tpr, thresholds = roc_curve(truth, scores, drop_intermediate=False)
    admissible = (tpr >= 0.20) & (1 - fpr >= 0.20) & np.isfinite(thresholds)
    if not admissible.any():
        return None
    index = max(np.flatnonzero(admissible), key=lambda i: (
        tpr[i] - fpr[i], min(tpr[i], 1 - fpr[i]), -abs(thresholds[i] - 0.5),
    ))
    # Congela el centro del intervalo de puntuaciones con la misma predicción.
    lower = scores[scores < thresholds[index]].max()
    return float((lower + thresholds[index]) / 2)


def paired_order(rows, scores):
    pairs = rows.assign(score=np.asarray(scores)).loc[rows.pair_id.ne("")]
    pairs = pairs.groupby(["pair_id", "is_vulnerable"]).score.mean().unstack()
    if not {0, 1} <= set(pairs.columns):
        return dict(pairs=0, wins=0, ties=0, losses=0)
    delta = (pairs[1] - pairs[0]).dropna()
    ties = np.isclose(delta, 0, atol=1e-12, rtol=0)
    return dict(pairs=len(delta), wins=int(((delta > 0) & ~ties).sum()), ties=int(ties.sum()),
                losses=int(((delta < 0) & ~ties).sum()))


def api_reference(rows, label, omitted=()):
    allowed = ~rows.id.isin(omitted)
    positives = rows.owasp_api.map(lambda tags: label in map(str.strip, tags.split("|"))) & allowed
    reviewed_pairs = set(rows.loc[positives & rows.review_ref.ne(""), "pair_id"]) - {""}
    controls = rows.example_type.eq("reviewed_control") & rows.vulnerability_type.eq(label)
    negatives = rows.is_vulnerable.eq(0) & rows.negative_scope.ne("") & allowed & (
        controls | rows.pair_id.isin(reviewed_pairs)
    )
    return np.where(positives, 1, np.where(negatives, 0, -1))


def annotate_api_development(train, review):
    result = train.copy()
    for evidence in review["development_api_annotations"]:
        mask = result.id.eq(evidence["id"]) & result.is_vulnerable.eq(1) & result.owasp_api.eq("")
        if mask.sum() != 1:
            raise ValueError(f"Anotación fuera del conjunto de desarrollo: {evidence['id']}")
        result.loc[mask, ["owasp_api", "review_ref"]] = (evidence["label"], evidence["reference"])
    return result


def quantiles(values):
    if not len(values):
        return []
    return np.quantile(values, [0.0, 0.25, 0.5, 0.75, 1.0]).tolist()


def score_summary(truth, scores):
    truth, scores = np.asarray(truth), np.asarray(scores)
    result = {str(n): {"n": int((truth == n).sum()), "quantiles": quantiles(scores[truth == n])}
              for n in (0, 1)}
    if len(np.unique(truth)) == 2:
        result.update(roc_auc=roc_auc_score(truth, scores), average_precision=average_precision_score(truth, scores))
    return result


def curves(truth, scores):
    fp, tp, _ = roc_curve(truth, scores)
    precision, recall, _ = precision_recall_curve(truth, scores)
    return {"roc": [fp.tolist(), tp.tolist()], "precision_recall": [recall.tolist(), precision.tolist()]}


def distribution(rows):
    syntax = rows.code_snippet.str.len()
    tags = prepare_multilabel_targets(rows)
    return {
        "rows": len(rows), "groups": int(rows.similarity_group.nunique()),
        "largest_groups": {str(k): int(v) for k, v in rows.similarity_group.value_counts().head(5).items()},
        "characters": {str(n): quantiles(syntax[rows.is_vulnerable.eq(n)]) for n in (0, 1)},
        "normalized_conflicts": int((rows.assign(lexical=CodeNormalizer().transform(rows.code_snippet))
                                     .groupby("lexical").is_vulnerable.nunique() > 1).sum()),
        "labels": dict(zip(ALL_MULTILABEL_COLUMNS, tags.sum(axis=0).tolist())),
        **{key: pd.crosstab(rows[key], rows.is_vulnerable).to_dict(orient="index")
           for key in ("source", "language", "framework", "example_type", "vulnerability_type")},
    }


def feature_shift(train, validation, model):
    extractor = SecuritySyntacticFeatureExtractor()
    fit = extractor.transform(train.code_snippet)
    held = extractor.transform(validation.code_snippet)
    return {
        "numeric_means": {
            str(name): {"training": float(fit[:, i].mean()), "validation": float(held[:, i].mean())}
            for i, name in enumerate(extractor.get_feature_names_out())
        },
        "length_only_validation": score_summary(validation.is_vulnerable, held[:, -2]),
        "largest_absolute_linear_coefficients": [
            {"feature": feature, "coefficient": float(value)}
            for feature, value in sorted(zip(feature_order(model), model.named_steps["classifier"].coef_[0]),
                                         key=lambda entry: abs(entry[1]), reverse=True)[:20]
        ],
    }


def api_stages(rows, scores, thresholds, binary_gate, *, omitted=(), labels=API_FOCUS, context=None):
    # Desconocido (-1) no cuenta como negativo de una categoría API.
    result = {}
    for label in labels:
        reference = api_reference(rows, label, omitted)
        if label not in scores:
            result[label] = {"supported": False, "positive": int((reference == 1).sum()),
                             "scoped_negative": int((reference == 0).sum())}
            continue
        score = scores[label]
        known = reference >= 0
        positive = reference == 1
        raw = score >= thresholds[label]
        stages = {"category_only": raw, "binary_only": binary_gate, "integrated": (raw & binary_gate)}
        if context is not None:
            stages["analyzer_context"] = raw & binary_gate & context
        result[label] = {
            "supported": True, "positive": int(positive.sum()), "scoped_negative": int((reference == 0).sum()),
            "positive_groups": int(rows.loc[positive, "similarity_group"].nunique()),
            "known_scores": score_summary(reference[known], score[known]),
            "vulnerable_reference_scores": score_summary(reference[positive], score[positive]),
            "threshold": thresholds[label],
            "positive_cases": [
                {"id": rows.iloc[i].id, "score": float(score[i]),
                 **{name: bool(pred[i]) for name, pred in stages.items()}}
                for i in np.flatnonzero(positive)
            ],
            **{name: binary_metrics(reference[known], pred[known], score[known])
               for name, pred in stages.items() if known.any()},
        }
    return result


def diagnose(train, validation):
    metadata, binary, multilabel = load_models()
    truth = validation.is_vulnerable
    scores = binary_scores(binary, validation.code_snippet)
    gate = scores >= metadata["binary_threshold"]
    category_scores = dict(zip(metadata["labels"], multilabel_scores(multilabel, validation.code_snippet).T))
    tags = prepare_multilabel_targets(validation)
    return {
        "active_version": metadata["version"], "dataset_sha256": metadata["dataset_sha256"],
        "active_artifact_sha256": metadata["artifact_sha256"],
        "distribution": {"train": distribution(train), "validation": distribution(validation)},
        "feature_shift": feature_shift(train, validation, binary),
        "active_validation": {
            "metrics": binary_metrics(truth, gate, scores), "scores": score_summary(truth, scores),
            "threshold": metadata["binary_threshold"], "paired": paired_order(validation, scores),
            "curves": curves(truth, scores),
            "threshold_metrics": {str(cut): binary_metrics(truth, scores >= cut, scores)
                                  for cut in np.linspace(0.2, 0.8, 13).round(2)},
            "by_language": {name: score_summary(truth.iloc[idx], scores[idx])
                            for name, idx in validation.groupby("language").indices.items()},
            "by_source": {name: score_summary(truth.iloc[idx], scores[idx])
                          for name, idx in validation.groupby("source").indices.items()},
            "reference_category_scores": {label: quantiles(scores[tags[:, i] == 1])
                                          for i, label in enumerate(ALL_MULTILABEL_COLUMNS)},
            "api_stages": api_stages(validation, category_scores, metadata["label_thresholds"], gate),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=LOCAL)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    train, validation, _ = load_development(args.data_dir)
    save_json(args.output, diagnose(train, validation))


if __name__ == "__main__":
    main()
