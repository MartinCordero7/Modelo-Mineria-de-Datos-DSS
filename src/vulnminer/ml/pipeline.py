"""Transformaciones y estimadores compartidos entre entrenamiento e inferencia."""

import numpy as np
from scipy.special import expit
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.multioutput import MultiOutputClassifier
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor

OWASP_WEB_LABELS = [f"A{i:02d}:2025" for i in range(1, 11)]
OWASP_API_LABELS = [f"API{i}:2023" for i in range(1, 11)]
ALL_MULTILABEL_COLUMNS = OWASP_WEB_LABELS + OWASP_API_LABELS


def prepare_multilabel_targets(df, labels=ALL_MULTILABEL_COLUMNS):
    tags = [
        set(str(web).split("|")) | set(str(api).split("|"))
        for web, api in zip(df["owasp_web"], df["owasp_api"])
    ]
    return np.asarray([[label in {tag.strip() for tag in row} for label in labels]
                       for row in tags], dtype=int).reshape(len(df), len(labels))


def build_feature_union_pipeline():
    lexical = Pipeline([
        ("normalizer", CodeNormalizer()),
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2), max_features=400,
            token_pattern=r"(?u)\b\w+\b|==|\+=|/|:|\*|\$|\x60",
            sublinear_tf=True,
        )),
    ])
    syntactic = Pipeline([
        ("extractor", SecuritySyntacticFeatureExtractor()),
        ("scaler", StandardScaler(with_mean=False)),
    ])
    return FeatureUnion([("tfidf_features", lexical), ("syntactic_features", syntactic)])


def _estimator(model_type, random_state, parameters):
    options = dict(parameters)
    if model_type == "logistic_regression":
        options.setdefault("class_weight", "balanced")
        return LogisticRegression(max_iter=2000, random_state=random_state, **options)
    if model_type == "random_forest":
        options.setdefault("class_weight", "balanced_subsample")
        return RandomForestClassifier(n_estimators=100, random_state=random_state, n_jobs=1, **options)
    if model_type == "svm":
        options.setdefault("class_weight", "balanced")
        return LinearSVC(random_state=random_state, max_iter=5000, **options)
    raise ValueError(f"Tipo de modelo no soportado: {model_type}")


def build_binary_classifier(model_type="random_forest", random_state=42, **parameters):
    return Pipeline([
        ("features", build_feature_union_pipeline()),
        ("classifier", _estimator(model_type, random_state, parameters)),
    ])


def build_multilabel_classifier(model_type="random_forest", random_state=42, **parameters):
    return Pipeline([
        ("features", build_feature_union_pipeline()),
        ("classifier", MultiOutputClassifier(_estimator(model_type, random_state, parameters))),
    ])


def _positive_scores(estimator, matrix):
    if hasattr(estimator, "predict_proba"):
        return estimator.predict_proba(matrix)[:, list(estimator.classes_).index(1)]
    # Transformación monótona del margen SVM. No implica calibración probabilística.
    return expit(estimator.decision_function(matrix))


def binary_scores(model, snippets):
    matrix = model.named_steps["features"].transform(snippets)
    return _positive_scores(model.named_steps["classifier"], matrix)


def multilabel_scores(model, snippets):
    matrix = model.named_steps["features"].transform(snippets)
    classifier = model.named_steps["classifier"]
    return np.column_stack([_positive_scores(estimator, matrix) for estimator in classifier.estimators_])


def feature_order(model):
    branches = dict(model.named_steps["features"].transformer_list)
    lexical = branches["tfidf_features"].named_steps["tfidf"].get_feature_names_out()
    syntax = branches["syntactic_features"].named_steps["extractor"].get_feature_names_out()
    return [f"tfidf:{term}" for term in lexical] + syntax.tolist()
