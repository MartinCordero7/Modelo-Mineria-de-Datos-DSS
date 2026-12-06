"""
Definición de Pipelines reproducibles de Scikit-Learn para VULNMINER.
Integra FeatureUnion léxico y sintáctico con estimadores supervisados jerárquicos.
"""

from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.multioutput import MultiOutputClassifier

from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor

# Categorías OWASP activas en el modelo multietiqueta
OWASP_WEB_LABELS = [
    "A01:2025",
    "A02:2025",
    "A04:2025",
    "A05:2025",
    "A07:2025",
    "A08:2025",
    "A10:2025"
]

OWASP_API_LABELS = [
    "API1:2023",
    "API2:2023",
    "API3:2023",
    "API5:2023",
    "API7:2023",
    "API8:2023"
]

ALL_MULTILABEL_COLUMNS = OWASP_WEB_LABELS + OWASP_API_LABELS

def prepare_multilabel_targets(df):
    """
    Construye la matriz binaria multietiqueta (N, K) para cada categoría OWASP activa.
    """
    import numpy as np
    matrix = np.zeros((len(df), len(ALL_MULTILABEL_COLUMNS)), dtype=int)
    for i, col in enumerate(ALL_MULTILABEL_COLUMNS):
        if col in OWASP_WEB_LABELS:
            matrix[:, i] = (df["owasp_web"] == col).astype(int)
        elif col in OWASP_API_LABELS:
            matrix[:, i] = (df["owasp_api"] == col).astype(int)
    return matrix

def build_feature_union_pipeline():
    """
    Construye la unión de características:
    - Rama Léxica: Normalizador de código + TF-IDF n-gramas (1, 2)
    - Rama Sintáctica/Estructural: Extractor numérico de seguridad + StandardScaler
    """
    tfidf_branch = Pipeline([
        ("normalizer", CodeNormalizer()),
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=400,
            token_pattern=r'(?u)\b\w+\b|==|\+=|/|:|\*|\$|`',
            sublinear_tf=True
        ))
    ])

    syntactic_branch = Pipeline([
        ("extractor", SecuritySyntacticFeatureExtractor()),
        ("scaler", StandardScaler(with_mean=False))
    ])

    features = FeatureUnion([
        ("tfidf_features", tfidf_branch),
        ("syntactic_features", syntactic_branch)
    ])

    return features

def build_binary_classifier(model_type="random_forest", random_state=42):
    """
    Construye el clasificador de Nivel 1 (Binario: Vulnerable vs Seguro)
    """
    features = build_feature_union_pipeline()

    if model_type == "logistic_regression":
        clf = LogisticRegression(
            C=1.5,
            class_weight="balanced",
            max_iter=1000,
            random_state=random_state
        )
    elif model_type == "random_forest":
        clf = RandomForestClassifier(
            n_estimators=150,
            max_depth=16,
            class_weight="balanced_subsample",
            random_state=random_state,
            n_jobs=1
        )
    elif model_type == "svm":
        from sklearn.svm import LinearSVC
        from sklearn.calibration import CalibratedClassifierCV
        base_svc = LinearSVC(C=1.0, class_weight="balanced", max_iter=2000, tol=1e-3, random_state=random_state)
        clf = CalibratedClassifierCV(base_svc)
    else:
        raise ValueError(f"Tipo de modelo no soportado: {model_type}")

    return Pipeline([
        ("features", features),
        ("classifier", clf)
    ])

def build_multilabel_classifier(model_type="random_forest", random_state=42):
    """
    Construye el clasificador de Nivel 2 (Multietiqueta: OWASP Top 10:2025 & API 2023)
    """
    features = build_feature_union_pipeline()

    if model_type == "logistic_regression":
        base_estimator = LogisticRegression(
            C=2.0,
            class_weight="balanced",
            max_iter=1000,
            random_state=random_state
        )
    elif model_type == "random_forest":
        base_estimator = RandomForestClassifier(
            n_estimators=150,
            max_depth=16,
            class_weight="balanced_subsample",
            random_state=random_state,
            n_jobs=1
        )
    elif model_type == "svm":
        from sklearn.svm import LinearSVC
        base_estimator = LinearSVC(C=1.0, class_weight="balanced", max_iter=2000, tol=1e-3, random_state=random_state)
    else:
        raise ValueError(f"Tipo de modelo no soportado: {model_type}")

    multilabel_clf = MultiOutputClassifier(base_estimator, n_jobs=1)

    return Pipeline([
        ("features", features),
        ("classifier", multilabel_clf)
    ])
