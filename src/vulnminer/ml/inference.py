"""Inferencia jerárquica a partir de los artefactos oficiales del paquete."""

import hashlib
import io
import json
from pathlib import Path

import joblib
import numpy as np
import sklearn

from vulnminer.classification.catalog import OwaspCatalog
from vulnminer.classification.cwe_mapper import CweMapper
from vulnminer.classification.severity import calculate_severity_and_status
from vulnminer.ml.feature_extractor import SecuritySyntacticFeatureExtractor
from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, binary_scores, multilabel_scores

RESOURCE_DIR = Path(__file__).resolve().parents[1] / "resources"
ARTIFACT_NAMES = ("binary_classifier.joblib", "multilabel_classifier.joblib")


def load_models():
    metadata = json.loads((RESOURCE_DIR / "model_metadata.json").read_text(encoding="utf-8"))
    if metadata["dependencies"]["scikit-learn"] != sklearn.__version__:
        raise ValueError(f"Modelo requiere scikit-learn {metadata['dependencies']['scikit-learn']}")
    labels = metadata["labels"]
    if len(labels) != len(set(labels)) or not set(labels) <= set(ALL_MULTILABEL_COLUMNS):
        raise ValueError("Etiquetas inválidas en el manifiesto del modelo")
    artifacts = []
    for name in ARTIFACT_NAMES:
        contents = (RESOURCE_DIR / name).read_bytes()
        if hashlib.sha256(contents).hexdigest() != metadata["artifact_sha256"][name]:
            raise ValueError(f"Integridad del artefacto inválida: {name}")
        artifacts.append(contents)
    binary, multilabel = (joblib.load(io.BytesIO(contents)) for contents in artifacts)
    if len(multilabel.named_steps["classifier"].estimators_) != len(labels):
        raise ValueError("El orden de etiquetas es incompatible con el modelo")
    return metadata, binary, multilabel


class InferenceEngine:
    def __init__(self):
        self.metadata, self.binary_model, self.multilabel_model = load_models()
        self.extractor = SecuritySyntacticFeatureExtractor()
        self.catalog = OwaspCatalog()
        self.cwe_mapper = CweMapper()

    def binary_scores(self, snippets):
        return binary_scores(self.binary_model, snippets)

    def predict_units(self, units, standards=("owasp2025", "api2023")):
        if not units:
            return []
        snippets = [unit.snippet for unit in units]
        scores = self.binary_scores(snippets)
        approved = np.flatnonzero(scores >= self.metadata["binary_threshold"])
        if not approved.size:
            return []
        candidates = [snippets[index] for index in approved]
        category_scores = multilabel_scores(self.multilabel_model, candidates)
        results = []
        for index, row in zip(approved, category_scores):
            unit = units[index]
            unit.confidence = float(scores[index])
            unit.confidence_type = self.metadata["binary_score_type"]
            unit.category_scores = {
                label: round(float(score), 4)
                for label, score in zip(self.metadata["labels"], row)
                if score >= self.metadata["label_thresholds"][label]
                and ("api2023" if label.startswith("API") else "owasp2025") in standards
                and (not label.startswith("API") or unit.api_context)
            }
            self._describe(unit)
            results.append(unit)
        return results

    def _describe(self, unit):
        ordered = sorted(unit.category_scores, key=unit.category_scores.get, reverse=True)
        unit.owasp_web_categories = [label for label in ordered if not label.startswith("API")]
        unit.owasp_api_categories = [label for label in ordered if label.startswith("API")]
        unit.owasp_web = next(iter(unit.owasp_web_categories), None)
        unit.owasp_api = next(iter(unit.owasp_api_categories), None)
        unit.is_vulnerable_pred = 1

        # Una pista concreta puede corroborar o contradecir la clasificación.
        hint = unit.cwe_hint
        syntax = self.extractor.transform([unit.snippet])[0]
        if not hint and syntax[0]:
            hint = "CWE-89"
        mapped_web, mapped_api = self.cwe_mapper.categories_for(hint, api_context=unit.api_context)
        if set(ordered).intersection(mapped_web + mapped_api):
            unit.cwe_id = hint
            if hint == "CWE-89":
                unit.evidence += " | Se observó construcción dinámica de una consulta."
        elif hint and unit.cwe_hint:
            unit.evidence += f" | Pista estática {hint} pendiente de corroborar."

        primary = unit.owasp_api or unit.owasp_web
        if primary:
            name = self.catalog.get_category_info(primary)["name"]
            unit.problem_description = f"Posible hallazgo asociado a {name}."
        else:
            unit.problem_description = "Posible hallazgo. La categoría queda pendiente de revisión."

        severity, justification, recommendation, status = calculate_severity_and_status(
            owasp_web=unit.owasp_web, owasp_api=unit.owasp_api,
            cwe_id=unit.cwe_id, has_strong_evidence=bool(unit.cwe_id),
        )
        unit.severity = severity
        unit.severity_justification = justification
        unit.recommendation = recommendation
        unit.verification_status = status
