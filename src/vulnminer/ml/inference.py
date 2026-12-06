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
API3 = "API3:2023"
API7 = "API7:2023"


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
    def __init__(self, *, preserve_auth_context=True):
        self.metadata, self.binary_model, self.multilabel_model = load_models()
        self.preserve_auth_context = preserve_auth_context
        self.extractor = SecuritySyntacticFeatureExtractor()
        self.catalog = OwaspCatalog()
        self.cwe_mapper = CweMapper()

    def binary_scores(self, snippets):
        return binary_scores(self.binary_model, snippets)

    def multilabel_scores(self, snippets):
        return multilabel_scores(self.multilabel_model, snippets)

    def has_api_context(self, unit, label=None):
        return (
            unit.api_context
            or (label in {None, "API2:2023"} and self.preserve_auth_context and bool(unit.authentication_route_lines))
            or (label in {None, API7} and unit.next_middleware_context)
        )

    def predict_units(self, units, standards=("owasp2025", "api2023"), *, strategy="gated", api3_threshold=None):
        if strategy not in {"gated", "parallel", "controlled"}:
            raise ValueError(f"Estrategia experimental desconocida: {strategy}")
        if strategy == "controlled" and (api3_threshold is None or not 0 <= api3_threshold <= 1):
            raise ValueError("La recuperación controlada requiere un umbral API3 entre 0 y 1")
        if not units:
            return []
        snippets = [unit.snippet for unit in units]
        scores = self.binary_scores(snippets)
        approved = scores >= self.metadata["binary_threshold"]
        evaluated = np.flatnonzero(approved) if strategy == "gated" else np.arange(len(units))
        if not evaluated.size:
            return []
        candidates = [snippets[index] for index in evaluated]
        category_scores = self.multilabel_scores(candidates)
        results = []
        for index, row in zip(evaluated, category_scores):
            unit = units[index]
            labels = {
                label: float(score)
                for label, score in zip(self.metadata["labels"], row)
                if score >= self.metadata["label_thresholds"][label]
                and ("api2023" if label.startswith("API") else "owasp2025") in standards
                and (not label.startswith("API") or self.has_api_context(unit, label))
            }
            if not approved[index] and strategy == "controlled":
                labels = {API3: labels[API3]} if (unit.file_type == "source_code"
                                                  and labels.get(API3, -1) >= api3_threshold) else {}
            if not approved[index] and not labels:
                continue
            unit.confidence = float(scores[index])
            unit.confidence_type = self.metadata["binary_score_type"]
            unit.category_scores = {
                label: round(float(score), 4)
                for label, score in labels.items()
            }
            if self.preserve_auth_context and unit.authentication_route_lines:
                lines = ", ".join(map(str, unit.authentication_route_lines))
                unit.evidence += f" | Vinculación JWT con ruta HTTP en línea(s) {lines}"
            if API7 in labels and unit.next_middleware_context:
                unit.evidence += " | Función exportada de middleware HTTP de Next.js"
            self._describe(unit, binary_approved=bool(approved[index]))
            results.append(unit)
        return results

    def _describe(self, unit, *, binary_approved=True):
        ordered = sorted(unit.category_scores, key=unit.category_scores.get, reverse=True)
        unit.owasp_web_categories = [label for label in ordered if not label.startswith("API")]
        unit.owasp_api_categories = [label for label in ordered if label.startswith("API")]
        unit.owasp_web = next(iter(unit.owasp_web_categories), None)
        unit.owasp_api = next(iter(unit.owasp_api_categories), None)
        unit.is_vulnerable_pred = int(binary_approved)

        # Una pista concreta puede corroborar o contradecir la clasificación.
        hint = unit.cwe_hint
        syntax = self.extractor.transform([unit.snippet])[0]
        if not hint and syntax[0]:
            hint = "CWE-89"
        mapped_web, mapped_api = self.cwe_mapper.categories_for(hint, api_context=self.has_api_context(unit))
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
            cwe_id=unit.cwe_id, has_strong_evidence=bool(unit.cwe_id) and binary_approved,
        )
        unit.severity = severity
        unit.severity_justification = justification
        unit.recommendation = recommendation
        unit.verification_status = status if binary_approved else "Pendiente de revisión"
        if not binary_approved:
            unit.evidence += " | La categoría fue predicha y el clasificador binario no superó su umbral."
