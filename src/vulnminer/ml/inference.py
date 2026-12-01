"""
Motor de inferencia para la herramienta CLI de VULNMINER.
Carga los modelos y pipelines previamente serializados para clasificar nuevos fragmentos de código sin reentrenar.
"""

import os
import joblib
import numpy as np
from typing import List

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, OWASP_WEB_LABELS, OWASP_API_LABELS
from vulnminer.classification.cwe_mapper import CweMapper
from vulnminer.classification.severity import calculate_severity_and_status

DEFAULT_MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "models")

class InferenceEngine:
    def __init__(self, models_dir: str = None):
        self.models_dir = os.path.abspath(models_dir or DEFAULT_MODELS_DIR)
        self.bin_model_path = os.path.join(self.models_dir, "binary_classifier.joblib")
        self.multi_model_path = os.path.join(self.models_dir, "multilabel_classifier.joblib")

        if not os.path.exists(self.bin_model_path) or not os.path.exists(self.multi_model_path):
            raise FileNotFoundError(
                f"No se encontraron los modelos serializados en '{self.models_dir}'. "
                "Asegúrese de ejecutar el entrenamiento previamente (training/train_models.py)."
            )

        # Carga inmutable de artefactos serializados
        self.binary_model = joblib.load(self.bin_model_path)
        self.multilabel_model = joblib.load(self.multi_model_path)
        self.cwe_mapper = CweMapper()

    # Umbrales del Nivel 2: una etiqueta se activa con p >= 0.50; si ninguna lo hace, se
    # admite la etiqueta más probable de cada estándar sólo si p >= MIN_LABEL_PROBA.
    LABEL_THRESHOLD = 0.50
    MIN_LABEL_PROBA = 0.30

    def _multilabel_probabilities(self, snippets: List[str]) -> np.ndarray:
        """Devuelve una matriz (N, K) con la probabilidad de cada etiqueta OWASP."""
        clf = self.multilabel_model
        if hasattr(clf, "predict_proba"):
            per_label = clf.predict_proba(snippets)
            cols = []
            for p in per_label:
                # p: (N, n_clases). Si la etiqueta sólo vio una clase en entrenamiento, su probabilidad positiva es 0
                cols.append(p[:, 1] if p.shape[1] > 1 else np.zeros(p.shape[0]))
            return np.column_stack(cols)
        return clf.predict(snippets).astype(float)

    def _select_labels(self, probs: np.ndarray):
        web_best, api_best = (None, 0.0), (None, 0.0)
        web_active, api_active = [], []
        for i, p in enumerate(probs):
            label = ALL_MULTILABEL_COLUMNS[i]
            if label in OWASP_WEB_LABELS:
                if p >= self.LABEL_THRESHOLD:
                    web_active.append((label, p))
                if p > web_best[1]:
                    web_best = (label, p)
            elif label in OWASP_API_LABELS:
                if p >= self.LABEL_THRESHOLD:
                    api_active.append((label, p))
                if p > api_best[1]:
                    api_best = (label, p)
        web = max(web_active, key=lambda x: x[1])[0] if web_active else (web_best[0] if web_best[1] >= self.MIN_LABEL_PROBA else None)
        api = max(api_active, key=lambda x: x[1])[0] if api_active else (api_best[0] if api_best[1] >= self.MIN_LABEL_PROBA else None)
        return web, api

    def predict_units(self, units: List[CodeFindingUnit], confidence_threshold: float = 0.50) -> List[CodeFindingUnit]:
        """
        Ejecuta la inferencia jerárquica sobre una lista de unidades de código extraídas.
        Retorna únicamente aquellas unidades clasificadas como vulnerables / sospechosas.
        """
        if not units:
            return []

        snippets = [u.snippet for u in units]

        # 1. Inferencia Binaria (Nivel 1)
        # Sin valores de respaldo: si el modelo serializado no puede ejecutarse (p. ej. por una
        # versión incompatible de scikit-learn) el escaneo debe fallar de forma visible, para
        # garantizar que todo hallazgo proviene del modelo entrenado y no de reglas fijas.
        probas = self.binary_model.predict_proba(snippets)[:, 1]

        # 2. Inferencia Multietiqueta (Nivel 2) con probabilidades por etiqueta
        multi_probas = self._multilabel_probabilities(snippets)

        findings: List[CodeFindingUnit] = []

        for idx, (unit, prob) in enumerate(zip(units, probas)):
            # Decisión jerárquica combinada: el fragmento es sospechoso si el Nivel 1 (binario) o
            # alguna etiqueta del Nivel 2 (multietiqueta) supera el umbral, o si un analizador de
            # configuración aportó evidencia técnica explícita (CWE). La confianza reportada es la
            # mayor probabilidad emitida por los modelos, nunca un valor fijo.
            label_max = float(multi_probas[idx].max()) if multi_probas.shape[1] else 0.0
            unit.confidence = max(float(prob), label_max)

            is_suspicious = (
                prob >= confidence_threshold
                or label_max >= self.LABEL_THRESHOLD
                or (unit.file_type == "configuration" and unit.cwe_hint is not None)
            )

            if is_suspicious:
                unit.is_vulnerable_pred = 1

                # Determinar etiquetas multietiqueta a partir de las probabilidades del Nivel 2
                web_label, api_label = self._select_labels(multi_probas[idx])
                unit.owasp_web = web_label
                unit.owasp_api = api_label

                # Sin categoría del modelo pero con CWE aportada por el analizador: se usa la tabla
                # documentada de correspondencias CWE–OWASP (mappings/), como indica el enunciado.
                if not unit.owasp_web and not unit.owasp_api and unit.cwe_hint:
                    unit.owasp_web, unit.owasp_api = self.cwe_mapper.map_cwe_to_standards(unit.cwe_hint)

                # CWE: evidencia del analizador si existe; si no, la CWE representativa de la
                # categoría predicha. Sin categoría no se inventa una CWE (evita asignaciones arbitrarias).
                if unit.cwe_hint:
                    unit.cwe_id = unit.cwe_hint
                elif unit.owasp_api or unit.owasp_web:
                    unit.cwe_id = self.cwe_mapper.infer_cwe_from_owasp(unit.owasp_api or unit.owasp_web)

                # Si el Nivel 2 no aporta evidencia suficiente, el hallazgo queda pendiente de revisión
                if not unit.owasp_web and not unit.owasp_api:
                    unit.problem_description = "Patrón sospechoso sin evidencia suficiente para asignar una categoría OWASP"
                    unit.severity = "Por determinar"
                    unit.severity_justification = (
                        "El modelo binario marcó el fragmento como sospechoso, pero ninguna categoría OWASP "
                        f"superó el umbral mínimo de confianza ({self.MIN_LABEL_PROBA:.2f}); no se asigna severidad sin categoría."
                    )
                    unit.recommendation = "Revisión manual del fragmento siguiendo las guías OWASP ASVS antes de clasificarlo."
                    unit.verification_status = "Pendiente de revisión"
                    findings.append(unit)
                    continue

                # Asignar descripción clara del problema potencial
                descriptions = {
                    "A01:2025": "Pérdida de control de acceso / Manipulación no autorizada de recursos",
                    "A02:2025": "Configuración de seguridad incorrecta en servicio o contenedor",
                    "A04:2025": "Fallas criptográficas / Uso de algoritmos o claves débiles",
                    "A05:2025": "Inyección de código / SQL dinámico sin sanitizar",
                    "A07:2025": "Fallas de autenticación / Secretos hardcodeados en código",
                    "A08:2025": "Fallas de integridad / Deserialización insegura de objetos",
                    "A10:2025": "Manejo inadecuado de excepciones / Divulgación de trazas técnicas",
                    "API1:2023": "Autorización insuficiente a nivel de objeto (BOLA)",
                    "API2:2023": "Autenticación rota en endpoint de microservicio",
                    "API3:2023": "Asignación masiva / Exposición indebida de propiedades de objeto",
                    "API5:2023": "Autorización rota a nivel de función (BFLA)",
                    "API7:2023": "Falsificación de solicitudes del lado del servidor (SSRF)",
                    "API8:2023": "Configuración de seguridad incorrecta en API"
                }
                primary_key = unit.owasp_api or unit.owasp_web or ""
                unit.problem_description = descriptions.get(primary_key, "Patrón de vulnerabilidad potencial detectado")

                # Calcular severidad independiente, estado y recomendaciones
                sev, just, rec, stat = calculate_severity_and_status(
                    confidence=unit.confidence,
                    owasp_web=unit.owasp_web,
                    owasp_api=unit.owasp_api,
                    cwe_id=unit.cwe_id,
                    has_strong_evidence=bool(unit.evidence)
                )

                unit.severity = sev
                unit.severity_justification = just
                unit.recommendation = rec
                unit.verification_status = stat

                findings.append(unit)

        return findings
