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

    def predict_units(self, units: List[CodeFindingUnit], confidence_threshold: float = 0.50) -> List[CodeFindingUnit]:
        """
        Ejecuta la inferencia jerárquica sobre una lista de unidades de código extraídas.
        Retorna únicamente aquellas unidades clasificadas como vulnerables / sospechosas.
        """
        if not units:
            return []

        snippets = [u.snippet for u in units]

        # 1. Inferencia Binaria (Nivel 1)
        # Obtenemos las probabilidades de la clase positiva (vulnerable)
        try:
            probas = self.binary_model.predict_proba(snippets)[:, 1]
        except Exception:
            preds = self.binary_model.predict(snippets)
            probas = np.array([0.85 if p == 1 else 0.15 for p in preds])

        # 2. Inferencia Multietiqueta (Nivel 2)
        try:
            multi_preds = self.multilabel_model.predict(snippets)
        except Exception:
            multi_preds = np.zeros((len(snippets), len(ALL_MULTILABEL_COLUMNS)), dtype=int)

        findings: List[CodeFindingUnit] = []

        for idx, (unit, prob) in enumerate(zip(units, probas)):
            unit.confidence = float(prob)
            
            # Considerar sospechoso si la probabilidad supera el umbral o si el analizador detectó evidencia explícita de configuración
            is_suspicious = (prob >= confidence_threshold) or (unit.file_type == "configuration" and unit.cwe_hint is not None)

            if is_suspicious:
                unit.is_vulnerable_pred = 1

                # Determinar etiquetas multietiqueta predichas
                active_indices = np.where(multi_preds[idx] == 1)[0]
                pred_labels = [ALL_MULTILABEL_COLUMNS[i] for i in active_indices]

                # Asignar OWASP Web y OWASP API
                web_matches = [lbl for lbl in pred_labels if lbl in OWASP_WEB_LABELS]
                api_matches = [lbl for lbl in pred_labels if lbl in OWASP_API_LABELS]

                unit.owasp_web = web_matches[0] if web_matches else None
                unit.owasp_api = api_matches[0] if api_matches else None

                # Si el modelo multietiqueta no activó ninguna pero el binario detectó alta sospecha, usar cwe_hint o heurística
                if not unit.owasp_web and not unit.owasp_api and unit.cwe_hint:
                    w, a = self.cwe_mapper.map_cwe_to_standards(unit.cwe_hint)
                    unit.owasp_web = w
                    unit.owasp_api = a
                    unit.cwe_id = unit.cwe_hint

                # Si aún no tiene CWE, inferir la más representativa
                if not unit.cwe_id:
                    primary_code = unit.owasp_api or unit.owasp_web or "A05:2025"
                    unit.cwe_id = self.cwe_mapper.infer_cwe_from_owasp(primary_code)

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
