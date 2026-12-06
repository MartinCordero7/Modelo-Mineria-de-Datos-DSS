"""
Motor de inferencia para la herramienta CLI de VULNMINER.
Combina enrutamiento hacia modelos especializados por lenguaje, probabilidades del Nivel 2
(multietiqueta) y validación de consenso con señales sintácticas para evitar falsos positivos
entre lenguajes y asignaciones arbitrarias de CWE-89.
"""

import os
import joblib
import numpy as np
from typing import Dict, List, Optional, Tuple

from vulnminer.analyzers.base import CodeFindingUnit
from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, OWASP_WEB_LABELS, OWASP_API_LABELS
from vulnminer.ml.feature_extractor import SecuritySyntacticFeatureExtractor
from vulnminer.classification.cwe_mapper import CweMapper
from vulnminer.classification.severity import calculate_severity_and_status

DEFAULT_MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "models")

LANGUAGE_TO_BUCKET = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
    "yaml": "config",
    "dockerfile": "config",
}

# Mapeo directo de señales sintácticas de riesgo (índices en SecuritySyntacticFeatureExtractor) -> CWE
SYNTACTIC_IDX_TO_CWE = {
    0: "CWE-89",   # dynamic_sql
    2: "CWE-639",  # bola_risk
    3: "CWE-78",   # cmd_injection
    4: "CWE-327",  # weak_crypto
    5: "CWE-798",  # hardcoded_secrets
    6: "CWE-209",  # error_disclosure
    8: "CWE-22",   # path_traversal
    9: "CWE-918",  # ssrf
    10: "CWE-502", # insecure_deserialization
    11: "CWE-915", # mass_assignment
    12: "CWE-16",  # misconfiguration
}

PROBLEM_DESCRIPTIONS = {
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


class InferenceEngine:
    # Umbrales del Nivel 2: una etiqueta se activa con p >= 0.50; si ninguna lo hace, se
    # admite la etiqueta más probable de cada estándar solo si p >= MIN_LABEL_PROBA.
    LABEL_THRESHOLD = 0.50
    MIN_LABEL_PROBA = 0.30

    def __init__(self, models_dir: str = None):
        self.models_dir = os.path.abspath(models_dir or DEFAULT_MODELS_DIR)
        self.bin_model_path = os.path.join(self.models_dir, "binary_classifier.joblib")
        self.multi_model_path = os.path.join(self.models_dir, "multilabel_classifier.joblib")

        if not os.path.exists(self.bin_model_path) or not os.path.exists(self.multi_model_path):
            raise FileNotFoundError(
                f"No se encontraron los modelos serializados en '{self.models_dir}'. "
                "Asegúrese de ejecutar el entrenamiento previamente (training/train_models.py)."
            )

        self.binary_model = joblib.load(self.bin_model_path)
        self.multilabel_model = joblib.load(self.multi_model_path)
        self.language_models: Dict[str, Tuple[object, object]] = self._load_language_models()
        self.syntactic_extractor = SecuritySyntacticFeatureExtractor()
        self.cwe_mapper = CweMapper()

    def _load_language_models(self) -> Dict[str, Tuple[object, object]]:
        """Carga modelos especializados por lenguaje si están disponibles."""
        loaded: Dict[str, Tuple[object, object]] = {}
        lang_dir = os.path.join(self.models_dir, "by_language")
        if not os.path.isdir(lang_dir):
            return loaded

        for bucket in ("python", "javascript", "typescript", "config"):
            b_path = os.path.join(lang_dir, f"{bucket}_binary.joblib")
            m_path = os.path.join(lang_dir, f"{bucket}_multilabel.joblib")
            if os.path.exists(b_path) and os.path.exists(m_path):
                loaded[bucket] = (joblib.load(b_path), joblib.load(m_path))
        return loaded

    def _select_models_for_unit(self, unit: CodeFindingUnit) -> Tuple[object, object]:
        bucket = LANGUAGE_TO_BUCKET.get((unit.language or "").lower())
        if bucket and bucket in self.language_models:
            return self.language_models[bucket]
        return self.binary_model, self.multilabel_model

    def _multilabel_probabilities(self, clf: object, snippets: List[str]) -> np.ndarray:
        """Devuelve una matriz (N, K) con la probabilidad positiva de cada etiqueta OWASP."""
        if hasattr(clf, "predict_proba"):
            per_label = clf.predict_proba(snippets)
            cols = []
            for p in per_label:
                cols.append(p[:, 1] if p.shape[1] > 1 else np.zeros(p.shape[0]))
            return np.column_stack(cols)
        return clf.predict(snippets).astype(float)

    def _select_labels(self, probs: np.ndarray) -> Tuple[Optional[str], Optional[str]]:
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
        web = max(web_active, key=lambda x: x[1])[0] if web_active else (
            web_best[0] if web_best[1] >= self.MIN_LABEL_PROBA else None
        )
        api = max(api_active, key=lambda x: x[1])[0] if api_active else (
            api_best[0] if api_best[1] >= self.MIN_LABEL_PROBA else None
        )
        return web, api

    def _infer_cwe_from_syntactic(self, syntactic_row: np.ndarray) -> Optional[str]:
        for idx, cwe in SYNTACTIC_IDX_TO_CWE.items():
            if syntactic_row[idx] > 0.0:
                return cwe
        return None

    def predict_units(self, units: List[CodeFindingUnit], confidence_threshold: float = 0.55) -> List[CodeFindingUnit]:
        """
        Ejecuta inferencia jerárquica enrutada por lenguaje combinando probabilidades
        de Nivel 1/Nivel 2 y validación sintáctica de consenso.
        """
        if not units:
            return []

        snippets = [u.snippet for u in units]
        syntactic_matrix = self.syntactic_extractor.transform(snippets)

        # Agrupar índices por modelo correspondiente para predicción eficiente en lote
        grouped_indices: Dict[int, Tuple[object, object, List[int]]] = {}
        for idx, unit in enumerate(units):
            b_mod, m_mod = self._select_models_for_unit(unit)
            key = id(b_mod)
            if key not in grouped_indices:
                grouped_indices[key] = (b_mod, m_mod, [])
            grouped_indices[key][2].append(idx)

        probas = np.zeros(len(units), dtype=float)
        multi_probas = np.zeros((len(units), len(ALL_MULTILABEL_COLUMNS)), dtype=float)

        for _, (b_mod, m_mod, idxs) in grouped_indices.items():
            sub_snippets = [snippets[i] for i in idxs]
            sub_probas = b_mod.predict_proba(sub_snippets)[:, 1]
            sub_multi = self._multilabel_probabilities(m_mod, sub_snippets)

            for local_pos, orig_idx in enumerate(idxs):
                probas[orig_idx] = float(sub_probas[local_pos])
                multi_probas[orig_idx] = sub_multi[local_pos]

        findings: List[CodeFindingUnit] = []

        for idx, (unit, prob) in enumerate(zip(units, probas)):
            label_max = float(multi_probas[idx].max()) if multi_probas.shape[1] else 0.0
            unit.confidence = max(float(prob), label_max)

            syntactic_row = syntactic_matrix[idx]
            syntactic_cwe = self._infer_cwe_from_syntactic(syntactic_row)
            is_config_hint = unit.file_type == "configuration" and unit.cwe_hint is not None

            is_suspicious = (
                prob >= confidence_threshold
                or label_max >= self.LABEL_THRESHOLD
                or is_config_hint
            )
            if not is_suspicious:
                continue

            web_label, api_label = self._select_labels(multi_probas[idx])
            unit.owasp_web = web_label
            unit.owasp_api = api_label

            # Sin categoría del Nivel 2: usar cwe_hint del analizador o señal sintáctica verificada
            if not unit.owasp_web and not unit.owasp_api:
                inferred_cwe = unit.cwe_hint or syntactic_cwe
                if inferred_cwe:
                    unit.owasp_web, unit.owasp_api = self.cwe_mapper.map_cwe_to_standards(inferred_cwe)
                    unit.cwe_id = inferred_cwe
                elif unit.confidence < 0.85:
                    # Sin firma OWASP ni señal sintáctica ni probabilidad extrema -> descartar ruido
                    continue
                else:
                    # Alta anomalía estadística sin firma CWE concreta -> Informativa preventiva
                    unit.is_vulnerable_pred = 1
                    unit.cwe_id = "CWE-710"
                    unit.problem_description = "Anomalía léxica/estadística sin firma CWE/OWASP confirmada (revisión preventiva)"
                    unit.severity = "Informativa"
                    unit.severity_justification = (
                        "El modelo binario detectó una anomalía estadística elevada, pero ninguna categoría OWASP "
                        f"superó el umbral mínimo ({self.MIN_LABEL_PROBA:.2f}); no se asigna severidad crítica sin evidencia."
                    )
                    unit.recommendation = "Revisión manual del fragmento siguiendo las guías OWASP ASVS antes de clasificarlo."
                    unit.verification_status = "Pendiente de revisión"
                    findings.append(unit)
                    continue

            if not unit.cwe_id:
                if unit.cwe_hint:
                    unit.cwe_id = unit.cwe_hint
                elif syntactic_cwe:
                    unit.cwe_id = syntactic_cwe
                elif unit.owasp_api or unit.owasp_web:
                    unit.cwe_id = self.cwe_mapper.infer_cwe_from_owasp(unit.owasp_api or unit.owasp_web)

            unit.is_vulnerable_pred = 1
            primary_key = unit.owasp_api or unit.owasp_web or ""
            unit.problem_description = PROBLEM_DESCRIPTIONS.get(
                primary_key,
                "Patrón de vulnerabilidad potencial detectado"
            )

            sev, just, rec, stat = calculate_severity_and_status(
                confidence=unit.confidence,
                owasp_web=unit.owasp_web,
                owasp_api=unit.owasp_api,
                cwe_id=unit.cwe_id,
                has_strong_evidence=bool(unit.evidence and (syntactic_cwe or unit.cwe_hint or primary_key))
            )

            unit.severity = sev
            unit.severity_justification = just
            unit.recommendation = rec
            unit.verification_status = stat
            findings.append(unit)

        return findings
