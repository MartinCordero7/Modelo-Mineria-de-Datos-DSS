"""
Módulo de extracción de características de seguridad, sintácticas y léxicas para VULNMINER.
Implementa transformadores de Scikit-learn compatibles con FeatureUnion y Pipelines reproducibles.
"""

import re
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

class CodeNormalizer(BaseEstimator, TransformerMixin):
    """
    Normaliza fragmentos de código reemplazando literales y constantes para
    evitar sobreajuste léxico a nombres específicos, preservando la semántica estructural.
    """
    def __init__(self):
        pass

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        normalized = []
        for text in X:
            if not isinstance(text, str):
                text = str(text)
            
            # Reemplazar cadenas literales largas por token genérico STR_LIT
            s = re.sub(r'("[^"]{3,}"|\'[^\']{3,}\')', ' STR_LIT ', text)
            # Reemplazar números por NUM_LIT
            s = re.sub(r'\b\d+\b', ' NUM_LIT ', s)
            # Normalizar espacios
            s = re.sub(r'\s+', ' ', s).strip()
            normalized.append(s)
        return normalized


class SecuritySyntacticFeatureExtractor(BaseEstimator, TransformerMixin):
    """
    Extractor numérico de las 14 familias de características de seguridad y sintaxis
    requeridas por la metodología SEMMA para el análisis estático de microservicios.
    """
    def __init__(self):
        # Patrones RegEx compilados para análisis sintáctico-semántico
        self.re_dynamic_sql = re.compile(r'(SELECT|INSERT|UPDATE|DELETE)\s+.*\s+(FROM|INTO|SET)\b.*(\+|\$|\bf\b|%s|\.format|\bconcat\b)', re.IGNORECASE)
        self.re_auth_check = re.compile(r'\b(current_user|verify_password|pbkdf2|compare_digest|requireRole|jwt\.verify|get_current_user)\b', re.IGNORECASE)
        self.re_bola_risk = re.compile(r'\.filter\s*\(\s*\w+\.id\s*==\s*\w+_id\s*\)(?!\s*,\s*\w+\.user_id)', re.IGNORECASE)
        self.re_cmd_injection = re.compile(r'\b(os\.system|subprocess\.Popen|subprocess\.run|child_process\.exec|eval\(|exec\()\b', re.IGNORECASE)
        self.re_weak_crypto = re.compile(r'\b(hashlib\.md5|hashlib\.sha1|Crypto\.Cipher\.DES|MODE_ECB|DES\.new)\b', re.IGNORECASE)
        self.re_hardcoded_secrets = re.compile(r'\b(JWT_SECRET|API_SECRET|password|admin1234|secret_key)\s*=\s*[\'"][^\'"]+[\'"]', re.IGNORECASE)
        self.re_error_leak = re.compile(r'\b(traceback\.format_exc|str\(e\)|DatabaseError|HttpResponseBadRequest)\b', re.IGNORECASE)
        self.re_safe_error = re.compile(r'\b(logger\.error|uuid\.uuid4|exc_info=True)\b', re.IGNORECASE)
        self.re_path_traversal = re.compile(r'\b(open\(|read\().*(\+|\bpath\b|\bfilename\b)(?!\s*os\.path\.basename)', re.IGNORECASE)
        self.re_ssrf = re.compile(r'\b(requests\.get|urllib\.request\.urlopen|axios\.get|fetch\()\s*\(?\s*(target_url|dest|url|req\.body\.url)', re.IGNORECASE)
        self.re_insecure_deserialization = re.compile(r'\b(pickle\.loads|yaml\.load\([^)]*(?!SafeLoader))\b', re.IGNORECASE)
        self.re_mass_assignment = re.compile(r'\b(findByIdAndUpdate|update\().*req\.body\b', re.IGNORECASE)
        self.re_misconfig = re.compile(r'(\bDEBUG\s*=\s*True\b|\bcors:\s*allowed-origins:\s*\'?\*\'?|0\.0\.0\.0:5432|FROM\s+node:.*(?!USER))', re.IGNORECASE)
        self.re_rest_endpoint = re.compile(r'(@app\.(get|post|put|delete)|router\.(get|post|put|delete)|app\.(get|post|put|delete))\b', re.IGNORECASE)

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        feature_matrix = []
        for text in X:
            if not isinstance(text, str):
                text = str(text)
            
            line_count = max(1, len(text.splitlines()))
            char_count = max(1, len(text))
            
            # 1. Consultas dinámicas a BD
            f1 = 1.0 if self.re_dynamic_sql.search(text) else 0.0
            # 2. Mecanismos de autenticación
            f2 = 1.0 if self.re_auth_check.search(text) else 0.0
            # 3. Riesgo de BOLA / Autorización insuficiente
            f3 = 1.0 if self.re_bola_risk.search(text) else 0.0
            # 4. Inyección de comandos / eval
            f4 = 1.0 if self.re_cmd_injection.search(text) else 0.0
            # 5. Funciones criptográficas débiles
            f5 = 1.0 if self.re_weak_crypto.search(text) else 0.0
            # 6. Credenciales / secretos hardcodeados
            f6 = 1.0 if self.re_hardcoded_secrets.search(text) else 0.0
            # 7. Divulgación de excepciones (CWE-209)
            f7 = 1.0 if self.re_error_leak.search(text) else 0.0
            # 8. Manejo seguro de errores defensivo
            f8 = 1.0 if self.re_safe_error.search(text) else 0.0
            # 9. Path traversal
            f9 = 1.0 if self.re_path_traversal.search(text) else 0.0
            # 10. SSRF
            f10 = 1.0 if self.re_ssrf.search(text) else 0.0
            # 11. Deserialización insegura
            f11 = 1.0 if self.re_insecure_deserialization.search(text) else 0.0
            # 12. Asignación masiva (Mass Assignment)
            f12 = 1.0 if self.re_mass_assignment.search(text) else 0.0
            # 13. Configuraciones inseguras (CORS / Debug / Root)
            f13 = 1.0 if self.re_misconfig.search(text) else 0.0
            # 14. Métricas estructurales (Endpoints REST, densidad de líneas, log-length)
            is_endpoint = 1.0 if self.re_rest_endpoint.search(text) else 0.0
            log_char_len = float(np.log1p(char_count))
            log_line_len = float(np.log1p(line_count))
            
            row = [
                f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13,
                is_endpoint, log_char_len, log_line_len
            ]
            feature_matrix.append(row)
            
        return np.array(feature_matrix, dtype=np.float32)

    def get_feature_names_out(self, input_features=None):
        return np.array([
            "feat_dynamic_sql",
            "feat_auth_mechanism",
            "feat_bola_risk",
            "feat_cmd_injection",
            "feat_weak_crypto",
            "feat_hardcoded_secrets",
            "feat_error_disclosure",
            "feat_safe_error_handling",
            "feat_path_traversal",
            "feat_ssrf_call",
            "feat_insecure_deserialization",
            "feat_mass_assignment",
            "feat_misconfiguration",
            "feat_is_rest_endpoint",
            "feat_log_char_length",
            "feat_log_line_length"
        ])
