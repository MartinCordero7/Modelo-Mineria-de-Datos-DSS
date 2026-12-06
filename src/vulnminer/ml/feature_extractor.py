"""
Módulo de extracción de características de seguridad, sintácticas y léxicas para VULNMINER.
Implementa transformadores de Scikit-learn compatibles con FeatureUnion y Pipelines reproducibles.
"""

import re
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin


class CodeNormalizer(BaseEstimator, TransformerMixin):
    """
    Normaliza fragmentos de código eliminando comentarios (para evitar atajos léxicos)
    y reemplazando literales y constantes, preservando la semántica estructural.
    """
    def __init__(self, strip_comments: bool = True):
        self.strip_comments = strip_comments
        # Comentarios tipo JS/TS (// ...) evitando alterar URLs (http://, https://)
        self._re_slash_comment = re.compile(r'(^|[\s;{}()])//[^\n]*')
        # Comentarios Python (# ...) evitando alterar placeholders o interpolaciones dentro de strings
        self._re_hash_comment = re.compile(r'(^|\s)#[^\n]*')

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        normalized = []
        for text in X:
            if not isinstance(text, str):
                text = str(text)

            s = text
            if self.strip_comments:
                s = self._re_slash_comment.sub(r'\1 ', s)
                s = self._re_hash_comment.sub(r'\1 ', s)

            # Reemplazar cadenas literales largas por token genérico STR_LIT
            s = re.sub(r'("[^"]{3,}"|\'[^\']{3,}\')', ' STR_LIT ', s)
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
        self.re_dynamic_sql = re.compile(
            r'((SELECT|INSERT|UPDATE|DELETE)\s+.*\s+(FROM|INTO|SET)\b.*(\+|\$|\bf\b|%s|\.format|\bconcat\b)|\.query\s*\(\s*`[^`]*\$\{)',
            re.IGNORECASE | re.DOTALL
        )
        self.re_auth_check = re.compile(
            r'\b(current_user|verify_password|pbkdf2|compare_digest|requireRole|jwt\.verify|get_current_user|AuthGuard|RolesGuard|UseGuards|ParseIntPipe|ParseUUIDPipe|bcrypt)\b',
            re.IGNORECASE
        )
        self.re_bola_risk = re.compile(
            r'\.filter\s*\(\s*\w+\.id\s*==\s*\w+_id\s*\)(?!\s*,\s*\w+\.user_id)',
            re.IGNORECASE
        )
        self.re_cmd_injection = re.compile(
            r'\b(os\.system|subprocess\.Popen|subprocess\.run|child_process\.exec|eval\(|exec\()\b',
            re.IGNORECASE
        )
        self.re_weak_crypto = re.compile(
            r'\b(hashlib\.md5|hashlib\.sha1|createHash\([\'"]md5[\'"]|Crypto\.Cipher\.DES|MODE_ECB|DES\.new)\b',
            re.IGNORECASE
        )
        self.re_hardcoded_secrets = re.compile(
            r'(\b(JWT_SECRET|API_SECRET|password|admin1234|secret_key|secret)\s*[:=]\s*[\'"][^\'"]{6,}[\'"])',
            re.IGNORECASE
        )
        self.re_error_leak = re.compile(
            r'\b(traceback\.format_exc|str\(e\)|DatabaseError|HttpResponseBadRequest|process\.env)\b',
            re.IGNORECASE
        )
        self.re_safe_error = re.compile(
            r'\b(logger\.error|uuid\.uuid4|exc_info=True)\b',
            re.IGNORECASE
        )
        self.re_path_traversal = re.compile(
            r'\b(open\(|read\(|readFileSync\().*(\+|\bpath\b|\bfilename\b)(?!\s*os\.path\.basename)',
            re.IGNORECASE
        )
        self.re_ssrf = re.compile(
            r'\b(requests\.get|urllib\.request\.urlopen|axios\.get|httpService\.get|fetch\()\s*\(?\s*(target_url|dest|url|req\.body\.url|dto\.url)',
            re.IGNORECASE
        )
        self.re_insecure_deserialization = re.compile(
            r'\b(pickle\.loads|yaml\.load\([^)]*(?!SafeLoader))\b',
            re.IGNORECASE
        )
        self.re_mass_assignment = re.compile(
            r'\b(findByIdAndUpdate|update\().*req\.body\b',
            re.IGNORECASE
        )
        self.re_misconfig = re.compile(
            r'(\bDEBUG\s*=\s*True\b|\bcors:\s*allowed-origins:\s*\'?\*\'?|origin\s*:\s*[\'"]\*[\'"]|0\.0\.0\.0:5432|FROM\s+node:.*(?!USER)|/actuator/env)',
            re.IGNORECASE | re.DOTALL
        )
        self.re_rest_endpoint = re.compile(
            r'(@app\.(get|post|put|delete)|@(Get|Post|Put|Delete|Patch)\(|router\.(get|post|put|delete)|app\.(get|post|put|delete))\b',
            re.IGNORECASE
        )

    def fit(self, X, y=None):
        return self

    def has_risk_signal(self, text: str) -> bool:
        """Retorna True si al menos una señal sintáctica de riesgo (no defensiva) se activa."""
        vec = self.transform([text])[0]
        # Índices 0..12 corresponden a f1..f13; excluimos f2 (idx 1) y f8 (idx 7) que son defensivos
        risk_indices = (0, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12)
        return any(vec[i] > 0.0 for i in risk_indices)

    def transform(self, X):
        feature_matrix = []
        for text in X:
            if not isinstance(text, str):
                text = str(text)

            line_count = max(1, len(text.splitlines()))
            char_count = max(1, len(text))

            f1 = 1.0 if self.re_dynamic_sql.search(text) else 0.0
            f2 = 1.0 if self.re_auth_check.search(text) else 0.0
            f3 = 1.0 if self.re_bola_risk.search(text) else 0.0
            f4 = 1.0 if self.re_cmd_injection.search(text) else 0.0
            f5 = 1.0 if self.re_weak_crypto.search(text) else 0.0
            f6 = 1.0 if self.re_hardcoded_secrets.search(text) else 0.0
            f7 = 1.0 if self.re_error_leak.search(text) else 0.0
            f8 = 1.0 if self.re_safe_error.search(text) else 0.0
            f9 = 1.0 if self.re_path_traversal.search(text) else 0.0
            f10 = 1.0 if self.re_ssrf.search(text) else 0.0
            f11 = 1.0 if self.re_insecure_deserialization.search(text) else 0.0
            f12 = 1.0 if self.re_mass_assignment.search(text) else 0.0
            f13 = 1.0 if self.re_misconfig.search(text) else 0.0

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
            "feat_ssrf",
            "feat_insecure_deserialization",
            "feat_mass_assignment",
            "feat_misconfiguration",
            "feat_rest_endpoint",
            "feat_log_char_len",
            "feat_log_line_len"
        ])
