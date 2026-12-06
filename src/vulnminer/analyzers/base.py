"""
Definición de unidades de hallazgo y clase base para analizadores estáticos de VULNMINER.
"""

from abc import ABC, abstractmethod
import hashlib
import json
from itertools import groupby
from pathlib import Path
from typing import List, Optional, Dict, Any
from vulnminer.utils.sanitizer import mask_sensitive_data

MAX_FILE_SIZE_BYTES = 1024 * 1024
MAX_UNIT_CHARS = 16000


class AnalysisError(ValueError):
    """El analizador no pudo interpretar un archivo."""


class SkippedFile(AnalysisError):
    """El archivo excede el alcance de lectura."""


def read_source(file_path: Path) -> str:
    if file_path.is_symlink() or not file_path.is_file():
        raise SkippedFile("Enlace o archivo no regular")
    try:
        with file_path.open("rb") as stream:
            content = stream.read(MAX_FILE_SIZE_BYTES + 1)
    except OSError as exc:
        raise AnalysisError("No se pudo leer el archivo") from exc
    if len(content) > MAX_FILE_SIZE_BYTES or b"\0" in content:
        raise SkippedFile("Archivo binario o mayor que 1 MiB")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AnalysisError("Codificación distinta de UTF-8") from exc


def line_blocks(lines, first=1, stop=None):
    stop = len(lines) + 1 if stop is None else stop
    indexed = enumerate(lines[first - 1:stop - 1], first)
    for has_code, group in groupby(indexed, key=lambda entry: bool(entry[1].strip())):
        if not has_code:
            continue
        block = list(group)
        for offset in range(0, len(block), 40):
            chunk = block[offset:offset + 40]
            snippet = "\n".join(line for _, line in chunk).strip()
            if any(not line.lstrip().startswith(("#", "//")) for _, line in chunk):
                yield chunk[0][0], chunk[-1][0], snippet[:MAX_UNIT_CHARS]

class CodeFindingUnit:
    """
    Representa una unidad de código extraída (función, bloque de configuración o endpoint)
    para ser evaluada por el pipeline de Machine Learning y el motor de clasificación.
    """
    def __init__(
        self,
        service_name: str,
        file_path: Path,
        line_start: int,
        line_end: int,
        snippet: str,
        language: str,
        evidence: str,
        file_type: str = "source_code",
        cwe_hint: Optional[str] = None,
        api_context: bool = False,
    ):
        self.service_name = service_name
        self.file_path = file_path
        self.line_start = line_start
        self.line_end = line_end
        self.column = 1
        self.snippet = snippet[:MAX_UNIT_CHARS]
        self.language = language
        self.evidence = evidence
        self.file_type = file_type
        self.cwe_hint = cwe_hint
        self.api_context = api_context
        self.authentication_route_lines: tuple[int, ...] = ()
        self.next_middleware_context = False
        # Ruta relativa a la raíz del proyecto analizado (la asigna la CLI)
        self.display_path: Optional[str] = None

        # Campos rellenados tras la inferencia del modelo
        self.is_vulnerable_pred: int = 0
        self.confidence: float = 0.0
        self.confidence_type: str = ""
        self.owasp_web: Optional[str] = None
        self.owasp_api: Optional[str] = None
        self.owasp_web_categories: list[str] = []
        self.owasp_api_categories: list[str] = []
        self.category_scores: dict[str, float] = {}
        self.cwe_id: Optional[str] = None
        self.problem_description: str = "Patrón de vulnerabilidad potencial detectado"
        self.severity: str = "Informativa"
        self.severity_justification: str = ""
        self.recommendation: str = ""
        self.verification_status: str = "Pendiente de revisión"

    def to_dict(self) -> Dict[str, Any]:
        path = self.display_path or str(self.file_path)
        key = json.dumps([self.service_name, path, self.line_start, self.line_end, self.column, self.file_type])
        finding_id = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
        return {
            "id": finding_id,
            "service": self.service_name,
            "file": path,
            "line": self.line_start,
            "line_end": self.line_end,
            "column": self.column,
            "language": self.language,
            "description": self.problem_description,
            "evidence": mask_sensitive_data(self.evidence),
            "owasp_web": self.owasp_web or "None",
            "owasp_api": self.owasp_api or "None",
            "owasp_web_categories": self.owasp_web_categories,
            "owasp_api_categories": self.owasp_api_categories,
            "category_scores": self.category_scores,
            "cwe": self.cwe_id or "CWE-NoDefinida",
            "confidence": round(float(self.confidence), 4),
            "confidence_type": self.confidence_type,
            "severity": self.severity,
            "severity_justification": self.severity_justification,
            "recommendation": self.recommendation,
            "verification_status": self.verification_status,
            "code_snippet": mask_sensitive_data(self.snippet)
        }

class BaseAnalyzer(ABC):
    """Interfaz abstracta para los analizadores de código y configuración."""
    @abstractmethod
    def analyze(self, file_path: Path, service_name: str) -> List[CodeFindingUnit]:
        pass
