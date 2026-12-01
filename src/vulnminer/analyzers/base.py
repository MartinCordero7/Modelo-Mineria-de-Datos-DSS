"""
Definición de unidades de hallazgo y clase base para analizadores estáticos de VULNMINER.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional, Dict, Any
from vulnminer.utils.sanitizer import mask_sensitive_data

MAX_FILE_SIZE_BYTES = 1024 * 1024  # 1 MB máximo por archivo

def is_binary_or_huge(file_path: Path) -> bool:
    """Verifica si el archivo es binario o excede el límite de tamaño seguro."""
    try:
        stat = file_path.stat()
        if stat.st_size > MAX_FILE_SIZE_BYTES:
            return True
        with open(file_path, "rb") as f:
            chunk = f.read(1024)
            if b"\0" in chunk:
                return True
    except Exception:
        return True
    return False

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
        cwe_hint: Optional[str] = None
    ):
        self.service_name = service_name
        self.file_path = file_path
        self.line_start = line_start
        self.line_end = line_end
        self.snippet = snippet
        self.language = language
        self.evidence = evidence
        self.file_type = file_type
        self.cwe_hint = cwe_hint
        # Ruta relativa a la raíz del proyecto analizado (la asigna la CLI)
        self.display_path: Optional[str] = None

        # Campos rellenados tras la inferencia del modelo
        self.is_vulnerable_pred: int = 0
        self.confidence: float = 0.0
        self.owasp_web: Optional[str] = None
        self.owasp_api: Optional[str] = None
        self.cwe_id: Optional[str] = None
        self.problem_description: str = "Patrón de vulnerabilidad potencial detectado"
        self.severity: str = "Informativa"
        self.severity_justification: str = ""
        self.recommendation: str = ""
        self.verification_status: str = "Pendiente de revisión"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": f"{self.service_name}_{self.file_path.name}_{self.line_start}",
            "service": self.service_name,
            "file": self.display_path or str(self.file_path),
            "line": self.line_start,
            "line_end": self.line_end,
            "language": self.language,
            "description": self.problem_description,
            "evidence": mask_sensitive_data(self.evidence),
            "owasp_web": self.owasp_web or "None",
            "owasp_api": self.owasp_api or "None",
            "cwe": self.cwe_id or "CWE-NoDefinida",
            "confidence": round(float(self.confidence), 4),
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
