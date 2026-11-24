"""
Analizador estático de configuraciones para VULNMINER.
Inspecciona Dockerfiles, docker-compose.yml y archivos YAML/Properties para detectar malas configuraciones.
"""

import re
from pathlib import Path
from typing import List
from vulnminer.analyzers.base import BaseAnalyzer, CodeFindingUnit, is_binary_or_huge

class ConfigurationAnalyzer(BaseAnalyzer):
    def analyze(self, file_path: Path, service_name: str) -> List[CodeFindingUnit]:
        units: List[CodeFindingUnit] = []
        if is_binary_or_huge(file_path):
            return units
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception:
            return units

        fname = file_path.name.lower()
        content = "".join(lines)

        # 1. Análisis de Dockerfile
        if "dockerfile" in fname:
            has_user = any("USER " in line for line in lines)
            for i, line in enumerate(lines, 1):
                if re.search(r'\b(ENV|ARG)\s+.*(PASSWORD|SECRET|KEY|TOKEN)\s*=\s*[^\s]+', line, re.IGNORECASE):
                    units.append(CodeFindingUnit(
                        service_name=service_name,
                        file_path=file_path,
                        line_start=i,
                        line_end=i,
                        snippet=line.strip(),
                        language="dockerfile",
                        evidence="Variable de entorno con credencial hardcodeada en Dockerfile",
                        file_type="configuration",
                        cwe_hint="CWE-798"
                    ))
            if not has_user and len(lines) > 2:
                units.append(CodeFindingUnit(
                    service_name=service_name,
                    file_path=file_path,
                    line_start=1,
                    line_end=min(len(lines), 15),
                    snippet="".join(lines[:15]),
                    language="dockerfile",
                    evidence="Contenedor ejecuta como root por defecto sin directiva 'USER non-root'",
                    file_type="configuration",
                    cwe_hint="CWE-16"
                ))

        # 2. Análisis de YAML / docker-compose / application.yml
        elif fname.endswith((".yml", ".yaml", ".properties")):
            for i, line in enumerate(lines, 1):
                # Detectar puertos expuestos peligrosamente
                if re.search(r'0\.0\.0\.0:(5432|3306|27017|6379)', line):
                    units.append(CodeFindingUnit(
                        service_name=service_name,
                        file_path=file_path,
                        line_start=i,
                        line_end=i,
                        snippet=line.strip(),
                        language="yaml",
                        evidence="Base de datos expuesta públicamente en interfaz 0.0.0.0",
                        file_type="configuration",
                        cwe_hint="CWE-16"
                    ))
                # Detectar CORS permisivo
                elif re.search(r'(allowed-origins|cors_origin)\s*:\s*[\'"]?\*[\'"]?', line, re.IGNORECASE):
                    units.append(CodeFindingUnit(
                        service_name=service_name,
                        file_path=file_path,
                        line_start=i,
                        line_end=i,
                        snippet=line.strip(),
                        language="yaml",
                        evidence="Política de CORS excesivamente permisiva ('*')",
                        file_type="configuration",
                        cwe_hint="CWE-942"
                    ))
                # Detectar modo debug activo
                elif re.search(r'\bDEBUG\s*:\s*True|\bDEBUG\s*=\s*True', line, re.IGNORECASE):
                    units.append(CodeFindingUnit(
                        service_name=service_name,
                        file_path=file_path,
                        line_start=i,
                        line_end=i,
                        snippet=line.strip(),
                        language="yaml",
                        evidence="Modo depuración activado en archivo de configuración",
                        file_type="configuration",
                        cwe_hint="CWE-16"
                    ))

        return units
