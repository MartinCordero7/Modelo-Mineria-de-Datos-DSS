"""
Analizador estático de código JavaScript / Node.js para VULNMINER.
Identifica controladores REST, consultas a base de datos y llamadas de sistema sin ejecutar código.
"""

import re
from pathlib import Path
from typing import List
from vulnminer.analyzers.base import BaseAnalyzer, CodeFindingUnit

class JavaScriptAnalyzer(BaseAnalyzer):
    def __init__(self):
        # Patrones para identificar funciones, rutas y bloques de endpoints
        self.route_pattern = re.compile(
            r'(app|router)\.(get|post|put|delete|patch)\s*\(\s*[\'"][^\'"]+[\'"]\s*,',
            re.IGNORECASE
        )
        self.func_pattern = re.compile(
            r'(async\s+)?function\s+(\w+)\s*\(|(const|let|var)\s+(\w+)\s*=\s*(async\s*)?\([^)]*\)\s*=>',
            re.IGNORECASE
        )

    def analyze(self, file_path: Path, service_name: str) -> List[CodeFindingUnit]:
        units: List[CodeFindingUnit] = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception:
            return units

        total_lines = len(lines)
        if total_lines == 0:
            return units

        for i, line_str in enumerate(lines):
            # Detección de endpoints de Express / Fastify / Nest
            if self.route_pattern.search(line_str) or self.func_pattern.search(line_str):
                start_line = i + 1
                # Capturar un bloque de hasta 20 líneas representativo del handler
                end_line = min(total_lines, i + 20)
                snippet = "".join(lines[i:end_line])

                evidence = f"Handler / Función identificada en línea {start_line}"
                if "exec(" in snippet or "spawn(" in snippet:
                    evidence += " (Invoca procesos de sistema operativo)"
                elif "query(" in snippet or "execute(" in snippet or "SELECT" in snippet:
                    evidence += " (Realiza consultas a base de datos)"
                elif "jwt." in snippet:
                    evidence += " (Manejo de tokens de seguridad)"

                units.append(CodeFindingUnit(
                    service_name=service_name,
                    file_path=file_path,
                    line_start=start_line,
                    line_end=end_line,
                    snippet=snippet,
                    language="javascript",
                    evidence=evidence,
                    file_type="source_code"
                ))

        # Si el archivo no tiene estructura de rutas pero tiene código significativo
        if not units and total_lines > 0:
            units.append(CodeFindingUnit(
                service_name=service_name,
                file_path=file_path,
                line_start=1,
                line_end=min(total_lines, 40),
                snippet="".join(lines[:40]),
                language="javascript",
                evidence="Módulo general de JavaScript",
                file_type="source_code"
            ))

        return units
