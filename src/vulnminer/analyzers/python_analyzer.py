"""
Analizador estático de código Python para VULNMINER.
Utiliza el árbol de sintaxis abstracta (AST) para extraer funciones, métodos y endpoints sin ejecutar código.
"""

import ast
from pathlib import Path
from typing import List
from vulnminer.analyzers.base import BaseAnalyzer, CodeFindingUnit, is_binary_or_huge

class PythonAnalyzer(BaseAnalyzer):
    def analyze(self, file_path: Path, service_name: str) -> List[CodeFindingUnit]:
        units: List[CodeFindingUnit] = []
        if is_binary_or_huge(file_path):
            return units
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
                lines = content.splitlines()
        except Exception as e:
            return units

        # Intentar parseo seguro con AST
        try:
            tree = ast.parse(content, filename=str(file_path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    start = node.lineno
                    end = getattr(node, "end_lineno", start + 10)
                    snippet_lines = lines[start - 1:end]
                    snippet = "\n".join(snippet_lines)

                    # Evidencia técnica preliminar basada en llamadas encontradas en el AST
                    calls = [
                        n.func.id if isinstance(n.func, ast.Name)
                        else n.func.attr if isinstance(n.func, ast.Attribute)
                        else ""
                        for n in ast.walk(node) if isinstance(n, ast.Call)
                    ]
                    calls = [c for c in calls if c]
                    evidence = f"Función '{node.name}' con llamadas: {', '.join(calls[:5]) if calls else 'bloque estándar'}"

                    units.append(CodeFindingUnit(
                        service_name=service_name,
                        file_path=file_path,
                        line_start=start,
                        line_end=end,
                        snippet=snippet,
                        language="python",
                        evidence=evidence,
                        file_type="source_code"
                    ))
        except SyntaxError:
            # Fallback en caso de sintaxis parcial / archivo dinámico
            pass

        # Si no se extrajeron funciones o el archivo es un script plano, dividir en bloques lógicos
        if not units and content.strip():
            units.append(CodeFindingUnit(
                service_name=service_name,
                file_path=file_path,
                line_start=1,
                line_end=min(len(lines), 50),
                snippet="\n".join(lines[:50]),
                language="python",
                evidence="Módulo script de nivel superior",
                file_type="source_code"
            ))

        return units
