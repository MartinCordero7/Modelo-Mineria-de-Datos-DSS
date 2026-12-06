"""Extrae funciones Python, decoradores y bloques de módulo sin ejecución."""

import ast
import re

from vulnminer.analyzers.base import AnalysisError, BaseAnalyzer, CodeFindingUnit, line_blocks, read_source

ROUTE = re.compile(r"\.(?:get|post|put|delete|patch|route|api_route)\s*\(", re.IGNORECASE)


class PythonAnalyzer(BaseAnalyzer):
    def analyze(self, file_path, service_name):
        content = read_source(file_path)
        lines = content.splitlines()
        try:
            tree = ast.parse(content, filename=str(file_path))
        except (SyntaxError, RecursionError, ValueError) as exc:
            raise AnalysisError("Sintaxis Python inválida o demasiado anidada") from exc

        units = []
        covered = set()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            start = min([node.lineno] + [item.lineno for item in node.decorator_list])
            end = node.end_lineno
            covered.update(range(start, end + 1))
            snippet = "\n".join(lines[start - 1:end])
            calls = [n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
                     for n in ast.walk(node) if isinstance(n, ast.Call)]
            evidence = f"Función {node.name}"
            if names := list(dict.fromkeys(name for name in calls if name))[:5]:
                evidence += " | Llamadas: " + ", ".join(names)
            decorator_text = "\n".join(lines[start - 1:node.lineno - 1])
            units.append(CodeFindingUnit(service_name, file_path, start, end, snippet, "python", evidence,
                                         api_context=bool(ROUTE.search(decorator_text))))

        for start, end, snippet in line_blocks([line if i not in covered else ""
                                                for i, line in enumerate(lines, 1)]):
            units.append(CodeFindingUnit(service_name, file_path, start, end, snippet,
                                         "python", "Bloque de módulo Python"))
        return units
