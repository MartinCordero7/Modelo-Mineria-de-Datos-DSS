"""
Analizador estático de código JavaScript / TypeScript para VULNMINER.
Utiliza Tree-sitter para análisis sintáctico de AST sin ejecutar el código analizado.
"""

import re
from pathlib import Path
from typing import List
from vulnminer.analyzers.base import BaseAnalyzer, CodeFindingUnit, is_binary_or_huge

# Intentar inicializar parser de Tree-sitter
try:
    import tree_sitter
    import tree_sitter_javascript
    TS_AVAILABLE = True
except Exception:
    TS_AVAILABLE = False

class JavaScriptAnalyzer(BaseAnalyzer):
    def __init__(self):
        self.ts_parser = None
        if TS_AVAILABLE:
            try:
                self.ts_parser = tree_sitter.Parser()
                lang = tree_sitter.Language(tree_sitter_javascript.language())
                self.ts_parser.language = lang
            except Exception:
                self.ts_parser = None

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
        if is_binary_or_huge(file_path):
            return units

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
                lines = content.splitlines(keepends=True)
        except Exception:
            return units

        total_lines = len(lines)
        if total_lines == 0:
            return units

        # 1. Análisis con Tree-sitter si está disponible
        if self.ts_parser is not None:
            try:
                tree = self.ts_parser.parse(content.encode("utf-8", errors="replace"))
                root = tree.root_node

                def traverse(node):
                    # Identificar endpoints express y declaraciones de funciones
                    if node.type in ("function_declaration", "method_definition", "call_expression"):
                        node_text = content[node.start_byte:node.end_byte]
                        if self.route_pattern.search(node_text) or node.type in ("function_declaration", "method_definition"):
                            start_line = node.start_point[0] + 1
                            end_line = node.end_point[0] + 1
                            snippet = "".join(lines[start_line - 1:end_line])

                            evidence = f"Tree-sitter AST [{node.type}] detectado en línea {start_line}"
                            if "exec(" in snippet or "spawn(" in snippet:
                                evidence += " (Invocación de subprocesos)"
                            elif "query(" in snippet or "execute(" in snippet or "SELECT" in snippet:
                                evidence += " (Consulta a base de datos)"
                            elif "jwt." in snippet:
                                evidence += " (Manejo de tokens JWT)"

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
                            # No recorrer recursivamente hijos de la misma función para evitar duplicados
                            return

                    for child in node.children:
                        traverse(child)

                traverse(root)
            except Exception:
                pass

        # 2. Si Tree-sitter no produjo unidades, usar análisis de patrones por líneas
        if not units:
            for i, line_str in enumerate(lines):
                if self.route_pattern.search(line_str) or self.func_pattern.search(line_str):
                    start_line = i + 1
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

        # 3. Fallback de archivo plano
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
