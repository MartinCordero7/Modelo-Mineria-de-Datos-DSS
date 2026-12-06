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
            r'(app|router)\.(get|post|put|delete|patch|use)\s*\(',
            re.IGNORECASE
        )
        self.func_pattern = re.compile(
            r'(async\s+)?function\s+(\w+)\s*\(|(const|let|var)\s+(\w+)\s*=\s*(async\s*)?\([^)]*\)\s*=>',
            re.IGNORECASE
        )

    def _detect_language(self, file_path: Path) -> str:
        """Distingue TypeScript (.ts) de JavaScript (.js, .mjs) para evitar interferencia léxica."""
        return "typescript" if file_path.suffix.lower() == ".ts" else "javascript"

    def _build_evidence(self, base_evidence: str, snippet: str) -> str:
        if "exec(" in snippet or "spawn(" in snippet:
            return base_evidence + " (Invocación de subprocesos)"
        if "query(" in snippet or "execute(" in snippet or "SELECT" in snippet:
            return base_evidence + " (Consulta a base de datos)"
        if "jwt." in snippet or "AuthGuard" in snippet:
            return base_evidence + " (Manejo de autenticación/JWT)"
        if "cors(" in snippet and "*" in snippet:
            return base_evidence + " (Configuración CORS permisiva)"
        if "process.env" in snippet:
            return base_evidence + " (Exposición de variables de entorno)"
        return base_evidence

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

        language = self._detect_language(file_path)
        content_bytes = content.encode("utf-8", errors="replace")

        # 1. Análisis con Tree-sitter usando offsets en bytes UTF-8 exactos
        if self.ts_parser is not None:
            try:
                tree = self.ts_parser.parse(content_bytes)
                root = tree.root_node

                def traverse(node):
                    if node.type in ("function_declaration", "method_definition", "call_expression"):
                        node_text = content_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
                        if node.type in ("function_declaration", "method_definition") or self.route_pattern.search(node_text):
                            # Evitar capturar sub-llamadas triviales como express.json() si no hay lógica riesgosa
                            if node.type == "call_expression" and "express.json()" in node_text and len(node_text) < 40:
                                return
                            start_line = node.start_point[0] + 1
                            end_line = node.end_point[0] + 1
                            snippet = "".join(lines[start_line - 1:end_line])
                            evidence = self._build_evidence(
                                f"Tree-sitter AST [{node.type}] detectado en línea {start_line}",
                                snippet
                            )
                            units.append(CodeFindingUnit(
                                service_name=service_name,
                                file_path=file_path,
                                line_start=start_line,
                                line_end=end_line,
                                snippet=snippet,
                                language=language,
                                evidence=evidence,
                                file_type="source_code"
                            ))
                            return

                    for child in node.children:
                        traverse(child)

                traverse(root)
            except Exception:
                pass

        # 2. Fallback por patrones si Tree-sitter no produjo unidades (ej. sintaxis TS avanzada)
        if not units:
            for i, line_str in enumerate(lines):
                if self.route_pattern.search(line_str) or self.func_pattern.search(line_str):
                    start_line = i + 1
                    end_line = min(total_lines, i + 15)
                    snippet = "".join(lines[i:end_line])
                    evidence = self._build_evidence(
                        f"Handler / Función identificada en línea {start_line}",
                        snippet
                    )
                    units.append(CodeFindingUnit(
                        service_name=service_name,
                        file_path=file_path,
                        line_start=start_line,
                        line_end=end_line,
                        snippet=snippet,
                        language=language,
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
                language=language,
                evidence=f"Módulo general de {language.capitalize()}",
                file_type="source_code"
            ))

        return units
