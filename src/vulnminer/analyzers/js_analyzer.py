"""Extrae unidades JavaScript, TypeScript y NestJS con Tree-sitter."""

import re

from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

from vulnminer.analyzers.base import AnalysisError, BaseAnalyzer, CodeFindingUnit, line_blocks, read_source

ROUTE = re.compile(r"^(?:app|router)\.(?:get|post|put|delete|patch|use|all)$")
NEST_ROUTE = re.compile(r"@(?:Get|Post|Put|Delete|Patch|All|Controller|UseGuards)\b")
UNITS = {"function_declaration", "generator_function_declaration", "method_definition", "arrow_function",
         "function_expression"}


class JavaScriptAnalyzer(BaseAnalyzer):
    def __init__(self):
        self.javascript = Parser(Language(tree_sitter_javascript.language()))
        self.typescript = Parser(Language(tree_sitter_typescript.language_typescript()))
        self.tsx = Parser(Language(tree_sitter_typescript.language_tsx()))

    def analyze(self, file_path, service_name):
        content = read_source(file_path)
        suffix = file_path.suffix.lower()
        language = "typescript" if suffix in {".ts", ".tsx", ".cts", ".mts"} else "javascript"
        parser = self.tsx if suffix == ".tsx" else self.typescript if language == "typescript" else self.javascript
        source = content.encode("utf-8")
        root = parser.parse(source).root_node
        if root.has_error:
            raise AnalysisError(f"Sintaxis {language} no reconocida por Tree-sitter")

        nodes = [root]
        units = []
        covered = set()
        while nodes:
            node = nodes.pop()
            callee = node.child_by_field_name("function") if node.type == "call_expression" else None
            route = bool(callee and ROUTE.fullmatch(callee.text.decode("utf-8")))
            if not route and node.type not in UNITS:
                nodes.extend(reversed(node.named_children))
                continue
            first = node
            while first.prev_named_sibling and first.prev_named_sibling.type == "decorator":
                first = first.prev_named_sibling
            snippet = source[first.start_byte:node.end_byte].decode("utf-8")
            start, end = first.start_point.row + 1, node.end_point.row + 1
            api_context = route or bool(NEST_ROUTE.search(snippet))
            evidence = f"Tree-sitter AST [{node.type}]"
            if api_context:
                evidence += " | Ruta o decorador de API"
            covered.update(range(start, end + 1))
            unit = CodeFindingUnit(service_name, file_path, start, end, snippet, language, evidence,
                                   api_context=api_context)
            unit.column = first.start_point.column + 1
            units.append(unit)

        remaining = [line if i not in covered else "" for i, line in enumerate(content.splitlines(), 1)]
        for start, end, snippet in line_blocks(remaining):
            units.append(CodeFindingUnit(service_name, file_path, start, end, snippet,
                                         language, "Bloque de módulo " + language,
                                         api_context=bool(NEST_ROUTE.search(snippet))))
        return units
