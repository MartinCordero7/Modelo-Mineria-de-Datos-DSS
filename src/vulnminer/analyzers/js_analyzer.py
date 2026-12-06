"""Extrae unidades JavaScript, TypeScript y NestJS con Tree-sitter."""

import re

from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

from vulnminer.analyzers.base import AnalysisError, BaseAnalyzer, CodeFindingUnit, line_blocks, read_source
from vulnminer.analyzers.js_auth_context import authentication_links

ROUTE = re.compile(r"^(?:app|router)\.(?:get|post|put|delete|patch|use|all)$")
NEST_ROUTE = re.compile(r"@(?:Get|Post|Put|Delete|Patch|All|Controller|UseGuards)\b")
UNITS = {"function_declaration", "generator_function_declaration", "method_definition", "arrow_function",
         "function_expression"}


def _guard_method(node):
    if node.type != "method_definition":
        return False
    method = node.child_by_field_name("name")
    owner = node.parent.parent if node.parent else None
    if not method or not owner or owner.type != "class_declaration":
        return False
    heritage = next((child for child in owner.named_children if child.type == "class_heritage"), None)
    if heritage is None:
        return False
    return (method.text == b"canActivate" and re.search(rb"\bCanActivate\b", heritage.text) is not None
            or method.text == b"validate" and re.search(rb"\bPassportStrategy\s*\(", heritage.text) is not None)


def _next_middleware(root, file_path):
    if file_path.name not in {"middleware.js", "middleware.ts"}:
        return None
    has_next_import = any(
        node.type == "import_statement" and (source := node.child_by_field_name("source"))
        and source.text[1:-1] == b"next/server"
        for node in root.named_children
    )
    if not has_next_import:
        return None
    for node in root.named_children:
        if node.type != "export_statement":
            continue
        declared = node.child_by_field_name("declaration")
        if declared is not None and declared.type == "function_declaration":
            name = declared.child_by_field_name("name")
            if name is not None and name.text == b"middleware":
                return declared
    return None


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
        next_middleware = _next_middleware(root, file_path)

        nodes = [root]
        units = []
        routes = []
        covered = set()
        while nodes:
            node = nodes.pop()
            callee = node.child_by_field_name("function") if node.type == "call_expression" else None
            route = bool(callee and ROUTE.fullmatch(callee.text.decode("utf-8")))
            if route:
                routes.append(node)
            decorated_field = node.type == "public_field_definition" and any(
                child.type == "decorator" for child in node.named_children
            )
            if not route and node.type not in UNITS and not decorated_field:
                nodes.extend(reversed(node.named_children))
                continue
            first = node
            while first.prev_named_sibling and first.prev_named_sibling.type == "decorator":
                first = first.prev_named_sibling
            snippet = source[first.start_byte:node.end_byte].decode("utf-8")
            start, end = first.start_point.row + 1, node.end_point.row + 1
            guard = _guard_method(node)
            api_context = route or guard or bool(NEST_ROUTE.search(snippet))
            evidence = f"Tree-sitter AST [{node.type}]"
            if guard:
                evidence += " | Control de acceso o autenticación de NestJS"
            elif api_context:
                evidence += " | Ruta o decorador de API"
            covered.update(range(start, end + 1))
            unit = CodeFindingUnit(service_name, file_path, start, end, snippet, language, evidence,
                                   api_context=api_context)
            unit.column = first.start_point.column + 1
            unit.next_middleware_context = node == next_middleware
            units.append(unit)

        remaining = [line if i not in covered else "" for i, line in enumerate(content.splitlines(), 1)]
        for start, end, snippet in line_blocks(remaining):
            units.append(CodeFindingUnit(service_name, file_path, start, end, snippet,
                                         language, "Bloque de módulo " + language,
                                         api_context=bool(NEST_ROUTE.search(snippet))))
        links = authentication_links(root, routes)
        for unit in units:
            unit.authentication_route_lines = tuple(sorted({number for line in range(unit.line_start, unit.line_end + 1)
                                                            for number in links.get(line, ())}))
        return units
