"""Representación estructural experimental para los fragmentos de código."""

import ast
import textwrap
from collections import Counter
from math import log1p

import tree_sitter_typescript
from sklearn.base import BaseEstimator, TransformerMixin
from tree_sitter import Language, Parser


JS_LANGUAGE = Language(tree_sitter_typescript.language_typescript())
CONDITIONS = {"if_statement", "conditional_expression", "If", "IfExp"}
EXITS = {"return_statement", "throw_statement", "Return", "Raise"}
IGNORED = {"comment", "identifier", "property_identifier", "type_identifier", "Name", "Load", "Store"}


def _python_tree(source):
    try:
        return ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError):
        return None


def _structure(node, children, kind):
    counts = Counter()
    pending = [(node, "root", False)]
    while pending:
        current, parent, in_condition = pending.pop()
        name = kind(current)
        if name in IGNORED:
            continue
        counts[f"node:{name}"] += 1
        counts[f"edge:{parent}>{name}"] += 1
        if in_condition and name in EXITS:
            counts[f"conditional_exit:{name}"] += 1
        pending.extend((child, name, in_condition or name in CONDITIONS) for child in children(current))
    return {key: log1p(count) for key, count in counts.items()}


class CodeContextExtractor(TransformerMixin, BaseEstimator):
    """Cuenta nodos, relaciones y salidas condicionales sin usar nombres ni comentarios."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        parser = Parser(JS_LANGUAGE)
        result = []
        for source in X:
            python = _python_tree(source)
            if python and any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                              for node in python.body):
                result.append(_structure(python, ast.iter_child_nodes, lambda node: type(node).__name__))
                continue
            snippet = source.encode("utf-8")
            root = parser.parse(snippet).root_node
            if root.has_error:
                # Los métodos aislados de clases TypeScript pueden necesitar su contenedor.
                wrapped = parser.parse(b"class Fragment {\n" + snippet + b"\n}").root_node
                if not wrapped.has_error:
                    root = wrapped.named_children[0].child_by_field_name("body")
            if root.has_error and python:
                result.append(_structure(python, ast.iter_child_nodes, lambda node: type(node).__name__))
                continue
            result.append(_structure(root, lambda node: node.named_children, lambda node: node.type))
        return result


class SyntaxWithoutSize(TransformerMixin, BaseEstimator):
    """Aísla las señales sintácticas existentes de las dos medidas de longitud."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return X[:, :-2]
