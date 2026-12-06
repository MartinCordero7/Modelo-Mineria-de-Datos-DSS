"""Inspección declarativa de configuraciones, dependencias y contratos API."""

import json
import re
import tomllib
from xml.etree import ElementTree

import yaml
from yaml.nodes import MappingNode, ScalarNode

from vulnminer.analyzers.base import AnalysisError, BaseAnalyzer, CodeFindingUnit, line_blocks, read_source
from vulnminer.discovery.service_detector import file_language

SIGNALS = (
    (re.compile(r"(?:allowed-origins|cors_origin|origin)\s*[:=]\s*['\"]?\*", re.I),
     "Se observó un comodín en la configuración de orígenes CORS.", "CWE-942"),
    (re.compile(r"\bdebug\s*[:=]\s*(?:true|on)\b", re.I),
     "La configuración activa un modo de depuración.", "CWE-489"),
    (re.compile(r"\b(?:ENV|ARG)\s+[\w]*(?:PASSWORD|SECRET|TOKEN|API_KEY)\w*\s*=\s*[^$\s]", re.I),
     "Se observó un literal en una variable de credenciales.", "CWE-798"),
    (re.compile(r"\b(?:privileged|allowPrivilegeEscalation)\s*:\s*true\b", re.I),
     "Se solicitó un contexto privilegiado para el contenedor.", "CWE-250"),
    (re.compile(r"0\.0\.0\.0:(?:5432|3306|27017|6379)\b"),
     "El manifiesto publica un puerto de datos en todas las interfaces.", None),
)
HTTP = {"get", "post", "put", "patch", "head", "delete", "options", "trace"}
LOCK_FILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"}


def _mapping(node):
    if not isinstance(node, MappingNode):
        return {}
    return {key.value: value for key, value in node.value if isinstance(key, ScalarNode)}


def _openapi(document, lines):
    top = _mapping(document)
    if not {"openapi", "swagger"}.intersection(top):
        return []
    result = []
    for path, route in _mapping(top.get("paths")).items():
        for method, endpoint in _mapping(route).items():
            if method not in HTTP:
                continue
            start = endpoint.start_mark.line + 1
            end = min(len(lines), max(start, endpoint.end_mark.line))
            snippet = "\n".join(lines[start - 1:end])
            result.append((start, end, endpoint.start_mark.column + 1, snippet,
                           f"Operación OpenAPI {method.upper()} {path}"))
    return result


class ConfigurationAnalyzer(BaseAnalyzer):
    def analyze(self, file_path, service_name):
        content = read_source(file_path)
        lines = content.splitlines()
        language = file_language(file_path)
        try:
            document = None
            if language == "json":
                json.loads(content)
                if re.search(r'"(?:openapi|swagger)"\s*:', content):
                    document = yaml.compose(content, Loader=yaml.SafeLoader)
            elif language == "yaml":
                document = yaml.compose(content, Loader=yaml.SafeLoader)
            elif language == "toml":
                tomllib.loads(content)
            elif language == "xml":
                if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", content, flags=re.I):
                    raise AnalysisError("XML con declaraciones DTD o ENTITY")
                ElementTree.fromstring(content)
        except (json.JSONDecodeError, yaml.YAMLError, tomllib.TOMLDecodeError,
                ElementTree.ParseError, RecursionError) as exc:
            raise AnalysisError(f"Configuración {language} inválida o demasiado anidada") from exc
        if file_path.name.lower() in LOCK_FILES:
            # El inventario se verifica sintácticamente. Sus entradas no son código de aplicación.
            return []

        def unit(start, end, snippet, evidence, cwe=None, api=False):
            return CodeFindingUnit(service_name, file_path, start, end, snippet, language,
                                   evidence, file_type="configuration", cwe_hint=cwe, api_context=api)

        operations = _openapi(document, lines)
        units = []
        for start, end, column, snippet, evidence in operations:
            operation = unit(start, end, snippet, evidence, api=True)
            operation.column = column
            units.append(operation)
        if operations:
            return units

        for start, end, snippet in line_blocks(lines):
            evidence = "Manifiesto de dependencias" if file_path.name.lower() in {
                "package.json", "requirements.txt", "pyproject.toml", "pom.xml", "pipfile", "build.gradle",
            } else "Bloque de configuración"
            matches = []
            for number, line in enumerate(lines[start - 1:end], start):
                if line.lstrip().startswith(("#", "//")):
                    continue
                for pattern, detail, cwe in SIGNALS:
                    if pattern.search(line):
                        matches.append((number, line, detail, cwe))
                        break
            if matches:
                units.extend(unit(number, number, line, detail, cwe, cwe == "CWE-942")
                             for number, line, detail, cwe in matches)
            else:
                units.append(unit(start, end, snippet, evidence))

        if language == "dockerfile":
            from_lines = [i for i, line in enumerate(lines, 1) if re.match(r"\s*FROM\s", line, re.I)]
            if from_lines:
                final = from_lines[-1]
                users = [line for line in lines[final:] if re.match(r"\s*USER\s", line, re.I)]
                if not users:
                    for candidate in units:
                        if candidate.line_start <= final <= candidate.line_end and not candidate.cwe_hint:
                            candidate.evidence += " | La etapa final no declara USER; revise el usuario heredado."
        return units
