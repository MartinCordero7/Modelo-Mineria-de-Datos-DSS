"""Compara las predicciones de dos árboles con huellas independientes de las líneas."""

import hashlib
import json
import re
from collections import defaultdict, deque
from textwrap import dedent


def _evidence(unit):
    return re.sub(r"en línea\(s\) [\d, ]+", "en rutas HTTP", unit.evidence)


def _anchor(unit):
    evidence = unit.evidence.split(" | ", 1)[0]
    if evidence.startswith(("Función ", "Operación OpenAPI ")):
        return evidence
    if evidence in {"Tree-sitter AST [function_declaration]",
                    "Tree-sitter AST [generator_function_declaration]"}:
        declaration = re.search(r"\bfunction\s*\*?\s*([\w$]+)", unit.snippet)
        if declaration:
            return declaration[1]
    if evidence == "Tree-sitter AST [method_definition]":
        method = re.search(r"(?:^|\n)\s*(?:\w+\s+)*([\w$]+)\s*\(", unit.snippet)
        if method:
            return method[1]
    return None


def _prediction(unit):
    return (tuple(sorted(unit.category_scores)), unit.cwe_id, unit.severity, unit.verification_status)


def _exact_key(unit):
    return (unit.service_name, dedent(unit.snippet).strip(), unit.file_type, unit.language,
            _prediction(unit), _evidence(unit))


def _group(units, key):
    groups = defaultdict(list)
    for unit in units:
        groups[key(unit)].append(unit)
    return groups


def _match_file(before, after):
    exact = {key: deque(items) for key, items in _group(before, _exact_key).items()}
    statuses = {}
    remaining = []
    for unit in after:
        if matches := exact.get(_exact_key(unit)):
            statuses[unit] = ("preexisting", matches.popleft())
        else:
            remaining.append(unit)
    previous = [unit for matches in exact.values() for unit in matches]
    old_anchors = _group(before, _anchor)
    new_anchors = _group(after, _anchor)
    previous_set = set(previous)
    matched = set()
    for unit in remaining:
        anchor = _anchor(unit)
        if (anchor and len(new_anchors[anchor]) == len(old_anchors.get(anchor, ())) == 1
                and old_anchors[anchor][0] in previous_set):
            old = old_anchors[anchor][0]
            statuses[unit] = ("modified", old)
            matched.add(old)
    previous = [unit for unit in previous if unit not in matched]
    unresolved = [unit for unit in remaining if unit not in statuses]
    for unit in unresolved:
        statuses[unit] = ("unknown" if previous else "new", None)
    return statuses, previous if not unresolved else [], previous if unresolved else []


def compare(before, after, renamed, *, complete):
    if not complete:
        return {unit: ("unknown", None) for unit in after}, [], before
    old_files = _group(before, lambda unit: unit.display_path)
    new_files = _group(after, lambda unit: renamed.get(unit.display_path, unit.display_path))
    statuses, resolved, ambiguous = {}, [], []
    for path in sorted(old_files.keys() | new_files.keys()):
        matches, gone, unclear = _match_file(old_files[path], new_files[path])
        statuses.update(matches)
        resolved.extend(gone)
        ambiguous.extend(unclear)
    return statuses, resolved, ambiguous


def finding_dict(unit, status, previous=None, *, relation):
    finding = unit.to_dict()
    identity = [unit.service_name, unit.display_path, unit.file_type, _prediction(unit), _anchor(unit), _evidence(unit)]
    fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode("utf-8")).hexdigest()
    kind = "Bloque de configuración" if unit.file_type == "configuration" else "Unidad de código estático"
    evidence = [kind]
    if unit.api_context or unit.authentication_route_lines or unit.next_middleware_context:
        evidence.append("Contexto HTTP detectado por el analizador")
    if unit.cwe_id:
        evidence.append(f"Pista sintáctica corroborada por la clasificación: {unit.cwe_id}")
    finding.update({
        "code_snippet": "",
        "evidence": ". ".join(evidence) + ".",
        "fingerprint": fingerprint,
        "change_relation": relation,
        "change_status": status,
        "previous_finding_id": previous.to_dict()["id"] if previous else None,
    })
    return finding
