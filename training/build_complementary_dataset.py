"""Construye una ampliación con pares de correcciones revisados y archivos fijados."""

import ast
import hashlib
import json
import textwrap
from dataclasses import dataclass
from pathlib import Path

import pandas as pd
from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

from training.diagnose_model import api_reference, save_json
from training.fourth_api import load_history
from training.prepare_dataset import PARTITION_KEYS, partition_values, prepare, similarity_groups
from training.train_models import sha256
from vulnminer.analyzers.base import MAX_UNIT_CHARS
from vulnminer.analyzers.js_auth_context import walk
from vulnminer.classification.cwe_mapper import CweMapper

LOCAL = Path("data/local/representation")
SOURCES = LOCAL / "sources"
METADATA = Path("data/metadata")
MANIFEST = METADATA / "complementary_sources.json"
AUDIT = METADATA / "complementary_corpus_audit.json"
BASE = Path("data/local/v2_0_1")
API4 = "API4:2023"
LANGUAGES = {
    "javascript": Language(tree_sitter_javascript.language()),
    "typescript": Language(tree_sitter_typescript.language_typescript()),
}


@dataclass(frozen=True)
class Unit:
    name: str
    start: int
    end: int
    text: str


def python_units(content):
    lines = content.splitlines()
    for node in ast.walk(ast.parse(content)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = min([node.lineno, *(decorator.lineno for decorator in node.decorator_list)])
            yield Unit(node.name, first, node.end_lineno, textwrap.dedent("\n".join(lines[first - 1:node.end_lineno])))


def javascript_units(contents, language):
    root = Parser(LANGUAGES[language]).parse(contents).root_node
    if root.has_error:
        raise ValueError("El archivo no se puede analizar con la gramática registrada")
    for node in walk(root):
        if node.type not in {"function_declaration", "method_definition", "function_expression", "arrow_function"}:
            continue
        name = node.child_by_field_name("name")
        if not name and node.parent and node.parent.type == "variable_declarator":
            name = node.parent.child_by_field_name("name")
        start, end = node.start_point.row + 1, node.end_point.row + 1
        yield Unit(name.text.decode("utf-8") if name else "<callback>", start, end, node.text.decode("utf-8"))


def source_units(contents, language):
    if language == "python":
        return list(python_units(contents.decode("utf-8-sig")))
    return list(javascript_units(contents, language))


def historical_corpora():
    known = load_history()
    previous = Path("data/local/fourth_api/api7_reference.csv")
    reference = json.loads((METADATA / "fourth_api_assessment.json").read_text(encoding="utf-8"))
    if sha256(previous) != reference["reference_sha256"]:
        raise ValueError("La reserva API7 no coincide con su huella")
    known["api7"] = pd.read_csv(previous, keep_default_na=False)
    fit = Path("data/local/fourth_api/api7_development.csv")
    receipt = json.loads((METADATA / "fourth_api_development.json").read_text(encoding="utf-8"))
    if sha256(fit) != receipt["fit_sha256"]:
        raise ValueError("El ajuste API7 no coincide con su huella")
    known["api7_previous_fit"] = pd.read_csv(fit, keep_default_na=False)
    return known


def isolation_counts(parts, known):
    return {
        phase: {
            name: {key: len(partition_values(rows, key) & partition_values(history, key)) for key in PARTITION_KEYS}
            for name, history in known.items()
        }
        for phase, rows in parts.items()
    }


def isolate_pairs(raw, known):
    clean, dedup = prepare(raw)
    clean["previous_group"] = "new/" + clean.similarity_group
    historical = [rows.assign(previous_group=f"{name}/" + rows.similarity_group)
                  for name, rows in known.items()]
    combined = pd.concat([clean, *historical], ignore_index=True).fillna("")
    groups = similarity_groups(combined)
    clean["similarity_group"] = groups.iloc[:len(clean)]
    old_groups = set(groups.iloc[len(clean):])
    novelty = clean.loc[~clean.similarity_group.isin(old_groups)]
    cross_partition = novelty.groupby("similarity_group").source_partition.transform("nunique").gt(1)
    separate = novelty.loc[~cross_partition]
    full_pairs = separate.groupby("pair_id").is_vulnerable.transform("nunique").eq(2)
    parts = {name: separate.loc[full_pairs & separate.source_partition.eq(name)].sort_values("id").reset_index(drop=True)
             for name in ("development", "holdout")}
    historical_checks = isolation_counts(parts, known)
    cross_checks = isolation_counts({"holdout": parts["holdout"]}, {"development": parts["development"]})
    checks = [*historical_checks.values(), *cross_checks.values()]
    if any(any(counts.values()) for phase in checks for counts in phase.values()):
        raise ValueError("Se detectó una clave compartida entre corpus")
    return parts, {
        "deduplication": dedup, "excluded_seen_group": len(clean) - len(novelty),
        "excluded_cross_partition_group": int(cross_partition.sum()),
        "excluded_incomplete_pair": int((~full_pairs).sum()),
        "historical_isolation": historical_checks, "new_partition_isolation": cross_checks["holdout"],
    }


def checked_contents(path, expected):
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError(f"El archivo {path.name} no coincide con el manifiesto")
    return content


def read_unit(source, index, phase):
    file = source["units"][index]
    spec = file[phase]
    source_path = SOURCES / source["id"] / spec["cache"]
    contents = checked_contents(source_path, spec["sha256"])
    units = source_units(contents, file["language"])
    matches = [unit for unit in units if unit.name == spec["name"] and unit.start == spec["line"]]
    if len(matches) != 1:
        raise ValueError(f"No se pudo localizar una unidad completa en {source['id']}")
    unit = matches[0]
    if (through := spec.get("through")) is not None:
        neighbors = [neighbor for neighbor in units if neighbor.name == through and neighbor.start > unit.end]
        if len(neighbors) != 1:
            raise ValueError(f"No se pudo localizar el contexto de {source['id']}")
        end = neighbors[0].end
        lines = contents.decode("utf-8-sig").splitlines()
        unit = Unit(unit.name, unit.start, end, textwrap.dedent("\n".join(lines[unit.start - 1:end])))
    if len(unit.text) > MAX_UNIT_CHARS:
        raise ValueError(f"La unidad completa supera el límite de análisis en {source['id']}")
    return unit


def source_rows(source, web_map):
    license_file = source["license"]
    checked_contents(SOURCES / source["id"] / "license.txt", license_file["sha256"])
    repo = f"https://github.com/{source['project']}"
    for i, file in enumerate(source["units"]):
        pair = f"REPR-{source['id']}-{i + 1}"
        before, after = [read_unit(source, i, side) for side in ("before", "after")]
        if before.text == after.text:
            raise ValueError(f"La corrección no cambia la unidad {pair}")
        for phase, label, unit in (("before", 1, before), ("after", 0, after)):
            labels = sorted({tag for cwe in source["cwe"] for tag in web_map.get(cwe, [])})
            revision = source["revisions"][phase]
            yield {
                "id": f"{pair}-{phase}", "code_snippet": unit.text, "source": "UPSTREAM-RESOURCE-REVIEW",
                "language": file["language"], "framework": source["framework"],
                "source_ref": f"{repo}/blob/{revision}/{file['path']}#L{unit.start}-L{unit.end}",
                "origin_project": repo, "external_project": repo, "project_id": repo,
                "file_path": file["path"], "file_type": "source_code", "example_type": "public_patch_pair",
                "is_vulnerable": label, "owasp_api": API4 if label else "",
                "owasp_web": "|".join(labels) if label else "", "cwe_id": "|".join(source["cwe"]) if label else "",
                "vulnerability_type": source["family"], "review_ref": source["reference"],
                "review_scope": source["scope"], "advisory_id": "|".join(source["aliases"]),
                "source_license": license_file["spdx"], "source_partition": source["partition"], "pair_id": pair,
                "previous_group": source.get("lineage", ""),
                "negative_scope": "" if label else "Corrección acotada al aviso y a la unidad enlazada.",
                "line": unit.start, "line_end": unit.end,
            }


def describe(rows):
    size = rows.similarity_group.value_counts()
    return {
        "rows": len(rows), "classes": rows.is_vulnerable.value_counts().to_dict(),
        "projects": int(rows.external_project.replace("", pd.NA).nunique()),
        "groups": int(len(size)), "dominant": int(size.iloc[0]), "dominant_fraction": float(size.iloc[0] / len(rows)),
        "languages": rows.language.value_counts().to_dict(), "frameworks": rows.framework.value_counts().to_dict(),
        "sources": rows.source.value_counts().to_dict(), "families": rows.vulnerability_type.value_counts().to_dict(),
        "categories": {field: rows[field].str.split("|").explode().loc[lambda values: values.ne("")].value_counts().to_dict()
                       for field in ("owasp_api", "owasp_web")},
    }


def build():
    plan = json.loads(MANIFEST.read_text(encoding="utf-8"))
    known = historical_corpora()
    base = known["active"]
    web_map = CweMapper().web_map
    raw = pd.DataFrame(row for source in plan["sources"] for row in source_rows(source, web_map))
    parts, audits = isolate_pairs(raw, known)
    if any(rows.is_vulnerable.nunique() != 2 for rows in parts.values()):
        raise ValueError("La ampliación carece de pares completos para desarrollo o reserva")
    complement = pd.concat(list(parts.values()), ignore_index=True)
    sets = {"complementary": complement, **parts}
    for name, rows in sets.items():
        rows.to_csv(LOCAL / f"{name}.csv", index=False, lineterminator="\n")
    train = pd.read_csv(BASE / "train.csv", keep_default_na=False)
    validation = pd.read_csv(BASE / "val.csv", keep_default_na=False)
    old_dev = pd.concat([train, validation], ignore_index=True)
    combined_dev = pd.concat([old_dev, parts["development"]], ignore_index=True)
    gaps = {}
    for index in (3, 4, 5, 7, 10):
        label = f"API{index}:2023"
        targets = api_reference(train, label)
        gaps[label] = {str(y): {"rows": int((targets == y).sum()),
                               "groups": int(train.loc[targets == y, "similarity_group"].nunique())}
                       for y in (0, 1)}
    save_json(AUDIT, {
        "manifest_sha256": sha256(MANIFEST), "historical_sha256": sha256(BASE / "dataset_vulnminer.csv"),
        "sha256": {name: sha256(LOCAL / f"{name}.csv") for name in sets},
        "policy": plan["partition_policy"], "availability_on_original_fit": gaps,
        "retained_projects": sorted(complement.external_project.unique()),
        "dataset_statistics": {"historical": describe(base), "original_fit": describe(train),
                               "original_development": describe(old_dev), "combined_development": describe(combined_dev),
                               **{name: describe(rows) for name, rows in sets.items()}},
        **audits,
    })


if __name__ == "__main__":
    build()
