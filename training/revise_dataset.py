"""Amplía el corpus sin utilizar la prueba histórica para el desarrollo."""

import argparse
import ast
import hashlib
import json
import re
import textwrap
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

import numpy as np
import pandas as pd
from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

from vulnminer.analyzers.base import MAX_UNIT_CHARS
from vulnminer.classification.cwe_mapper import CweMapper
from vulnminer.ml.pipeline import prepare_multilabel_targets
from training.import_zenodo import EXCLUDED_NAMES
from training.prepare_dataset import PARTITION_KEYS, SEED, partition_values, prepare, write_partitions

ROOT = Path(__file__).resolve().parents[1]
METADATA = ROOT / "data/metadata"
BASELINE = ROOT / "data/local"
OUTPUT = BASELINE / "v2_0_1"
FOCUS = {
    f"CWE-{number}" for number in (
        22, 89, 200, 201, 209, 215, 284, 285, 287, 294, 295, 306, 307, 319, 327, 328, 345,
        347, 384, 489, 502, 522, 613, 639, 770, 798, 862, 863, 915, 918, 942, 1004, 1275,
    )
}
PROJECT = re.compile(r"[\w.-]+/[\w.-]+")
REVISION = re.compile(r"[a-f0-9]{40}")
ADVISORY = re.compile(r"(?:CVE-\d{4}-\d{4,}|GHSA-[\w-]+)")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked_archive(directory, spec):
    path = directory / spec["file"]
    if digest(path) != spec["sha256"]:
        raise ValueError(f"Archivo externo distinto del registrado: {path.name}")
    return ZipFile(path)


def _language(path):
    suffix = Path(path).suffix.lower()
    if suffix in {".ts", ".tsx", ".mts", ".cts"}:
        return "typescript"
    if suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        return "javascript"
    return ""


def _valid_fragment(parser, code):
    source = code.encode("utf-8")
    return any(not parser.parse(fragment).root_node.has_error
               for fragment in (source, b"class Context {\n" + source + b"\n}", b"(" + source + b")"))


def _public_row(entry, review, aliases, pair_id, web, cwes, *, partition):
    project = "https://github.com/" + entry["project"].lower()
    vulnerable = entry["label"] == 1
    path = entry["file"]
    location = entry["loc"]
    start, end = location["start_line"], location["end_line"]
    return {
        "id": "JSV-" + hashlib.sha256(entry["id"].encode()).hexdigest()[:20],
        "code_snippet": entry["body"].strip(),
        "language": _language(path),
        "source": "JSVUL-18195839",
        "source_ref": f"{project}/blob/{entry['sha']}/{path}#L{start}-L{end}",
        "source_record": entry["id"],
        "project_id": project, "origin_project": project, "external_project": project,
        "file_path": path, "file_type": "source_code", "example_type": "public_patch_pair",
        "vulnerability_type": "|".join(cwes),
        "is_vulnerable": int(vulnerable), "cwe_id": "|".join(cwes) if vulnerable else "",
        "owasp_web": "|".join(web) if vulnerable else "",
        "owasp_api": "|".join(sorted({row["category"] for row in review})) if vulnerable else "",
        "pair_id": pair_id, "advisory_id": "|".join(aliases),
        "source_license": "CC BY 4.0 (compilación JsVul)", "source_partition": partition,
        "negative_scope": "" if vulnerable else "Versión corregida respecto de los avisos citados.",
        "review_ref": "|".join(row["reference"] for row in review),
        "review_scope": " ".join(row["scope"] for row in review),
    }


def import_jsvul(directory, manifest, *, unused_javascript_split=None):
    spec = manifest["jsvul"]
    with checked_archive(directory, spec) as archive:
        members = {
            partition: [json.loads(line) for line in archive.open(partition + ".jsonl")]
            for partition in ("train", "val", "test")
        }
    index = {row["id"]: (partition, row) for partition, rows in members.items() for row in rows}
    manual = {(item["cve"], item["project"], item["function_name"]): item for item in manifest["api_reviews"]}
    web_map = CweMapper().web_map
    parsers = {
        "javascript": Parser(Language(tree_sitter_javascript.language())),
        "typescript": Parser(Language(tree_sitter_typescript.language_typescript())),
        "tsx": Parser(Language(tree_sitter_typescript.language_tsx())),
    }
    rows = []
    used = set()
    summary = Counter()
    if unused_javascript_split not in (None, "train", "val"):
        raise ValueError("La reserva solo puede usar JS omitido en train o val de JsVul")
    partitions = {unused_javascript_split: members[unused_javascript_split]} if unused_javascript_split else members
    for partition, entries in partitions.items():
        for entry in entries:
            if entry["label"] != 1 or entry.get("paired_id") not in index:
                continue
            paired_part, patched = index[entry["paired_id"]]
            project, path = entry["project"].lower(), entry["file"]
            aliases = sorted({value for row in (entry, patched)
                              for field in ("cve", "ghsa") for value in row.get(field, [])
                              if ADVISORY.fullmatch(value)})
            review = [manual[key] for alias in aliases
                      if (key := (alias, project, entry["name"])) in manual]
            cwes = sorted(set(entry.get("cwe", [])))
            labels = sorted({label for cwe in cwes for label in web_map.get(cwe, [])})
            language = _language(path)
            max_chars = MAX_UNIT_CHARS if review else 5000
            if unused_javascript_split and (language != "javascript" or review):
                continue
            if not (paired_part == partition and patched["label"] == 0 and patched["project"] == entry["project"]
                    and PROJECT.fullmatch(project)
                    and aliases and language and (labels or review) and set(cwes) & FOCUS
                    and (unused_javascript_split or partition == "test" or language == "typescript" or review)
                    and not EXCLUDED_NAMES.search(path)
                    and all(REVISION.fullmatch(row["sha"]) and _language(row["file"]) == language
                            and 25 <= len(row["body"].strip()) <= max_chars for row in (entry, patched))):
                continue
            before, after = (row["body"].strip() for row in (entry, patched))
            pair_key = (project, tuple(aliases), path, entry["name"], entry["loc"]["start_line"])
            if before == after or pair_key in used or patched["id"] in used:
                continue
            parser = parsers["tsx" if path.endswith(".tsx") else language]
            if not all(_valid_fragment(parser, code) for code in (before, after)):
                continue
            used.update((pair_key, patched["id"]))
            pair_id = "JSV-" + hashlib.sha256(entry["id"].encode()).hexdigest()[:20]
            rows.extend(_public_row(row, review, aliases, pair_id, labels, cwes, partition=partition)
                        for row in (entry, patched))
            summary[partition] += 1
    return pd.DataFrame(rows), dict(summary)


def _control_range(content, selector):
    if isinstance(selector, list):
        return selector
    node = next(node for node in ast.parse(content).body if getattr(node, "name", None) == selector)
    return min([node.lineno, *(item.lineno for item in node.decorator_list)]), node.end_lineno


def import_controls(directory, manifest):
    rows = []
    for name, spec in manifest["control_sources"].items():
        project = "https://github.com/" + spec["project"]
        with checked_archive(directory, spec) as archive:
            prefix = archive.namelist()[0].split("/")[0] + "/"
            license_text = archive.read(prefix + "LICENSE").decode("utf-8")
            if "Permission is hereby granted" not in license_text:
                raise ValueError(f"Revisar licencia del archivo {spec['file']}")
            for idx, case in enumerate(manifest["controls"]):
                if case["source"] != name:
                    continue
                file = case["file"]
                content = archive.read(prefix + file).decode("utf-8")
                first, last = _control_range(content, case["selector"])
                lines = content.splitlines()
                if not 1 <= first <= last <= len(lines):
                    raise ValueError(f"Ubicación fuera del archivo fijo: {file}")
                snippet = textwrap.dedent("\n".join(lines[first - 1:last])).strip()
                rows.append({
                    "id": f"CONTROL-{name}-{idx + 1:02d}", "code_snippet": snippet,
                    "language": spec["language"], "framework": spec["framework"],
                    "source": "CONTROLES-API-REVISADOS", "origin_project": project,
                    "project_id": project, "external_project": project, "file_path": file,
                    "source_ref": f"{project}/blob/{spec['commit']}/{file}#L{first}-L{last}",
                    "source_license": spec["license"], "example_type": "reviewed_control",
                    "vulnerability_type": case["scope"], "negative_scope": case["reason"],
                    "file_type": "source_code", "is_vulnerable": 0, "cwe_id": "", "owasp_web": "", "owasp_api": "",
                })
    return pd.DataFrame(rows)


def split_development(development):
    """Estratifica la validación por grupos utilizando únicamente candidatas de desarrollo."""
    groups, row_groups = np.unique(development.similarity_group, return_inverse=True)
    by_class = np.zeros((len(groups), 2), dtype=int)
    np.add.at(by_class, (row_groups, development.is_vulnerable.to_numpy()), 1)
    labels = prepare_multilabel_targets(development)
    by_label = np.zeros((len(groups), labels.shape[1]), dtype=int)
    np.add.at(by_label, row_groups, labels)
    extendable = (by_label > 0).sum(axis=0) >= 2
    label_totals = by_label.sum(axis=0)[extendable]
    desired = by_class.sum(axis=0) * 0.20
    random = np.random.default_rng(SEED)
    best = None
    for mask in random.random((6000, len(groups))) < 0.20:
        count = by_class[mask].sum(axis=0)
        if any(count == 0) or any(by_class.sum(axis=0) == count):
            continue
        with_positives = by_label[mask].sum(axis=0)[extendable]
        coverage_gap = np.count_nonzero((with_positives == 0) | (with_positives == label_totals))
        cost = (coverage_gap, np.abs((count - desired) / desired).sum())
        if best is None or cost < best[0]:
            best = cost, mask
    if best is None:
        raise ValueError("No es posible separar la validación con ambas clases")
    validation = development.similarity_group.isin(groups[best[1]])
    return development.loc[~validation], development.loc[validation]


def assemble(baseline, historical_test, jsvul, controls):
    prior = baseline.copy()
    prior["previous_group"] = prior.similarity_group
    prior["source_partition"] = "legacy"
    prior["negative_scope"] = np.where(prior.is_vulnerable.eq(0), "Caso controlado o corrección del aviso original.", "")
    # Nunca abrir un proyecto ya conocido como parte de la nueva prueba.
    test_source = jsvul.source_partition.eq("test")
    previous_projects = partition_values(prior, "external_project")
    future = jsvul.loc[test_source & ~jsvul.external_project.isin(previous_projects)]
    future_projects = partition_values(future, "external_project")
    future_aliases = partition_values(future, "advisory_id")
    development_rows = jsvul.loc[~test_source & ~jsvul.external_project.isin(future_projects)]
    development_rows = development_rows.loc[~development_rows.advisory_id.map(
        lambda aliases: bool(set(aliases.split("|")) & future_aliases)
    )]

    inputs = pd.concat([prior, development_rows, controls, future], ignore_index=True)
    clean, audit = prepare(inputs)
    # Retirar grupos completos que contienen casos de la prueba ya observada.
    legacy_test = clean.id.isin(historical_test.id) | clean.previous_group.isin(historical_test.similarity_group)
    historical_groups = set(clean.loc[legacy_test, "similarity_group"])
    historical_rows = clean.similarity_group.isin(historical_groups)
    available = clean.loc[~historical_rows]
    novel = available.source_partition.eq("test")
    # Una candidata independiente vinculada estructuralmente a desarrollo se descarta.
    development_groups = set(available.loc[~novel, "similarity_group"])
    independent = novel & ~available.similarity_group.isin(development_groups)
    train, validation = split_development(available.loc[~novel])
    test = available.loc[independent]
    if test.is_vulnerable.nunique() != 2:
        raise ValueError("La prueba nueva debe contener ambas clases")
    partitions = {"train": train, "val": validation, "test": test}
    for group in partitions.values():
        for key in PARTITION_KEYS:
            if key != "similarity_group" and partition_values(group, key) & partition_values(historical_test, key):
                raise ValueError(f"Fuga desde la prueba histórica en {key}")
    combined = pd.concat(list(partitions.values()), ignore_index=True)
    if len(combined) < 500 or combined.is_vulnerable.eq(0).sum() < 100:
        raise ValueError(f"Mínimos incumplidos tras el aislamiento: {len(combined)} filas")
    audit.update(
        retained_rows=len(combined), retained_safe=int(combined.is_vulnerable.eq(0).sum()),
        similarity_groups=int(combined.similarity_group.nunique()),
        largest_group=int(combined.similarity_group.value_counts().max()),
        historical_excluded=int(historical_rows.sum()),
        test_rows_with_development_similarity=int((novel & ~independent).sum()),
        test_rows_from_seen_projects=int(test_source.sum() - len(future)),
        test_policy="Solo pares de la prueba cronológica de JsVul sin proyecto ni grupo de desarrollo.",
        target_proportions={"development_train": 0.80, "development_val": 0.20, "test": "held_out_source"},
    )
    return combined, partitions, audit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--sources", type=Path, default=BASELINE / "sources")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    if args.baseline.resolve() == args.output.resolve():
        parser.error("Seleccione un directorio distinto para conservar el corpus base.")
    history = json.loads((METADATA / "assessment_v2_0_0.json").read_text(encoding="utf-8"))
    paths = [args.baseline / f"{stem}.csv" for stem in ("dataset_vulnminer", "test")]
    hashes = [history["dataset_sha256"], history["partition_sha256"]["test"]]
    for path, expected in zip(paths, hashes):
        if digest(path) != expected:
            raise ValueError(f"El corpus base o su prueba no coincide con el registro de 2.0.0: {path.name}")
    baseline, historical_test = [pd.read_csv(path, keep_default_na=False) for path in paths]
    manifest = json.loads((METADATA / "dataset_additions_v2_0_1.json").read_text(encoding="utf-8"))
    jsvul, counts = import_jsvul(args.sources, manifest)
    controls = import_controls(args.sources, manifest)
    combined, parts, audit = assemble(baseline, historical_test, jsvul, controls)
    audit["old_holdout_sha256"] = hashes[1]
    report = write_partitions(combined, parts, audit, args.output, dataset_version="2.0.1",
                              collection={"jsvul_pairs_by_source_split": counts, "reviewed_controls": len(controls)})
    print({key: report[key] for key in ("retained_rows", "retained_safe", "partitions", "historical_excluded",
                                        "test_rows_with_development_similarity", "collection")})


if __name__ == "__main__":
    main()
