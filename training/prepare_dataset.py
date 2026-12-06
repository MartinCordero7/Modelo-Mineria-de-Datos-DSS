"""Limpieza y partición reproducible del corpus controlado."""

import hashlib
import json
import keyword
import re
from difflib import SequenceMatcher
from itertools import combinations
from pathlib import Path

import numpy as np
import pandas as pd

SEED = 42
SIMILARITY = 0.85
SHINGLE_SIMILARITY = 0.80
PROPORTIONS = (0.70, 0.15, 0.15)
NAMES = ("train", "val", "test")
LABEL_FIELDS = ["is_vulnerable", "cwe_id", "owasp_web", "owasp_api"]
PARTITION_KEYS = ("id", "code_sha256", "structural_sha256", "similarity_group",
                  "pair_id", "external_project", "advisory_id")
OUTPUT = Path(__file__).resolve().parents[1] / "data/processed"
TOKEN = re.compile(
    r'''\#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|'''
    r'''\x60(?:\\.|[^\x60\\])*\x60|\d+(?:\.\d+)?|[^\W\d]\w*|\S'''
)
KEYWORDS = set(keyword.kwlist) | set(
    "const let function new throw catch public private readonly true false null export "
    "from user expose run cmd entrypoint services ports".split()
)


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def structural_tokens(text):
    """Firma conservadora con los operadores y palabras reservadas del código."""
    result = []
    for token in TOKEN.findall(text):
        if token.startswith(("#", "//", "/*")):
            continue
        if token[0] in "'\"\x60" or token[0].isdigit():
            result.append("LITERAL")
        elif token.lower() not in KEYWORDS and (token[0].isalpha() or token[0] == "_"):
            result.append("IDENTIFIER")
        else:
            result.append(token.lower())
    return tuple(result)


def partition_values(rows, field):
    if field == "advisory_id":
        return {alias for value in rows[field] for alias in value.split("|") if alias}
    return set(rows[field]) - {""}


def similarity_groups(rows):
    """Componentes conexos por similitud, con los cambios transitivos agrupados."""
    if rows.empty:
        return pd.Series(index=rows.index, dtype="str")
    components = list(range(len(rows)))

    def root(index):
        while index != components[index]:
            components[index] = components[components[index]]
            index = components[index]
        return index

    signatures = [structural_tokens(text) for text in rows.code_snippet]
    shingles = [set(zip(tokens, tokens[1:], tokens[2:])) for tokens in signatures]
    positions = pd.Series(range(len(rows)), index=rows.index)
    related = ["code_sha256", "structural_sha256", "pair_id", "external_project", "previous_group"]
    for field in related:
        if field not in rows:
            continue
        for key, items in rows.groupby(field, sort=False):
            if not key:
                continue
            members = positions.loc[items.index].tolist()
            for member in members[1:]:
                components[root(member)] = root(members[0])
    if "advisory_id" in rows:
        by_advisory = {}
        for index, aliases in zip(positions, rows.advisory_id):
            for alias in aliases.split("|"):
                if alias:
                    by_advisory.setdefault(alias, []).append(index)
        for members in by_advisory.values():
            for member in members[1:]:
                components[root(member)] = root(members[0])

    comparable = rows.language.replace("typescript", "javascript")
    for _, language_rows in rows.groupby(comparable, sort=False):
        for left, right in combinations(positions.loc[language_rows.index], 2):
            if root(left) == root(right):
                continue
            first, second = signatures[left], signatures[right]
            if first == second:
                components[root(right)] = root(left)
                continue
            if not first or not second or 2 * min(len(first), len(second)) / (len(first) + len(second)) < SIMILARITY:
                continue
            if max(len(first), len(second)) <= 80:
                # La coincidencia Ratcliff-Obershelp puede cambiar con el orden.
                similar = max(SequenceMatcher(None, first, second, autojunk=False).ratio(),
                              SequenceMatcher(None, second, first, autojunk=False).ratio()) >= SIMILARITY
            else:
                union = len(shingles[left] | shingles[right])
                similar = bool(union and len(shingles[left] & shingles[right]) / union >= SHINGLE_SIMILARITY)
            if similar:
                components[root(right)] = root(left)
    return pd.Series(
        ["G-" + sha256(rows.iloc[root(i)].code_snippet)[:16] for i in range(len(rows))],
        index=rows.index,
        dtype="str",
    )


def prepare(raw):
    rows = raw.fillna("").copy()
    if "origin_project" not in rows:
        rows["origin_project"] = ""
    local = rows.origin_project.eq("")
    rows.loc[local, "historical_source"] = rows.loc[local, "source"]
    rows.loc[local, "source"] = "VULNMINER-CONTROLADO"
    rows.loc[local, "source_ref"] = "training/build_dataset.py#" + rows.loc[local, "id"]
    rows.loc[local, "origin_project"] = "VULNMINER"
    rows.loc[local, "example_type"] = "controlled"
    rows.loc[local, "framework"] = np.where(rows.loc[local, "language"].eq("typescript"), "NestJS", "")
    for field in ("pair_id", "external_project", "advisory_id", "source_license", "file_path", "historical_source"):
        if field not in rows:
            rows[field] = ""
    rows = rows.fillna("")
    for field in LABEL_FIELDS[1:]:
        rows[field] = rows[field].replace("None", "").str.strip()
    # CWE-16 agrupa configuraciones. Se conserva la etiqueta OWASP documentada.
    rows.loc[rows.cwe_id.eq("CWE-16"), "cwe_id"] = ""
    valid = (
        rows.id.ne("") & ~rows.id.duplicated(keep=False)
        & rows.code_snippet.str.strip().ne("") & rows.language.ne("")
        & rows.is_vulnerable.isin([0, 1])
        & ((rows.is_vulnerable.eq(0) & rows[LABEL_FIELDS[1:]].eq("").all(axis=1))
           | (rows.is_vulnerable.eq(1) & rows[LABEL_FIELDS[1:]].ne("").any(axis=1)))
    )
    rows = rows.loc[valid].reset_index(drop=True)
    rows["code_snippet"] = rows.code_snippet.str.replace("\r\n", "\n", regex=False)
    rows["code_sha256"] = rows.code_snippet.map(sha256)
    rows["structural_sha256"] = [
        sha256(language + "\0" + " ".join(structural_tokens(code)))
        for language, code in zip(rows.language, rows.code_snippet)
    ]
    conflicting = rows.groupby("code_sha256")[LABEL_FIELDS].transform("nunique").gt(1).any(axis=1)
    usable = rows.loc[~conflicting].copy()
    usable["similarity_group"] = similarity_groups(usable)
    exact = usable.drop_duplicates("code_sha256")
    # Se conservan etiquetas distintas, incluidos pares corregidos dentro del grupo.
    clean = exact.drop_duplicates(["structural_sha256", *LABEL_FIELDS]).reset_index(drop=True)
    report = {
        "raw_rows": len(raw),
        "invalid_rows": int((~valid).sum()),
        "conflicting_exact_rows": int(conflicting.sum()),
        "exact_duplicates_removed": len(usable) - len(exact),
        "structural_duplicates_removed": len(exact) - len(clean),
        "retained_rows": len(clean),
        "retained_safe": int(clean.is_vulnerable.eq(0).sum()),
        "similarity_groups": int(clean.similarity_group.nunique()),
        "similarity_threshold": SIMILARITY,
        "shingle_similarity_threshold": SHINGLE_SIMILARITY,
        "removed_ids": sorted(set(raw.id) - set(clean.id)),
    }
    return clean, report


def split(rows):
    """Busca proporciones y balance binario entre asignaciones completas de grupos."""
    sizes = rows.groupby(["similarity_group", "is_vulnerable"]).size().unstack(fill_value=0)
    counts = sizes.to_numpy()
    sources = rows.groupby(["similarity_group", "source"]).size().unstack(fill_value=0).reindex(sizes.index)
    by_source = sources.to_numpy()
    targets = np.asarray(PROPORTIONS)[:, None] * counts.sum(axis=0)
    source_targets = np.asarray(PROPORTIONS)[:, None] * by_source.sum(axis=0)
    rng = np.random.default_rng(SEED)
    best = None
    best_cost = float("inf")
    # Solo la distribución binaria interviene en el muestreo estratificado.
    for _ in range(6000):
        choices = rng.choice(3, size=len(sizes), p=PROPORTIONS)
        totals = np.stack([counts[choices == index].sum(axis=0) for index in range(3)])
        if (totals == 0).any():
            continue
        source_totals = np.stack([by_source[choices == index].sum(axis=0) for index in range(3)])
        cost = np.abs((totals - targets) / targets).sum()
        cost += np.abs((source_totals - source_targets) / source_targets).mean()
        if cost < best_cost:
            best_cost = cost
            best = choices
    if best is None:
        raise ValueError("Grupos insuficientes para una partición con ambas clases")
    assigned = dict(zip(sizes.index, best))
    keys = rows.similarity_group.map(assigned)
    return {name: rows.loc[keys.eq(index)] for index, name in enumerate(NAMES)}


def write_dataset(raw, output=OUTPUT, *, collection=None):
    clean, report = prepare(raw)
    partitions = split(clean)
    return write_partitions(clean, partitions, report, output, collection=collection)


def write_partitions(clean, partitions, report, output, *, collection=None, dataset_version="2.0"):
    intersections = {}
    for left, right in combinations(partitions, 2):
        overlap = {key: len(partition_values(partitions[left], key) & partition_values(partitions[right], key))
                   for key in PARTITION_KEYS}
        if any(overlap.values()):
            raise ValueError(f"Contaminación entre {left} y {right}: {overlap}")
        intersections[f"{left}/{right}"] = overlap
    output.mkdir(parents=True, exist_ok=True)
    dataset_path = output / "dataset_vulnminer.csv"
    clean.to_csv(dataset_path, index=False, lineterminator="\n")
    report.update(
        dataset_version=dataset_version,
        dataset_sha256=hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
        seed=SEED,
        target_proportions=report.get("target_proportions", dict(zip(NAMES, PROPORTIONS))),
        partitions={},
        intersections=intersections,
        collection=collection or {},
        academic_minimum_met=len(clean) >= 500 and report["retained_safe"] >= 100,
    )
    for name, part in partitions.items():
        path = output / f"{name}.csv"
        part.to_csv(path, index=False, lineterminator="\n")
        report["partitions"][name] = {
            "rows": len(part), "safe": int(part.is_vulnerable.eq(0).sum()),
            "groups": int(part.similarity_group.nunique()),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    report_path = output / "sample_audit.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report
