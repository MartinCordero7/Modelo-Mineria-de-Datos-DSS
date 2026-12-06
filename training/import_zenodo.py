"""Muestreo local de pares corregidos de Zenodo, DOI 10.5281/zenodo.13870382."""

import ast
import csv
import hashlib
import re
import textwrap
import warnings
from collections import Counter
from pathlib import Path

from tree_sitter import Language, Parser
import tree_sitter_javascript

from vulnminer.classification.cwe_mapper import CweMapper
from training.prepare_dataset import structural_tokens

DOI = "https://doi.org/10.5281/zenodo.13870382"
FILES = {
    "python": ("data_Python.csv", "58d69d6d4449c47d7805cb1c893f48de03c0e425e76ba7d615ed3734b6ad520f"),
    "javascript": ("data_JavaScript.csv", "bd59de315ff9128e7bddd885a982ecb1a993292f28dac25d72fdbf52206db693"),
}
EXCLUDED_NAMES = re.compile(
    r"(?:^|[\\/._-])(?:tests?|testcases?|fixtures?|poc|exploit|spec|dist|build|vendor|min|bundle)(?:[\\/._-]|$)",
    flags=re.IGNORECASE,
)
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
REPOSITORY = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+")
MAX_PAIRS_PER_PROJECT = 60


def _valid_python(code):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            ast.parse(code)
        return True
    except (SyntaxError, ValueError, RecursionError):
        return False


def _materialize(row, language, before, after, cve, labels):
    repository = row["repo_url"].lower()
    pair = f"ZEN-{language}-{row['index']}"
    filename, _ = FILES[language]
    for code, phase, vulnerable in ((before, "before", 1), (after, "after", 0)):
        yield {
            "id": f"{pair}-{phase}", "code_snippet": code, "language": language,
            "source": "ZENODO-13870382", "source_ref": f"{DOI} [{filename}, index={row['index']}, {phase}]",
            "project_id": repository, "origin_project": repository, "external_project": repository,
            "vulnerability_type": f"{row['cwe_id']} ({cve})", "file_path": row["file_name"],
            "is_vulnerable": vulnerable, "cwe_id": row["cwe_id"] if vulnerable else "",
            "owasp_web": "|".join(labels) if vulnerable else "", "owasp_api": "",
            "file_type": "source_code", "example_type": "public_patch_pair",
            "pair_id": pair, "advisory_id": cve, "source_license": "MIT (compilación Zenodo)",
        }


def import_pairs(directory: Path):
    mapper = CweMapper()
    parser = Parser(Language(tree_sitter_javascript.language()))
    csv.field_size_limit(25_000_000)
    selected = []
    audit = {}
    projects = Counter()
    signatures = set()
    for language, (filename, expected) in FILES.items():
        path = directory / filename
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"El CSV {filename} no coincide con la publicación 13870382")
        summary = Counter()
        with path.open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                summary["source_rows"] += 1
                repository = row["repo_url"].lower()
                cve = CVE.fullmatch(row["cve_id"])
                labels, _ = mapper.categories_for(row["cwe_id"])
                if (not cve or not labels or not REPOSITORY.fullmatch(repository)
                        or EXCLUDED_NAMES.search(row["file_name"])):
                    summary["missing_scope_or_provenance"] += 1
                    continue
                before = textwrap.dedent(row["vul_code"]).strip()
                after = textwrap.dedent(row["patch"]).strip()
                if not (40 <= len(before) <= 3000 and 40 <= len(after) <= 3000):
                    summary["out_of_range"] += 1
                    continue
                pair_signatures = (structural_tokens(before), structural_tokens(after))
                if pair_signatures[0] == pair_signatures[1] or (language, *pair_signatures) in signatures:
                    summary["redundant_pair"] += 1
                    continue
                if language == "python":
                    syntax_valid = _valid_python(before) and _valid_python(after)
                else:
                    syntax_valid = all(not parser.parse(code.encode("utf-8")).root_node.has_error
                                       for code in (before, after))
                if not syntax_valid:
                    summary["invalid_syntax"] += 1
                    continue
                if projects[repository] >= MAX_PAIRS_PER_PROJECT:
                    summary["project_cap"] += 1
                    continue
                projects[repository] += 1
                signatures.add((language, *pair_signatures))
                selected.extend(_materialize(row, language, before, after, cve[0], labels))
                summary["selected_pairs"] += 1
        audit[language] = {"file": filename, "sha256": expected, **summary}
    return selected, audit
