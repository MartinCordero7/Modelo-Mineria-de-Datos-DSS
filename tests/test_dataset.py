import itertools
import json
from pathlib import Path

import pandas as pd
import pytest

from training.prepare_dataset import prepare, similarity_groups, structural_tokens


def test_variants_and_corrections_are_grouped():
    samples = [
        "def amount(value):\n    return value + 1",
        "def charge(total):\n    return total + 2",
        "def amount(value):\n    return value - 1",
    ]
    rows = pd.DataFrame({"language": ["python"] * 3, "code_snippet": samples})
    assert structural_tokens(samples[0]) == structural_tokens(samples[1])
    assert similarity_groups(rows).nunique() == 1


def test_published_partitions_are_disjoint_and_traceable():
    base = Path(__file__).resolve().parents[1] / "data/processed"
    full = pd.read_csv(base / "dataset_vulnminer.csv", keep_default_na=False)
    splits = [pd.read_csv(base / f"{name}.csv", keep_default_na=False) for name in ("train", "val", "test")]
    assert len(full) == sum(map(len, splits))
    assert full.id.is_unique and full.code_snippet.is_unique
    assert full.source_ref.str.len().min() > 0
    assert set(full.is_vulnerable) == {0, 1}
    assert full.loc[full.is_vulnerable.eq(0), ["cwe_id", "owasp_web", "owasp_api"]].eq("").all().all()
    for left, right in itertools.combinations(splits, 2):
        for column in ("id", "code_sha256", "similarity_group", "structural_sha256"):
            assert set(left[column]).isdisjoint(right[column])
    recomputed = similarity_groups(full)
    assert full.assign(recomputed=recomputed).groupby("recomputed").similarity_group.nunique().max() == 1


def test_conflicting_exact_labels_are_quarantined():
    rows = pd.DataFrame([
        dict(id="one", code_snippet="def observed(): pass", language="python", source="local",
             project_id="origin", vulnerability_type="observed", file_type="source_code",
             is_vulnerable=binary, cwe_id=cwe, owasp_web=web, owasp_api="")
        for binary, cwe, web in [(1, "CWE-89", "A05:2025"), (0, "", "")]
    ])
    rows.loc[1, "id"] = "two"
    clean, report = prepare(rows)
    assert clean.empty
    assert report["conflicting_exact_rows"] == 2


def test_full_corpus_meets_minimum_and_matches_packaged_model():
    root = Path(__file__).resolve().parents[1]
    corpus = root / "data/local"
    published = json.loads((root / "data/metadata/sample_extended_audit.json").read_text(encoding="utf-8"))
    model = json.loads((root / "src/vulnminer/resources/model_metadata.json").read_text(encoding="utf-8"))
    assert published["retained_rows"] >= 500 and published["retained_safe"] >= 100
    assert published["dataset_sha256"] == model["dataset_sha256"]
    assert all(not any(values.values()) for values in published["intersections"].values())
    if not (corpus / "dataset_vulnminer.csv").is_file():
        pytest.skip("Corpus completo regenerable con los CSV de Zenodo")
    full = pd.read_csv(corpus / "dataset_vulnminer.csv", keep_default_na=False)
    assert full.code_snippet.is_unique
    assert full.source_ref.str.len().min() > 0
    assert len(full) == published["retained_rows"]
    assert full.is_vulnerable.eq(0).sum() == published["retained_safe"]
    parts = [pd.read_csv(corpus / f"{name}.csv", keep_default_na=False) for name in ("train", "val", "test")]
    for left, right in itertools.combinations(parts, 2):
        for key in ("code_sha256", "structural_sha256", "similarity_group", "pair_id", "external_project", "advisory_id"):
            assert not (set(left[key]) & set(right[key])) - {""}
    computed = similarity_groups(full)
    assert full.assign(computed=computed).groupby("computed").similarity_group.nunique().max() == 1
