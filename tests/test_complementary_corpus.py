import pandas as pd

from training.build_complementary_dataset import isolate_pairs, source_units
from training.compare_corpora import common_folds


def test_source_units_keep_full_function_and_decorator():
    content = b"@decorate\ndef calculate(value):\n    return abs(value)\n\nother = 1\n"
    unit = source_units(content, "python")[0]
    assert (unit.name, unit.start, unit.end) == ("calculate", 1, 3)
    assert unit.text.endswith("return abs(value)")


def test_isolation_keeps_complete_pairs_and_excludes_existing_projects():
    def pair(name, project, partition, texts):
        return [
            dict(id=f"{name}-{label}", code_snippet=text, language="python", source="reviewed",
                 origin_project=project, external_project=project, file_path="example.py",
                 pair_id=name, advisory_id=name, source_partition=partition, is_vulnerable=label,
                 owasp_api="API4:2023" if label else "", cwe_id="CWE-770" if label else "", owasp_web="")
            for label, text in enumerate(texts)
        ]

    known = pd.DataFrame(pair("old", "known", "development", ["x = 1", "x = 1 + 2"]))
    known["previous_group"] = ""
    from training.prepare_dataset import prepare

    known, _ = prepare(known)
    expected = pair("good", "new", "holdout", ["def run(x):\n    return abs(x)", "def run(x):\n    return min(x, 1)"])
    overlap = pair("overlap", "known", "development", ["y = list(range(2))", "y = [1, 2, 3]"])
    parts, _ = isolate_pairs(pd.DataFrame(expected + overlap), {"historical": known})
    assert set(parts["holdout"].pair_id) == {"good"}
    assert parts["development"].empty


def test_shared_group_folds_hold_out_projects_from_both_training_corpora():
    def grouped(prefix):
        return pd.DataFrame({"id": [f"{prefix}{i}" for i in range(8)],
                             "is_vulnerable": [0, 1] * 4,
                             "similarity_group": [f"{prefix}{i // 2}" for i in range(8)]})

    original, new = grouped("old"), grouped("new")
    folds = common_folds(original, new, seed=42)
    assert len(folds) == 4
    for fit_a, fit_b, held in folds:
        assert not set(held.similarity_group).intersection(fit_a.similarity_group, fit_b.similarity_group)
        assert set(fit_a.similarity_group).isdisjoint(held.similarity_group)
        assert set(fit_b.similarity_group).isdisjoint(held.similarity_group)
    assert sorted(item for _, _, held in folds for item in held.id) == sorted([*original.id, *new.id])
