from nbformat.v4 import new_code_cell, new_notebook
import pytest

from training import create_notebooks as generator
from training import create_notebooks_3_4_5 as selected


def test_notebook_execution_locates_repository_from_another_directory(tmp_path, monkeypatch):
    project = tmp_path / "project"
    audit = project / "data/local/sample_audit.json"
    metrics = project / "src/vulnminer/resources/model_metadata.json"
    for path in (audit, metrics):
        path.parent.mkdir(parents=True)
        path.write_text('{"dataset_sha256": "matching"}', encoding="utf-8")
    monkeypatch.setattr(generator, "ROOT", project)
    monkeypatch.chdir(tmp_path)
    notebook = new_notebook(cells=[new_code_cell(generator.SETUP + "\nprint(root.name)")])

    generator.execute_notebook(notebook)

    assert notebook.cells[0].outputs[0].text.strip() == "project"


def test_selected_notebooks_execute_by_default(monkeypatch):
    calls = []
    monkeypatch.setattr(selected, "write_notebooks", lambda **kwargs: calls.append(kwargs))

    selected.main([])

    assert calls == [{"execute": True, "names": ("03_modify", "04_model", "05_assess")}]


def test_existing_outputs_survive_a_later_notebook_execution_error(tmp_path, monkeypatch):
    destination = tmp_path / "notebooks"
    destination.mkdir()
    existing = destination / "03_modify.ipynb"
    existing.write_text("previous output", encoding="utf-8")
    monkeypatch.setattr(generator, "ROOT", tmp_path)
    monkeypatch.setattr(generator, "PHASES", {
        "03_modify": lambda: [new_code_cell("print('new output')")],
        "04_model": lambda: [new_code_cell("raise ValueError('invalid input')")],
    })

    with pytest.raises(ValueError, match="invalid input"):
        generator.write_notebooks(execute=True, names=("03_modify", "04_model"))

    assert existing.read_text(encoding="utf-8") == "previous output"
