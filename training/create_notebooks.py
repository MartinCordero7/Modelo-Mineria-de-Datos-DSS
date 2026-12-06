"""Genera los cinco cuadernos SEMMA y, opcionalmente, sus salidas verificadas."""

import argparse
from collections.abc import Iterable
from pathlib import Path

import nbformat
from nbformat import NotebookNode
from nbformat.v4 import new_code_cell, new_markdown_cell, new_notebook, new_output

ROOT = Path(__file__).resolve().parents[1]
SETUP = """
from pathlib import Path
import hashlib
import json
import pandas as pd
from IPython.display import display
root = globals().get("_vulnminer_project_root")
if root is None:
    current = Path.cwd()
    root = next((path for path in (current, *current.parents)
                 if (path / "training/create_notebooks.py").is_file()), None)
if root is None:
    raise FileNotFoundError("Abra el cuaderno desde el repositorio de VULNMINER o su carpeta notebooks.")
data = root / "data/local"
if not (data / "sample_audit.json").is_file():
    raise FileNotFoundError("Genere el corpus completo con python -m training.build_dataset --zenodo-dir data/local/sources")
audit = json.loads((data / "sample_audit.json").read_text(encoding="utf-8"))
published = json.loads((root / "src/vulnminer/resources/model_metadata.json").read_text(encoding="utf-8"))
if audit["dataset_sha256"] != published["dataset_sha256"]:
    raise ValueError("El corpus local y los modelos corresponden a versiones distintas. Revise sus huellas SHA-256.")
def read(name):
    return pd.read_csv(data / f"{name}.csv", keep_default_na=False)
"""
FIGURES = """
import io
import matplotlib.pyplot as plt
from IPython.display import Image
plt.style.use("seaborn-v0_8-whitegrid")
def render(fig):
    fig.tight_layout()
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", dpi=130, bbox_inches="tight")
    plt.close(fig)
    display(Image(data=buffer.getvalue()))
def bars(series, title, xlabel, ylabel="Registros"):
    ax = series.plot.bar(figsize=(9, 3.4), color="#175980", title=title, rot=25)
    ax.set(xlabel=xlabel, ylabel=ylabel)
    render(ax.figure)
"""


def sample():
    return [
        new_markdown_cell("# 01 · Sample\n\n"
            "Se combinan casos controlados locales y pares de corrección de Zenodo. "
            "Los negativos externos representan la etiqueta de la corrección del aviso de referencia. "
            "Los proyectos reales, los pares del mismo aviso y los grupos estructurales se mantienen juntos."),
        new_code_cell(SETUP + """
frame = read("dataset_vulnminer")
assert hashlib.sha256((data / "dataset_vulnminer.csv").read_bytes()).hexdigest() == audit["dataset_sha256"]
display(frame.groupby(["source", "example_type", "language", "is_vulnerable"]).size().rename("filas").to_frame())
display(pd.DataFrame(audit["partitions"]).T)
display(pd.DataFrame(audit["intersections"]).T)
display(pd.DataFrame(audit["collection"]).T.fillna(0))
print("Registros limpios", audit["retained_rows"], "| Negativos", audit["retained_safe"])
print("Copias exactas retiradas", audit["exact_duplicates_removed"])
print("Copias estructurales retiradas", audit["structural_duplicates_removed"])
print("Filas exactas con etiquetas en conflicto", audit["conflicting_exact_rows"])
print("Semilla", audit["seed"], "| SHA-256", audit["dataset_sha256"])
print("Cumple mínimos numéricos", audit["academic_minimum_met"])
"""),
        new_markdown_cell("La proporción efectiva se desvía de 70/15/15 al mantener componentes completos. "
            "Cada cero en la tabla acredita el aislamiento bajo el criterio de agrupamiento implementado. "
            "El registro de descarte y las limitaciones de origen se detallan en el diccionario y en la auditoría."),
    ]


def explore():
    return [
        new_markdown_cell("# 02 · Explore\n\n"
            "El análisis descriptivo incluye todo el corpus. Ninguna estadística de prueba interviene en los ajustes "
            "de TF-IDF ni en la selección de estimadores y umbrales."),
        new_code_cell(SETUP + FIGURES + """
from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, prepare_multilabel_targets
from vulnminer.ml.feature_extractor import SecuritySyntacticFeatureExtractor
frame = read("dataset_vulnminer")
classes = frame.is_vulnerable.map({0: "Negativo de referencia", 1: "Vulnerable"})
display(frame.groupby(["source", "language"]).size().rename("total").to_frame())
display(frame.framework.replace("", "Sin determinar").value_counts().rename("framework").to_frame())
display(frame.cwe_id.replace("", "Sin CWE").value_counts().head(15).rename("CWE").to_frame())
lengths = frame.code_snippet.str.len()
display(frame.assign(caracteres=lengths, lineas=frame.code_snippet.map(lambda text: len(text.splitlines())))
             .groupby("language")[["caracteres", "lineas"]].describe().round(1))
display(frame.eq("").sum().rename("vacíos o no aplicables").to_frame())
print("Filas inválidas del corpus de entrada:", audit["invalid_rows"])
print("Copias exactas retiradas:", audit["exact_duplicates_removed"])
print("Copias estructurales retiradas:", audit["structural_duplicates_removed"])
print("Conflictos exactos en cuarentena:", audit["conflicting_exact_rows"])
"""),
        new_code_cell("""
categories = pd.Series(prepare_multilabel_targets(frame).sum(axis=0), index=ALL_MULTILABEL_COLUMNS)
bars(categories, "Soporte por categoría OWASP", "Categoría")
display(categories.rename("positivos").to_frame())
"""),
        new_markdown_cell("A05 concentra gran parte del soporte. Las categorías con pocos positivos requieren "
            "informar el soporte por partición junto a cualquier métrica. La ausencia de barras es ausencia de cobertura del corpus."),
        new_code_cell("""bars(classes.value_counts(), "Clases del corpus", "Etiqueta")"""),
        new_markdown_cell("La proporción de positivos supera la de negativos. La clase mayoritaria puede elevar "
            "la exactitud y el F1 positivo de un clasificador que descarte pocos casos."),
        new_code_cell("""bars(frame.language.value_counts(), "Ejemplos por lenguaje o formato", "Lenguaje")"""),
        new_markdown_cell("JavaScript domina tras incorporar las correcciones externas. TypeScript y los formatos "
            "de configuración conservan casos controlados, con soporte insuficiente para especialistas."),
        new_code_cell("""
extractor = SecuritySyntacticFeatureExtractor()
syntax = extractor.transform(frame.code_snippet)
frequency = pd.Series(syntax[:, :-2].sum(axis=0), index=extractor.get_feature_names_out()[:-2])
bars(frequency.sort_values(ascending=False), "Frecuencia de señales sintácticas", "Señal")
"""),
        new_markdown_cell("Estas frecuencias indican activación de características, incluso en negativos. Una "
            "llamada o una ruta observada es evidencia contextual. Las etiquetas CWE, nombres de archivo, origen y partición se excluyen de X."),
        new_code_cell("""
by_language = pd.crosstab(frame.language, classes, normalize="index") * 100
ax = by_language.plot.bar(stacked=True, figsize=(8, 3.5), color=["#497b50", "#b45a35"], rot=20)
ax.set(title="Desbalance por lenguaje", ylabel="Porcentaje dentro del lenguaje", xlabel="Lenguaje")
render(ax.figure)
display(pd.crosstab(frame.language, classes))
"""),
        new_markdown_cell("Los porcentajes de estratos pequeños pueden cambiar mucho con un solo registro. "
            "La tabla mantiene los recuentos visibles. El balanceo se aplica mediante pesos del estimador en entrenamiento."),
    ]


def modify():
    return [
        new_markdown_cell("# 03 · Modify\n\n"
            "Ambas ramas reciben únicamente fragmentos de código o configuración. El pipeline excluye comentarios "
            "y anotaciones directas de etiquetas. TF-IDF usa unigramas y bigramas, mientras la rama estructural "
            "recoge dimensiones de los fragmentos, API y señales de seguridad."),
        new_code_cell(SETUP + """
from scipy.sparse import load_npz
from vulnminer.ml.inference import load_models
from vulnminer.ml.pipeline import feature_order
train = read("train")
_, binary, multilabel = load_models()
expected = load_npz(data / "train_features.npz")
actual = binary.named_steps["features"].transform(train.code_snippet)
assert expected.shape == actual.shape
assert (expected != actual).nnz == 0
print("Matriz de entrenamiento:", actual.shape)
print("Orden de las características:", len(feature_order(binary)))
display(pd.Series(feature_order(binary)[-16:], name="Señales y medidas estructurales").to_frame())
print("Los transformadores serializados se ajustaron con entrenamiento.")
"""),
        new_markdown_cell("La igualdad entre la matriz archivada y la obtenida del artefacto comprueba "
            "compatibilidad con el componente de inferencia. Las dimensiones y pesos son propios de cada pipeline serializado."),
    ]


def model():
    return [
        new_markdown_cell("# 04 · Model\n\n"
            "Comparación de Logistic Regression, Random Forest y Linear SVM. Las seis variantes por nivel se ajustaron "
            "con entrenamiento. Se eligió el binario por F1 positivo, macro-F1 y precisión, en ese orden. "
            "El segundo nivel se eligió por macro-F1, micro-F1 y Hamming en validación, con la puerta binaria activa."),
        new_code_cell(SETUP + """
for stage in ("binary", "multilabel"):
    print(stage)
    table = pd.DataFrame(published["validation"][stage])
    display(table.drop(columns=["confusion_matrix", "thresholds"], errors="ignore").round(4))
print("Modelo binario:", published["best_binary_model"], " | Umbral:", published["binary_threshold"])
print("Modelo multietiqueta:", published["best_multilabel_model"])
display(pd.Series(published["label_thresholds"], name="Umbral").to_frame())
display(pd.DataFrame(published["validation"]["grouped_cv_binary"])[["samples", "f1_score", "macro_f1"]])
"""),
        new_markdown_cell("La validación cruzada agrupada estima dispersión del binario sobre entrenamiento. "
            "La escasez de positivos por categoría impidió una comparación equivalente para el segundo nivel. "
            "Los márgenes de SVM se transforman de forma monótona para aplicar umbrales. Los puntajes carecen "
            "de calibración probabilística externa."),
    ]


def assess():
    return [
        new_markdown_cell("# 05 · Assess\n\n"
            "La prueba reservada se evalúa con los pesos y umbrales fijados. La jerarquía permite abstención "
            "multietiqueta cuando no se supera el umbral de una categoría."),
        new_code_cell(SETUP + FIGURES + """
binary = published["binary_test_metrics"]
multi = published["multilabel_test_metrics"]
display(pd.Series(binary, name="Prueba binaria").to_frame())
display(pd.Series(multi, name="Prueba multietiqueta").to_frame())
matrix = binary["confusion_matrix"]
fig, ax = plt.subplots(figsize=(4.6, 3.8))
ax.imshow(matrix, cmap="Blues")
for i in range(2):
    for j in range(2):
        ax.text(j, i, matrix[i][j], ha="center", va="center", color="black")
ax.set(xticks=[0, 1], xticklabels=["Negativo", "Positivo"], yticks=[0, 1],
       yticklabels=["Negativo", "Positivo"], xlabel="Predicción", ylabel="Referencia", title="Confusión binaria")
render(fig)
"""),
        new_markdown_cell("La matriz permite inspeccionar la tasa de falsos positivos. La exactitud balanceada "
            "da el mismo peso a la sensibilidad y a la especificidad. Las métricas históricas provienen de un protocolo contaminado."),
        new_code_cell("""
categories = pd.DataFrame(published["category_metrics"]).T
display(categories.drop(columns="confusion_matrix"))
supported = categories[categories.support.astype(int).gt(0)]
bars(supported.f1_score.astype(float), "F1 por categoría con positivos en prueba", "Etiqueta", "F1")
decisions = pd.DataFrame(published["decisions"])
errors = decisions[decisions.actual.ne(decisions.predicted) | decisions.actual_labels.ne(decisions.predicted_labels)]
display(errors[["id", "language", "framework", "actual", "predicted", "actual_labels", "predicted_labels"]])
display(pd.DataFrame(published["by_language"]).T)
display(pd.DataFrame(published["ablation"]).T)
"""),
        new_markdown_cell("Las etiquetas que carecen de positivos en prueba aparecen con métricas vacías. Un cero "
            "en categorías con soporte pero sin clasificador publicado significa que el sistema no emitió esa etiqueta. "
            "El binario integrado comparte la puerta del binario supervisado. La ablación estática mide las señales "
            "sin el estimador. El informe externo complementa la evaluación con proyectos no utilizados en el ajuste."),
    ]


PHASES = {
    "01_sample": sample, "02_explore": explore, "03_modify": modify,
    "04_model": model, "05_assess": assess,
}


def execute_notebook(notebook: NotebookNode) -> None:
    from IPython.core.interactiveshell import InteractiveShell
    from IPython.utils.capture import capture_output
    from traitlets.config import Config

    InteractiveShell.instance(config=Config({"HistoryManager": {"enabled": False}}))
    namespace = {"_vulnminer_project_root": ROOT}
    for count, cell in enumerate((cell for cell in notebook.cells if cell.cell_type == "code"), 1):
        with capture_output() as captured:
            exec(compile(cell.source, f"<SEMMA cell {count}>", "exec"), namespace)
        if captured.stdout:
            cell.outputs.append(new_output("stream", name="stdout", text=captured.stdout))
        if captured.stderr:
            cell.outputs.append(new_output("stream", name="stderr", text=captured.stderr))
        cell.outputs.extend(new_output("display_data", data=output.data, metadata=output.metadata)
                            for output in captured.outputs)
        cell.execution_count = count


def write_notebooks(execute: bool = False, names: Iterable[str] = PHASES) -> None:
    prepared = []
    for name in names:
        notebook = new_notebook(cells=PHASES[name](), metadata={
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        })
        if execute:
            execute_notebook(notebook)
        nbformat.validate(notebook)
        prepared.append((name, notebook))

    for name, notebook in prepared:
        nbformat.write(notebook, ROOT / "notebooks" / f"{name}.ipynb")
        print(name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true", help="Ejecutar y guardar las salidas.")
    write_notebooks(execute=parser.parse_args().execute)
