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
published = json.loads((root / "src/vulnminer/resources/model_metadata.json").read_text(encoding="utf-8"))
data = root / (published.get("data_directory") or "data/local")
if not (data / "sample_audit.json").is_file():
    raise FileNotFoundError("Reconstruya el corpus completo siguiendo docs/DATASET.md.")
audit = json.loads((data / "sample_audit.json").read_text(encoding="utf-8"))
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
EXPERIMENT = """
def evidence(name):
    return json.loads((root / f"data/metadata/model_{name}_v2_0_2.json").read_text(encoding="utf-8"))
"""


def sample():
    return [
        new_markdown_cell("# 01 · Sample\n\n"
            "Se combinan casos controlados, pares de corrección de Zenodo y JsVul y controles públicos revisados. "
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
        new_markdown_cell("El desarrollo se divide por grupos y la nueva prueba se reserva por procedencia y fecha. "
            "Cada cero en la tabla acredita el aislamiento bajo el criterio de agrupamiento implementado. "
            "El registro de descarte y las limitaciones de origen se detallan en el diccionario y en la auditoría."),
        new_markdown_cell("## Corpus complementario API4\n\n"
            "Las etiquetas se refieren a las unidades cambiadas por correcciones públicas. Los negativos tienen alcance "
            "limitado al aviso. La reserva se fija por repositorio antes del ajuste."),
        new_code_cell("""
complement = json.loads((root / "data/metadata/complementary_corpus_audit.json").read_text(encoding="utf-8"))
display(pd.DataFrame({name: {key: summary[key] for key in ("rows", "groups", "projects", "classes")}
                      for name, summary in complement["dataset_statistics"].items()}).T)
display(pd.DataFrame(complement["new_partition_isolation"]).T)
print(complement["policy"])
"""),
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
        new_markdown_cell("## Diversidad del desarrollo\n\n"
            "La ampliación aporta familias HTTP y GraphQL de varios lenguajes. El tamaño del grupo histórico se conserva. "
            "Los casos nuevos aumentan principalmente el soporte de API4."),
        new_code_cell("""
complement = json.loads((root / "data/metadata/complementary_corpus_audit.json").read_text(encoding="utf-8"))
stats = complement["dataset_statistics"]
domains = {"A · histórico": "original_development", "B · complementario": "development",
           "C · combinación": "combined_development"}
languages = pd.DataFrame({label: stats[name]["languages"] for label, name in domains.items()}).fillna(0).T
display(languages.astype(int))
chart = languages.div(languages.sum(axis=1), axis=0).plot.barh(stacked=True, figsize=(8.5, 3.5))
chart.set(title="Composición por lenguaje", xlabel="Fracción del conjunto de desarrollo")
render(chart.figure)
display(pd.DataFrame({label: stats[name]["categories"]["owasp_api"] for label, name in domains.items()}).fillna(0))
"""),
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
        new_markdown_cell("## Diagnóstico de la representación en 2.0.2\n\n"
            "La ablación usa los mismos pliegues agrupados. El vector AST ignora nombres y comentarios. "
            "El contraste de pares agrega diferencias de características únicamente dentro del pliegue de ajuste."),
        new_code_cell(EXPERIMENT + """
diagnostic = evidence("diagnosis")
experiment = evidence("experiment")
display(pd.DataFrame(diagnostic["feature_shift"]["numeric_means"]).T.round(3))
display(pd.DataFrame(diagnostic["feature_shift"]["largest_absolute_linear_coefficients"]).round(3))
display(pd.DataFrame({
    name: {"estimador": row["algorithm"], "AUC OOF": row["oof"]["roc_auc"],
           "BA OOF": row["oof"]["balanced_accuracy"], "MCC OOF": row["oof"]["mcc"],
           "pares a favor": row["oof"]["paired"]["wins"], "empates": row["oof"]["paired"]["ties"]}
    for name, row in experiment["ablation"].items()
}).T)
"""),
    ]


def model():
    return [
        new_markdown_cell("# 04 · Model\n\n"
            "Comparación de Logistic Regression, Random Forest y Linear SVM frente a una referencia Dummy. "
            "La selección binaria usa el promedio de macro-F1 y exactitud balanceada, seguido de MCC y el menor valor de sensibilidad y especificidad. "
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
        new_markdown_cell("## Validación 2.0.2\n\n"
            "Los 97 fragmentos de validación se mantuvieron fuera del ajuste del candidato. "
            "Los márgenes de SVM y las salidas del candidato se analizan como puntuaciones."),
        new_code_cell(FIGURES + EXPERIMENT + """
diagnostic = evidence("diagnosis")["active_validation"]
experiment = evidence("experiment")
display(pd.DataFrame(experiment["folds"]))
def selection_rank(row):
    result = row["oof"]
    pair = result["paired"]
    pair_order = (pair["wins"] + 0.5 * pair["ties"]) / max(pair["pairs"], 1)
    average_auc = sum(row["fold_roc_auc"]) / len(row["fold_roc_auc"])
    return ((average_auc + result["balanced_accuracy"] + pair_order) / 3,
            result["mcc"], result["macro_f1"])
trials = experiment["trials"]
display(pd.DataFrame([
    dict(algoritmo=algorithm, representación=row["representation"], contraste=row["pair_contrast"],
         ROC_AUC=row["oof"]["roc_auc"], exactitud_balanceada=row["oof"]["balanced_accuracy"],
         MCC=row["oof"]["mcc"])
    for algorithm in sorted({row["algorithm"] for row in trials})
    for row in [max((row for row in trials if row["algorithm"] == algorithm), key=selection_rank)]
]))
display(pd.DataFrame({key: experiment[key]
                      for key in ("validation_active", "validation", "validation_dummy")}))
fig, axes = plt.subplots(1, 3, figsize=(13, 3.4))
for title, series in [("2.0.1", diagnostic["curves"]), ("Candidato", experiment["validation_curves"])]:
    axes[0].plot(*series["roc"], label=title)
    axes[1].plot(*series["precision_recall"], label=title)
axes[0].plot([0, 1], [0, 1], linestyle="--", color="grey", label="Sin separación")
axes[0].set(xlabel="Tasa de falsos positivos", ylabel="Recall", title="Curva ROC")
axes[1].axhline(experiment["validation"]["support"] / experiment["validation"]["samples"],
                linestyle="--", color="grey", label="Prevalencia")
axes[1].set(xlabel="Recall", ylabel="Precisión", title="Curva precisión–recall")
profiles = [("2.0.1 · negativos", diagnostic["scores"]["0"]),
            ("2.0.1 · positivos", diagnostic["scores"]["1"]),
            ("Candidato · negativos", experiment["validation_score_summary"]["0"]),
            ("Candidato · positivos", experiment["validation_score_summary"]["1"])]
keys = ("whislo", "q1", "med", "q3", "whishi")
axes[2].bxp([dict(label=label, **dict(zip(keys, row["quantiles"]))) for label, row in profiles], showfliers=False)
axes[2].tick_params(axis="x", labelrotation=35)
axes[2].set(title="Distribución por clase", ylabel="Puntuación")
for axis in axes[:2]:
    axis.legend()
render(fig)
display(pd.DataFrame(diagnostic["threshold_metrics"]).T[["recall", "specificity", "balanced_accuracy", "mcc"]])
for dimension in ("by_language", "by_source", "reference_category_scores"):
    print(dimension)
    display(pd.Series(diagnostic[dimension]).to_frame())
display(pd.DataFrame(experiment["calibration"]["validation"]).T)
"""),
        new_markdown_cell("## Seguimiento del grupo dominante\n\n"
            "Se usó el Linear SVM activo y los mismos pliegues. El muestreo por grupos se aplicó dentro del ajuste. "
            "La exclusión completa del grupo dominante sirve como diagnóstico."),
        new_code_cell("""
followup = json.loads((root / "data/metadata/group_weighting_followup.json").read_text(encoding="utf-8"))
comparison = {"activo": followup["active_validation"],
              **{name: {**row["validation"], "AUC medio por pliegue": row["mean_fold_roc_auc"],
                        "masa del grupo dominante": row["training"]["dominant_weight_share"]}
                 for name, row in followup["strategies"].items() if row["eligible"]}}
display(pd.DataFrame(comparison).T[["roc_auc", "average_precision", "balanced_accuracy", "macro_f1",
                                    "mcc", "recall", "specificity", "confusion_matrix",
                                    "AUC medio por pliegue", "masa del grupo dominante"]])
print("Variantes que cumplen los criterios de desarrollo:", followup["development_eligible_strategies"])
"""),
        new_markdown_cell("## Clasificador específico de API7\n\n"
            "El candidato se evaluó dejando fuera un grupo a la vez. La salida publicada se incluye como referencia "
            "sobre las mismas muestras de desarrollo, algunas vistas por ese modelo."),
        new_code_cell("""
study = json.loads((root / "data/metadata/fourth_api_development.json").read_text(encoding="utf-8"))
display(pd.DataFrame({
    "API7 activo": study["active_reference"]["metrics"],
    "API7 específico, fuera de grupo": study["candidate_leave_one_group_out"]["metrics"],
}))
display(pd.DataFrame({
    name: study[name]["paired_order"]
    for name in ("active_reference", "candidate_leave_one_group_out")
}).T)
"""),
        new_markdown_cell("## Comparación de corpus A, B y C\n\n"
            "Las tres configuraciones comparten los mismos conjuntos de evaluación por pliegue. Cada variante ajusta "
            "sus transformadores únicamente con los grupos de entrenamiento que le corresponden."),
        new_code_cell("""
study = json.loads((root / "data/metadata/complementary_validation.json").read_text(encoding="utf-8"))
display(pd.DataFrame(study["folds"]))
display(pd.DataFrame([
    dict(corpus=name, algoritmo=algorithm, elegido=study["chosen"][name] == algorithm,
         AUC_media=row["mean_fold_roc_auc"], AUC_en_proyectos_nuevos=row["by_origin"]["complementary"]["roc_auc"],
         AP=row["binary"]["average_precision"], BA=row["binary"]["balanced_accuracy"],
         macro_F1=row["binary"]["macro_f1"], MCC=row["binary"]["mcc"])
    for name, result in study["results"].items() for algorithm, row in result.items() if algorithm != "api4"
]))
display(pd.DataFrame({name: result["api4"]["metrics"]
                      for name, result in study["results"].items() if result["api4"]}).T)
"""),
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
if "reference_2_0_0_on_new_test" in published:
    display(pd.DataFrame({
        "2.0.0 en la prueba nueva": published["reference_2_0_0_on_new_test"],
        "2.0.1 en la prueba nueva": binary,
        "Dummy en la prueba nueva": published["ablation"]["dummy_most_frequent"],
    }))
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
            "da el mismo peso a la sensibilidad y a la especificidad. Las métricas anteriores al rediseño 2.0.0 "
            "provienen de particiones con contaminación."),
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
        new_markdown_cell("## Candidato 2.0.2 congelado\n\n"
            "La reserva nueva se mantuvo separada de las dos pruebas históricas. El proyecto anotado ya tenía "
            "resultados previos en el repositorio y se usa para regresión, incluida la comprobación del contexto API."),
        new_code_cell(EXPERIMENT + """
experiment = evidence("experiment")
assessment = evidence("assessment")
print("Estado:", assessment["status"])
for name in ("assessment", "supplemental"):
    if not (root / f"data/metadata/model_{name}_v2_0_2.json").is_file():
        continue
    record = evidence(name)
    print(name, record["fresh_samples"], "fragmentos en", record["fresh_projects"], "proyectos")
    display(pd.DataFrame({tag: row.get("binary", row) for tag, row in record["fresh"].items()}))
for key in ("active_label_model_active_gate", "active_label_model_candidate_gate", "scoped_stages"):
    print(key)
    stages = experiment["api"][key]
    display(pd.DataFrame({label: {stage: row.get(stage, {}).get("confusion_matrix")
                                 for stage in ("category_only", "binary_only", "integrated")}
                          for label, row in stages.items()}).T)
display(pd.DataFrame({tag: row["metrics"] for tag, row in assessment["historically_observed_demo"].items()}))
display(pd.Series(assessment["final_gate"]).to_frame())
"""),
        new_markdown_cell("## Seguimiento de API2 y API3\n\n"
            "La opción paralela y la recuperación controlada se comparan con la puerta binaria sobre las mismas unidades. "
            "Los desacuerdos se mantienen pendientes de revisión. La demostración anotada es una regresión funcional."),
        new_code_cell("""
def followup_record(phase):
    path = root / f"data/metadata/focused_api_{phase}.json"
    return json.loads(path.read_text(encoding="utf-8"))
for phase, field in (("development", "strategies"), ("assessment", "held")):
    print(phase)
    record = followup_record(phase)
    display(pd.DataFrame([
        dict(modelo=model, estrategia=strategy, matriz=row["binary"]["confusion_matrix"],
             precisión=row["binary"]["precision"], recall=row["binary"]["recall"],
             macro_F1=row["binary"]["macro_f1"], BA=row["binary"]["balanced_accuracy"],
             pendientes=row["pending"], categorías=row["verified_category_matches"])
        for model, head in record["heads"].items() for strategy, row in head[field].items()
    ]))
demo = record["heads"]
display(pd.DataFrame([
    dict(modelo=model, estrategia=policy, demostradas=row["demonstrated_labels"],
         pendientes=row["findings_pending_review"])
    for model, head in demo.items() for policy, row in head["demo"].items()
]))
"""),
        new_markdown_cell("## Reserva independiente API7\n\n"
            "Las versiones fijadas de Postiz se analizaron con el binario y sus umbrales activos. "
            "La tabla distingue contexto HTTP, salida de categoría y resultado de la CLI."),
        new_code_cell("""
study = json.loads((root / "data/metadata/fourth_api_assessment.json").read_text(encoding="utf-8"))
print(study["candidate_status"])
display(pd.DataFrame([
    dict(modelo=name, referencia=case["expected"], contexto=case["context"],
         puntaje_binario=case["binary_score"], puntaje_API7=case["category_score"],
         línea=case["line"], emitida=case["api7_reported"])
    for name, result in study["results"].items() for case in result["cases"]
]))
"""),
        new_markdown_cell("## Reserva de la ampliación API4\n\n"
            "Se midieron las decisiones binarias, de categoría y de contexto por separado. "
            "Las dos revisiones de cada proyecto permanecieron juntas fuera del desarrollo."),
        new_code_cell("""
study = json.loads((root / "data/metadata/complementary_assessment.json").read_text(encoding="utf-8"))
print(study["status"], "| Filas:", study["rows"], "| Proyectos:", study["projects"])
display(pd.DataFrame({name: result["binary_experiment"]["binary"]
                      for name, result in study["results"].items()}))
display(pd.DataFrame(study["results"]["C"]["integration"]["decisions"]).drop(columns="source_ref"))
display(pd.Series(study["final_checks"], name="Criterios de evaluación").to_frame())
"""),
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
    parser.add_argument("--phase", choices=PHASES, action="append", help="Regenerar solo las fases indicadas.")
    args = parser.parse_args()
    write_notebooks(execute=args.execute, names=args.phase or PHASES)
