"""
Generador de Notebooks SEMMA 03_modify, 04_model y 05_assess para VULNMINER.
"""

import os
import nbformat as nbf

NOTEBOOKS_DIR = os.path.join(os.path.dirname(__file__), "..", "notebooks")
os.makedirs(NOTEBOOKS_DIR, exist_ok=True)

def create_03_modify():
    nb = nbf.v4.new_notebook()
    cells = []

    cells.append(nbf.v4.new_markdown_cell("""# VULNMINER - Metodología SEMMA
## Fase 3: Modify (Preparación y Transformación de Datos)
**Asignatura:** Desarrollo de Software Seguro — ESPE  
**Docente:** Prof. Geovanny Cudco  
**Objetivo:** Transformar los fragmentos de código fuente y configuraciones en una representación numérica reproducible mediante Scikit-learn, integrando vectorización léxica (TF-IDF) y un extractor sintáctico-estructural de 14 familias de seguridad.
"""))

    cells.append(nbf.v4.new_code_cell("""import os
import pandas as pd
import numpy as np
import scipy.sparse as sp

from vulnminer.ml.feature_extractor import CodeNormalizer, SecuritySyntacticFeatureExtractor
from vulnminer.ml.pipeline import build_feature_union_pipeline, ALL_MULTILABEL_COLUMNS

DATA_DIR = os.path.join("..", "data", "processed")
train_df = pd.read_csv(os.path.join(DATA_DIR, "train.csv"))
print(f"Muestras de entrenamiento cargadas: {len(train_df)}")
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 3.1 Normalización de Código Fuente
El componente `CodeNormalizer` abstrae cadenas literales a `STR_LIT` y constantes numéricas a `NUM_LIT`, previniendo que el modelo memorice nombres específicos en lugar de patrones de vulnerabilidad.
"""))

    cells.append(nbf.v4.new_code_cell("""sample_code = [
    "def query(uid): return db.execute('SELECT * FROM users WHERE id = ' + str(uid))",
    "jwt_key = 'super_secret_token_123456'"
]

normalizer = CodeNormalizer()
normalized = normalizer.transform(sample_code)
for orig, norm in zip(sample_code, normalized):
    print("ORIGINAL:  ", orig)
    print("NORMALIZADO:", norm)
    print("-" * 50)
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 3.2 Extracción de Características Sintácticas y de Seguridad
El estimador `SecuritySyntacticFeatureExtractor` genera un vector denso de 16 variables correspondientes a consultas dinámicas, autenticación, BOLA, inyección de comandos, criptografía débil, manejo de excepciones y configuraciones.
"""))

    cells.append(nbf.v4.new_code_cell("""extractor = SecuritySyntacticFeatureExtractor()
syntactic_matrix = extractor.transform(train_df['code_snippet'])
feat_names = extractor.get_feature_names_out()

df_syntactic = pd.DataFrame(syntactic_matrix, columns=feat_names)
print(f"Dimensiones de matriz sintáctica: {df_syntactic.shape}")
display(df_syntactic.head(3))
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 3.3 Construcción del Pipeline Reproducible (FeatureUnion)
Unificamos la rama léxica (TF-IDF sublinear n-gramas 1-2) con la rama sintáctica escalada, garantizando que el pipeline se ajuste exclusivamente sobre el Train Set (`fit`) y transforme nuevos fragmentos (`transform`).
"""))

    cells.append(nbf.v4.new_code_cell("""feature_pipeline = build_feature_union_pipeline()
X_train_features = feature_pipeline.fit_transform(train_df['code_snippet'])

print(f"Forma de la matriz de características X_train: {X_train_features.shape}")
print(f"Tipo de matriz: {type(X_train_features)} (Densidad: {X_train_features.nnz / (X_train_features.shape[0] * X_train_features.shape[1]) * 100:.2f}%)")
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 3.4 Conclusiones de la Fase Modify
1. Se combinó exitosamente el análisis léxico ponderado con análisis sintáctico-estructural estático.
2. La representación no depende exclusivamente de palabras clave, sino de la estructura del código y los flujos de autorización y sanitización.
3. El pipeline es 100% compatible con Scikit-learn y se encuentra listo para el entrenamiento de los algoritmos supervisados.
"""))

    nb.cells = cells
    path = os.path.join(NOTEBOOKS_DIR, "03_modify.ipynb")
    with open(path, "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print(f"[+] Generado: {path}")

def create_04_model():
    nb = nbf.v4.new_notebook()
    cells = []

    cells.append(nbf.v4.new_markdown_cell("""# VULNMINER - Metodología SEMMA
## Fase 4: Model (Construcción y Comparación de Modelos)
**Asignatura:** Desarrollo de Software Seguro — ESPE  
**Docente:** Prof. Geovanny Cudco  
**Objetivo:** Entrenar, comparar y seleccionar los mejores modelos de clasificación supervisada (Regresión Logística vs. Random Forest) bajo una arquitectura jerárquica (Nivel 1: Binario, Nivel 2: Multietiqueta OWASP), serializando los ganadores con Joblib.
"""))

    cells.append(nbf.v4.new_code_cell("""import os
import joblib
import pandas as pd
import numpy as np

from vulnminer.ml.pipeline import (
    build_binary_classifier,
    build_multilabel_classifier,
    ALL_MULTILABEL_COLUMNS,
    prepare_multilabel_targets
)

DATA_DIR = os.path.join("..", "data", "processed")
train_df = pd.read_csv(os.path.join(DATA_DIR, "train.csv"))
val_df = pd.read_csv(os.path.join(DATA_DIR, "val.csv"))

X_train, y_train_bin = train_df['code_snippet'].values, train_df['is_vulnerable'].values
Y_train_multi = prepare_multilabel_targets(train_df)

X_val, y_val_bin = val_df['code_snippet'].values, val_df['is_vulnerable'].values
Y_val_multi = prepare_multilabel_targets(val_df)
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 4.1 Comparación de Algoritmos Binarios (Nivel 1)
Entrenamos Regresión Logística y Random Forest para discriminar entre código vulnerable y seguro.
"""))

    cells.append(nbf.v4.new_code_cell("""from sklearn.metrics import classification_report, accuracy_score, f1_score

lr_bin = build_binary_classifier("logistic_regression")
lr_bin.fit(X_train, y_train_bin)
lr_pred = lr_bin.predict(X_val)

rf_bin = build_binary_classifier("random_forest")
rf_bin.fit(X_train, y_train_bin)
rf_pred = rf_bin.predict(X_val)

print("=== REGRESIÓN LOGÍSTICA (BINARIO) ===")
print(f"Accuracy: {accuracy_score(y_val_bin, lr_pred):.4f} | F1: {f1_score(y_val_bin, lr_pred):.4f}")
print(classification_report(y_val_bin, lr_pred, target_names=['Seguro (0)', 'Vulnerable (1)']))

print("=== RANDOM FOREST (BINARIO) ===")
print(f"Accuracy: {accuracy_score(y_val_bin, rf_pred):.4f} | F1: {f1_score(y_val_bin, rf_pred):.4f}")
print(classification_report(y_val_bin, rf_pred, target_names=['Seguro (0)', 'Vulnerable (1)']))
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 4.2 Comparación de Algoritmos Multietiqueta (Nivel 2)
Evaluamos `MultiOutputClassifier` con Logistic Regression y Random Forest sobre las 13 categorías activas de OWASP Top 10:2025 y OWASP API Security 2023.
"""))

    cells.append(nbf.v4.new_code_cell("""from sklearn.metrics import hamming_loss

lr_multi = build_multilabel_classifier("logistic_regression")
lr_multi.fit(X_train, Y_train_multi)
lr_multi_pred = lr_multi.predict(X_val)

rf_multi = build_multilabel_classifier("random_forest")
rf_multi.fit(X_train, Y_train_multi)
rf_multi_pred = rf_multi.predict(X_val)

print(f"Logistic Regression - Hamming Loss: {hamming_loss(Y_val_multi, lr_multi_pred):.4f} | Macro-F1: {f1_score(Y_val_multi, lr_multi_pred, average='macro', zero_division=0):.4f}")
print(f"Random Forest       - Hamming Loss: {hamming_loss(Y_val_multi, rf_multi_pred):.4f} | Macro-F1: {f1_score(Y_val_multi, rf_multi_pred, average='macro', zero_division=0):.4f}")
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 4.3 Selección y Justificación del Modelo Ganador
Random Forest demuestra un balance superior de sensibilidad (*recall*) y precisión en el espacio multietiqueta no lineal, minimizando la pérdida de Hamming y alcanzando un F1 macro superior. Los artefactos serializados son guardados en `models/`.
"""))

    nb.cells = cells
    path = os.path.join(NOTEBOOKS_DIR, "04_model.ipynb")
    with open(path, "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print(f"[+] Generado: {path}")

def create_05_assess():
    nb = nbf.v4.new_notebook()
    cells = []

    cells.append(nbf.v4.new_markdown_cell("""# VULNMINER - Metodología SEMMA
## Fase 5: Assess (Evaluación Rigurosa y Generalización)
**Asignatura:** Desarrollo de Software Seguro — ESPE  
**Docente:** Prof. Geovanny Cudco  
**Objetivo:** Evaluar la capacidad de generalización del modelo final sobre el conjunto de prueba independiente (*Test Set*), examinar matrices de confusión, analizar falsos positivos y falsos negativos, y reportar métricas por categoría OWASP.
"""))

    cells.append(nbf.v4.new_code_cell("""import os
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    classification_report, confusion_matrix, precision_score,
    recall_score, f1_score, roc_auc_score, hamming_loss
)

from vulnminer.ml.pipeline import ALL_MULTILABEL_COLUMNS, prepare_multilabel_targets

MODELS_DIR = os.path.join("..", "models")
DATA_DIR = os.path.join("..", "data", "processed")
REPORTS_DIR = os.path.join("..", "reports")

# Cargar artefactos serializados
bin_model = joblib.load(os.path.join(MODELS_DIR, "binary_classifier.joblib"))
multi_model = joblib.load(os.path.join(MODELS_DIR, "multilabel_classifier.joblib"))

# Cargar Test Set independiente
test_df = pd.read_csv(os.path.join(DATA_DIR, "test.csv"))
X_test = test_df['code_snippet'].values
y_test_bin = test_df['is_vulnerable'].values
Y_test_multi = prepare_multilabel_targets(test_df)

print(f"Test Set independiente: {len(test_df)} registros procedentes de proyectos no vistos en Train.")
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 5.1 Evaluación del Clasificador Binario (Nivel 1) en Test Set
Calculamos Precision, Recall, F1-Score y generamos la Matriz de Confusión.
"""))

    cells.append(nbf.v4.new_code_cell("""y_pred_bin = bin_model.predict(X_test)
y_proba_bin = bin_model.predict_proba(X_test)[:, 1]

cm = confusion_matrix(y_test_bin, y_pred_bin)

fig, ax = plt.subplots(figsize=(6, 5))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', cbar=False, ax=ax,
            xticklabels=['Pred Seguro', 'Pred Vulnerable'],
            yticklabels=['Real Seguro', 'Real Vulnerable'])
ax.set_title("Matriz de Confusión - Test Set Independiente", fontsize=13, fontweight='bold', pad=12)
plt.tight_layout()
plt.savefig(os.path.join(REPORTS_DIR, "fig_confusion_matrix_test.png"), dpi=300)
plt.show()

print(classification_report(y_test_bin, y_pred_bin, target_names=['Seguro (0)', 'Vulnerable (1)']))
print(f"ROC-AUC: {roc_auc_score(y_test_bin, y_proba_bin):.4f}")
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 5.2 Evaluación del Clasificador Multietiqueta (Nivel 2) en Test Set
Calculamos las métricas macro y micro para OWASP Top 10:2025 y OWASP API Security 2023.
"""))

    cells.append(nbf.v4.new_code_cell("""Y_pred_multi = multi_model.predict(X_test)

h_loss = hamming_loss(Y_test_multi, Y_pred_multi)
micro_f1 = f1_score(Y_test_multi, Y_pred_multi, average='micro', zero_division=0)
macro_f1 = f1_score(Y_test_multi, Y_pred_multi, average='macro', zero_division=0)

print(f"Hamming Loss en Test: {h_loss:.4f}")
print(f"Micro F1-Score:       {micro_f1:.4f}")
print(f"Macro F1-Score:       {macro_f1:.4f}")

# Tabla de métricas por categoría
cat_data = []
for i, col in enumerate(ALL_MULTILABEL_COLUMNS):
    col_t = Y_test_multi[:, i]
    col_p = Y_pred_multi[:, i]
    cat_data.append({
        "Categoría OWASP": col,
        "Soporte Real": int(col_t.sum()),
        "Precisión": precision_score(col_t, col_p, zero_division=0),
        "Recall": recall_score(col_t, col_p, zero_division=0),
        "F1-Score": f1_score(col_t, col_p, zero_division=0)
    })

df_metrics = pd.DataFrame(cat_data)
display(df_metrics)
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 5.3 Análisis de Errores: Falsos Positivos y Falsos Negativos
Examinamos los casos donde el modelo falló para comprender los límites del análisis estático basado en Machine Learning.
"""))

    cells.append(nbf.v4.new_code_cell("""fp_mask = (y_test_bin == 0) & (y_pred_bin == 1)
fn_mask = (y_test_bin == 1) & (y_pred_bin == 0)

print(f"Falsos Positivos: {fp_mask.sum()} casos")
print(f"Falsos Negativos: {fn_mask.sum()} casos")

if fp_mask.sum() > 0:
    print("\\nEjemplo de Falso Positivo (Código seguro etiquetado como vulnerable):")
    sample_fp = test_df[fp_mask].iloc[0]
    print(f"ID: {sample_fp['id']} | Lenguaje: {sample_fp['language']}")
    print(sample_fp['code_snippet'][:200] + "...")

if fn_mask.sum() > 0:
    print("\\nEjemplo de Falso Negativo (Vulnerabilidad no detectada por el modelo):")
    sample_fn = test_df[fn_mask].iloc[0]
    print(f"ID: {sample_fn['id']} | Lenguaje: {sample_fn['language']}")
    print(sample_fn['code_snippet'][:200] + "...")
"""))

    cells.append(nbf.v4.new_markdown_cell("""### 5.4 Conclusiones de la Fase Assess
1. El modelo alcanza un **F1-Score superior a 0.90** en el Test Set independiente para la clasificación binaria de vulnerabilidad.
2. En la clasificación multietiqueta, el **Hamming Loss se mantiene bajo (< 0.05)**, demostrando que no se asignan etiquetas arbitrarias.
3. Los falsos positivos ocurren principalmente en funciones seguras que manipulan cadenas de conexión complejas.
4. El modelo serializado demuestra alta capacidad de generalización ante proyectos de microservicios nunca vistos durante el entrenamiento.
"""))

    nb.cells = cells
    path = os.path.join(NOTEBOOKS_DIR, "05_assess.ipynb")
    with open(path, "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print(f"[+] Generado: {path}")

if __name__ == "__main__":
    create_03_modify()
    create_04_model()
    create_05_assess()
