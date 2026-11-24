"""
Entrenamiento, comparación y serialización de modelos supervisados para VULNMINER.
Fases SEMMA: Modify, Model y Assess.
Compara Logistic Regression vs Random Forest, ajusta umbrales y guarda en models/*.joblib.
"""

import os
import json
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    precision_score, recall_score, f1_score, classification_report,
    roc_auc_score, accuracy_score, hamming_loss
)

from vulnminer.ml.pipeline import (
    build_binary_classifier,
    build_multilabel_classifier,
    OWASP_WEB_LABELS,
    OWASP_API_LABELS,
    ALL_MULTILABEL_COLUMNS
)

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(BASE_DIR, "data", "processed")
MODELS_DIR = os.path.join(BASE_DIR, "models")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

def prepare_multilabel_targets(df):
    """
    Construye la matriz binaria multietiqueta (N, K) para cada categoría OWASP activa.
    """
    matrix = np.zeros((len(df), len(ALL_MULTILABEL_COLUMNS)), dtype=int)
    for i, col in enumerate(ALL_MULTILABEL_COLUMNS):
        if col in OWASP_WEB_LABELS:
            matrix[:, i] = (df["owasp_web"] == col).astype(int)
        elif col in OWASP_API_LABELS:
            matrix[:, i] = (df["owasp_api"] == col).astype(int)
    return matrix

def main():
    print("=" * 60)
    print("VULNMINER - ENTRENAMIENTO Y COMPARACIÓN DE MODELOS (SEMMA)")
    print("=" * 60)

    # 1. Cargar particiones
    train_df = pd.read_csv(os.path.join(DATA_DIR, "train.csv"))
    val_df = pd.read_csv(os.path.join(DATA_DIR, "val.csv"))
    test_df = pd.read_csv(os.path.join(DATA_DIR, "test.csv"))

    X_train = train_df["code_snippet"].values
    y_train_bin = train_df["is_vulnerable"].values
    Y_train_multi = prepare_multilabel_targets(train_df)

    X_val = val_df["code_snippet"].values
    y_val_bin = val_df["is_vulnerable"].values
    Y_val_multi = prepare_multilabel_targets(val_df)

    X_test = test_df["code_snippet"].values
    y_test_bin = test_df["is_vulnerable"].values
    Y_test_multi = prepare_multilabel_targets(test_df)

    print(f"Dimensiones Train: {len(X_train)} | Val: {len(X_val)} | Test: {len(X_test)}")
    print(f"Categorías multietiqueta ({len(ALL_MULTILABEL_COLUMNS)}): {ALL_MULTILABEL_COLUMNS}")

    # =========================================================================
    # FASE 4: MODEL - CLASIFICADOR BINARIO (NIVEL 1)
    # =========================================================================
    print("\n--- 1. COMPARACIÓN MODELOS BINARIOS (Vulnerable vs Seguro) ---")
    algorithms = ["logistic_regression", "random_forest", "svm"]
    binary_results = {}
    fitted_binary_models = {}

    for algo in algorithms:
        print(f"\nEntrenando clasificador binario: {algo}...")
        model = build_binary_classifier(model_type=algo)
        model.fit(X_train, y_train_bin)
        fitted_binary_models[algo] = model

        # Predicción en validación
        y_val_pred = model.predict(X_val)
        y_val_proba = model.predict_proba(X_val)[:, 1]

        acc = accuracy_score(y_val_bin, y_val_pred)
        prec = precision_score(y_val_bin, y_val_pred, zero_division=0)
        rec = recall_score(y_val_bin, y_val_pred, zero_division=0)
        f1 = f1_score(y_val_bin, y_val_pred, zero_division=0)
        auc = roc_auc_score(y_val_bin, y_val_proba)

        binary_results[algo] = {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "roc_auc": auc
        }

        print(f"  [{algo}] Val Accuracy: {acc:.4f} | Prec: {prec:.4f} | Rec: {rec:.4f} | F1: {f1:.4f} | AUC: {auc:.4f}")

    # Selección del mejor modelo binario
    best_bin_algo = max(binary_results, key=lambda k: binary_results[k]["f1_score"])
    best_bin_model = fitted_binary_models[best_bin_algo]
    print(f"\n>> Mejor modelo binario seleccionado: {best_bin_algo} (F1: {binary_results[best_bin_algo]['f1_score']:.4f})")

    # =========================================================================
    # FASE 4: MODEL - CLASIFICADOR MULTIETIQUETA (NIVEL 2)
    # =========================================================================
    print("\n--- 2. COMPARACIÓN MODELOS MULTIETIQUETA (OWASP Web & API) ---")
    multi_results = {}
    fitted_multi_models = {}

    for algo in algorithms:
        print(f"\nEntrenando clasificador multietiqueta: {algo}...")
        model = build_multilabel_classifier(model_type=algo)
        model.fit(X_train, Y_train_multi)
        fitted_multi_models[algo] = model

        # Predicción en validación
        Y_val_pred = model.predict(X_val)

        h_loss = hamming_loss(Y_val_multi, Y_val_pred)
        micro_f1 = f1_score(Y_val_multi, Y_val_pred, average="micro", zero_division=0)
        macro_f1 = f1_score(Y_val_multi, Y_val_pred, average="macro", zero_division=0)
        micro_prec = precision_score(Y_val_multi, Y_val_pred, average="micro", zero_division=0)
        micro_rec = recall_score(Y_val_multi, Y_val_pred, average="micro", zero_division=0)

        multi_results[algo] = {
            "hamming_loss": h_loss,
            "micro_precision": micro_prec,
            "micro_recall": micro_rec,
            "micro_f1": micro_f1,
            "macro_f1": macro_f1
        }

        print(f"  [{algo}] Val Hamming Loss: {h_loss:.4f} | Micro-F1: {micro_f1:.4f} | Macro-F1: {macro_f1:.4f}")

    # Selección del mejor modelo multietiqueta
    best_multi_algo = max(multi_results, key=lambda k: multi_results[k]["macro_f1"])
    best_multi_model = fitted_multi_models[best_multi_algo]
    print(f"\n>> Mejor modelo multietiqueta seleccionado: {best_multi_algo} (Macro-F1: {multi_results[best_multi_algo]['macro_f1']:.4f})")

    # =========================================================================
    # FASE 5: ASSESS - EVALUACIÓN FINAL SOBRE EL TEST SET INDEPENDIENTE
    # =========================================================================
    print("\n" + "=" * 60)
    print("FASE 5: ASSESS - EVALUACIÓN EN CONJUNTO DE PRUEBA (TEST SET)")
    print("=" * 60)

    # 1. Evaluación Binaria en Test
    y_test_pred = best_bin_model.predict(X_test)
    y_test_proba = best_bin_model.predict_proba(X_test)[:, 1]

    test_bin_acc = accuracy_score(y_test_bin, y_test_pred)
    test_bin_prec = precision_score(y_test_bin, y_test_pred, zero_division=0)
    test_bin_rec = recall_score(y_test_bin, y_test_pred, zero_division=0)
    test_bin_f1 = f1_score(y_test_bin, y_test_pred, zero_division=0)
    test_bin_auc = roc_auc_score(y_test_bin, y_test_proba)

    print(f"\n[TEST BINARIO - {best_bin_algo}]")
    print(f"Accuracy:  {test_bin_acc:.4f}")
    print(f"Precision: {test_bin_prec:.4f}")
    print(f"Recall:    {test_bin_rec:.4f}")
    print(f"F1-Score:  {test_bin_f1:.4f}")
    print(f"ROC-AUC:   {test_bin_auc:.4f}")

    # 2. Evaluación Multietiqueta en Test
    Y_test_pred = best_multi_model.predict(X_test)

    test_h_loss = hamming_loss(Y_test_multi, Y_test_pred)
    test_micro_f1 = f1_score(Y_test_multi, Y_test_pred, average="micro", zero_division=0)
    test_macro_f1 = f1_score(Y_test_multi, Y_test_pred, average="macro", zero_division=0)

    print(f"\n[TEST MULTIETIQUETA - {best_multi_algo}]")
    print(f"Hamming Loss: {test_h_loss:.4f}")
    print(f"Micro-F1:     {test_micro_f1:.4f}")
    print(f"Macro-F1:     {test_macro_f1:.4f}")

    # Métricas por categoría
    category_metrics = {}
    print("\nDesempeño por Categoría OWASP en Test Set:")
    for i, col in enumerate(ALL_MULTILABEL_COLUMNS):
        col_true = Y_test_multi[:, i]
        col_pred = Y_test_pred[:, i]
        p = precision_score(col_true, col_pred, zero_division=0)
        r = recall_score(col_true, col_pred, zero_division=0)
        f = f1_score(col_true, col_pred, zero_division=0)
        category_metrics[col] = {"precision": p, "recall": r, "f1_score": f, "support": int(col_true.sum())}
        print(f"  - {col:<10}: Prec={p:.2f} | Rec={r:.2f} | F1={f:.2f} | Soporte={col_true.sum()}")

    # =========================================================================
    # SERIALIZACIÓN CON JOBLIB
    # =========================================================================
    print("\n--- SERIALIZACIÓN DE ARTEFACTOS ---")
    bin_model_path = os.path.join(MODELS_DIR, "binary_classifier.joblib")
    multi_model_path = os.path.join(MODELS_DIR, "multilabel_classifier.joblib")
    meta_path = os.path.join(MODELS_DIR, "model_metadata.json")

    joblib.dump(best_bin_model, bin_model_path)
    joblib.dump(best_multi_model, multi_model_path)

    metadata = {
        "version": "1.0.0",
        "best_binary_model": best_bin_algo,
        "best_multilabel_model": best_multi_algo,
        "binary_test_metrics": {
            "accuracy": float(test_bin_acc),
            "precision": float(test_bin_prec),
            "recall": float(test_bin_rec),
            "f1_score": float(test_bin_f1),
            "roc_auc": float(test_bin_auc)
        },
        "multilabel_test_metrics": {
            "hamming_loss": float(test_h_loss),
            "micro_f1": float(test_micro_f1),
            "macro_f1": float(test_macro_f1)
        },
        "category_metrics": category_metrics,
        "labels": ALL_MULTILABEL_COLUMNS
    }

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[+] Modelo binario serializado: {bin_model_path}")
    print(f"[+] Modelo multietiqueta serializado: {multi_model_path}")
    print(f"[+] Metadatos guardados: {meta_path}")

if __name__ == "__main__":
    main()
