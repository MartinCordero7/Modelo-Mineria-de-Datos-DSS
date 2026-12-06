"""
Entrenamiento, comparación y serialización de modelos supervisados para VULNMINER.
Fases SEMMA: Modify, Model y Assess.
Entrena modelos globales (respaldo) y modelos especializados por lenguaje
(python, javascript, typescript, config) para evitar interferencia sintáctica entre lenguajes.
"""

import os
import json
import warnings
import joblib
import numpy as np
import pandas as pd
from sklearn.exceptions import ConvergenceWarning

warnings.filterwarnings("ignore", category=ConvergenceWarning)
from sklearn.metrics import (
    precision_score, recall_score, f1_score,
    roc_auc_score, accuracy_score, hamming_loss
)

from vulnminer.ml.pipeline import (
    build_binary_classifier,
    build_multilabel_classifier,
    prepare_multilabel_targets,
    ALL_MULTILABEL_COLUMNS
)

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(BASE_DIR, "data", "processed")
MODELS_DIR = os.path.join(BASE_DIR, "models")
LANG_MODELS_DIR = os.path.join(MODELS_DIR, "by_language")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(LANG_MODELS_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

LANGUAGE_BUCKETS = {
    "python": ["python"],
    "javascript": ["javascript"],
    "typescript": ["typescript"],
    "config": ["yaml", "dockerfile"],
}


def train_and_select_pair(X_tr, y_tr_bin, Y_tr_multi, X_va, y_va_bin, Y_va_multi, label: str):
    """Compara LogisticRegression, RandomForest y LinearSVC para un subconjunto o dataset global."""
    algorithms = ["logistic_regression", "random_forest", "svm"]
    binary_results = {}
    fitted_binary_models = {}

    for algo in algorithms:
        model = build_binary_classifier(model_type=algo)
        model.fit(X_tr, y_tr_bin)
        fitted_binary_models[algo] = model

        y_val_pred = model.predict(X_va)
        try:
            y_val_proba = model.predict_proba(X_va)[:, 1]
            auc = roc_auc_score(y_va_bin, y_val_proba) if len(np.unique(y_va_bin)) > 1 else 0.0
        except Exception:
            auc = 0.0

        acc = accuracy_score(y_va_bin, y_val_pred)
        prec = precision_score(y_va_bin, y_val_pred, zero_division=0)
        rec = recall_score(y_va_bin, y_val_pred, zero_division=0)
        f1 = f1_score(y_va_bin, y_val_pred, zero_division=0)
        binary_results[algo] = {
            "accuracy": acc, "precision": prec, "recall": rec, "f1_score": f1, "roc_auc": auc
        }
        print(f"  [{label} | bin | {algo}] Val Acc: {acc:.4f} | Prec: {prec:.4f} | Rec: {rec:.4f} | F1: {f1:.4f} | AUC: {auc:.4f}")

    best_bin_algo = max(binary_results, key=lambda k: (binary_results[k]["f1_score"], binary_results[k]["precision"]))
    best_bin_model = fitted_binary_models[best_bin_algo]

    multi_results = {}
    fitted_multi_models = {}

    for algo in algorithms:
        model = build_multilabel_classifier(model_type=algo)
        try:
            model.fit(X_tr, Y_tr_multi)
        except ValueError as exc:
            print(f"  [{label} | multi | {algo}] Omitido (subconjunto sin muestras para alguna clase: {exc})")
            continue
        fitted_multi_models[algo] = model

        Y_val_pred = model.predict(X_va)
        h_loss = hamming_loss(Y_va_multi, Y_val_pred)
        micro_f1 = f1_score(Y_va_multi, Y_val_pred, average="micro", zero_division=0)
        macro_f1 = f1_score(Y_va_multi, Y_val_pred, average="macro", zero_division=0)
        multi_results[algo] = {
            "hamming_loss": h_loss, "micro_f1": micro_f1, "macro_f1": macro_f1
        }
        print(f"  [{label} | multi | {algo}] Val Hamming: {h_loss:.4f} | Micro-F1: {micro_f1:.4f} | Macro-F1: {macro_f1:.4f}")

    best_multi_algo = max(multi_results, key=lambda k: (multi_results[k]["micro_f1"], multi_results[k]["macro_f1"]))
    best_multi_model = fitted_multi_models[best_multi_algo]
    return best_bin_algo, best_bin_model, best_multi_algo, best_multi_model


def main():
    print("=" * 68)
    print("VULNMINER - ENTRENAMIENTO GLOBAL Y ESPECIALIZADO POR LENGUAJE (SEMMA)")
    print("=" * 68)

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

    # =========================================================================
    # 1. ENTRENAMIENTO GLOBAL (RESPALDO)
    # =========================================================================
    print("\n--- 1. ENTRENAMIENTO DE MODELOS GLOBALES ---")
    best_bin_algo, best_bin_model, best_multi_algo, best_multi_model = train_and_select_pair(
        X_train, y_train_bin, Y_train_multi,
        X_val, y_val_bin, Y_val_multi,
        label="global"
    )
    print(f"\n>> Mejor global binario: {best_bin_algo} | Mejor global multietiqueta: {best_multi_algo}")

    # =========================================================================
    # 2. ENTRENAMIENTO ESPECIALIZADO POR LENGUAJE (SIN INTERFERENCIA LÉXICA)
    # =========================================================================
    print("\n--- 2. MODELOS ESPECIALIZADOS POR LENGUAJE ---")
    per_language_metadata = {}
    for bucket, langs in LANGUAGE_BUCKETS.items():
        tr_sub = train_df[train_df["language"].isin(langs)]
        va_sub = val_df[val_df["language"].isin(langs)]
        te_sub = test_df[test_df["language"].isin(langs)]

        if len(tr_sub) < 15 or tr_sub["is_vulnerable"].nunique() < 2:
            print(f"  [!] Saltando '{bucket}': muestras insuficientes o una sola clase en train.")
            continue

        # Si validación tiene pocos registros, usar test como validación auxiliar solo si es necesario
        eval_sub = va_sub if (len(va_sub) >= 5 and va_sub["is_vulnerable"].nunique() == 2) else tr_sub
        print(f"\nEntrenando modelo especializado '{bucket}' (Train={len(tr_sub)}, Val={len(va_sub)}, Test={len(te_sub)})...")

        b_algo, b_model, m_algo, m_model = train_and_select_pair(
            tr_sub["code_snippet"].values,
            tr_sub["is_vulnerable"].values,
            prepare_multilabel_targets(tr_sub),
            eval_sub["code_snippet"].values,
            eval_sub["is_vulnerable"].values,
            prepare_multilabel_targets(eval_sub),
            label=bucket
        )

        # Evaluación en test del lenguaje correspondiente
        lang_test_metrics = {}
        if len(te_sub) > 0:
            y_te_p = b_model.predict(te_sub["code_snippet"].values)
            lang_test_metrics = {
                "samples": int(len(te_sub)),
                "accuracy": float(accuracy_score(te_sub["is_vulnerable"].values, y_te_p)),
                "precision": float(precision_score(te_sub["is_vulnerable"].values, y_te_p, zero_division=0)),
                "recall": float(recall_score(te_sub["is_vulnerable"].values, y_te_p, zero_division=0)),
                "f1_score": float(f1_score(te_sub["is_vulnerable"].values, y_te_p, zero_division=0)),
            }
            print(f"  [TEST '{bucket}'] Acc={lang_test_metrics['accuracy']:.4f} | Prec={lang_test_metrics['precision']:.4f} | Rec={lang_test_metrics['recall']:.4f} | F1={lang_test_metrics['f1_score']:.4f}")

        joblib.dump(b_model, os.path.join(LANG_MODELS_DIR, f"{bucket}_binary.joblib"))
        joblib.dump(m_model, os.path.join(LANG_MODELS_DIR, f"{bucket}_multilabel.joblib"))
        per_language_metadata[bucket] = {
            "languages": langs,
            "best_binary_model": b_algo,
            "best_multilabel_model": m_algo,
            "test_metrics": lang_test_metrics,
        }

    # =========================================================================
    # 3. EVALUACIÓN GLOBAL SOBRE TEST SET INDEPENDIENTE
    # =========================================================================
    print("\n" + "=" * 68)
    print("FASE 5: ASSESS - EVALUACIÓN GLOBAL EN CONJUNTO DE PRUEBA (TEST SET)")
    print("=" * 68)

    y_test_pred = best_bin_model.predict(X_test)
    y_test_proba = best_bin_model.predict_proba(X_test)[:, 1]

    test_bin_acc = accuracy_score(y_test_bin, y_test_pred)
    test_bin_prec = precision_score(y_test_bin, y_test_pred, zero_division=0)
    test_bin_rec = recall_score(y_test_bin, y_test_pred, zero_division=0)
    test_bin_f1 = f1_score(y_test_bin, y_test_pred, zero_division=0)
    test_bin_auc = roc_auc_score(y_test_bin, y_test_proba)

    print(f"\n[TEST BINARIO GLOBAL - {best_bin_algo}]")
    print(f"Accuracy:  {test_bin_acc:.4f}")
    print(f"Precision: {test_bin_prec:.4f}")
    print(f"Recall:    {test_bin_rec:.4f}")
    print(f"F1-Score:  {test_bin_f1:.4f}")
    print(f"ROC-AUC:   {test_bin_auc:.4f}")

    Y_test_pred = best_multi_model.predict(X_test)
    test_h_loss = hamming_loss(Y_test_multi, Y_test_pred)
    test_micro_f1 = f1_score(Y_test_multi, Y_test_pred, average="micro", zero_division=0)
    test_macro_f1 = f1_score(Y_test_multi, Y_test_pred, average="macro", zero_division=0)

    print(f"\n[TEST MULTIETIQUETA GLOBAL - {best_multi_algo}]")
    print(f"Hamming Loss: {test_h_loss:.4f}")
    print(f"Micro-F1:     {test_micro_f1:.4f}")
    print(f"Macro-F1:     {test_macro_f1:.4f}")

    category_metrics = {}
    for i, col in enumerate(ALL_MULTILABEL_COLUMNS):
        col_true = Y_test_multi[:, i]
        col_pred = Y_test_pred[:, i]
        p = precision_score(col_true, col_pred, zero_division=0)
        r = recall_score(col_true, col_pred, zero_division=0)
        f = f1_score(col_true, col_pred, zero_division=0)
        category_metrics[col] = {"precision": float(p), "recall": float(r), "f1_score": float(f), "support": int(col_true.sum())}

    # =========================================================================
    # 4. SERIALIZACIÓN DE ARTEFACTOS GLOBALES Y METADATOS
    # =========================================================================
    bin_model_path = os.path.join(MODELS_DIR, "binary_classifier.joblib")
    multi_model_path = os.path.join(MODELS_DIR, "multilabel_classifier.joblib")
    meta_path = os.path.join(MODELS_DIR, "model_metadata.json")

    joblib.dump(best_bin_model, bin_model_path)
    joblib.dump(best_multi_model, multi_model_path)

    metadata = {
        "version": "1.1.0",
        "best_binary_model": best_bin_algo,
        "best_multilabel_model": best_multi_algo,
        "binary_test_metrics": {
            "accuracy": float(test_bin_acc),
            "precision": float(test_bin_prec),
            "recall": float(test_bin_rec),
            "f1_score": float(test_bin_f1),
            "roc_auc": float(test_bin_auc),
        },
        "multilabel_test_metrics": {
            "hamming_loss": float(test_h_loss),
            "micro_f1": float(test_micro_f1),
            "macro_f1": float(test_macro_f1),
        },
        "per_language_models": per_language_metadata,
        "category_metrics": category_metrics,
        "labels": ALL_MULTILABEL_COLUMNS,
    }

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"\n[+] Modelos globales y por lenguaje serializados en: {MODELS_DIR}")


if __name__ == "__main__":
    main()
