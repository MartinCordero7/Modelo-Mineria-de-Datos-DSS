# Matriz de cumplimiento RF01–RF10

| RF | Módulo responsable | Funcionalidad implementada | Prueba asociada | Evidencia | Estado |
| --- | --- | --- | --- | --- | --- |
| RF01 | `training/build_dataset.py`, `training/revise_dataset.py` | Limpieza, ampliación trazable y alcance de negativos | `tests/test_dataset.py` | 706 registros y 265 negativos. [Dataset](DATASET.md) | Cumple |
| RF02 | `notebooks/01_sample.ipynb` a `05_assess.ipynb` | Las cinco fases con resultados del corpus y modelos activos | `python -m training.create_notebooks --execute` | [Cuadernos ejecutados](../notebooks/) | Cumple |
| RF03 | `training/train_models.py`, `src/vulnminer/ml/pipeline.py` | Logistic Regression, Random Forest y Linear SVM frente a Dummy con validación agrupada | Selección por equilibrio y pruebas de pipeline | [Evaluación](MODEL_EVALUATION.md) | Cumple |
| RF04 | `src/vulnminer/analyzers/`, `ml/feature_extractor.py` | Extracción AST y declarativa para Python, JS/TS, configuración y API | `tests/test_analyzers.py`, `tests/test_scan_integration.py` | [Validación funcional](EXTERNAL_VALIDATION.md) | Cumple |
| RF05 | `src/vulnminer/classification/`, `ml/inference.py` | Catálogo de 20 categorías, modelo multietiqueta y revisión contextual | Pruebas de modelo real y comparación agrupada de corpus | Cinco web y API1, API2 y API8 demostradas. API4 y API7 cuentan con evaluación experimental. La cuarta categoría sigue pendiente. [Cobertura](OWASP_COVERAGE.md) | Cumple parcialmente |
| RF06 | `src/vulnminer/discovery/service_detector.py` | Descubrimiento por manifiestos y Docker Compose | `tests/test_discovery.py`, `tests/test_scan_integration.py` | Cuatro servicios, orquestación de raíz y detección Java sin análisis. [Validación](EXTERNAL_VALIDATION.md) | Cumple |
| RF07 | `pyproject.toml`, `src/vulnminer/cli/main.py` | Entrypoint, wheel con recursos e inferencia local | Pytest y ejecución del wheel desde las dos raíces externas | [Manual](manual_usuario.md) · [Validación externa](EXTERNAL_VALIDATION.md) | Cumple |
| RF08 | `src/vulnminer/analyzers/base.py`, `reporting/` | Identificador, ruta relativa, línea y columna de cada unidad reportada | Casos anotados por intervalo de líneas | [Evidencia por ubicación](../data/metadata/demo_validation_v2_0_1.json) | Cumple |
| RF09 | `src/vulnminer/reporting/` | Consola, JSON y HTML con alcance, redacción y filtros | `tests/test_cli.py`, `tests/test_scan_integration.py` | `reports/laboratorio-v2.0.1/` contiene ambos formatos | Cumple |
| RF10 | `training/train_models.py`, `training/evaluate_external.py` | Prueba cronológica en grupos nuevos, errores y dos escaneos fuera del entrenamiento | Métricas sobre 94 filas, 14 casos anotados y NestJS sin verdad completa | [Evaluación](MODEL_EVALUATION.md) · [Validación externa](EXTERNAL_VALIDATION.md) | Cumple |

La demostración sobre el proyecto del docente y la ampliación de la cobertura API siguen pendientes. El estado de RF10 corresponde a la prueba agrupada y a los proyectos independientes disponibles.
