# Matriz de cumplimiento RF01–RF10

| RF | Módulo responsable | Funcionalidad implementada | Prueba asociada | Evidencia | Estado |
| --- | --- | --- | --- | --- | --- |
| RF01 | `training/build_dataset.py`, `prepare_dataset.py`, `import_zenodo.py` | Limpieza y corpus trazable con positivos y negativos | `tests/test_dataset.py` | 522 registros y 158 negativos. [Dataset](DATASET.md) | Cumple |
| RF02 | `notebooks/01_sample.ipynb` a `05_assess.ipynb` | Las cinco fases con resultados del corpus y modelos activos | `python -m training.create_notebooks --execute` | [Cuadernos ejecutados](../notebooks/) | Cumple |
| RF03 | `training/train_models.py`, `src/vulnminer/ml/pipeline.py` | Logistic Regression, Random Forest y Linear SVM, dos variantes por nivel | Reentrenamiento reproducible y prueba de pipeline | [Evaluación](MODEL_EVALUATION.md) | Cumple |
| RF04 | `src/vulnminer/analyzers/`, `ml/feature_extractor.py` | Extracción AST y declarativa para Python, JS/TS, configuración y API | `tests/test_analyzers.py`, `tests/test_scan_integration.py` | [Validación funcional](EXTERNAL_VALIDATION.md) | Cumple |
| RF05 | `src/vulnminer/classification/`, `ml/inference.py` | Catálogo de 20 categorías, modelo multietiqueta y revisión contextual | `test_owasp_catalog_and_cwe_context`, `test_cross_language_false_positive_mitigation`, comparador externo | Evidencia de cinco web en conjunto y dos API. [Cobertura](OWASP_COVERAGE.md) | Cumple parcialmente |
| RF06 | `src/vulnminer/discovery/service_detector.py` | Descubrimiento por manifiestos y Docker Compose | `tests/test_discovery.py`, `tests/test_scan_integration.py` | Cuatro servicios, orquestación de raíz y detección Java sin análisis. [Validación](EXTERNAL_VALIDATION.md) | Cumple |
| RF07 | `pyproject.toml`, `src/vulnminer/cli/main.py` | Entrypoint, wheel con recursos e inferencia local | Pytest y ejecución del wheel desde las dos raíces externas | [Manual](manual_usuario.md) · [Validación externa](EXTERNAL_VALIDATION.md) | Cumple |
| RF08 | `src/vulnminer/analyzers/base.py`, `reporting/` | Identificador, ruta relativa, línea y columna de cada unidad reportada | Casos anotados por intervalo de líneas | [Evidencia por ubicación](../data/metadata/demo_validation.json) | Cumple |
| RF09 | `src/vulnminer/reporting/` | Consola, JSON y HTML con alcance, redacción y filtros | `tests/test_cli.py`, `tests/test_scan_integration.py` | `reports/laboratorio-v2/` contiene ambos formatos | Cumple |
| RF10 | `training/train_models.py`, `training/evaluate_external.py` | Prueba por grupos reservados, errores y dos escaneos fuera del entrenamiento | Métricas sobre 61 filas, 14 casos anotados y escaneo NestJS sin verdad completa | [Evaluación](MODEL_EVALUATION.md) · [Validación externa](EXTERNAL_VALIDATION.md) | Cumple |

La demostración sobre el proyecto del docente y la ampliación de la cobertura API siguen pendientes. El estado de RF10 corresponde a la prueba agrupada y a los proyectos independientes disponibles.
