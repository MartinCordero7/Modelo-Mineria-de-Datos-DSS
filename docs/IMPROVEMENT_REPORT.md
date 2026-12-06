# Informe final de mejoras de VULNMINER

## Representatividad del entrenamiento

La ampliación incorporó 28 fragmentos de 14 proyectos revisados y 13 grupos. Once pares se destinaron a desarrollo y tres a una reserva fijada por proyecto. La combinación redujo del 57,68 % al 55,68 % el peso descriptivo del grupo dominante en desarrollo. La AUC media aumentó de 0,573 a 0,577 y la AUC del subconjunto nuevo bajó de 0,570 a 0,529. En la reserva, la combinación obtuvo exactitud balanceada 0,500 y quedó experimental. API4 tampoco se corroboró en el análisis integrado. El sistema activo conserva su corpus, cinco categorías web y tres API. [Datos](DATASET.md#ampliación-experimental-de-representatividad) · [Comparación](MODEL_EVALUATION.md#representatividad-del-corpus).

## Cuarta categoría API

Se comparó la viabilidad de API3, API4, API5, API7 y API10. El experimento eligió API7 y ajustó una sola salida supervisada con validación agrupada. Se añadió un par de Audiobookshelf al ajuste experimental y se reconoció el contexto HTTP de middleware Next.js con evidencia de archivo, import y export. La evaluación independiente sobre Postiz produjo un verdadero negativo y un falso negativo tanto para el modelo activo como para el candidato. El candidato se conserva localmente como experimental. Se mantiene la cobertura activa de cinco categorías web y tres API y RF05 queda parcialmente cumplido. [Selección y métricas](MODEL_EVALUATION.md#cuarta-categoría-api-experimento-api7) · [Evidencia OWASP](OWASP_COVERAGE.md).

## Diagnóstico y experimento 2.0.2

Se verificó el solapamiento de las puntuaciones, se compararon representaciones mediante ablación y se incorporó un ajuste experimental con contraste de pares. Una revisión por alcance incorporó dos anotaciones OWASP sobre ejemplos ya presentes en entrenamiento. La separación de las etapas de inferencia identificó el filtro de contexto en el caso demo API2 y la puerta binaria en el caso demo API3 del candidato.

La validación de 97 fragmentos y la reserva complementaria de 154 fragmentos favorecieron al modelo activo en exactitud balanceada. El candidato conserva cinco categorías web en la regresión anotada y acredita una API. Sigue experimental. 2.0.1 continúa activo con cinco categorías web y dos API demostradas. El corpus 706 / 265 se conserva.

Se añadieron los experimentos `training/diagnose_model.py`, `training/experiment_model.py` y `training/assess_candidate.py`, el extractor AST experimental, registros de evidencia, seis pruebas y salidas actualizadas de Modify, Model y Assess. Se verificaron **43 pruebas y 93 % de cobertura**. [Métricas y reproducción](MODEL_EVALUATION.md) · [Cobertura OWASP](OWASP_COVERAGE.md).

## Actualización incremental 2.0.1

**Corpus y aislamiento.** El corpus pasó de **522 a 706 filas**, de **158 a 265 negativos**, de 72 a 155 repositorios externos y de 75 a 145 grupos. Se apartó la prueba histórica de 61 filas y se reservaron 94 fragmentos de proyectos y grupos nuevos. Se preservó el componente de 353 filas con el diagnóstico de que el cierre transitivo persiste al exigir similitud ordenada. [Corpus](DATASET.md) · [Independencia](DATA_LEAKAGE_ANALYSIS.md).

**Modelo.** Se compararon Dummy, Logistic Regression, Random Forest y Linear SVM. El candidato activo usa SVM binario con umbral **0,465148** y SVM multietiqueta. En los mismos 94 casos redujo la tasa de falsos positivos del 100 % al 12,77 % respecto de 2.0.0 congelado, a costa de reducir el recall de 100 % a 6,38 %. La exactitud balanceada pasó de 0,500 a 0,468 y MCC de 0,000 a −0,108. La corrección **no alcanzó el equilibrio ni la discriminación orientativos**. La prueba permaneció fuera de la selección y el umbral se conservó tras medirla. [Comparación completa](MODEL_EVALUATION.md).

**CLI, cobertura y artefactos.** Se ejecutó el wheel 2.0.1 desde dos raíces externas. NestJS produjo 61 candidatos frente a 135 y se corrigió la extracción redundante de decoradores de relación. La fixture anotada corrobora cinco categorías web y dos API. Se incorporaron casos de API2 y API3 y se entrenaron sus salidas, con fallos en los positivos reservados. La meta de cuatro categorías API sigue pendiente. Se ejecutaron los cinco notebooks actualizados y pasaron 37 pruebas con 93 % de cobertura sobre el paquete. [Validación externa](EXTERNAL_VALIDATION.md) · [Cobertura OWASP](OWASP_COVERAGE.md).

**Archivos centrales.** Se modificaron `training/train_models.py`, `training/prepare_dataset.py`, `src/vulnminer/ml/pipeline.py` y `src/vulnminer/analyzers/js_analyzer.py`. Se añadieron `training/revise_dataset.py`, el registro de nuevas fuentes, la evaluación histórica separada y pruebas focalizadas. Se actualizaron los modelos empaquetados, notebooks, hashes, documentación y reportes locales. El dataset completo y las fuentes de terceros quedan disponibles bajo `data/local/` con instrucciones para reconstruirlos.

## Informe histórico 2.0.0

## Resumen ejecutivo

VULNMINER quedó instalado y probado desde un wheel en dos raíces externas. El corpus ampliado contiene **522 registros válidos**, incluidos **158 negativos de referencia**, separados por grupos estructurales, pares, repositorios externos y avisos. Los cinco cuadernos SEMMA se ejecutaron con los resultados del corpus y los artefactos actuales. Random Forest binario y Linear SVM multietiqueta operan como núcleo del análisis.

La prueba reservada obtuvo **F1 binario 0,776**, **macro-F1 binario 0,429** y **micro-F1 multietiqueta 0,598**. Hubo 22 falsos positivos entre 23 negativos. El proyecto de demostración corroboró cuatro categorías web y dos API. Una prueba de integración con el modelo entrenado corroboró A05 en TypeScript. El mínimo de cuatro categorías API sigue pendiente.

## Estado inicial y correcciones

| Elemento | Línea base | Resultado |
| --- | --- | --- |
| Dataset | 774 filas, 436 vulnerables, 338 negativas, 242 copias exactas redundantes | 1.486 candidatas tras incorporar controles y pares filtrados, 522 retenidas, 158 negativas |
| Procedencia | Las plantillas locales se atribuían a fuentes externas | Controles identificados, Zenodo autenticado por hash, 72 repositorios y 81 avisos en la muestra final |
| Independencia | 72 de 205 filas de prueba con coincidencia exacta en entrenamiento, 197 con firma compartida según la auditoría | 408/53/61 filas y cero coincidencias en los siete criterios de aislamiento |
| Evaluación | F1 histórico 1,00, con contaminación y validación auxiliar de especialistas | Validación independiente, selección de tres algoritmos y prueba separada |
| Inferencia | Umbrales no registrados y rutas a modelos especializados históricos | Dos artefactos globales, umbrales validados y comprobación de identidad y versiones |
| CLI | Modelos fuera del paquete, omisión de Compose de raíz, soporte TypeScript parcial | Wheel con recursos, TypeScript con gramática propia y descubrimiento de Compose |
| Evidencia | Errores de archivos silenciados y riesgo de secretos en HTML | Inventario de omisiones, escapes, redacción completa de valores reconocidos y reportes locales |

Se retiraron 466 copias exactas y 491 estructurales del corpus ampliado y se pusieron en cuarentena 7 filas exactas con conflicto de etiquetas. El mayor grupo contiene 353 filas, por lo que la independencia de los grupos tuvo prioridad sobre el objetivo 70/15/15. En el corpus reservado de 61 filas se registraron 38 VP, 1 VN, 22 FP y 0 FN. La evaluación histórica no es comparable directamente con este protocolo. [Auditoría inicial](AUDITORIA_INICIAL.md) · [Independencia](DATA_LEAKAGE_ANALYSIS.md) · [Resultados completos](MODEL_EVALUATION.md).

## Entregables y archivos

| Acción | Rutas principales |
| --- | --- |
| Creados | `training/prepare_dataset.py`, `training/import_zenodo.py`, `training/evaluate_external.py`, `src/vulnminer/resources/`, `tests/test_dataset.py`, `tests/test_protocol.py`, `tests/test_scan_integration.py`, `tests/fixtures/expected_lab_cases.json` |
| Creados | `docs/AUDITORIA_INICIAL.md`, `MATRIZ_CUMPLIMIENTO.md`, `DATASET.md`, `DATA_LEAKAGE_ANALYSIS.md`, `MODEL_EVALUATION.md`, `OWASP_COVERAGE.md`, `EXTERNAL_VALIDATION.md`, `IMPROVEMENT_REPORT.md` y `VULNMINER.drawio` dentro de `docs/` |
| Modificados | README, manual, informe técnico SEMMA, cinco notebooks, scripts de su generación, `training/build_dataset.py`, `training/train_models.py`, esquema de metadatos, CSV controlados, `pyproject.toml` y `requirements.txt` |
| Modificados | CLI, descubrimiento, analizadores Python/JS/TS/configuración, extractores, mapeos activos, severidad, inferencia y reportes en `src/vulnminer/` |
| Evidencia | `data/metadata/sample_extended_audit.json`, `demo_validation.json`, `nestjs_validation.json`, `dependency_audit.json` y `src/vulnminer/resources/model_metadata.json` |
| Entrega local | `data/local/` con corpus completo y matriz, `dist/vulnminer-2.0.0-py3-none-any.whl` y reportes en `reports/laboratorio-v2/` |

Los archivos históricos de `models/` y `mappings/` sirven como referencia de la línea base. Los recursos activos y verificables están en `src/vulnminer/resources/`. Una segunda ejecución del entrenamiento reprodujo las huellas de ambos modelos y las métricas. El corpus de terceros se entrega en el área local reproducible y queda fuera de Git por el alcance de las licencias de origen.

## Pruebas, seguridad y demostración

La línea base pasó 13 pruebas con un directorio temporal del espacio de trabajo. La suite final pasó **31 pruebas** y midió **92 % de cobertura de líneas** sobre `vulnminer`. `pip-audit` consultó PyPI para 144 dependencias del entorno de verificación y no reportó avisos conocidos en las versiones consultadas. Esto cubre el entorno de la prueba y tiene alcance temporal. Los Joblib se cargan desde el paquete instalado y se comprueban ambos hashes antes de deserializar. La integridad depende de instalar un paquete confiable y de proteger el manifiesto contra modificaciones. Se controlan rutas y enlaces, tamaño de archivo, sintaxis de configuraciones y escapes de HTML. La redacción cubre patrones de credenciales reconocidos, con alcance limitado para secretos que carecen de un patrón identificable. [Resultado de auditoría](../data/metadata/dependency_audit.json).

El wheel se probó desde una fixture de cuatro servicios y desde un proyecto NestJS independiente. El subconjunto de 14 casos anotados produjo 9 VP, 2 VN, 1 FP y 2 FN. NestJS generó 135 candidatos, todos pendientes de revisión al carecer de corroboración técnica y de un conjunto de referencia completo. La demostración oficial queda pendiente de recibir el proyecto docente. [Validación externa](EXTERNAL_VALIDATION.md) · [Manual](manual_usuario.md).

## Criterios de aceptación

| Criterio | Estado | Evidencia |
| --- | --- | --- |
| 500 registros válidos y etiquetados | Cumple | 522 en el corpus ampliado |
| 100 ejemplos no vulnerables | Cumple | 158 negativos con alcance de referencia |
| Fuentes y etiquetas trazables | Cumple | IDs, DOI, fuente local, repositorios y avisos |
| Ausencia de duplicados exactos entre particiones | Cumple | Cero intersecciones por SHA-256 |
| Ausencia de intersección de grupos | Cumple | Cero intersecciones en cada par |
| Cinco fases SEMMA ejecutadas y documentadas | Cumple | Cinco notebooks ejecutados |
| Cinco visualizaciones de Explore | Cumple | Gráficos e interpretación en el cuaderno |
| Pipeline reproducible de preprocesamiento | Cumple | Huellas y matriz de entrenamiento |
| Comparación de al menos dos algoritmos | Cumple | Tres algoritmos y dos variantes por nivel |
| Selección justificada | Cumple | Métricas de validación y desempates |
| Modelo entrenado y serializado | Cumple | Dos Joblib en el wheel |
| Transformación serializada o reproducible | Cumple | Pipelines incluidos y contraste de matriz |
| Modelo supervisado central | Cumple | Puerta binaria y segundo nivel aprendidos |
| Ausencia de LLM dentro de la herramienta | Cumple | Inferencia local de scikit-learn |
| Catálogo de veinte categorías OWASP | Cumple | Catálogo y prueba de tamaño |
| Cinco categorías web demostradas | Cumple parcialmente | Cuatro en la fixture anotada y A05 adicional en integración TypeScript |
| Cuatro categorías API demostradas | No cumple | Dos corroboradas, API1 y API8 |
| Categorías no evaluadas identificadas | Cumple | Matriz y reporte |
| Por lo menos dos lenguajes de código | Cumple | Python, JavaScript y TypeScript |
| Análisis de archivos de configuración | Cumple | Dockerfile, Compose, YAML, JSON, TOML, propiedades y manifiestos |
| Análisis estático de API | Cumple | Rutas, decoradores y OpenAPI/Swagger |
| Descubrimiento automático de microservicios | Cumple | Cuatro servicios y Compose en raíz |
| CLI ejecutable desde el proyecto externo | Cumple | Wheel en entorno limpio, dos ejecuciones |
| Sin reentrenamiento por escaneo | Cumple | Recursos distribuidos en el paquete |
| Ubicación y evidencia | Cumple | Ruta, línea, columna y evidencia |
| Confianza y severidad diferenciadas | Cumple | Puntaje sin calibración e impacto técnico estimado |
| Recomendaciones de remediación | Cumple | JSON, HTML y consola |
| Estados de verificación | Cumple | Posible hallazgo y revisión pendiente |
| Reporte JSON | Cumple | Ejemplos y pruebas |
| Reporte HTML | Cumple | Ejemplos, filtros y pruebas |
| Métricas obligatorias | Cumple | Informe, metadatos y cuaderno Assess |
| Análisis de falsos positivos/negativos | Cumple | Por ID y categoría, con muestra externa anotada |
| Evaluación sobre proyectos desconocidos | Cumple | Fixture separada y proyecto hermano NestJS |
| Pruebas funcionales verificables | Cumple | Pytest y evidencia por ubicación con modelo real |
| Informe técnico actualizado | Cumple | Informe SEMMA |
| Matriz RF01–RF10 actualizada | Cumple | Trazabilidad y estados |
| Guía de demostración | Cumple | Manual con instalación, ejecución y explicación |

## Autoevaluación orientativa

| Criterio | Puntos | Evidencia o limitación |
| --- | ---: | --- |
| Sample | 2 / 2 | Se alcanzan los recuentos con trazabilidad y aislamiento |
| Explore | 2 / 2 | Cinco visualizaciones, interpretación y tablas |
| Modify | 2 / 2 | Transformación congelada y coincidencia de matriz |
| Model | 3,5 / 4 | Tres algoritmos y dos variantes por nivel. Soporte multietiqueta limitado |
| Assess | 2,5 / 3 | Prueba independiente, ablación e informe por categoría. Generalización y especificidad bajas |
| CLI | 3,5 / 5 | Wheel y reportes verificados. Cobertura API parcial |
| Documentación y demostración | 1,5 / 2 | Artefactos ejecutados y guía. Demostración docente pendiente |
| Total orientativo | **17 / 20** | Autoevaluación del entregable, sujeta a revisión del docente |

## Comandos de instalación, reproducción y evaluación

```bash
python -m pip install -e ".[dev]"
python -m training.build_dataset --zenodo-dir data/local/sources
python -m training.train_models --data-dir data/local
python -m training.create_notebooks --execute
python -m pytest --cov=vulnminer --cov-report=term
python -m pip wheel --no-deps --wheel-dir dist .
python -m training.evaluate_external reports/laboratorio-v2/demo/analisis.json --reference tests/fixtures/expected_lab_cases.json
```

Ejecute el escaneo desde el proyecto analizado, con el wheel instalado en el entorno activo.

```bash
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

La principal brecha de una siguiente iteración experimental es obtener más casos API con contexto y etiquetas verificables. También se necesita un nuevo conjunto independiente si se cambia la selección para mejorar la especificidad. [Dataset](DATASET.md) · [Matriz de cumplimiento](MATRIZ_CUMPLIMIENTO.md) · [Cobertura OWASP](OWASP_COVERAGE.md).
